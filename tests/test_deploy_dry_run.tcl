# Run the template's implementation block, the tmsh-side Tcl a BIG-IP executes
# at deploy time, against stubbed tmsh commands. Nothing else runs it before a
# box does, and the 65535-character rule limit was found there, mid-deploy.
#
# What this pins: the deploy completes, every iRule is created, each body is
# under mcpd's limit after real substitution, no placeholder survives, and a
# substituted body still loads with the answers where the statics expect them,
# including answers that would end a double-quoted string.
source [file join [file dirname [info script]] assert.tcl]
source [file join [file dirname [info script]] tmsh_commands.tcl]
# With 1, the box is a safe interpreter (no exec, file or open) and has no exec stub.
if { ![info exists ::RESTRICTED] } { set ::RESTRICTED 0 }

set root [file join [file dirname [info script]] ..]
set fh [open [file join $root iApp MIDEYE_SHIELD.tmpl] r]
set tmpl [split [read $fh] "\n"]
close $fh

# --- the implementation block -------------------------------------------------
proc block_between {open close} {
    set start -1
    for { set i 0 } { $i < [llength $::tmpl] } { incr i } {
        set line [string trim [lindex $::tmpl $i]]
        if { $start < 0 && $line eq $open } { set start $i ; continue }
        if { $start >= 0 && $line eq $close } {
            # The line before "close" is the block's own closing brace.
            return [join [lrange $::tmpl [expr { $start + 1 }] [expr { $i - 2 }]] "\n"]
        }
    }
    error "no '$open' ... '$close' block in the template"
}
set implementation [block_between "implementation \{" "macro \{"]
assert {[string length $implementation] > 1000} "the implementation block was found"

# --- the form's default answers, from the presentation block ------------------
# Each "section x { string y ... default "v" }" becomes $::x__y, as the iApp
# framework does before running the implementation.
proc default_answers {} {
    set answers [list]
    set section ""
    foreach line $::tmpl {
        if { [regexp {^section (\w+) \{} $line -> s] } { set section $s ; continue }
        if { $section ne "" && [regexp {^\s*(?:string|choice) (\w+) .*default "([^"]*)"} $line -> field value] } {
            lappend answers "${section}__${field}" $value
        }
        # A multichoice's default is computed on the box.
        if { $section ne "" && [regexp {^\s*multichoice (\w+)} $line -> field] } {
            lappend answers "${section}__${field}" ""
        }
        # A password field has no default.
        if { $section ne "" && [regexp {^\s*password (\w+)} $line -> field] } {
            lappend answers "${section}__${field}" ""
        }
    }
    return $answers
}
set defaults [default_answers]
assert {[llength $defaults] >= 60} "the presentation block yields the form's defaults"

# --- a deploy ----------------------------------------------------------------
# A box: an interpreter with the tmsh commands stubbed. virtuals is a list of
# {path rules profiles} for "ltm virtual", or "throw" to make that read fail;
# without profiles a Virtual Server has /Common/http. spec holds the form's
# other inputs as key/value pairs (see form_screen).
proc box {groups platform_readable virtuals {cd_refused 0} {folders {}} {spec {}}} {
    set i [expr { $::RESTRICTED ? [interp create -safe] : [interp create] }]
    $i eval [list set ::GROUPS $groups]
    $i eval [list set ::PLATFORM_READABLE $platform_readable]
    $i eval [list set ::VIRTUALS $virtuals]
    $i eval [list set ::CD_REFUSED $cd_refused]
    $i eval [list set ::FOLDERS $folders]
    $i eval [list set ::SPEC $spec]
    $i eval {
        set ::CREATED [list]
        set ::NOTES   [list]
        namespace eval ::tmsh {}
        namespace eval ::stub {}
        proc ::stub::has {key} {
            foreach {k v} $::SPEC { if { $k eq $key } { return 1 } }
            return 0
        }
        proc ::stub::opt {key {default ""}} {
            foreach {k v} $::SPEC { if { $k eq $key } { return $v } }
            return $default
        }
        # A full path as tmsh names it from the current folder (lab, TMOS 21.1):
        # from / without the leading slash, inside the folder relative, else whole.
        proc ::stub::rel {full} {
            if { $::PWD eq "/" } { return [string range $full 1 end] }
            if { [string first "$::PWD/" $full] == 0 } { return [string range $full [string length "$::PWD/"] end] }
            return $full
        }
        proc ::stub::check_folder {} {
            if { [lsearch -exact [::stub::opt failing] $::PWD] >= 0 } {
                error "01070734:3: Configuration error: folder $::PWD is not readable"
            }
        }
        # The objects under the current folder, named as tmsh names them.
        proc ::stub::listed {paths recursive} {
            set prefix [expr { $::PWD eq "/" ? "/" : "$::PWD/" }]
            set out [list]
            foreach path $paths {
                if { [string first $prefix $path] != 0 } { continue }
                set rel [string range $path [string length $prefix] end]
                if { !$recursive && [string first / $rel] >= 0 } { continue }
                lappend out $path
            }
            return $out
        }
        # tmsh runs in the application's folder; cd moves it, as on a box.
        set ::PWD [::stub::opt start /Common/MIDEYE_SHIELD.app]
        set ::READS [list]
        set ::LISTINGS 0
        set ::FOLDER_READS [list]
        set ::SVC_READS [list]
        proc ::tmsh::pwd {} { return $::PWD }
        # A variable on a BIG-IP, never a command.
        set ::tmsh::app_name MIDEYE_SHIELD
        proc ::tmsh::cd {folder} {
            # 1 refuses every cd; 2 refuses all but the cd to /, so a restore fails.
            if { $::CD_REFUSED == 1 || ($::CD_REFUSED == 2 && $folder ne "/") } { error "01070734:3: tmsh::cd is not available here" }
            set ::PWD $folder
        }
        proc ::tmsh::log {msg} { lappend ::NOTES $msg }
        proc ::tmsh::get_name {obj} {
            if { [lsearch -exact {vsobj httpobj partobj foldobj} [lindex $obj 0]] >= 0 } { return [lindex $obj 1] }
            return $obj
        }
        # As on the lab: a module at its default level, none, has no level field,
        # and a Virtual Server without rules has no rules field.
        proc ::tmsh::get_field_value {obj field} {
            if { [lindex $obj 0] eq "dgobj" } {
                if { [lindex $obj 2] eq "nofield" } { error "field not readable: $field" }
                return [lindex $obj 2]
            }
            if { [lindex $obj 0] eq "foldobj" } {
                if { $field ne "app-service" || [lindex $obj 2] eq "" } { error "field not found: $field" }
                return [lindex $obj 2]
            }
            if { [lindex $obj 0] eq "svcobj" } { return [lindex $obj 1] }
            if { [lindex $obj 0] eq "vsobj" } {
                if { $field eq "rules" && [lindex $obj 2] ne "none" && [llength [lindex $obj 2]] } { return [lindex $obj 2] }
                if { $field eq "profiles" && [lindex $obj 3] ne "throw" } { return [lindex $obj 3] }
                error "field not found: $field"
            }
            switch -- $obj {
                afm { error "field not found: level" }
                asm { return none }
                apm - ltm { return nominal }
            }
            return "bigip-lab.example.com"
        }
        # On a BIG-IP the application's own objects are out of tmsh::get_config's
        # sight during a deploy, a reconfigure included.
        proc ::tmsh::get_config {args} {
            # Partitions: unset is every Virtual Server's partition and Common.
            if { [string match "*auth partition*" $args] } {
                if { [::stub::opt partitions] eq "throw" } { error "01070734:3: Configuration error: partitions cannot be read" }
                if { [::stub::has partitions] } {
                    set names [::stub::opt partitions]
                } else {
                    set names [list Common]
                    if { $::VIRTUALS ne "throw" } {
                        foreach v $::VIRTUALS { lappend names [lindex [split [lindex $v 0] /] 1] }
                    }
                    set names [lsort -unique $names]
                }
                set objs [list]
                foreach n $names { lappend objs [list partobj $n] }
                return $objs
            }
            # Recorded: the Virtual Server form must read no Application Service.
            if { [string match "*sys application service*" $args] } {
                lappend ::SVC_READS [lindex $args end]
            }
            if { [string match "*ltm profile http*" $args] } {
                ::stub::check_folder
                set recursive [expr { [lsearch -exact $args recursive] >= 0 }]
                set objs [list]
                foreach path [::stub::listed [::stub::opt http {/Common/http /Common/http-explicit /Common/http-transparent}] $recursive] {
                    lappend objs [list httpobj [::stub::rel $path]]
                }
                return $objs
            }
            if { [string match "*ltm virtual*" $args] } {
                ::stub::check_folder
                if { $::VIRTUALS eq "throw" } { error [::stub::opt error_text "01070734:3: Configuration error: cannot read virtual servers"] }
                # Without recursive, only the objects in the current folder, named without it.
                set recursive [expr { [lsearch -exact $args recursive] >= 0 }]
                lappend ::READS [list $::PWD $recursive]
                set objs [list]
                foreach v $::VIRTUALS {
                    if { [lsearch -exact [::stub::listed [list [lindex $v 0]] $recursive] [lindex $v 0]] < 0 } { continue }
                    set rules [lindex $v 1]
                    if { $rules ne "none" } {
                        set r [list]
                        foreach rule $rules { lappend r [::stub::rel $rule] }
                        set rules $r
                    }
                    set profiles [expr { [llength $v] > 2 ? [lindex $v 2] : "/Common/http" }]
                    set p [list]
                    # named_from vs: a profile in the Virtual Server's own folder is named from that folder.
                    set vdir "[string range [lindex $v 0] 0 [string last / [lindex $v 0]]]"
                    foreach profile $profiles {
                        set name [::stub::rel $profile]
                        if { [::stub::opt named_from] eq "vs" && [string first $vdir $profile] == 0 } {
                            set name [string range $profile [string length $vdir] end]
                        }
                        lappend p [list profiles $name {context all}]
                    }
                    if { $profiles eq "throw" } { set p throw }
                    lappend objs [list vsobj [::stub::rel [lindex $v 0]] $rules $p]
                }
                return $objs
            }
            # Folders are listed from /: {foldobj name app-service}. As on the lab (TMOS 21.1), a service
            # is found by its full path from any folder but /.
            if { $args eq "sys folder recursive" } {
                incr ::LISTINGS
                lappend ::FOLDER_READS $::PWD
                if { $::FOLDERS eq "throw" } { error "01070734:3: folder listing failed" }
                set objs [list]
                foreach f $::FOLDERS { lappend objs [list foldobj [lindex $f 0] [lindex $f 1]] }
                return $objs
            }
            if { [string match "sys application service *" $args] } {
                if { $::PWD eq "/" } { error "01020036:3: The requested application instance ([string trimleft [lindex $args 3] /]) was not found." }
                foreach f $::FOLDERS {
                    if { [lindex $f 1] ne [lindex $args 3] } { continue }
                    if { [lindex $f 2] eq "throw" } { error "01070734:3: service read failed" }
                    return [list [list svcobj [lindex $f 2]]]
                }
                error "01020036:3: The requested service was not found."
            }
            if { [string match "*ltm rule*" $args] } { error "01020036:3: The requested iRule was not found." }
            if { [string match "ltm data-group internal *" $args] } {
                set path [lindex $args 3]
                set at [lsearch -exact $::GROUPS $path]
                if { $at < 0 || $at % 2 } { error "01020036:3: The requested value list ($path) was not found." }
                set value [lindex $::GROUPS [expr { $at + 1 }]]
                if { $value eq "throw" } { error "01070823:3: Configuration error: read failed" }
                return [list [list dgobj $path $value]]
            }
            if { [string match "*sys provision*" $args] } {
                if { !$::PLATFORM_READABLE } { error "01020036:3: The requested provision was not found." }
                return [list afm ltm asm apm]
            }
            return [list "sys-global-settings"]
        }
        proc ::tmsh::show {args} {
            if { !$::PLATFORM_READABLE || $args ne "/sys version" } { error "Syntax Error: show failed" }
            return {
Sys::Version
Main Package
  Product      BIG-IP
  Version      17.1.1.3
  Build        0.0.5
  Edition      Point Release 3
}
        }
        # Rules as {ltm rule} name body, the helper VS spec (one argument) and
        # profiles as their kind and name, with the whole command as the body.
        proc ::tmsh::create {args} {
            if { [llength $args] == 1 } {
                set spec [lindex $args 0]
                if { [lrange $spec 0 2] eq "ltm data-group internal" } {
                    lappend ::CREATED [list [lrange $spec 0 1] [lindex $spec 3] $spec]
                    return
                }
                lappend ::CREATED [list [lrange $spec 0 1] [lindex $spec 2] $spec]
            } elseif { [lrange $args 0 1] eq "ltm profile" } {
                lappend ::CREATED [list [lrange $args 0 1] [lindex $args 3] $args]
            } else {
                lappend ::CREATED [list [lrange $args 0 1] [lindex $args 2] [lindex $args 3]]
            }
        }
        proc ::tmsh::modify {args} {
            if { [llength $args] == 1 && [lrange [lindex $args 0] 0 2] eq "ltm data-group internal" } {
                set spec [lindex $args 0]
                lappend ::CREATED [list {modify ltm data-group} [lindex $spec 3] $spec]
                return
            }
            lappend ::CREATED [list modify $args ""]
        }
        proc puts {args} { lappend ::NOTES [lindex $args end] }
    }
    return $i
}
# Returns the created objects as a list of {kind name body} triples.
proc deploy {answers {groups ""} {platform_readable 1} {virtuals {}} {cd_refused 0} {folders {}}} {
    set i [box $groups $platform_readable $virtuals $cd_refused $folders]
    foreach {name value} $answers { $i eval [list set ::$name $value] }
    set failed [catch { $i eval $::implementation } err]
    set ::PWD_AFTER [$i eval {set ::PWD}]
    set ::READS_AFTER [$i eval {set ::READS}]
    set created [$i eval {set ::CREATED}]
    set ::CREATED_AFTER $created
    set ::NOTES [$i eval {set ::NOTES}]
    set ::LISTINGS [$i eval {set ::LISTINGS}]
    set ::FOLDER_READS_AFTER [$i eval {set ::FOLDER_READS}]
    interp delete $i
    if { $failed } { error "deploy failed: $err" }
    return $created
}
proc created_body {created kind name} {
    foreach c $created {
        if { [lindex $c 0] eq $kind && [lindex $c 1] eq $name } { return [lindex $c 2] }
    }
    error "$kind $name was not created"
}
# The store's records as tmsh::get_field_value returns them (measured on a BIG-IP).
proc store_records {salt} { return "\{records salt \{\n    data $salt\n\}\}" }
# The salt the deploy put in COMMON.
proc salt_after {created} {
    array set st [statics_of [created_body $created "ltm rule" MIDEYE_SHIELD_COMMON]]
    return $st(MIDEYE_SHIELD_username_salt)
}
proc created_names {created} {
    set out [list]
    foreach c $created { lappend out "[lindex $c 0] [lindex $c 1]" }
    return [lsort $out]
}

# Load a substituted body the way the harnesses do, and return its statics.
proc statics_of {body} {
    set i [interp create]
    $i eval {
        rename dict ""
        namespace eval ::static {}
        proc when {event args} { if { $event eq "RULE_INIT" } { uplevel #0 [lindex $args end] } }
        proc call {target args} { return [uplevel 1 [linsert $args 0 [lindex [split $target ":"] end]]] }
    }
    $i eval $body
    set out [list]
    foreach v [lsort [$i eval {info vars ::static::*}]] {
        # static::tcl_platform is TMM's platform array, aliased, not a setting.
        if { [$i eval [list array exists $v]] } { continue }
        lappend out [namespace tail $v] [$i eval [list set $v]]
    }
    interp delete $i
    return $out
}

set RULES {MIDEYE_SHIELD_APM MIDEYE_SHIELD_CERT_CHECK MIDEYE_SHIELD_COMMON MIDEYE_SHIELD_CONNECTION MIDEYE_SHIELD_FILTER MIDEYE_SHIELD_TRAFFIC MIDEYE_SHIELD_VPATCH}
set W /Common/MIDEYE_SHIELD_WHITELIST
set B /Common/MIDEYE_SHIELD_BLACKLIST
set S /Common/MIDEYE_SHIELD_USERNAME_SALT

# --- defaults, existing HSSR ---------------------------------------------------
set threw [catch { set created [deploy $defaults] } err]
if { $threw } { puts "  $err" }
assert {$threw == 0} "the implementation completes with the form's defaults"

set names [created_names $created]
foreach r $RULES {
    assert {[lsearch -exact $names "ltm rule $r"] >= 0} "deploy creates $r"
}
assert {[lsearch -exact $names "ltm rule MIDEYE_SHIELD_HSSR"] < 0} "an existing HSSR is not reinstalled"

foreach r $RULES {
    set body [created_body $created "ltm rule" $r]
    assert {[string length $body] <= 65535} \
        "$r is under tmsh's 65535-character limit after substitution ([string length $body])"
    assert {![regexp {__[a-z][a-z_]*__} $body]} "$r has no placeholder left after substitution"
}

set common [created_body $created "ltm rule" MIDEYE_SHIELD_COMMON]
array set st [statics_of $common]
assert {$st(MIDEYE_SHIELD_api_base_url) eq "https://shield.prod.mideye.com/api/v2"} \
    "a form answer reaches its static"
assert {$st(MIDEYE_SHIELD_traffic_device_hostname) eq "bigip-lab.example.com"} \
    "the device hostname resolved at deploy time reaches TRAFFIC's source id"
regexp -line {^# IAPP_VERSION:\s*(\S+)} [join $::tmpl "\n"] -> stamped
assert {$st(MIDEYE_SHIELD_iapp_version) eq $stamped && [regexp {^\d+(\.\d+){0,2}$} $stamped]} \
    "the version the generator stamped reaches COMMON's User-Agent ($stamped)"
assert {$st(MIDEYE_SHIELD_vpatch_off) eq "0" && $st(MIDEYE_SHIELD_vpatch_monitor_only) eq "1"} \
    "the virtual patching switches default to off No and Monitor only Yes"
assert {$st(MIDEYE_SHIELD_traffic_blank_query_values) eq "0"} "Blank query values defaults to No"
assert {$st(MIDEYE_SHIELD_traffic_max_rate) eq "30"} "the budget defaults to 30 connections a second per TMM"
set answers_switched [list]
foreach {name value} $defaults {
    switch -- $name {
        vpatch__off { lappend answers_switched $name 1 }
        vpatch__monitor_only { lappend answers_switched $name 0 }
        default { lappend answers_switched $name $value }
    }
}
array set switched [statics_of [created_body [deploy $answers_switched] "ltm rule" MIDEYE_SHIELD_COMMON]]
assert {$switched(MIDEYE_SHIELD_vpatch_off) eq "1" && $switched(MIDEYE_SHIELD_vpatch_monitor_only) eq "0"} \
    "the answers Turn Off Yes and Monitor only No reach COMMON's statics"

# A reconfigure from tmsh runs on the stored answers only, so a service last
# configured before a question existed has no answer for it. These are the
# answers of upstream 1.0.5: every answer added since is left out here.
set answers_1_0_5 {
    api__base_url api__client_id api__client_secret api__down_cache_time
    api__retry_after api__scope api__timeout api__token_safeguard api__token_url
    behaviour__disabled behaviour__dry_run block__batch_size block__enabled
    block__flush_interval block__max_buffer hash__username_salt hssr__helper_vs
    hssr__irule hssr__mode hssr__ssl_profile hssr__vs_ip hssr__vs_port infra__dns
    log__debug pending__max pending__poll_interval score__cache_time
    score__deny_cache_time score__hard_deny score__login_cache_time score__warn
    traffic__batch_size traffic__enabled traffic__flush_interval
    traffic__max_buffer traffic__sensor_id
}
set kept [list]
set added_later [list]
foreach {name value} $defaults {
    if { [lsearch -exact $answers_1_0_5 $name] >= 0 } {
        lappend kept $name $value
    } else {
        lappend added_later $name
    }
}
foreach name {vpatch__off vpatch__monitor_only vpatch__virtual_servers traffic__blank_query_values traffic__max_rate} {
    assert {[lsearch -exact $added_later $name] >= 0} "$name is left out as added after 1.0.5"
}
# Virtual Servers: {full path, rules}; tmsh lists them relative to the folder it is in.
set T /Common/MIDEYE_SHIELD.app/MIDEYE_SHIELD_TRAFFIC
set F /Common/MIDEYE_SHIELD.app/MIDEYE_SHIELD_FILTER
set V [list [list /Common/vs_a [list $T $F]] [list /Common/vs_b [list $T]] [list /Other/vs_c [list $F]] [list /Other/vs_d [list $T]] [list /Common/vs_e [list $T $F]] [list /Common/vs_none none] [list /Common/web.app/web_vs [list $T]]]
set created_without [deploy $kept]
array set absent [statics_of [created_body $created_without "ltm rule" MIDEYE_SHIELD_COMMON]]
# Each deploy generates its own username salt.
set absent(MIDEYE_SHIELD_username_salt) $st(MIDEYE_SHIELD_username_salt)
assert {[lsort -stride 2 [array get absent]] eq [lsort -stride 2 [array get st]]} \
    "COMMON holds the same statics when the later answers are absent"
assert {$st(MIDEYE_SHIELD_platform_version) eq "17.1.1.3" && $st(MIDEYE_SHIELD_platform_build) eq "0.0.5"} \
    "the TMOS version and build tmsh shows, point release included, reach the User-Agent"
assert {$st(MIDEYE_SHIELD_platform_modules) eq "apm ltm"} \
    "the modules provisioned at a level other than none reach it, sorted"
assert {$st(MIDEYE_SHIELD_score_deny_cache_time) eq "3600"} \
    "a denied address is kept on the device for an hour by default"
assert {[string length $st(MIDEYE_SHIELD_username_salt)] == 32} \
    "an empty salt answer is replaced by a generated 32-character salt"
assert {[string first "call /Common/HSSR::http_req" $common] >= 0} \
    "an existing HSSR answer becomes COMMON's call target"
array set tr [statics_of [created_body $created "ltm rule" MIDEYE_SHIELD_TRAFFIC]]
assert {[info exists tr(MIDEYE_SHIELD_traffic_max_record)]} "the substituted TRAFFIC body loads"
set filter_body [created_body $created "ltm rule" MIDEYE_SHIELD_FILTER]
assert {![catch { statics_of $filter_body }]} "the substituted FILTER body loads"
set filter_events [list]
foreach {whole start event} [regexp -all -inline {(^|\n)when\s+(\w+)} $filter_body] { lappend filter_events $event }
assert {$filter_events eq {RULE_INIT}} "FILTER holds no event but RULE_INIT"
assert {[string first "MIDEYE_SHIELD_vpatch_vs(" [created_body $created "ltm rule" MIDEYE_SHIELD_TRAFFIC]] >= 0} "TRAFFIC checks requests on the ticked Virtual Servers"

# --- the Virtual Servers with virtual patching ----------------------------------------
proc ticked_of {body} {
    set i [interp create]
    $i eval {
        namespace eval ::static {}
        proc when {event args} { if { $event eq "RULE_INIT" } { uplevel #0 [lindex $args end] } }
        proc call {target args} { return [uplevel 1 [linsert $args 0 [lindex [split $target ":"] end]]] }
    }
    $i eval $body
    set out [lsort [$i eval {array names ::static::MIDEYE_SHIELD_vpatch_vs}]]
    interp delete $i
    return $out
}
proc ticked_after {answers {virtuals {}}} {
    return [ticked_of [created_body [deploy $answers "" 1 $virtuals] "ltm rule" MIDEYE_SHIELD_COMMON]]
}
# The tcl blocks of the question whose header matches $header.
proc question_blocks {header} {
    set blocks [list]
    set cur ""
    set in 0
    foreach line $::tmpl {
        set t [string trim $line]
        if { !$in && [string match $header $t] } { set in 1 ; set cur "" ; continue }
        # The question's own closing braces are the only ones at the question's indent.
        if { $in && ($line eq "    \}" || [string match "    \} display * tcl \{" $line]) } {
            lappend blocks $cur
            set cur ""
            if { $line eq "    \}" } { break }
            continue
        }
        if { $in } { append cur $line "\n" }
    }
    return $blocks
}
proc spec_opt {spec key default} {
    foreach {k v} $spec { if { $k eq $key } { return $v } }
    return $default
}
# One block, run on a box of its own: a folder one block could not leave must not help the other.
proc run_block {block spec} {
    set i [box "" 1 [spec_opt $spec virtuals {}] [spec_opt $spec cd_refused 0] "" $spec]
    $i eval [list proc screen_block {} $block]
    # An error is returned as the result, so a screen that fails shows in the assertion.
    if { [catch { $i eval screen_block } result] } { set result "ERROR: $result" }
    lappend ::SCREEN_PWDS [$i eval {set ::PWD}]
    foreach r [$i eval {set ::SVC_READS}] { lappend ::SCREEN_SVC_READS $r }
    interp delete $i
    return $result
}
# The form's Virtual Server list: {status choices}, from the status line's block
# and the list's block. spec keys: virtuals ({path rules profiles} or "throw"),
# http (HTTP profile paths), partitions (names or "throw"; unset: those of the
# Virtual Servers and Common), failing (folders whose reads raise), cd_refused,
# start (the starting folder; unset: /Common, where the GUI runs the form's Tcl on
# a new install and on a reconfigure, lab TMOS 21.1), error_text (the error of a
# failing Virtual Server read).
proc form_screen {spec} {
    if { [spec_opt $spec start ""] eq "" } { lappend spec start /Common }
    set ::SCREEN_PWDS [list]
    set ::SCREEN_SVC_READS [list]
    set status [run_block [lindex [question_blocks "choice vs_status *tcl \{"] 0] $spec]
    set choices [run_block [lindex [question_blocks "multichoice virtual_servers *tcl \{"] 0] $spec]
    return [list $status $choices]
}

assert {[ticked_after $defaults $V] eq {}} "an answer saved empty stays empty, FILTER attached or not"
assert {[ticked_after $kept $V] eq {}} "a service configured before the question ticks nothing, though Virtual Servers have TRAFFIC and FILTER"
assert {[ticked_after $kept] eq {}} "a new install ticks nothing"
array set b $defaults; set b(vpatch__virtual_servers) {/Common/vs_b}
assert {[ticked_after [array get b] $V] eq {/Common/vs_b}} "a ticked answer is kept"
array set a $defaults; set a(vpatch__virtual_servers) [list {/Common/vs a} {/Common/vs"q} {/Common/vs_$x[y]}]
assert {[ticked_after [array get a]] eq [lsort $a(vpatch__virtual_servers)]} "names with a space, a quote, a dollar sign or brackets reach the lookup unchanged"
assert {[ticked_after $kept throw] eq {}} "a Virtual Server list that cannot be read ticks nothing and the deploy completes"
set app_folder /Common/MIDEYE_SHIELD.app
ticked_after $kept $V
assert {$::READS_AFTER eq {}} "the deploy does not read the Virtual Servers"
assert {$::PWD_AFTER eq $app_folder} "the deploy stays in the application's folder"

# --- the form's Virtual Server list and its status line ------------------------
# The GUI keeps a saved value selected when the list no longer offers it (lab, TMOS 21.1),
# so the form reads only the Virtual Servers.
set H $app_folder/MIDEYE_SHIELD_HSSR_helper_vs
set VSW [list [list /Common/vs_a [list $T] {/Common/http}] [list /Common/vs_b {} {/Common/http}] \
            [list /Common/vs_l4 {} {/Common/fastL4}] [list /Common/vs_t4 [list $T] {/Common/fastL4}] \
            [list /Other/vs_c {} {/Other/web_http}] [list /Other/vs_d [list $T] {/Common/http}] \
            [list /Common/web.app/web_vs [list $T] {/Common/http}] [list $H {} {/Common/http}]]
set WH {/Common/http /Common/http-explicit /Common/http-transparent /Other/web_http}
set NA "(TRAFFIC not attached)"
set want [join [list /Common/vs_a "/Common/vs_b $NA\t/Common/vs_b" /Common/vs_t4 /Common/web.app/web_vs \
                     "/Other/vs_c $NA\t/Other/vs_c" /Other/vs_d] "\n"]
set counts "6 listed, 4 with MIDEYE_SHIELD_TRAFFIC attached."
set reason "Read failed; selected Virtual Servers stay selected:"
proc code_of {status} { return [lindex [split $status "\t"] 1] }

assert {[llength [question_blocks "multichoice virtual_servers *tcl \{"]] == 1} "the virtual_servers question has a choices block and no default"
assert {[llength [question_blocks "choice vs_status *tcl \{"]] == 1} "a status line comes with the Virtual Server list"
assert {[llength [question_blocks "multichoice virtual_servers display \"xxlarge\" tcl \{"]] == 1} \
    "the list is shown at the widest size the form allows"
lassign [form_screen [list virtuals $VSW http $WH]] status choices
assert {$choices eq $want} "the list holds every HTTP Virtual Server and each with the iRule, marking those without it"
assert {[string first MIDEYE_SHIELD_HSSR_helper_vs $choices] < 0} "the template's own HSSR helper Virtual Server is left out"
assert {$status eq "$counts\tok"} "the status counts what the list holds"
assert {$::SCREEN_PWDS eq {/Common /Common}} "the form's blocks return to the folder they start in"
assert {$::SCREEN_SVC_READS eq {}} "the form reads no saved selection"
# The GUI groups options whose values are all full paths under the label's text before its last slash.
set grouped 1
foreach line [split $choices "\n"] {
    set label [lindex [split $line "\t"] 0]
    set value [lindex [split $line "\t"] end]
    if { [string range $label 0 [string last / $label]] ne [string range $value 0 [string last / $value]] } { set grouped 0 }
}
assert {$grouped} "the GUI groups each Virtual Server under its own folder"
lassign [form_screen [list virtuals $VSW http $WH start $app_folder]] status choices
assert {$choices eq $want && $status eq "$counts\tok" && $::SCREEN_PWDS eq [list $app_folder $app_folder]} \
    "started in the application's folder, the form lists the same and returns there"
lassign [form_screen [list virtuals [list [list /Common/MIDEYE_SHIELD_HSSR_helper_vs {} {/Common/http}]]]] status choices
assert {$choices eq "/Common/MIDEYE_SHIELD_HSSR_helper_vs $NA\t/Common/MIDEYE_SHIELD_HSSR_helper_vs"} \
    "a Virtual Server with the helper's name outside an application folder is listed"

set W0 [list]
foreach v $VSW { lappend W0 [list [lindex $v 0] {} [lindex $v 2]] }
lassign [form_screen [list virtuals $W0 http $WH]] status
assert {$status eq "None has MIDEYE_SHIELD_TRAFFIC attached (5 listed). Virtual patching starts on a selected Virtual Server once MIDEYE_SHIELD_TRAFFIC is attached to it.\tno_traffic"} \
    "with no iRule attached, the status says so first, then when virtual patching starts"

lassign [form_screen [list virtuals [list [list /Common/vs_l4 {} {/Common/fastL4}]]]] status choices
assert {$status eq "No Virtual Server with an HTTP profile found.\tnone" && $choices eq ""} \
    "no Virtual Server with an HTTP profile gives a reason"
lassign [form_screen [list virtuals [list [list /Common/vs_np [list $T] throw] [list /Common/vs_nq {} throw]]]] status choices
assert {$choices eq "/Common/vs_np"} "a Virtual Server whose profiles cannot be read is listed when it has the iRule"
lassign [form_screen [list virtuals {} partitions {} http {}]] status choices
assert {$status eq "No Virtual Server with an HTTP profile found.\tnone" && $choices eq ""} "an empty box gives a reason"

lassign [form_screen [list virtuals $VSW http $WH failing /Other]] status choices
assert {$choices eq [join [lrange [split $want "\n"] 0 3] "\n"]} "a partition that cannot be read leaves the others listed"
assert {$status eq "Not read: /Other. 4 listed, 3 with MIDEYE_SHIELD_TRAFFIC attached. Error: 01070734:3: Configuration error: folder /Other is not readable.\tpartial+ok"} \
    "the status names the partition not read first, then what was listed, then the error"
lassign [form_screen [list virtuals $VSW http $WH partitions throw]] status choices
assert {$choices eq $want && $status eq "$counts\tok"} "a partition list that cannot be read falls back to one read from /"

lassign [form_screen [list virtuals throw]] status
assert {$status eq "$reason 01070734:3: Configuration error: cannot read virtual servers.\tread_failed"} \
    "a Virtual Server list that cannot be read says so first, then gives the error"
assert {$::SCREEN_PWDS eq {/Common /Common}} "the form's blocks return to the folder they start in also when the read fails"
lassign [form_screen [list virtuals $VSW http $WH cd_refused 1]] status
assert {[code_of $status] eq "read_failed" && [string first "tmsh::cd is not available here" $status] >= 0} \
    "the screen opens when tmsh::cd is refused, with the reason"
form_screen [list virtuals $VSW http $WH cd_refused 2]
assert {$::SCREEN_PWDS eq {/Common /Common}} "the form's blocks stay in the folder they start in when a cd is refused"
lassign [form_screen [list virtuals $VSW http $WH cd_refused 2 partitions {}]] status choices
assert {$choices eq $want && $status eq "$counts\tok"} "the screen opens with its list when only the return to the folder is refused"

set long "01070734:3: first part\twith a tab\nsecond line [string repeat x 300]"
lassign [form_screen [list virtuals throw error_text $long]] status
set parts [split $status "\t"]
set frame [string length "$reason ."]
assert {[llength $parts] == 2 && [string first "\n" $status] < 0 && [string length [lindex $parts 0]] <= $frame + 200} \
    "an error with a tab or line break stays one item of at most 200 characters of error"

lassign [form_screen [list virtuals [list [list /Common/vs_r {/Common/MIDEYE_SHIELD_TRAFFIC} {/Common/http}]]]] status choices
assert {$choices eq "/Common/vs_r" && $status eq "1 listed, 1 with MIDEYE_SHIELD_TRAFFIC attached.\tok"} \
    "a MIDEYE_SHIELD_TRAFFIC in the partition's own root counts as attached"
set ODD [list [list "/Common/vs a" [list $T] {/Common/http}] [list "/Common/vs\"q" {} {/Common/http}] \
              [list {/Common/vs_$x[y]} {} {/Common/http}]]
lassign [form_screen [list virtuals $ODD]] status choices
set want_odd [join [list "/Common/vs a" "/Common/vs\"q $NA\t/Common/vs\"q" "/Common/vs_\$x\[y\] $NA\t/Common/vs_\$x\[y\]"] "\n"]
assert {$choices eq $want_odd} "names with spaces, quotes, \$ and brackets are listed as they are"

# An iApp such as f5.http keeps a Virtual Server and its HTTP profile in one application folder.
set SUB [list [list /Common/web.app/web_vs2 {} {/Common/web.app/web_http}]]
set SUBH [concat $WH /Common/web.app/web_http]
set want_sub "/Common/web.app/web_vs2 $NA\t/Common/web.app/web_vs2"
lassign [form_screen [list virtuals $SUB http $SUBH]] status choices
assert {$choices eq $want_sub} "a Virtual Server with an HTTP profile in its own application folder is listed"
lassign [form_screen [list virtuals $SUB http $SUBH named_from vs]] status choices
assert {$choices eq $want_sub} "a Virtual Server's HTTP profile named from the Virtual Server's own folder is found"
lassign [form_screen [list virtuals $SUB http $SUBH named_from vs partitions throw]] status choices
assert {$choices eq $want_sub} "a Virtual Server's HTTP profile named from its own folder is found in a read from /"

# APL may run the blocks of one or more form opens in one interpreter, at its top level.
# runs: {block header, Virtual Servers} pairs, run in order on one box.
proc shared_runs {spec runs} {
    set i [box "" 1 {} 0 "" $spec]
    set out [list]
    foreach {header virtuals} $runs {
        $i eval [list set ::VIRTUALS $virtuals]
        if { [catch { $i eval [lindex [question_blocks $header] 0] } result] } { set result "ERROR: $result" }
        lappend out $result
    }
    interp delete $i
    return $out
}
set VSS "choice vs_status *tcl \{"
set L "multichoice virtual_servers *tcl \{"
set W1 [list [list /Common/vs_z {} {/Common/http}]]
lassign [form_screen [list virtuals $VSW http $WH]] s1 l1
lassign [form_screen [list virtuals $W1 http $WH]] s2 l2
assert {[shared_runs [list http $WH] [list $VSS $VSW $VSS $W1 $L $VSW $L $W1]] eq [list $s1 $s2 $l1 $l2]} \
    "blocks that share one interpreter carry nothing from one run to the next"

lassign [form_screen [list virtuals throw error_text "01070734:3: Configuration error: cannot read."]] status
assert {$status eq "$reason 01070734:3: Configuration error: cannot read.\tread_failed"} \
    "an error that ends in a full stop gets no second one"
set W3 [concat $VSW [list [list /Third/vs_e {} {/Common/http}]]]
lassign [form_screen [list virtuals $W3 http $WH failing {/Other /Third}]] status choices
assert {$status eq "Not read: /Other, /Third. 4 listed, 3 with MIDEYE_SHIELD_TRAFFIC attached. Error: 01070734:3: Configuration error: folder /Other is not readable.\tpartial+ok"} \
    "the status names every partition not read, with the first error"
lassign [form_screen [list virtuals [list [list /Common/vs_l4 {} {/Common/fastL4}] [list /Other/vs_c {} {/Other/web_http}]] http $WH failing /Other]] status choices
assert {$status eq "Not read: /Other. No Virtual Server with an HTTP profile found. Error: 01070734:3: Configuration error: folder /Other is not readable.\tpartial+none" && $choices eq ""} \
    "a partition not read and no HTTP Virtual Server in the rest gives both reasons"

# --- one Application Service of this template per device ------------------------
# Settings are device-wide statics, so a second service would overwrite the
# first one's. The deploy finds the services by listing the folders from /
# and returns to its own folder.
proc refused {listing} {
    set threw [catch { deploy $::defaults "" 1 {} 0 $listing } err]
    return [list $threw $err $::NOTES]
}
proc goes_on {listing} {
    return [expr { ![lindex [refused $listing] 0] }]
}
set OWN   [list Common/MIDEYE_SHIELD.app /Common/MIDEYE_SHIELD.app/MIDEYE_SHIELD /Common/MIDEYE_SHIELD]
set OTHER [list Common/shield_two.app /Common/shield_two.app/shield_two /Common/MIDEYE_SHIELD]
assert {[goes_on {}]} "no other service: the deploy goes on"
assert {$::LISTINGS == 1} "the deploy lists the folders once"
assert {[goes_on [list [list Common/Drafts "" ""] [list Common/EPSEC none ""]]]} "folders without a service are skipped"
assert {![goes_on [list $OTHER]]} "another service of this template in /Common is refused"
set err [lindex [refused [list $OTHER]] 1]
assert {[string first /Common/shield_two.app/shield_two $err] >= 0} "the error names the other service"
assert {[string first "one Application Service" $err] >= 0 && [string first "Remove or reconfigure" $err] >= 0} \
    "the error says one service per device is supported and what to do"
assert {![goes_on [list [list Other/shield_two.app /Other/shield_two.app/shield_two MIDEYE_SHIELD]]]} \
    "another in another partition is refused, template named without its partition"
assert {![goes_on [list [list Other/MIDEYE_SHIELD.app /Other/MIDEYE_SHIELD.app/MIDEYE_SHIELD /Common/MIDEYE_SHIELD]]]} \
    "a service of the same name in another partition is refused"
assert {[goes_on [list $OWN]]} "its own service only (a reconfigure) goes on"
assert {![goes_on [list $OWN $OTHER]]} "its own service does not hide another"
assert {[goes_on [list [list Common/web.app /Common/web.app/web /Common/f5.http]]]} "a service of another template goes on"
assert {[goes_on [list [list Common/web.app /Common/web.app/web /Common/MIDEYE_SHIELD_OTHER]]]} \
    "a template whose name only starts like this one goes on"
assert {![goes_on [list [list Common/web.app/inner.app /Common/web.app/inner.app/inner /Common/MIDEYE_SHIELD]]]} \
    "a service in a deeper iApp folder is refused"
assert {[goes_on throw]} "a folder listing that fails does not stop the deploy"
assert {[lsearch -glob [lindex [refused throw] 2] "*Application Service of this template*"] >= 0} "and a warning is written"
assert {[goes_on [list [list Common/x.app /Common/x.app/x throw]]]} "a service whose template cannot be read does not stop the deploy"
assert {[lsearch -glob [lindex [refused [list [list Common/x.app /Common/x.app/x throw]]] 2] "*Application Service of this template*"] >= 0} \
    "and a warning is written for it"
assert {[lsearch -glob [lindex [refused {}] 2] "*Application Service of this template*"] < 0} "an empty listing is no warning"
goes_on [list $OWN]
assert {$::FOLDER_READS_AFTER eq [list /]} "the folders are listed once, from /"
assert {$::PWD_AFTER eq "/Common/MIDEYE_SHIELD.app"} "the deploy is back in its folder after the listing"
goes_on throw
assert {$::PWD_AFTER eq "/Common/MIDEYE_SHIELD.app"} "and after a listing that fails"
set threw [catch { deploy $::defaults "" 1 {} 1 [list $OTHER] } err]
assert {!$threw && $::PWD_AFTER eq "/Common/MIDEYE_SHIELD.app"} "a refused cd to / is a warning, and the deploy stays in its folder"
assert {[catch { deploy $::defaults "" 1 {} 2 [list $OWN] } err] && [string first "could not return to /Common/MIDEYE_SHIELD.app" $err] >= 0} \
    "a failed return to the folder stops the deploy before any iRule is created"
# TMOS refuses a whole template that calls a command it lacks, inside catch too.
# Load a template on a BIG-IP before adding a command to tests/tmsh-commands.txt.
set unlisted [unlisted_tmsh $::implementation [tmsh_commands deploy]]
assert {$unlisted eq ""} "the template calls only tmsh commands the deploy interpreter has ($unlisted)"
# Without tmsh::app_name, the app folder alone finds the service itself.
set i [box "" 1 {} 0 [list $OWN]]
assert {[unlisted_stubs $i [tmsh_commands deploy]] eq ""} "the deploy box stubs only tmsh commands the deploy interpreter has ([unlisted_stubs $i [tmsh_commands deploy]])"
$i eval {unset ::tmsh::app_name}
foreach {name value} $defaults { $i eval [list set ::$name $value] }
assert {![catch { $i eval $::implementation } err]} "its own service goes on when tmsh::app_name is not available ($err)"
interp delete $i

# --- install HSSR --------------------------------------------------------------
array set a $defaults
set a(hssr__mode) install
set created [deploy [array get a]]
set names [created_names $created]
assert {[lsearch -exact $names "ltm rule MIDEYE_SHIELD_HSSR"] >= 0}        "install mode creates the HSSR iRule"
assert {[lsearch -exact $names "ltm rule MIDEYE_SHIELD_HSSR_helper"] >= 0} "install mode creates the HSSR helper iRule"
assert {[lsearch -exact $names "ltm virtual MIDEYE_SHIELD_HSSR_helper_vs"] >= 0} "install mode creates the helper virtual server"
set common [created_body $created "ltm rule" MIDEYE_SHIELD_COMMON]
array set st [statics_of $common]
assert {[string first "call /Common/MIDEYE_SHIELD.app/MIDEYE_SHIELD_HSSR::http_req" $common] >= 0} \
    "install mode points COMMON at the HSSR it installed"
assert {$st(MIDEYE_SHIELD_hssr_helper_vs) eq "/Common/MIDEYE_SHIELD.app/MIDEYE_SHIELD_HSSR_helper_vs"} \
    "install mode points COMMON at the helper virtual server it created"

set vs [created_body $created "ltm virtual" MIDEYE_SHIELD_HSSR_helper_vs]
set profile [created_body $created "ltm profile" MIDEYE_SHIELD_HSSR_serverssl]
assert {[string first "peer-cert-mode require" $profile] >= 0 && [string first "ca-file /Common/ca-bundle.crt" $profile] >= 0} \
    "install mode creates a Server SSL profile that verifies the chain"
assert {[string first "untrusted-cert-response-control drop" $profile] >= 0 && [string first "expire-cert-response-control drop" $profile] >= 0} \
    "and refuses an untrusted or expired certificate"
assert {[string first "MIDEYE_SHIELD_HSSR_serverssl \{ context serverside \}" $vs] >= 0} "the helper uses that profile"
assert {[string first "rules \{ MIDEYE_SHIELD_HSSR_helper MIDEYE_SHIELD_CERT_CHECK \}" $vs] >= 0} \
    "the helper checks the certificate's names, after the helper iRule"
assert {[regexp {vlans-enabled$} $vs] && [string first "vlans-disabled" $vs] < 0} \
    "the helper listens on no VLAN, only to sideband connections"
assert {[string first "profiles replace-all-with" $vs] >= 0} "a reconfigure replaces the helper's profiles"

set a(hssr__tls_verify) profile
set a(hssr__ssl_profile) /Common/my-serverssl
set created [deploy [array get a]]
set vs [created_body $created "ltm virtual" MIDEYE_SHIELD_HSSR_helper_vs]
assert {[string first "/Common/my-serverssl \{ context serverside \}" $vs] >= 0} \
    "with the check off, the helper uses the profile chosen"
assert {[string first "rules \{ MIDEYE_SHIELD_HSSR_helper \}" $vs] >= 0} "and only the helper iRule"
assert {[lsearch -exact [created_names $created] "ltm profile MIDEYE_SHIELD_HSSR_serverssl"] < 0} \
    "and no verifying profile is created"

# --- existing-mode paths ----------------------------------------------------------
array set a $defaults
set a(hssr__irule) {/Common/HSSR]; log local0. x; set y [x}
assert {[catch { deploy [array get a] }]} "an HSSR iRule answer that is not a plain path fails the deploy"
array set a $defaults
set a(hssr__helper_vs) {HSSR-helper-vs}
assert {[catch { deploy [array get a] }]} "so does a relative helper Virtual Server"

# --- a platform tmsh cannot read ------------------------------------------------
set threw [catch { set created [deploy $defaults "" 0] } err]
if { $threw } { puts "  $err" }
assert {$threw == 0} "a platform tmsh cannot read never fails the deploy"
array set st [statics_of [created_body $created "ltm rule" MIDEYE_SHIELD_COMMON]]
assert {$st(MIDEYE_SHIELD_platform_version) eq "" && $st(MIDEYE_SHIELD_platform_build) eq ""
        && $st(MIDEYE_SHIELD_platform_modules) eq ""} "and leaves the platform not known"

# --- the username salt ------------------------------------------------------------
proc reported {} { return [expr { [lsearch -glob $::NOTES "*new Username Salt*"] >= 0 }] }

set c [deploy $defaults]
set fresh [salt_after $c]
assert {[regexp {^[A-Za-z0-9]{32}$} $fresh]} "a new install makes a 32-character salt"
assert {[string first "salt \{ data $fresh \}" [created_body $c "ltm data-group" $S]] >= 0} "and creates the store with it"
assert {![reported]} "a new install does not report a new salt"

set c [deploy $defaults [list $W "" $B "" $S [store_records abc123XYZ]]]
assert {[salt_after $c] eq "abc123XYZ"} "a reconfigure keeps the stored salt"
assert {[string first "salt \{ data abc123XYZ \}" [created_body $c "modify ltm data-group" $S]] >= 0} \
    "and writes the store back, so the end of the deploy does not remove it"
assert {![reported]} "a kept salt is not reported"

set c [deploy $defaults [list $W "" $B ""]]
set upgraded [salt_after $c]
assert {[regexp {^[A-Za-z0-9]{32}$} $upgraded]} "a reconfigure over 1.0.6 makes a new salt"
assert {[string first "salt \{ data $upgraded \}" [created_body $c "ltm data-group" $S]] >= 0} "and creates the store with it"
assert {[reported]} "and reports the new salt"
assert {[lsearch -glob [created_names $c] "*MIDEYE_SHIELD_*LIST*"] < 0} "and leaves both data groups untouched"
deploy $defaults [list $B ""]
assert {[reported]} "one data group left from an earlier install is enough to report it"
set c [deploy $defaults [list $W ""]]
assert {[reported]} "a whitelist left from an earlier install alone is enough to report it"
assert {[lsearch -exact [created_names $c] "ltm data-group $B"] >= 0} "and the blacklist is created"

array set a $defaults
set a(hash__username_salt) {form "salt" $x[y]}
set c [deploy [array get a] [list $W "" $B "" $S [store_records abc123XYZ]]]
assert {[salt_after $c] eq {form "salt" $x[y]}} "the form's salt wins over the store"
assert {[lsearch -glob [created_names $c] "* $S"] < 0} "and the store is not written"
deploy [array get a] [list $W "" $B ""]
assert {![reported]} "a form salt on an upgrade is not reported as new"

# The earlier version's salt, offered by the form (a GUI reconfigure). An answer
# the service never had (REST, tmsh, an older service) is absent, never an error.
set earlier Abc123Abc123Abc123Abc123Abc123Ab
assert {![dict exists $defaults hash__earlier_salt]} "the defaults lack the earlier-salt answer, as an old service does"
assert {[string length $earlier] == 32} "the earlier salt used below has 32 characters"
proc kept_line {} { return [expr { [lsearch -exact $::NOTES "Mideye Shield: kept the Username Salt of the earlier version."] >= 0 }] }
array set a $defaults
set a(hash__earlier_salt) $earlier
set c [deploy [array get a] [list $W "" $B ""]]
assert {[salt_after $c] eq $earlier} "an earlier salt is kept when there is no store"
assert {[string first "salt \{ data $earlier \}" [created_body $c "ltm data-group" $S]] >= 0} "and the store is created with it"
assert {[kept_line] && ![reported]} "and the deploy reports the kept salt, not a new one"
set c [deploy [array get a]]
assert {[salt_after $c] eq $earlier && [kept_line]} "a new install with an earlier salt keeps it and reports it too"
set c [deploy [array get a] [list $W "" $B "" $S [store_records abc123XYZ]]]
assert {[salt_after $c] eq "abc123XYZ"} "the store's salt wins over the earlier salt"
assert {![kept_line] && ![reported]} "and nothing is reported"
set a(hash__username_salt) formsalt
set c [deploy [array get a] [list $W "" $B ""]]
assert {[salt_after $c] eq "formsalt" && ![kept_line]} "the form's salt wins over the earlier salt"
set a(hash__username_salt) ""
set thirty_one [string range $earlier 0 30]
foreach bad [list {abc-def} {abc def} {abc"def} {$x[y]} - None {Keep it} $thirty_one ${earlier}A] {
    set a(hash__earlier_salt) $bad
    set c [deploy [array get a] [list $W "" $B ""]]
    assert {[regexp {^[A-Za-z0-9]{32}$} [salt_after $c]] && [reported] && ![kept_line]} \
        "an earlier salt of '$bad' counts as absent: a new salt is made and reported"
}
set a(hash__earlier_salt) ""
set c [deploy [array get a] [list $W "" $B ""]]
assert {[regexp {^[A-Za-z0-9]{32}$} [salt_after $c]] && [reported] && ![kept_line]} "an empty earlier salt changes nothing"

assert {[catch { deploy $defaults [list $W "" $B "" $S throw] } err] && [string first "could not read the Username Salt" $err] >= 0} \
    "a store that cannot be read stops the deploy"
assert {[catch { deploy $defaults [list $W "" $B "" $S "\{records none\}"] } err] && [string first "could not read the Username Salt" $err] >= 0} \
    "a store without a salt record stops the deploy"
set threw [catch { deploy $defaults [list $W "" $B "" $S nofield] } err]
assert {$threw && [string first "could not read the Username Salt" $err] >= 0} \
    "a store whose records cannot be read stops the deploy"
assert {[lsearch -glob [created_names $::CREATED_AFTER] "* $S"] < 0} "and neither creates nor modifies the store"
assert {[catch { deploy $defaults [list $W "" $B "" $S "\{records salt \{ data abc-def \}\}"] } err] && [string first "could not read the Username Salt" $err] >= 0} \
    "a salt value that is not letters and digits stops the deploy"
set c [deploy [concat $defaults [list PWD /Other/MIDEYE_SHIELD.app]]]
assert {[lsearch -exact [created_names $c] "ltm data-group /Other/MIDEYE_SHIELD_USERNAME_SALT"] >= 0} \
    "the store lives in the deploy's partition"

# --- the earlier salt in the form --------------------------------------------------
# The GUI runs the field's Tcl when it shows the form: tmsh::pwd is /Common, whatever the
# service's folder. services: {folder app-service template variables rule}; rule "" = not
# found, "throw" = unreadable. stores: data group paths, or {path throw}.
proc earlier_salt_block {} {
    set cur ""
    set in 0
    foreach line $::tmpl {
        if { !$in && [string match "    choice earlier_salt *tcl \{" $line] } { set in 1 ; continue }
        if { $in && $line eq "    \}" } { return $cur }
        if { $in } { append cur $line "\n" }
    }
    error "no earlier_salt choice in the template"
}
proc form_offer {services {stores {}} {cd_refused 0} {listing_fails 0}} {
    set i [box "" 1 {} $cd_refused]
    $i eval [list set ::SERVICES $services]
    $i eval [list set ::STORES $stores]
    $i eval [list set ::LISTING_FAILS $listing_fails]
    $i eval {
        set ::PWD /Common
        proc ::tmsh::get_field_value {obj field} {
            switch -- [lindex $obj 0]/$field {
                foldobj/app-service {
                    if { [lindex $obj 2] eq "" } { error "field not found: $field" }
                    return [lindex $obj 2]
                }
                svcobj/template { return [lindex $obj 1] }
                svcobj/variables { return [lindex $obj 2] }
            }
            error "field not readable: $field"
        }
        proc ::tmsh::get_config {args} {
            set what [join $args " "]
            if { $what eq "sys folder recursive" } {
                if { $::LISTING_FAILS } { error "01070734:3: folder listing failed" }
                set objs [list]
                foreach s $::SERVICES { lappend objs [list foldobj [lindex $s 0] [lindex $s 1]] }
                return $objs
            }
            if { [string match "sys application service *" $what] } {
                # Unlike a deploy, the GUI's form finds a service from / (lab, TMOS 21.1, 2026-12-03).
                foreach s $::SERVICES {
                    if { [lindex $s 1] eq [lindex $args 3] } { return [list [list svcobj [lindex $s 2] [lindex $s 3]]] }
                }
                error "01020036:3: The requested service was not found."
            }
            if { [string match "ltm rule *" $what] } {
                foreach s $::SERVICES {
                    if { "/[lindex $s 0]/MIDEYE_SHIELD_COMMON" ne [lindex $args 2] } { continue }
                    if { [lindex $s 4] eq "throw" } { error "01070823:3: Configuration error: read failed" }
                    if { [lindex $s 4] ne "" } { return [list [lindex $s 4]] }
                }
                error "01020036:3: The requested iRule was not found."
            }
            if { [string match "ltm data-group internal *" $what] } {
                set path [lindex $args 3]
                foreach st $::STORES {
                    if { [lindex $st 0] ne $path } { continue }
                    if { [lindex $st 1] eq "throw" } { error "01070823:3: Configuration error: read failed" }
                    return [list [list dgobj $path ""]]
                }
                error "01020036:3: The requested value list ($path) was not found."
            }
            error "unexpected read: $what"
        }
    }
    $i eval [list proc form_block {} [earlier_salt_block]]
    set failed [catch { $i eval form_block } result]
    set ::FORM_PWD [$i eval {set ::PWD}]
    interp delete $i
    if { $failed } { error "the form failed: $result" }
    return $result
}
# A service row: {folder app-service template variables rule}.
proc svc_row {folder salt {answer {encrypted no value}} {tmpl /Common/MIDEYE_SHIELD}} {
    set rule "ltm rule /$folder/MIDEYE_SHIELD_COMMON \{\nwhen RULE_INIT \{\n    set static::MIDEYE_SHIELD_iapp_version \"1.0.6\"\n    set static::MIDEYE_SHIELD_username_salt \"$salt\"\n\}\n\}"
    set vars "hash__username_salt \{ $answer \} hash__other \{ encrypted no value x \}"
    return [list $folder /$folder/[file rootname [file tail $folder]] $tmpl $vars $rule]
}
set SALT Zz9Zz9Zz9Zz9Zz9Zz9Zz9Zz9Zz9Zz9Zz
set ROW [svc_row Common/MIDEYE_APP.app $SALT]
assert {[form_offer [list $ROW]] eq "Keep it\t$SALT"} "the form offers the salt of the one service, with no store and no stored answer"
assert {$::FORM_PWD eq "/Common"} "and returns to its folder"
assert {[form_offer [list [svc_row Common/MIDEYE_APP.app $SALT {encrypted no value ""}]]] eq "Keep it\t$SALT"} "an empty stored answer (value \"\") still offers it"
assert {[form_offer [list [svc_row Common/MIDEYE_APP.app $SALT {encrypted no value none}]]] eq "Keep it\t$SALT"} "so does a stored none"
set row_no_answer [lreplace $ROW 3 3 {hash__other { encrypted no value x }}]
assert {[form_offer [list $row_no_answer]] eq "Keep it\t$SALT"} "and a service with no salt answer at all"
assert {[form_offer [list [svc_row Common/MIDEYE_APP.app $SALT {encrypted no value formsalt}]]] eq "None\t-"} \
    "a stored form salt offers nothing: the iRule holds that salt already"
assert {[form_offer [list $ROW] [list /Common/MIDEYE_SHIELD_USERNAME_SALT]] eq "None\t-"} "a salt store offers nothing"
assert {[form_offer [list $ROW] [list [list /Common/MIDEYE_SHIELD_USERNAME_SALT throw]]] eq "None\t-" && $::FORM_PWD eq "/Common"} \
    "a store that cannot be read offers nothing"
assert {[form_offer [list $ROW [svc_row Common/other.app $SALT]]] eq "None\t-"} "two services of the template offer nothing"
assert {[form_offer {}] eq "None\t-"} "no service offers nothing"
assert {[form_offer [list [svc_row Common/MIDEYE_APP.app $SALT {encrypted no value} /Common/f5.http]]] eq "None\t-"} "a service of another template is not counted"
assert {[form_offer [list [svc_row Common/MIDEYE_APP.app $SALT {encrypted no value} MIDEYE_SHIELD]]] eq "Keep it\t$SALT"} "a template named without its partition is counted"
assert {[form_offer [list $ROW [svc_row Common/web.app $SALT {encrypted no value} /Common/f5.http]]] eq "Keep it\t$SALT"} \
    "a service of another template beside it does not hide it"
assert {[form_offer [list [svc_row Common/MIDEYE_APP.app abc-def]]] eq "None\t-"} "a salt with a character outside letters and digits is not offered"
assert {[string length $SALT] == 32} "the form test salt has 32 characters"
assert {[form_offer [list [svc_row Common/MIDEYE_APP.app [string range $SALT 0 30]]]] eq "None\t-"} "a 31-character salt is not offered"
assert {[form_offer [list [svc_row Common/MIDEYE_APP.app ${SALT}A]]] eq "None\t-"} "nor a 33-character salt"
assert {[form_offer [list [lreplace $ROW 4 4 ""]]] eq "None\t-" && $::FORM_PWD eq "/Common"} "an iRule that is not found offers nothing"
assert {[form_offer [list [lreplace $ROW 4 4 throw]]] eq "None\t-" && $::FORM_PWD eq "/Common"} "an iRule that cannot be read offers nothing"
assert {[form_offer [list [lreplace $ROW 4 4 "ltm rule x \{\n\}"]]] eq "None\t-"} "an iRule without a salt line offers nothing"
assert {[form_offer [list $ROW] {} 0 1] eq "None\t-" && $::FORM_PWD eq "/Common"} "a folder listing that fails offers nothing and the form stays in its folder"
assert {[form_offer [list $ROW] {} 1] eq "None\t-"} "a refused cd offers nothing"
set other [svc_row Other/MIDEYE_APP.app $SALT]
assert {[form_offer [list $other] [list /Common/MIDEYE_SHIELD_USERNAME_SALT]] eq "Keep it\t$SALT"} \
    "the store is looked for in the service's own partition"
assert {[form_offer [list $other] [list /Other/MIDEYE_SHIELD_USERNAME_SALT]] eq "None\t-"} "and found there"

# --- the whitelist and blacklist data groups ----------------------------------------
set c [deploy $defaults]
set wl [created_body $c "ltm data-group" $W]
assert {[string first "ltm data-group internal $W type ip app-service none records add" $wl] == 0} \
    "a new install's whitelist group is not owned by the service (its records are, F5 ID983021)"
assert {[string first "10.0.0.0/8 \{ \} 172.16.0.0/12 \{ \} 192.168.0.0/16 \{ \}" $wl] >= 0} "with the RFC 1918 ranges"
set bl [created_body $c "ltm data-group" $B]
assert {$bl eq "ltm data-group internal $B type ip app-service none"} "and the blacklist, empty and not owned"
set order [list]
foreach x $c { lappend order "[lindex $x 0] [lindex $x 1]" }
set first_rule [lsearch -glob $order "ltm rule *"]
assert {[lsearch -exact $order "ltm data-group $W"] < $first_rule && [lsearch -exact $order "ltm data-group $B"] < $first_rule} \
    "the groups come before the iRules, which TMOS refuses without them"
set c [deploy $defaults [list $W "" $B "" $S [store_records abc123XYZ]]]
assert {[lsearch -glob [created_names $c] "*MIDEYE_SHIELD_*LIST*"] < 0} \
    "a reconfigure leaves both groups alone"
set c [deploy $defaults [list $W ""]]
assert {[lsearch -exact [created_names $c] "ltm data-group $B"] >= 0 && [lsearch -exact [created_names $c] "ltm data-group $W"] < 0} \
    "only the missing group is created"
assert {[catch { deploy $defaults [list $W throw] } err] && [string first "could not read the data group $W" $err] >= 0} \
    "a group that cannot be read stops the deploy and is named"
set c [deploy [concat $defaults [list PWD /Other/MIDEYE_SHIELD.app]]]
assert {[lsearch -exact [created_names $c] "ltm data-group /Other/MIDEYE_SHIELD_WHITELIST"] >= 0} \
    "the groups live in the deploy's partition"

# --- answers that would end a double-quoted string --------------------------------
array set a $defaults
set a(api__base_url) {https://x/"quoted"\path$var[cmd]}
set a(traffic__sensor_id) {sensor "one"}
set a(api__client_secret) "s[format %c 125]cr[format %c 123]t"
set threw [catch { set created [deploy [array get a]] } err]
if { $threw } { puts "  $err" }
assert {$threw == 0} "hostile answers do not break the deploy"
array set st [statics_of [created_body $created "ltm rule" MIDEYE_SHIELD_COMMON]]
assert {$st(MIDEYE_SHIELD_api_base_url) eq {https://x/"quoted"\path$var[cmd]}} \
    "a quote, backslash, dollar and brackets in an answer reach the static intact"
assert {$st(MIDEYE_SHIELD_traffic_sensor_id) eq {sensor "one"}} \
    "a quoted sensor id reaches TRAFFIC's static intact"
assert {$st(MIDEYE_SHIELD_api_client_secret) eq "s[format %c 125]cr[format %c 123]t"} \
    "an unbalanced brace in the secret reaches the static intact"

finish
