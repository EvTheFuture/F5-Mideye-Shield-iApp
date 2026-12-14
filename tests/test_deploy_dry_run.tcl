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
# The HSSR iRule and helper Virtual Server on the box, or "throw" to make reading them fail.
if { ![info exists ::HSSR_ON_BOX] } { set ::HSSR_ON_BOX {/Common/HSSR /Common/HSSR-helper-vs} }
# The hostname of the unit that runs the deploy, as sys global-settings gives it.
set ::UNIT_HOSTNAME bigip-lab.example.com
# Rules already on the box in the app folder, by name: what `ltm rule` lists there.
set ::BOX_RULES [list]

# The box's other inputs for deploy (see box's spec).
set ::DEPLOY_SPEC {}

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
    $i eval [list set ::HSSR_ON_BOX $::HSSR_ON_BOX]
    $i eval [list set ::UNIT_HOSTNAME $::UNIT_HOSTNAME]
    $i eval [list set ::BOX_RULES $::BOX_RULES]
    $i eval {
        set ::CREATED [list]
        set ::NOTES   [list]
        set ::SEQ     [list]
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
                if { [lindex $obj 2] eq "norecords" } { error "field not present: $field" }
                return [lindex $obj 2]
            }
            if { [lindex $obj 0] eq "foldobj" } {
                if { $field ne "app-service" || [lindex $obj 2] eq "" } { error "field not found: $field" }
                return [lindex $obj 2]
            }
            if { [lindex $obj 0] eq "svcobj" } { return [lindex $obj 1] }
            if { [lindex $obj 0] eq "vsobj" && [llength $obj] > 4 } {
                # A direct read by path: the fields the attach reader needs, "field not present" when empty.
                set attrs [lindex $obj 4]
                if { $field eq "rules" && [llength [lindex $obj 2]] && [lindex $obj 2] ne "none" } { return [lindex $obj 2] }
                if { $field eq "profiles" } { return [lindex $obj 3] }
                foreach {k v} $attrs { if { $k eq $field } { return $v } }
                error "field not present: $field"
            }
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
            return $::UNIT_HOSTNAME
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
            # The other profile kinds the attach reader lists from /Common: tcp by default, the rest on request.
            if { [regexp {^/(ltm|apm) profile (tcp|fasthttp|fastl4|udp|access) recursive$} $args -> mod kind] } {
                ::stub::check_folder
                set objs [list]
                foreach path [::stub::listed [::stub::opt $kind [expr { $kind eq "tcp" ? {/Common/tcp} : {} }]] 1] {
                    lappend objs [list httpobj [::stub::rel $path]]
                }
                return $objs
            }
            # A Virtual Server read by its full path, as the deploy's attach reader does:
            # {path rules profiles {field value ...}}; a path in "unread_vs" fails to read.
            if { [regexp {^ltm virtual /} $args] && $::VIRTUALS ne "throw" } {
                set path [lindex $args 2]
                foreach v $::VIRTUALS {
                    if { [lindex $v 0] ne $path } { continue }
                    if { [lsearch -exact [::stub::opt unread_vs] $path] >= 0 } { error "01070734:3: Configuration error: $path cannot be read" }
                    set rules [lindex $v 1]
                    set r [list]
                    if { $rules ne "none" } { foreach rule $rules { lappend r [::stub::rel $rule] } }
                    set profiles [expr { [llength $v] > 2 ? [lindex $v 2] : "/Common/http" }]
                    set p [list]
                    foreach profile $profiles { lappend p [list profiles [::stub::rel $profile] {context all}] }
                    set attrs [expr { [llength $v] > 3 ? [lindex $v 3] : {} }]
                    if { [lsearch -exact $attrs ip-protocol] < 0 } { lappend attrs ip-protocol tcp }
                    return [list [list vsobj [::stub::rel $path] $r $p $attrs]]
                }
            }
            if { $args eq "ltm rule" || $args eq "ltm rule recursive" } {
                set objs [list]
                foreach n $::BOX_RULES { lappend objs [list ruleobj $n] }
                return $objs
            }
            # An HSSR iRule or helper Virtual Server, read by its full path.
            if { [regexp {^ltm (rule|virtual) /} $args -> kind] } {
                if { $::HSSR_ON_BOX eq "throw" } { error "01070823:3: Configuration error: read failed" }
                set path [lindex $args 2]
                if { [lsearch -exact $::HSSR_ON_BOX $path] >= 0 } { return [list [list hssrobj $path]] }
                error "01020036:3: The requested [expr { $kind eq "rule" ? "iRule" : "virtual server" }] ($path) was not found."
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
                    lappend ::SEQ [list change [lindex $spec 3]]
                    return
                }
                lappend ::CREATED [list [lrange $spec 0 1] [lindex $spec 2] $spec]
            } elseif { [lrange $args 0 1] eq "ltm profile" } {
                lappend ::CREATED [list [lrange $args 0 1] [lindex $args 3] $args]
            } else {
                # mcpd refuses a rule body over 65535 characters.
                if { [lrange $args 0 1] eq "ltm rule" && [string length [lindex $args 3]] > 65535 } {
                    error "01020057:3: The string with more than 65535 characters cannot be stored in a message."
                }
                lappend ::CREATED [list [lrange $args 0 1] [lindex $args 2] [lindex $args 3]]
            }
        }
        proc ::tmsh::modify {args} {
            if { [llength $args] == 1 && [lrange [lindex $args 0] 0 2] eq "ltm data-group internal" } {
                set spec [lindex $args 0]
                lappend ::CREATED [list {modify ltm data-group} [lindex $spec 3] $spec]
                lappend ::SEQ [list change [lindex $spec 3]]
                return
            }
            if { [llength $args] == 1 && [lrange [lindex $args 0] 0 1] eq "ltm virtual" } {
                if { [::stub::has modify_error] } { error [::stub::opt modify_error] }
                lappend ::CREATED [list {modify ltm virtual} [lindex [lindex $args 0] 2] [lindex $args 0]]
                lappend ::SEQ [list change [lindex [lindex $args 0] 2]]
                return
            }
            lappend ::CREATED [list modify $args ""]
        }
        proc puts {args} { lappend ::NOTES [lindex $args end]; lappend ::SEQ [list note [lindex $args end]] }
    }
    return $i
}
# Returns the created objects as a list of {kind name body} triples.
proc deploy {answers {groups ""} {platform_readable 1} {virtuals {}} {cd_refused 0} {folders {}} {spec {}}} {
    if { $spec eq "" } { set spec $::DEPLOY_SPEC }
    set i [box $groups $platform_readable $virtuals $cd_refused $folders $spec]
    foreach {name value} $answers { $i eval [list set ::$name $value] }
    set failed [catch { $i eval $::implementation } err]
    set ::PWD_AFTER [$i eval {set ::PWD}]
    set ::READS_AFTER [$i eval {set ::READS}]
    set created [$i eval {set ::CREATED}]
    set ::CREATED_AFTER $created
    set ::NOTES [$i eval {set ::NOTES}]
    set ::SEQ_AFTER [$i eval {set ::SEQ}]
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
# The records field as a BIG-IP returns it (measured, TMOS 21.1, 2026-12-11): a list with one element per key.
# One key: {records K {\n    data V\n}}. Several keys: {records K1 {...}} {records K2 {...}} ...
proc mrecs {args} {
    set out [list]
    foreach {key value} $args { lappend out "records $key \{\n    data $value\n\}" }
    return $out
}
# The store's records as tmsh::get_field_value returns them (measured on a BIG-IP).
proc store_records {salt} { return "\{records salt \{\n    data $salt\n\}\}" }
# The salt the deploy put in SETTINGS.
proc salt_after {created} {
    array set st [statics_of [created_body $created "ltm rule" MIDEYE_SHIELD_SETTINGS]]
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
        # In TMM, machine is the hostname of the unit that loads the rule.
        set ::tcl_platform(machine) bigip-unit-2.example.net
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

# Library rules are created under a name that carries the build version.
foreach line $tmpl {
    if { [regexp {^# IAPP_VERSION:\s*(\S+)} $line -> BUILD_VERSION] } { break }
}
set SUFFIX _[string map {. _} $BUILD_VERSION]
set LIBRARIES {MIDEYE_SHIELD_CERT_CHECK_LIB MIDEYE_SHIELD_COMMON MIDEYE_SHIELD_EVENT_BUFFER MIDEYE_SHIELD_FILTER MIDEYE_SHIELD_TRAFFIC_LIB MIDEYE_SHIELD_VPATCH}
set ATTACHED {MIDEYE_SHIELD_APM MIDEYE_SHIELD_CERT_CHECK MIDEYE_SHIELD_CONNECTION MIDEYE_SHIELD_TRAFFIC}
proc lib {name} { return $name$::SUFFIX }
set RULES [list MIDEYE_SHIELD_SETTINGS]
foreach l $LIBRARIES { lappend RULES [lib $l] }
set RULES [concat $RULES $ATTACHED]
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
assert {[lsearch -glob $names "ltm rule MIDEYE_SHIELD_HSSR*"] < 0} "an existing HSSR is not reinstalled"

foreach r $RULES {
    set body [created_body $created "ltm rule" $r]
    assert {[string length $body] <= 65535} \
        "$r is under tmsh's 65535-character limit after substitution ([string length $body])"
    assert {![regexp {__[a-z][a-z_]*__} $body]} "$r has no placeholder left after substitution"
}

set common [created_body $created "ltm rule" [lib MIDEYE_SHIELD_COMMON]]
array set st [statics_of [created_body $created "ltm rule" MIDEYE_SHIELD_SETTINGS]]
assert {$st(MIDEYE_SHIELD_api_base_url) eq "https://shield.prod.mideye.com/api/v2"} \
    "a form answer reaches its static"
array set cst [statics_of $common]
assert {![info exists st(MIDEYE_SHIELD_traffic_device_hostname)] \
        && $cst(MIDEYE_SHIELD_traffic_device_hostname) eq "bigip-unit-2.example.net"} \
    "the unit that loads COMMON names the sensor, not the unit that deployed it"
# Config sync copies the deploying unit's rule text to its HA peer.
set stored [list $W "" $B "" $S [store_records abc123XYZ]]
set on_unit_1 [deploy $defaults $stored]
set ::UNIT_HOSTNAME bigip-unit-2.example.net
set on_unit_2 [deploy $defaults $stored]
set ::UNIT_HOSTNAME bigip-lab.example.com
foreach r $RULES {
    assert {[created_body $on_unit_1 "ltm rule" $r] eq [created_body $on_unit_2 "ltm rule" $r]} \
        "$r is the same text whichever unit of an HA pair deploys it"
}
regexp -line {^# IAPP_VERSION:\s*(\S+)} [join $::tmpl "\n"] -> stamped
assert {$st(MIDEYE_SHIELD_iapp_version) eq $stamped && [regexp {^\d+(\.\d+){0,2}$} $stamped]} \
    "the version the generator stamped reaches the settings the User-Agent reads ($stamped)"
assert {[string first "v$stamped " $common] >= 0 && [string first "MideyeShield-iApp/$stamped" $common] >= 0} \
    "the created COMMON starts its log lines and its User-Agent with the stamped version"
assert {[string first "__iapp_version__" $common] < 0} "no version placeholder is left in COMMON"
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
array set switched [statics_of [created_body [deploy $answers_switched] "ltm rule" MIDEYE_SHIELD_SETTINGS]]
assert {$switched(MIDEYE_SHIELD_vpatch_off) eq "1" && $switched(MIDEYE_SHIELD_vpatch_monitor_only) eq "0"} \
    "the answers Turn Off Yes and Monitor only No reach the settings rule's statics"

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
array set absent [statics_of [created_body $created_without "ltm rule" MIDEYE_SHIELD_SETTINGS]]
# Each deploy generates its own username salt.
set absent(MIDEYE_SHIELD_username_salt) $st(MIDEYE_SHIELD_username_salt)
assert {[lsort -stride 2 [array get absent]] eq [lsort -stride 2 [array get st]]} \
    "the settings rule holds the same statics when the later answers are absent"

# Upstream 1.0.4's form had no Traffic section: 1.0.5's answers without its five.
set answers_1_0_4 [list]
foreach name $answers_1_0_5 {
    if { ![string match traffic__* $name] } { lappend answers_1_0_4 $name }
}
assert {[llength $answers_1_0_4] == 31} "upstream 1.0.4's form had 31 answers"
set kept_1_0_4 [list]
foreach {name value} $defaults {
    if { [lsearch -exact $answers_1_0_4 $name] >= 0 } { lappend kept_1_0_4 $name $value }
}
set failed_1_0_4 [catch { deploy $kept_1_0_4 } created_1_0_4]
assert {!$failed_1_0_4} "a reconfigure from tmsh of a service last set on upstream 1.0.4 deploys[expr { $failed_1_0_4 ? ": $created_1_0_4" : "" }]"
if { !$failed_1_0_4 } {
    foreach rule [list [lib MIDEYE_SHIELD_COMMON] MIDEYE_SHIELD_SETTINGS MIDEYE_SHIELD_TRAFFIC] {
        array unset before
        array unset after
        array set before [statics_of [created_body $created "ltm rule" $rule]]
        array set after [statics_of [created_body $created_1_0_4 "ltm rule" $rule]]
        if { [info exists after(MIDEYE_SHIELD_username_salt)] } {
            set after(MIDEYE_SHIELD_username_salt) $before(MIDEYE_SHIELD_username_salt)
        }
        assert {[lsort -stride 2 [array get after]] eq [lsort -stride 2 [array get before]]} \
            "$rule holds the form's defaults when the 1.0.4 service has no Traffic answers"
    }
}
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
set filter_body [created_body $created "ltm rule" [lib MIDEYE_SHIELD_FILTER]]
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
    return [ticked_of [created_body [deploy $answers "" 1 $virtuals] "ltm rule" MIDEYE_SHIELD_SETTINGS]]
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
assert {[lsearch -exact $names "ltm rule MIDEYE_SHIELD_HSSR[set SUFFIX]"] >= 0} "install mode creates the HSSR iRule under the build's name"
assert {[lsearch -exact $names "ltm rule MIDEYE_SHIELD_HSSR"] < 0} "and not under a plain name"
assert {[lsearch -exact $names "ltm rule MIDEYE_SHIELD_HSSR_helper"] >= 0} "install mode creates the HSSR helper iRule"
assert {[lsearch -exact $names "ltm virtual MIDEYE_SHIELD_HSSR_helper_vs"] >= 0} "install mode creates the helper virtual server"
set common [created_body $created "ltm rule" [lib MIDEYE_SHIELD_COMMON]]
array set st [statics_of [created_body $created "ltm rule" MIDEYE_SHIELD_SETTINGS]]
assert {[string first "call /Common/MIDEYE_SHIELD.app/MIDEYE_SHIELD_HSSR${SUFFIX}::http_req" $common] >= 0} \
    "install mode points COMMON at the HSSR it installed"
assert {$st(MIDEYE_SHIELD_hssr_helper_vs) eq "/Common/MIDEYE_SHIELD.app/MIDEYE_SHIELD_HSSR_helper_vs"} \
    "install mode names the helper virtual server it created"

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

# --- library names carry the build version -----------------------------------------
proc rule_order {created} {
    set out [list]
    foreach c $created { if { [lindex $c 0] eq "ltm rule" } { lappend out [lindex $c 1] } }
    return $out
}
# True when the deploy modified a rule: a modify is recorded as {modify <args> ""}.
proc rule_modified {created} {
    foreach c $created {
        if { [lindex $c 0] ne "modify" } { continue }
        set args [lindex $c 1]
        if { [llength $args] == 1 } { set args [lindex $args 0] }
        if { [lrange $args 0 1] eq "ltm rule" } { return 1 }
    }
    return 0
}
set created [deploy $defaults]
set order [rule_order $created]
set at_settings [lsearch -exact $order MIDEYE_SHIELD_SETTINGS]
assert {$at_settings == 0} "deploy creates SETTINGS first"
set last_lib -1
foreach l $LIBRARIES { set last_lib [expr { max($last_lib, [lsearch -exact $order [lib $l]]) }] }
set first_attached 1000
foreach r $ATTACHED { set first_attached [expr { min($first_attached, [lsearch -exact $order $r]) }] }
assert {$at_settings < $last_lib && $last_lib < $first_attached && [lsearch -exact $order [lib MIDEYE_SHIELD_COMMON]] > $at_settings}     "every library is created after SETTINGS and before every attached rule"
foreach l $LIBRARIES {
    assert {[lsearch -exact $order $l] < 0} "$l is not created under its plain name"
}
assert {![rule_modified $created]} "no rule is modified"

# A changed form answer changes SETTINGS, never a library body: a library has no form value in it.
array set b $defaults
set b(api__timeout) 7
set changed [deploy [array get b]]
foreach l $LIBRARIES {
    assert {[created_body $created "ltm rule" [lib $l]] eq [created_body $changed "ltm rule" [lib $l]]}         "the $l body is the same whatever the form says"
}
assert {[created_body $created "ltm rule" MIDEYE_SHIELD_SETTINGS] ne [created_body $changed "ltm rule" MIDEYE_SHIELD_SETTINGS]}     "and SETTINGS holds the form's answer"

# Existing HSSR: no body names the bundled library; install: every call names the versioned one.
foreach r $RULES {
    assert {[string first "MIDEYE_SHIELD_HSSR_" [created_body $created "ltm rule" $r]] < 0} "existing mode: $r never names the bundled HSSR"
}
array set a $defaults
set a(hssr__mode) install
set installed [deploy [array get a]]
set body [created_body $installed "ltm rule" [lib MIDEYE_SHIELD_COMMON]]
assert {[string first "/MIDEYE_SHIELD_HSSR::" $body] < 0 && [string first "/MIDEYE_SHIELD_HSSR${SUFFIX}::http_req" $body] >= 0}     "install mode: COMMON calls the versioned HSSR rule that is created"
created_body $installed "ltm rule" MIDEYE_SHIELD_HSSR$SUFFIX
assert {[string first "MIDEYE_SHIELD_HSSR_helper" [created_body $installed "ltm virtual" MIDEYE_SHIELD_HSSR_helper_vs]] >= 0}     "the helper rule and Virtual Server keep their names"
set installed_order [rule_order $installed]
set hssr_at [lsearch -exact $installed_order MIDEYE_SHIELD_HSSR$SUFFIX]
set last_lib_at -1
foreach l $LIBRARIES { set last_lib_at [expr { max($last_lib_at, [lsearch -exact $installed_order [lib $l]]) }] }
assert {$hssr_at > $last_lib_at && $hssr_at < [lsearch -exact $installed_order MIDEYE_SHIELD_APM]}     "the HSSR library is created after the last library and before the first attached rule"
assert {[lsearch -exact $installed_order MIDEYE_SHIELD_HSSR_helper] > [lsearch -exact $installed_order MIDEYE_SHIELD_TRAFFIC]}     "the HSSR helper rule comes after the attached rules"

# Rules already on the box under plain names (an earlier build), listed by the fake box.
# The deploy has no delete stub: a delete would fail it. It must complete, create no rule
# under a plain library name, and modify none.
set ::BOX_RULES {MIDEYE_SHIELD_COMMON MIDEYE_SHIELD_FILTER}
set old_box [deploy $defaults]
assert {[lsearch -exact [rule_order $old_box] MIDEYE_SHIELD_COMMON] < 0 && [lsearch -exact [rule_order $old_box] MIDEYE_SHIELD_FILTER] < 0}     "with plain COMMON and FILTER on the box, the deploy creates no rule under those names"
assert {![rule_modified $old_box]} "and modifies no rule"
assert {[lsearch -exact [rule_order $old_box] [lib MIDEYE_SHIELD_COMMON]] >= 0} "and creates this build's COMMON beside them"
set ::BOX_RULES {}

# Call paths in every created body name this build's libraries.
foreach r $RULES {
    set text [created_body $created "ltm rule" $r]
    foreach l $LIBRARIES {
        set lname [string range $l 14 end]
        assert {![regexp "/MIDEYE_SHIELD_${lname}::" $text]} "$r has no call to the plain $lname library"
    }
}

# Every call target in every created body is a rule this deploy created, and the library rules are
# exactly the source tree's libraries under this build's suffix.
proc source_rule_names {} {
    set out [list]
    foreach f [glob -directory [file join $::root iRules] *.tcl] { lappend out [file rootname [file tail $f]] }
    return [lsort $out]
}
proc check_call_targets {label created customer_hssr} {
    set made [list]
    foreach c $created { if { [lindex $c 0] eq "ltm rule" } { lappend made [lindex $c 1] } }
    set bodies 0
    foreach c $created {
        if { [lindex $c 0] ne "ltm rule" } { continue }
        incr bodies
        # The bundled HSSR rules are verbatim vendor text: their comments show example call paths.
        if { [string match MIDEYE_SHIELD_HSSR* [lindex $c 1]] } { continue }
        set text [lindex $c 2]
        set stray [list]
        foreach {whole path} [regexp -all -inline {\mcall\s+(\S+?)::} $text] {
            set target [lindex [split $path /] end]
            if { [lsearch -exact $made $target] < 0 && !($customer_hssr ne "" && $path eq $customer_hssr) } { lappend stray $path }
        }
        assert {[llength $stray] == 0} "$label: [lindex $c 1] calls only rules this deploy created ([lsort -unique $stray])"
    }
    assert {$bodies >= 8} "$label: the deploy created its rule bodies ($bodies)"
    set libs [list]
    foreach r $made {
        if { [string match MIDEYE_SHIELD_* $r] && [lsearch -exact [concat $::ATTACHED MIDEYE_SHIELD_SETTINGS MIDEYE_SHIELD_HSSR_helper] $r] < 0 } { lappend libs $r }
    }
    set want [list]
    foreach r [source_rule_names] {
        if { [lsearch -exact [concat $::ATTACHED MIDEYE_SHIELD_SETTINGS] $r] < 0 } { lappend want $r$::SUFFIX }
    }
    if { $customer_hssr eq "" } { lappend want MIDEYE_SHIELD_HSSR$::SUFFIX }
    assert {[lsort $libs] eq [lsort $want]} "$label: the created libraries are the source tree's under suffix $::SUFFIX ([lsort $libs])"
}
array set d0 $defaults
check_call_targets "existing HSSR" $created $d0(hssr__irule)
check_call_targets "installed HSSR" $installed ""
set made_calls [regexp -all {\mcall\s+/} [created_body $created "ltm rule" [lib MIDEYE_SHIELD_COMMON]]]
assert {$made_calls > 50} "the call-target check sees COMMON's calls ($made_calls)"
assert {[regexp {\mcall\s+/Common/HSSR::http_req} [created_body $created "ltm rule" [lib MIDEYE_SHIELD_COMMON]]]}     "existing mode: COMMON calls the customer's own HSSR path"

# --- existing mode checks the HSSR names ---------------------------------------
set ::HSSR_ON_BOX {/Common/HSSR}
assert {[catch { deploy $defaults } err] && [string first "the HSSR helper Virtual Server /Common/HSSR-helper-vs does not exist on this BIG-IP" $err] >= 0} \
    "existing mode refuses a missing helper and names it"
assert {[lsearch -glob [created_names $::CREATED_AFTER] "ltm rule *"] < 0} "and creates no iRule"
set ::HSSR_ON_BOX {/Common/HSSR-helper-vs}
assert {[catch { deploy $defaults } err] && [string first "the HSSR iRule /Common/HSSR does not exist on this BIG-IP" $err] >= 0} \
    "existing mode refuses a missing HSSR iRule and names it"
set ::HSSR_ON_BOX {/Common/HSSR /Common/MIDEYE_SHIELD.app/MIDEYE_SHIELD_HSSR_helper_vs}
array set a $defaults
set a(hssr__helper_vs) /Common/MIDEYE_SHIELD.app/MIDEYE_SHIELD_HSSR_helper_vs
assert {[catch { deploy [array get a] } err] && [string first "is one of this Application Service's own objects" $err] >= 0} \
    "existing mode refuses a helper inside the service's own folder, even one that exists"
assert {[lsearch -glob [created_names $::CREATED_AFTER] "ltm rule *"] < 0} "and creates no iRule"
set ::HSSR_ON_BOX throw
assert {![catch { deploy $defaults } err]} "a read that fails for another reason does not stop the deploy ($err)"
assert {[lsearch -glob $::NOTES "*could not check that the HSSR iRule /Common/HSSR exists*"] >= 0} "and it says so"
set ::HSSR_ON_BOX {}
array set a $defaults
set a(hssr__mode) install
assert {![catch { deploy [array get a] } err]} "install mode does not look for the objects it creates ($err)"
set ::HSSR_ON_BOX {/Common/HSSR /Common/HSSR-helper-vs}
set common_existing [created_body [deploy $defaults] "ltm rule" [lib MIDEYE_SHIELD_COMMON]]
assert {[string first "(HSSR iRule /Common/HSSR)" $common_existing] >= 0} "the deployed COMMON names the HSSR iRule it calls"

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
array set st [statics_of [created_body $created "ltm rule" MIDEYE_SHIELD_SETTINGS]]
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
array set st [statics_of [created_body $created "ltm rule" MIDEYE_SHIELD_SETTINGS]]
assert {$st(MIDEYE_SHIELD_api_base_url) eq {https://x/"quoted"\path$var[cmd]}} \
    "a quote, backslash, dollar and brackets in an answer reach the static intact"
assert {$st(MIDEYE_SHIELD_traffic_sensor_id) eq {sensor "one"}} \
    "a quoted sensor id reaches TRAFFIC's static intact"
assert {$st(MIDEYE_SHIELD_api_client_secret) eq "s[format %c 125]cr[format %c 123]t"} \
    "an unbalanced brace in the secret reaches the static intact"

# --- the deploy applies the attach plan -----------------------------------------------
set APP /Common/MIDEYE_SHIELD.app
set REC /Common/MIDEYE_SHIELD_ATTACHED
set OWN_TRAFFIC $APP/MIDEYE_SHIELD_TRAFFIC
set OWN_CONNECTION $APP/MIDEYE_SHIELD_CONNECTION
set TCP_HTTP {/Common/http /Common/tcp}

# A deploy that answers the attach fields. ticks is {IRULE {path ...} ...}; rec is the record's records
# value, or MISSING for a record that does not exist. Returns the created and modified objects.
proc attach_deploy {ticks virtuals rec {spec {}} {cd_refused 0}} {
    set answers $::defaults
    foreach {ir paths} $ticks {
        set lc [string tolower $ir]
        lappend answers attach__${lc}_status x attach__${lc} $paths
    }
    set groups [list $::W "" $::B "" $::S [store_records abc123XYZ]]
    if { $rec ne "MISSING" } { lappend groups $::REC $rec }
    set ::DEPLOY_SPEC $spec
    set failed [catch { deploy $answers $groups 1 $virtuals $cd_refused } err]
    set ::DEPLOY_SPEC {}
    if { $failed } { error $err }
    return $::CREATED_AFTER
}
proc virtual_modifies {created} {
    set out [list]
    foreach c $created { if { [lindex $c 0] eq "modify ltm virtual" } { lappend out [lindex $c 2] } }
    return $out
}
proc record_writes {created} {
    set out [list]
    foreach c $created {
        if { [lindex $c 1] eq $::REC } { lappend out [lindex $c 2] }
    }
    return $out
}
proc attach_notes {} {
    set out [list]
    foreach n $::NOTES {
        if { [regexp {^Mideye Shield: (attached |removed |did not |could not read the Virtual|.* was attached by hand|.* no longer exists)} $n] } { lappend out $n }
    }
    return $out
}

# Answers from 1.0.7 have no status fields: the record is not read, and no Virtual Server changes.
set vs [list [list /Common/vs1 none $TCP_HTTP]]
set c [deploy [concat $defaults [list attach__traffic [list /Common/vs1]]] [list $W "" $B "" $S [store_records abc123XYZ] $REC [mrecs /Common/vs1 TRAFFIC]] 1 $vs]
assert {[virtual_modifies $c] eq {} && [record_writes $c] eq {} && [attach_notes] eq {} && $::READS_AFTER eq {}} \
    "upgrade_changes_no_virtual_server: answers without status fields change nothing, read nothing, log nothing"

# A tick attaches once: the second, identical deploy finds the iRule there and the record written.
set c [attach_deploy [list TRAFFIC [list /Common/vs1]] $vs MISSING]
assert {[virtual_modifies $c] eq [list "ltm virtual /Common/vs1 rules \{ $OWN_TRAFFIC \}"]} \
    "tick_attaches_once: the first deploy modifies the Virtual Server once, with the full path ([virtual_modifies $c])"
set vs_after [list [list /Common/vs1 [list $OWN_TRAFFIC] $TCP_HTTP]]
set c [attach_deploy [list TRAFFIC [list /Common/vs1]] $vs_after [mrecs /Common/vs1 TRAFFIC]]
assert {[virtual_modifies $c] eq {} && [record_writes $c] eq {} && [attach_notes] eq {}} \
    "tick_attaches_once: a second identical deploy changes and logs nothing"

# Unticking removes only what the record holds, and keeps the other iRules in order.
set other /Common/customer_rule
set copy /Common/Other.app/MIDEYE_SHIELD_TRAFFIC
set vs [list \
    [list /Common/vs1 [list $other $OWN_TRAFFIC $copy] $TCP_HTTP] \
    [list /Common/vs2 [list $OWN_TRAFFIC] $TCP_HTTP] \
]
set c [attach_deploy {TRAFFIC {}} $vs [mrecs /Common/vs1 TRAFFIC]]
assert {[virtual_modifies $c] eq [list "ltm virtual /Common/vs1 rules \{ $other $copy \}"]} \
    "untick_removes_only_recorded: the recorded iRule goes, another copy stays, and a Virtual Server not in the record is not touched ([virtual_modifies $c])"
assert {[record_writes $c] eq [list "ltm data-group internal $REC records none"]} \
    "untick_removes_only_recorded: the record is emptied with records none ([record_writes $c])"
# record_parse_measured_shape: several recorded keys, each unticked.
set vs [list \
    [list /Common/vs1 [list $OWN_TRAFFIC] $TCP_HTTP] \
    [list /Common/vs2 [list $OWN_TRAFFIC] $TCP_HTTP] \
    [list /Common/vs3 [list $OWN_TRAFFIC] $TCP_HTTP] \
]
set c [attach_deploy {TRAFFIC {}} $vs [mrecs /Common/vs1 CONNECTION,TRAFFIC /Common/vs2 TRAFFIC]]
assert {[lsort [virtual_modifies $c]] eq [list "ltm virtual /Common/vs1 rules none" "ltm virtual /Common/vs2 rules none"]} \
    "record_parse_measured_shape: each recorded Virtual Server loses the iRule and a third is not touched ([virtual_modifies $c])"
assert {[record_writes $c] eq [list "ltm data-group internal $REC records replace-all-with \{ /Common/vs1 \{ data CONNECTION \} \}"]} \
    "record_parse_measured_shape: the other iRule stays in the record ([record_writes $c])"
# ours_wins_over_copy_in_any_order: a copy listed before ours does not hide ours from the untick.
set vs [list [list /Common/vs1 [list $copy $OWN_TRAFFIC] $TCP_HTTP] [list /Common/vs2 [list $OWN_TRAFFIC $copy] $TCP_HTTP]]
set c [attach_deploy {TRAFFIC {}} $vs [mrecs /Common/vs1 TRAFFIC /Common/vs2 TRAFFIC]]
assert {[lsort [virtual_modifies $c]] eq [lsort [list "ltm virtual /Common/vs1 rules \{ $copy \}" "ltm virtual /Common/vs2 rules \{ $copy \}"]]} \
    "ours_wins_over_copy_in_any_order: ours is removed whichever comes first ([virtual_modifies $c])"
set vs [list [list /Common/vs1 [list $OWN_TRAFFIC] $TCP_HTTP]]
set c [attach_deploy {TRAFFIC {}} $vs [mrecs /Common/vs1 TRAFFIC]]
assert {[virtual_modifies $c] eq [list "ltm virtual /Common/vs1 rules none"]} \
    "untick_removes_only_recorded: an emptied rules list is written as none ([virtual_modifies $c])"

# An owned Virtual Server is never written, and the skip is logged.
set vs [list [list /Common/vs1 none $TCP_HTTP {app-service /Common/svc.app/svc}]]
set c [attach_deploy [list TRAFFIC [list /Common/vs1]] $vs MISSING]
assert {[virtual_modifies $c] eq {} && [record_writes $c] eq {}} "owned_is_never_modified: no modify, no record write"
assert {[attach_notes] eq [list "Mideye Shield: did not attach TRAFFIC to /Common/vs1: another service owns it."]} \
    "owned_is_never_modified: the skip is logged ([attach_notes])"

# A modify that raises fails the deploy, and the record is not written.
set vs [list [list /Common/vs1 none $TCP_HTTP]]
set failed [catch { attach_deploy [list TRAFFIC [list /Common/vs1]] $vs MISSING [list modify_error "01070734:3: refused"] } err]
assert {$failed && [string first "refused" $err] >= 0 && [record_writes $::CREATED_AFTER] eq {}} \
    "modify_error_fails_the_deploy: the deploy raises and the record is not written ($err)"

# The box names a rule in the service's folder relative to it: it still compares as a full path.
set vs [list [list /Common/vs1 [list $APP/hand_rule $OWN_TRAFFIC] $TCP_HTTP]]
set c [attach_deploy [list TRAFFIC [list /Common/vs1]] $vs MISSING]
assert {[virtual_modifies $c] eq {} && [attach_notes] eq [list "Mideye Shield: TRAFFIC on /Common/vs1 was attached by hand. The iApp now manages it."] \
    && [record_writes $c] eq [list "ltm data-group internal $REC type string app-service none records add \{ /Common/vs1 \{ data TRAFFIC \} \}"]} \
    "rule_names_compare_as_full_paths: a rule named relative to the folder is found, so no second add ([virtual_modifies $c])"
set vs [list [list /Common/vs1 [list $APP/hand_rule] $TCP_HTTP]]
set c [attach_deploy [list TRAFFIC [list /Common/vs1]] $vs MISSING]
assert {[virtual_modifies $c] eq [list "ltm virtual /Common/vs1 rules \{ $APP/hand_rule $OWN_TRAFFIC \}"]} \
    "rule_names_compare_as_full_paths: the rewritten list holds full paths ([virtual_modifies $c])"

# A Virtual Server that cannot be read is skipped, and its record entry stays.
set vs [list [list /Common/vs1 [list $OWN_TRAFFIC] $TCP_HTTP]]
set c [attach_deploy {TRAFFIC {}} $vs [mrecs /Common/vs1 TRAFFIC] [list unread_vs /Common/vs1]]
assert {[virtual_modifies $c] eq {} && [record_writes $c] eq {}} "unread_is_skipped_and_keeps_its_record: unticked, no modify and no record write"
assert {[attach_notes] eq [list "Mideye Shield: did not remove TRAFFIC from /Common/vs1: it could not be read."]} \
    "unread_is_skipped_and_keeps_its_record: the skip is logged ([attach_notes])"
set c [attach_deploy [list TRAFFIC [list /Common/vs1]] $vs [mrecs /Common/vs1 TRAFFIC] [list unread_vs /Common/vs1]]
assert {[virtual_modifies $c] eq {} && [record_writes $c] eq {}} "unread_is_skipped_and_keeps_its_record: ticked, no modify and no record write"
assert {[attach_notes] eq [list "Mideye Shield: did not attach TRAFFIC to /Common/vs1: it could not be read."]} \
    "unread_is_skipped_and_keeps_its_record: the ticked skip is logged ([attach_notes])"

# The record: the three write forms, and no write for a new empty record.
set vs [list [list /Common/vs1 none $TCP_HTTP] [list /Common/vs2 none $TCP_HTTP]]
set c [attach_deploy [list TRAFFIC [list /Common/vs1 /Common/vs2]] $vs MISSING]
assert {[record_writes $c] eq [list "ltm data-group internal $REC type string app-service none records add \{ /Common/vs1 \{ data TRAFFIC \} /Common/vs2 \{ data TRAFFIC \} \}"]} \
    "record_write_forms: a new record is created ([record_writes $c])"
set c [attach_deploy [list TRAFFIC [list /Common/vs1 /Common/vs2]] $vs [mrecs /Common/vs1 CONNECTION]]
assert {[record_writes $c] eq [list "ltm data-group internal $REC records replace-all-with \{ /Common/vs1 \{ data CONNECTION,TRAFFIC \} /Common/vs2 \{ data TRAFFIC \} \}"]} \
    "record_write_forms: an existing record is replaced ([record_writes $c])"
set c [attach_deploy [list TRAFFIC [list /Common/vs1]] $vs norecords]
assert {[record_writes $c] eq [list "ltm data-group internal $REC records replace-all-with \{ /Common/vs1 \{ data TRAFFIC \} \}"]} \
    "record_write_forms: a record with no records field is an empty record that exists ([record_writes $c])"
set c [attach_deploy {TRAFFIC {}} $vs MISSING]
assert {[record_writes $c] eq {} && [virtual_modifies $c] eq {}} "record_write_forms: a new empty record is not written"
set c [attach_deploy {TRAFFIC {}} $vs norecords]
assert {[record_writes $c] eq {}} "record_write_forms: an existing empty record that stays empty is not written"

# A record that cannot be read stops the deploy before any change.
foreach bad {throw nofield} {
    set vs [list [list /Common/vs1 none $TCP_HTTP]]
    set failed [catch { attach_deploy [list TRAFFIC [list /Common/vs1]] $vs $bad } err]
    assert {$failed && [string first "Mideye Shield: could not read the record of attached iRules in $REC (" $err] >= 0 \
        && [string first "The deploy stops, so that it does not remove an iRule it did not attach." $err] > 0 \
        && [virtual_modifies $::CREATED_AFTER] eq {} && [record_writes $::CREATED_AFTER] eq {}} \
        "unreadable_record_stops_the_deploy: $bad ($err)"
}

# A failed read of the Virtual Servers changes nothing: the deploy goes on, with one log line.
set vs [list [list /Common/vs1 [list $OWN_TRAFFIC] $TCP_HTTP]]
set c [attach_deploy {TRAFFIC {}} $vs [mrecs /Common/vs1 TRAFFIC] {} 1]
assert {[virtual_modifies $c] eq {} && [record_writes $c] eq {}} "unreadable_virtual_servers_change_nothing: no modify and no record write"
assert {[llength [attach_notes]] == 1 && [regexp {^Mideye Shield: could not read the Virtual Servers \(.*not available.*\)\. No iRule was attached or removed\.$} [lindex [attach_notes] 0]]} \
    "unreadable_virtual_servers_change_nothing: the read line is logged with the error ([attach_notes])"
assert {$::PWD_AFTER eq $APP} "unreadable_virtual_servers_change_nothing: the deploy is back in its folder"

# The untick of one iRule with a record of three keys (lab test C14): each key loses it and none stays in the record.
set vs [list \
    [list /Common/vs1 [list $OWN_TRAFFIC] $TCP_HTTP] \
    [list /Common/vs2 [list $OWN_TRAFFIC] $TCP_HTTP] \
    [list /Common/vs3 [list $OWN_TRAFFIC] $TCP_HTTP] \
]
set c [attach_deploy {TRAFFIC {}} $vs [mrecs /Common/vs1 TRAFFIC /Common/vs2 TRAFFIC /Common/vs3 TRAFFIC]]
assert {[lsort [virtual_modifies $c]] eq [list "ltm virtual /Common/vs1 rules none" "ltm virtual /Common/vs2 rules none" "ltm virtual /Common/vs3 rules none"]} \
    "untick_removes_from_every_recorded_key: each of three Virtual Servers loses the iRule ([virtual_modifies $c])"
assert {[attach_notes] eq [list "Mideye Shield: removed TRAFFIC from /Common/vs1." "Mideye Shield: removed TRAFFIC from /Common/vs2." "Mideye Shield: removed TRAFFIC from /Common/vs3."]} \
    "untick_removes_from_every_recorded_key: each removal is logged ([attach_notes])"
assert {[record_writes $c] eq [list "ltm data-group internal $REC records none"]} \
    "untick_removes_from_every_recorded_key: no key stays in the record ([record_writes $c])"

# Every path gone: the plan still runs, so the record is cleaned.
set c [attach_deploy {TRAFFIC {}} {} [mrecs /Common/vs1 TRAFFIC]]
assert {[record_writes $c] eq [list "ltm data-group internal $REC records none"] \
    && [attach_notes] eq [list "Mideye Shield: /Common/vs1 no longer exists, so it was dropped from the record."]} \
    "every_path_gone_still_runs_the_plan ([record_writes $c] [attach_notes])"

# Every change has its log line, in path order, each before the change it describes.
set vs [list \
    [list /Common/vs1 none $TCP_HTTP] \
    [list /Common/vs2 [list $OWN_CONNECTION] $TCP_HTTP] \
    [list /Common/vs3 [list $OWN_CONNECTION] $TCP_HTTP] \
    [list /Common/vs4 [list $copy] $TCP_HTTP] \
    [list /Common/vs6 [list $OWN_TRAFFIC] $TCP_HTTP] \
]
set c [attach_deploy [list TRAFFIC [list /Common/vs1 /Common/vs4] CONNECTION [list /Common/vs3]] $vs \
    [mrecs /Common/vs2 CONNECTION /Common/vs5 TRAFFIC /Common/vs6 TRAFFIC] [list unread_vs /Common/vs6]]
set want [list \
    "Mideye Shield: attached TRAFFIC to /Common/vs1." \
    "Mideye Shield: removed CONNECTION from /Common/vs2." \
    "Mideye Shield: CONNECTION on /Common/vs3 was attached by hand. The iApp now manages it." \
    "Mideye Shield: did not attach TRAFFIC to /Common/vs4: it has another copy of the iRule." \
    "Mideye Shield: /Common/vs5 no longer exists, so it was dropped from the record." \
    "Mideye Shield: did not remove TRAFFIC from /Common/vs6: it could not be read." \
]
assert {[attach_notes] eq $want} "every_change_is_logged: the lines are exact ([attach_notes])"
assert {[virtual_modifies $c] eq [list "ltm virtual /Common/vs1 rules \{ $OWN_TRAFFIC \}" "ltm virtual /Common/vs2 rules none"]} \
    "every_change_is_logged: only the added and removed Virtual Servers are modified ([virtual_modifies $c])"
assert {[record_writes $c] eq [list "ltm data-group internal $REC records replace-all-with \{ /Common/vs6 \{ data TRAFFIC \} /Common/vs3 \{ data CONNECTION \} /Common/vs1 \{ data TRAFFIC \} \}"]} \
    "every_change_is_logged: the record keeps the unread entry and drops the gone and removed ones ([record_writes $c])"

# Each line comes before the change it describes.
proc seq_index {kind text} {
    for { set k 0 } { $k < [llength $::SEQ_AFTER] } { incr k } {
        set e [lindex $::SEQ_AFTER $k]
        if { [lindex $e 0] eq $kind && [lindex $e 1] eq $text } { return $k }
    }
    return -1
}
set at_log [seq_index note "Mideye Shield: attached TRAFFIC to /Common/vs1."]
set at_mod [seq_index change /Common/vs1]
assert {$at_log >= 0 && $at_log < $at_mod} "every_change_is_logged: the line comes before the modify ($at_log, $at_mod)"
set at_log [seq_index note "Mideye Shield: removed CONNECTION from /Common/vs2."]
set at_mod [seq_index change /Common/vs2]
assert {$at_log >= 0 && $at_log < $at_mod} "every_change_is_logged: the remove line comes before the modify ($at_log, $at_mod)"

# The record write is the last tmsh call the deploy makes.
set last_call [lindex $::SEQ_AFTER end]
assert {[lindex $last_call 0] eq "change" && [lindex $last_call 1] eq $REC} "record_written_last: the record write is the last tmsh call ([lindex $last_call 1])"
set last [lindex $c end]
assert {[lindex $last 1] eq $REC} "record_written_last: the record is the last object written"

# An owned Virtual Server that carries our iRule is never written, ticked or not.
set vs [list [list /Common/vs1 [list $OWN_TRAFFIC] $TCP_HTTP {app-service /Common/svc.app/svc}]]
set c [attach_deploy [list TRAFFIC [list /Common/vs1]] $vs MISSING]
assert {[virtual_modifies $c] eq {} && [record_writes $c] eq {}} "owned_with_our_irule_is_never_modified: ticked and not recorded, no modify and no record entry"
assert {[attach_notes] eq [list "Mideye Shield: did not attach TRAFFIC to /Common/vs1: another service owns it."]}     "owned_with_our_irule_is_never_modified: the skip is logged ([attach_notes])"
set c [attach_deploy {TRAFFIC {}} $vs [mrecs /Common/vs1 TRAFFIC]]
assert {[virtual_modifies $c] eq {}} "owned_with_our_irule_is_never_modified: unticked and recorded, no modify"
assert {[record_writes $c] eq [list "ltm data-group internal $REC records none"]} "owned_with_our_irule_is_never_modified: the record entry is dropped ([record_writes $c])"

# A status field with no list variable is no ticks: a recorded, ours Virtual Server is removed.
set vs [list [list /Common/vs1 [list $OWN_TRAFFIC] $TCP_HTTP]]
set answers $defaults
lappend answers attach__traffic_status x
set ::DEPLOY_SPEC {}
set c [deploy $answers [list $W "" $B "" $S [store_records abc123XYZ] $REC [mrecs /Common/vs1 TRAFFIC]] 1 $vs]
assert {[virtual_modifies $c] eq [list "ltm virtual /Common/vs1 rules none"]}     "status_without_list_is_no_ticks: the recorded Virtual Server gets a remove ([virtual_modifies $c])"

# --- an Application Service path too long for a rule body ------------------------
# The embedded body of a rule, as the template holds it before substitution.
proc embedded_body {var} {
    set text [join $::tmpl "\n"]
    set start [string first "set _BODY_$var \{\n" $text]
    assert {$start >= 0} "the template embeds $var"
    set start [expr { $start + [string length "set _BODY_$var \{\n"] }]
    return [string range $text $start [expr { [string first "\n# ----- " $text $start] - 1 }]]
}
set long_start /Common/[string repeat n 120].app
set threw [catch { deploy $defaults "" 1 {} 0 {} [list start $long_start] } err]
set created_before_refusal $::CREATED_AFTER
assert {$threw && [string first "Application Service" $err] >= 0 && [string first "characters" $err] >= 0} \
    "an Application Service name of 120 characters is refused with a message naming the Application Service"
assert {[lsearch -glob [created_names $created_before_refusal] "ltm rule *"] < 0} \
    "and no iRule has been created when it stops"
assert {[regexp {the iRule (\S+) would be (\d+) characters.*\(([^,]+), (\d+) characters\).*, at least (\d+) characters shorter\.$} $err -> refused length path path_length cut]} \
    "the message names the rule, its size, the path and the characters to cut: $err"
assert {$length > 65535 && $path eq [string trimleft $long_start /] && $path_length == [string length $path]} \
    "the size is over the limit and the path is the Application Service's own"
set uses [regexp -all {__partition__} [embedded_body [string map [list $SUFFIX ""] $refused]]]
assert {$uses > 0 && $cut == ($length - 65535 + $uses - 1) / $uses} \
    "the characters to cut are what brings $refused under 65535 at $uses path uses ($cut)"
assert {$length - $uses * $cut <= 65535 && $length - $uses * ($cut - 1) > 65535} \
    "and one character less would not be enough"

# The guard is what stops it before mcpd does: without the guard, the box's create refuses the body.
set from [string first "foreach \{_guard_rule" $implementation]
set to [string first "# ----- End of size guard -----" $implementation]
assert {$from > 0 && $to > $from} "the guard can be found in the deploy text"
set with_guard $implementation
set implementation "[string range $with_guard 0 [expr { $from - 1 }]][string range $with_guard $to end]"
set threw [catch { deploy $defaults "" 1 {} 0 {} [list start $long_start] } err]
set implementation $with_guard
assert {$threw && [string first "01020057" $err] >= 0} \
    "without the guard the box refuses the oversize body with 01020057: $err"

finish
