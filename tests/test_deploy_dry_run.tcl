# Run the template's implementation block, the tmsh-side Tcl a BIG-IP executes
# at deploy time, against stubbed tmsh commands. Nothing else runs it before a
# box does, and the 65535-character rule limit was found there, mid-deploy.
#
# What this pins: the deploy completes, every iRule is created, each body is
# under mcpd's limit after real substitution, no placeholder survives, and a
# substituted body still loads with the answers where the statics expect them,
# including answers that would end a double-quoted string.
source [file join [file dirname [info script]] assert.tcl]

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
# {name rules} pairs for "ltm virtual", or "throw" to make that read fail.
proc box {existing_rule platform_readable virtuals {cd_refused 0} {services ""}} {
    set i [interp create]
    $i eval [list set ::EXISTING_RULE $existing_rule]
    $i eval [list set ::PLATFORM_READABLE $platform_readable]
    $i eval [list set ::VIRTUALS $virtuals]
    $i eval [list set ::CD_REFUSED $cd_refused]
    $i eval [list set ::SERVICES $services]
    $i eval {
        set ::CREATED [list]
        set ::NOTES   [list]
        namespace eval ::tmsh {}
        # tmsh runs in the application's folder; cd moves it, as on a box.
        set ::PWD /Common/MIDEYE_SHIELD.app
        set ::READS [list]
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
            if { [lindex $obj 0] eq "vsobj" } { return [lindex $obj 1] }
            return $obj
        }
        # As on the lab: a module at its default level, none, has no level field.
        proc ::tmsh::get_field_value {obj field} {
            if { [lindex $obj 0] eq "vsobj" } {
                if { $field ne "rules" || [lindex $obj 2] eq "none" } { error "field not found: $field" }
                return [lindex $obj 2]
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
            if { [string match "*ltm virtual*" $args] } {
                if { $::VIRTUALS eq "throw" } { error "01070734:3: Configuration error: cannot read virtual servers" }
                # Without recursive, only the objects in the current folder, named without it.
                set recursive [expr { [lsearch -exact $args recursive] >= 0 }]
                lappend ::READS [list $::PWD $recursive]
                set prefix [expr { $::PWD eq "/" ? "/" : "$::PWD/" }]
                set objs [list]
                foreach v $::VIRTUALS {
                    set path [lindex $v 0]
                    if { [string first $prefix $path] != 0 } { continue }
                    set rel [string range $path [string length $prefix] end]
                    if { !$recursive && [string first / $rel] >= 0 } { continue }
                    lappend objs [list vsobj $rel [lindex $v 1]]
                }
                return $objs
            }
            if { [string match "*ltm rule*" $args] } { error "01020036:3: The requested iRule was not found." }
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
                lappend ::CREATED [list [lrange $spec 0 1] [lindex $spec 2] $spec]
            } elseif { [lrange $args 0 1] eq "ltm profile" } {
                lappend ::CREATED [list [lrange $args 0 1] [lindex $args 3] $args]
            } else {
                lappend ::CREATED [list [lrange $args 0 1] [lindex $args 2] [lindex $args 3]]
            }
        }
        proc ::tmsh::modify {args} { lappend ::CREATED [list modify $args ""] }
        # "exec tmsh list ltm rule <path>" answers with the deployed rule, if
        # any, as tmsh lists it. Other lists answer "" so the data groups read
        # as missing and are created; "exec tmsh -a create ltm data-group
        # internal <path> ..." is recorded like the rest.
        set ::RULE_LOOKUPS [list]
        # The device-wide Application Service listing, outside the transaction:
        # SERVICES is its text, or "throw" to make tmsh fail.
        set ::LISTINGS 0
        proc exec {args} {
            if { [lrange $args 0 1] eq "tmsh -q" && [string match "*application service*" [lindex $args end]] } {
                incr ::LISTINGS
                if { $::SERVICES eq "throw" } { error "01070734:3: tmsh failed" }
                return $::SERVICES
            }
            if { [lrange $args 0 3] eq "tmsh list ltm rule" } {
                lappend ::RULE_LOOKUPS [lindex $args 4]
                if { $::EXISTING_RULE eq "" } { error "01020036:3: The requested iRule was not found." }
                return "ltm rule [string trimleft [lindex $args 4] /] \{\n$::EXISTING_RULE\n\}"
            }
            if { [lrange $args 0 1] eq "tmsh list" } { return "" }
            lappend ::CREATED [list [lrange $args 3 4] [lindex $args 6] ""]
            return ""
        }
        proc puts {args} { lappend ::NOTES [lindex $args end] }
    }
    return $i
}
# Returns the created objects as a list of {kind name body} triples.
proc deploy {answers {existing_rule ""} {platform_readable 1} {virtuals {}} {cd_refused 0} {services ""}} {
    set i [box $existing_rule $platform_readable $virtuals $cd_refused $services]
    foreach {name value} $answers { $i eval [list set ::$name $value] }
    set failed [catch { $i eval $::implementation } err]
    set ::PWD_AFTER [$i eval {set ::PWD}]
    set ::READS_AFTER [$i eval {set ::READS}]
    set created [$i eval {set ::CREATED}]
    set ::NOTES [$i eval {set ::NOTES}]
    set ::RULE_LOOKUPS [$i eval {set ::RULE_LOOKUPS}]
    set ::LISTINGS [$i eval {set ::LISTINGS}]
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

# --- defaults, existing HSSR ---------------------------------------------------
set threw [catch { set created [deploy $defaults] } err]
if { $threw } { puts "  $err" }
assert {$threw == 0} "the implementation completes with the form's defaults"

set names [created_names $created]
foreach r $RULES {
    assert {[lsearch -exact $names "ltm rule $r"] >= 0} "deploy creates $r"
}
assert {[lsearch -exact $names "ltm rule MIDEYE_SHIELD_HSSR"] < 0} "an existing HSSR is not reinstalled"
assert {[lsearch -exact $names "ltm data-group /Common/MIDEYE_SHIELD_WHITELIST"] >= 0} \
    "deploy creates the whitelist data group when it is missing"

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
# The tcl block of "multichoice virtual_servers", run on a box holding $virtuals.
proc screen_lists {virtuals {cd_refused 0}} {
    set blocks [list]
    set cur ""
    set in 0
    foreach line $::tmpl {
        set t [string trim $line]
        if { !$in && [string match "multichoice virtual_servers *tcl \{" $t] } { set in 1 ; set cur "" ; continue }
        # The question's own closing braces are the only ones at the question's indent.
        if { $in && ($line eq "    \}" || [string match "    \} display * tcl \{" $line]) } {
            lappend blocks $cur
            set cur ""
            if { $line eq "    \}" } { break }
            continue
        }
        if { $in } { append cur $line "
" }
    }
    assert {[llength $blocks] == 1} "the virtual_servers question has a choices block and no default"
    set out [list]
    set ::SCREEN_PWDS [list]
    set ::SCREEN_READS [list]
    foreach b $blocks {
        # A box of its own: a folder the first block could not leave must not help the second.
        set i [box "" 1 $virtuals $cd_refused]
        $i eval [list proc screen_block {} $b]
        $i eval {set ::READS [list]}
        # An error is returned as the result, so a screen that fails shows in the assertion.
        catch { $i eval screen_block } result
        lappend out $result
        lappend ::SCREEN_PWDS [$i eval {set ::PWD}]
        lappend ::SCREEN_READS [$i eval {set ::READS}]
        interp delete $i
    }
    return $out
}
lassign [screen_lists $V] choices

assert {[ticked_after $defaults $V] eq {}} "an answer saved empty stays empty, FILTER attached or not"
assert {[ticked_after $kept $V] eq {}} "a service configured before the question ticks nothing, though Virtual Servers have TRAFFIC and FILTER"
assert {[ticked_after $kept] eq {}} "a new install ticks nothing"
array set b $defaults; set b(vpatch__virtual_servers) {/Common/vs_b}
assert {[ticked_after [array get b] $V] eq {/Common/vs_b}} "a ticked answer is kept"
array set a $defaults; set a(vpatch__virtual_servers) [list {/Common/vs a} {/Common/vs"q} {/Common/vs_$x[y]}]
assert {[ticked_after [array get a]] eq [lsort $a(vpatch__virtual_servers)]} "names with a space, a quote, a dollar sign or brackets reach the lookup unchanged"
assert {[ticked_after $kept throw] eq {}} "a Virtual Server list that cannot be read ticks nothing and the deploy completes"
assert {$choices eq "/Common/vs_a\n/Common/vs_b\n/Other/vs_d\n/Common/vs_e\n/Common/web.app/web_vs"} \
    "the screen lists the TRAFFIC Virtual Servers, each with a leading /"
assert {[screen_lists throw] eq [list {}]} "a Virtual Server list that cannot be read leaves the screen's lists empty"
set app_folder /Common/MIDEYE_SHIELD.app
assert {$::SCREEN_PWDS eq [list $app_folder]} "the screen's lists return to the application's folder also when the read fails"
screen_lists $V
assert {[lindex $::SCREEN_READS 0 0 0] eq "/"} "the screen list reads the Virtual Servers from /"
assert {[lindex $::SCREEN_READS 0 0 1] == 1} "the screen list reads the Virtual Servers recursively"
assert {$::SCREEN_PWDS eq [list $app_folder]} "the screen's lists return to the application's folder"
ticked_after $kept $V
assert {$::READS_AFTER eq {}} "the deploy does not read the Virtual Servers"
assert {$::PWD_AFTER eq $app_folder} "the deploy stays in the application's folder"
assert {[screen_lists $V 1] eq [list {}]} "the screen opens when tmsh::cd is refused"
assert {[screen_lists $V 2] eq [list $choices]} "the screen opens with its lists when only the return to the folder is refused"

# --- one Application Service of this template per device ------------------------
# Settings are device-wide statics, so a second service would overwrite the
# first one's. The deploy lists the services outside the transaction. A service
# lives in its own app folder, named as tmsh lists it: Common/<name>.app/<name>.
# The one being deployed is the one in the folder the deploy runs in.
proc svc {path template {pre ""} {post ""}} {
    return "sys application service $path \{ description \"x\" $pre strict-updates enabled template $template template-modified no traffic-group /Common/traffic-group-local-only $post \}"
}
proc refused {listing} {
    set threw [catch { deploy $::defaults "" 1 {} 0 $listing } err]
    return [list $threw $err $::NOTES]
}
proc goes_on {listing} {
    return [expr { ![lindex [refused $listing] 0] }]
}
set LISTS "lists \{ x \{ value \{ /Common/template \} \} \}"
set OTHER_LISTING [svc Common/shield_two.app/shield_two /Common/MIDEYE_SHIELD]
assert {[goes_on ""]} "no other service: the deploy goes on"
assert {$::LISTINGS == 1} "the deploy lists the Application Services once"
assert {![goes_on $OTHER_LISTING]} "another service of this template in /Common is refused"
set err [lindex [refused $OTHER_LISTING] 1]
assert {[string first /Common/shield_two.app/shield_two $err] >= 0} "the error names the other service"
assert {[string first "one Application Service" $err] >= 0 && [string first "Remove or reconfigure" $err] >= 0} \
    "the error says one service per device is supported and what to do"
assert {![goes_on [svc /Other/shield_two.app/shield_two MIDEYE_SHIELD]]} "another in another partition is refused, template named without its partition"
assert {![goes_on [svc Other/MIDEYE_SHIELD.app/MIDEYE_SHIELD /Common/MIDEYE_SHIELD]]} "a service of the same name in another partition is refused"
assert {[goes_on [svc Common/MIDEYE_SHIELD.app/MIDEYE_SHIELD /Common/MIDEYE_SHIELD]]} "its own service only (a reconfigure) goes on"
assert {[goes_on [svc /Common/MIDEYE_SHIELD.app/MIDEYE_SHIELD MIDEYE_SHIELD]]} "its own service, with a leading slash and the template without its partition, goes on"
assert {![goes_on "[svc Common/MIDEYE_SHIELD.app/MIDEYE_SHIELD /Common/MIDEYE_SHIELD]\n$OTHER_LISTING"]} "its own service does not hide another"
assert {[goes_on [svc Common/web.app/web /Common/f5.http]]} "a service of another template goes on"
assert {[goes_on [svc Common/web.app/web /Common/MIDEYE_SHIELD_OTHER]]} "a template whose name only starts like this one goes on"
assert {[goes_on [svc Common/web.app/web /Common/f5.http "" "variables \{ note \{ value MIDEYE_SHIELD \} \}"]]} "a variable that mentions the name does not count"
assert {![goes_on "[svc Common/web.app/web /Common/f5.http]\n[svc Other/shield_two.app/shield_two /Common/MIDEYE_SHIELD]"]} "the other service is found among several"
assert {![goes_on "sys application service Common/shield_two.app/shield_two \{\n    strict-updates enabled\n    template /Common/MIDEYE_SHIELD\n    variables \{\n    \}\n\}\n"]} "the multi-line form is read"
assert {![goes_on "sys application service Common/web.app/inner/inner \{ template /Common/MIDEYE_SHIELD \}"]} "a service in a deeper iApp folder is refused"
assert {[goes_on "sys application service Common/MIDEYE_SHIELD.app/MIDEYE_SHIELD \{\n template /Common/MIDEYE_SHIELD\n\}\n"]} "its own service, multi-line, goes on"
# TMOS refuses a whole template that calls a command it lacks, inside catch too.
# Load a template on a BIG-IP before adding a command to this list.
set known {tmsh::create tmsh::get_config tmsh::get_field_value tmsh::get_name tmsh::log tmsh::modify tmsh::pwd tmsh::show}
set code [regsub -all -line {^\s*#.*$} $::implementation ""]
foreach {- cmd} [regexp -all -inline -line {(?:^|[\[;\{])\s*(tmsh::\w+)} $code] {
    assert {$cmd in $known} "the template calls only tmsh commands a BIG-IP has ($cmd)"
}
# Without tmsh::app_name, the app folder alone finds the service itself.
set i [box "" 1 {} 0 [svc Common/MIDEYE_SHIELD.app/MIDEYE_SHIELD /Common/MIDEYE_SHIELD]]
$i eval {unset ::tmsh::app_name}
foreach {name value} $defaults { $i eval [list set ::$name $value] }
assert {![catch { $i eval $::implementation } err]} "its own service goes on when tmsh::app_name is not available ($err)"
interp delete $i
# tmsh lists properties alphabetically: lists and tables come before the template and hold administrators' values.
assert {![goes_on [svc Common/shield_two.app/shield_two /Common/MIDEYE_SHIELD $LISTS]]} "lists before the template do not hide it"
assert {[goes_on [svc Common/web.app/web /Common/f5.http "tables \{ t \{ rows \{ \{ row \{ template /Common/MIDEYE_SHIELD \} \} \} \} \}"]]} "template text inside a table does not count"
assert {[goes_on [svc Common/web.app/web /Common/f5.http "lists \{ x \{ value \{ template /Common/MIDEYE_SHIELD \} \} \}"]]} "template text inside a list does not count"
assert {[goes_on [svc Common/web.app/web /Common/f5.http "description \"a \} template /Common/MIDEYE_SHIELD\""]]} "template text in a quoted description does not count"
assert {![goes_on "[svc Common/web.app/web /Common/f5.http $LISTS]\n[svc Other/shield_two.app/shield_two /Common/MIDEYE_SHIELD $LISTS]"]} "an entry's template is not read from its neighbour"
# Not known means go on.
assert {[goes_on throw]} "a listing that fails does not stop the deploy"
set notes [lindex [refused throw] 2]
assert {[lsearch -glob $notes "*Application Service of this template*"] >= 0} "and a warning is written"
assert {[goes_on "this is not a listing at all"]} "output that cannot be parsed does not stop the deploy"
set notes [lindex [refused "this is not a listing at all"] 2]
assert {[lsearch -glob $notes "*Application Service of this template*"] >= 0} "and a warning is written for it too"
set notes [lindex [refused ""] 2]
assert {[lsearch -glob $notes "*Application Service of this template*"] < 0} "an empty listing is no warning"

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

# --- an existing salt survives an upgrade ---------------------------------------
set rule "when RULE_INIT {\n    set static::MIDEYE_SHIELD_username_salt \"old-salt-with-\\\"quote\\\"\"\n}"
set created [deploy $defaults $rule]
array set st [statics_of [created_body $created "ltm rule" MIDEYE_SHIELD_COMMON]]
assert {$st(MIDEYE_SHIELD_username_salt) eq "old-salt-with-\"quote\""} \
    "the salt read back from a deployed rule round-trips through the escaper"
assert {$::RULE_LOOKUPS eq [list /Common/MIDEYE_SHIELD.app/MIDEYE_SHIELD_COMMON]} \
    "the salt is read from the rule in the application's folder"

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
