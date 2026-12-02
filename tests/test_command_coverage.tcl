# Every TMM command HTTP_REQUEST or HTTP_RESPONSE calls can throw on some BIG-IP release, and
# a throw must cost one context, not the event. That holds only while each
# command has a throwing-stub case in test_context_guards.tcl, so a command
# added without one fails here.
source [file join [file dirname [info script]] fp_harness.tcl]

# TRAFFIC's own lines of the request check, without comments: from the ticked test to the end
# of its catch. They run FILTER's commands, so the FILTER scan below covers them.
proc vp_request_text {} {
    set f [open [file join [file dirname [info script]] .. iRules MIDEYE_SHIELD_TRAFFIC.tcl]]
    set text [read $f]
    close $f
    set out [list]
    set in 0
    foreach line [split $text "\n"] {
        set line [string trimright $line "\r"]
        if { [regexp {^\s*#} $line] } { continue }
        if { !$in && [string first "MIDEYE_SHIELD_vpatch_vs(" $line] >= 0 } { set in 1 }
        if { $in } { lappend out $line }
        if { $in && [regexp {^\s*\} ms_vp_err\] \} \{} $line] } { break }
    }
    # Tcl turns each backslash-newline and the indent after it into one space, in the handler body too.
    regsub -all {\\\n\s*} [join $out "\n"] { } joined
    return $joined
}
set vp_text [vp_request_text]
assert {[string first "virtual name" $vp_text] >= 0 && [string first "HTTP::uri" $vp_text] >= 0} "the request check's text is found"

set body_lines [list]
foreach line [split "$::EVENT_BODY(HTTP_REQUEST)\n$::EVENT_BODY(HTTP_RESPONSE)" "\n"] {
    if { ![regexp {^\s*#} $line] } { lappend body_lines $line }
}
set body [string map [list $vp_text ""] [join $body_lines "\n"]]
assert {[string first "virtual name" $body] < 0 && [string first "APPLY_MATCHES" $body] < 0} "the TRAFFIC scan no longer holds the request check"
set commands [list]
foreach hit [regexp -all -inline {HTTP::header [a-z]+|(?:HTTP|SSL|IP|TCP|ACCESS|URI)::[a-z_]+|\mtable [a-z]+} $body] {
    if { $hit ne "HTTP::header" } { lappend commands $hit }
}
set commands [lsort -unique $commands]
assert {[llength $commands] > 0} "HTTP_REQUEST calls TMM commands"
assert {[lsearch -exact $commands HTTP::status] >= 0} "HTTP_RESPONSE reads the status"
# A header and a table command is named by its subcommand: each can throw alone.
foreach must {{HTTP::header exists} {HTTP::header names} {HTTP::header value} {table lookup}} {
    assert {[lsearch -exact $commands $must] >= 0} "TRAFFIC calls $must"
}
assert {[lsearch -exact $commands HTTP::header] < 0} "a header command is named by its subcommand"

set f [open [file join [file dirname [info script]] test_context_guards.tcl]]
set guards [read $f]
close $f

foreach cmd $commands {
    set covered [expr { [string first "fire {$cmd}" $guards] >= 0 }]
    assert {$covered} "$cmd has a throwing-stub case in test_context_guards.tcl"
}

# --- MIDEYE_SHIELD_FILTER ------------------------------------------------------
# The events reach the procs by call, so the scan covers the whole iRule and the check TRAFFIC runs. A
# header and a table command is named by its subcommand: each can throw alone.
set f [open [file join [file dirname [info script]] .. iRules MIDEYE_SHIELD_FILTER.tcl]]
set filter_lines [list]
foreach line [split [read $f] "\n"] {
    if { ![regexp {^\s*#} $line] } { lappend filter_lines $line }
}
close $f
set filter_code "[join $filter_lines "\n"]\n$vp_text"

set filter_commands [list]
foreach hit [regexp -all -inline {HTTP::header [a-z]+|(?:HTTP|SSL|IP|TCP|ACCESS|URI)::[a-z_]+|\mtable [a-z]+|\mvirtual name|\mevent [A-Z_]+} $filter_code] {
    if { $hit ne "HTTP::header" } { lappend filter_commands $hit }
}
set filter_commands [lsort -unique $filter_commands]
foreach must {HTTP::respond HTTP::uri {table incr} {event HTTP_REQUEST}} {
    assert {[lsearch -exact $filter_commands $must] >= 0} "FILTER calls $must"
}
assert {[lsearch -exact $filter_commands URI::decode] < 0} "FILTER does not call URI::decode"

set f [open [file join [file dirname [info script]] test_filter_guards.tcl]]
set filter_guards [read $f]
close $f
foreach cmd $filter_commands {
    set covered [expr { [string first "fire_filter {$cmd}" $filter_guards] >= 0 || [string first "fire_breaker {$cmd}" $filter_guards] >= 0 || [string first "fire_open {$cmd}" $filter_guards] >= 0 }]
    assert {$covered} "$cmd has a throwing-stub case in test_filter_guards.tcl"
}

finish
