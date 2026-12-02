# CLIENT_CLOSED starts the rule-set refresh when it is due, and nothing about
# the refresh can disturb the close. Real COMMON, TRAFFIC and VPATCH; the
# sideband call and the buffer flush are stubs.
source [file join [file dirname [info script]] fp_harness.tcl]

set ::NOW 1786000000
set ::CLOCK_CALLS 0
set ::CLOCK_THROWS 0
proc clock {sub args} {
    if { $::CLOCK_THROWS } { error "synthetic failure" }
    switch -- $sub {
        seconds { incr ::CLOCK_CALLS; return $::NOW }
        format  { return "2026-08-13T09:00:00+0200" }
    }
}

source [file join [file dirname [info script]] .. iRules MIDEYE_SHIELD_VPATCH.tcl]

set ::LOGS     [list]
set ::ORDER    [list]
set ::REQUESTS [list]
proc LOG_INFO    {args} { lappend ::LOGS "INFO [join $args]" }
proc LOG_WARNING {args} { lappend ::LOGS "WARNING [join $args]" }
proc LOG_ERROR   {args} { lappend ::LOGS "ERROR [join $args]" }
proc LOG_DEBUG   {args} { lappend ::LOGS "DEBUG [join $args]" }
proc logged {pattern} {
    foreach l $::LOGS { if { [string match $pattern $l] } { return 1 } }
    return 0
}

proc _FLUSH_IF_DUE { sub batch interval maxbuf } { lappend ::ORDER flush }

set ::ON_REQUEST ""
set ::HTTP_THROWS 0
proc http_req {reqargs} {
    array set o $reqargs
    upvar 1 $o(-rbody) body $o(-rheaders) headers
    lappend ::REQUESTS $reqargs
    lappend ::ORDER request
    if { $::ON_REQUEST ne "" } { eval $::ON_REQUEST }
    if { $::HTTP_THROWS } { error "sideband failed" }
    set headers {}
    set body    ""
    return 304
}

# Counts the calls that reach VPATCH.
set ::VPATCH_CALLS 0
proc call {target args} {
    if { [string match *MIDEYE_SHIELD_VPATCH::* $target] } { incr ::VPATCH_CALLS }
    return [uplevel 1 [linsert $args 0 [lindex [split $target ":"] end]]]
}

proc closed {} {
    set ::ORDER         [list]
    set ::REQUESTS      [list]
    set ::LOGS          [list]
    set ::VPATCH_CALLS  0
    set ::CLOCK_CALLS   0
    return [catch { uplevel #0 $::EVENT_BODY(CLIENT_CLOSED) }]
}

set static::MIDEYE_SHIELD_traffic_enabled        1
set static::MIDEYE_SHIELD_traffic_batch_size     200
set static::MIDEYE_SHIELD_traffic_flush_interval 10
set static::MIDEYE_SHIELD_traffic_max_buffer     1000
set static::MIDEYE_SHIELD_traffic_sensor_id      "bigip-lab-1"
set static::MIDEYE_SHIELD_api_base_url           "https://shield.example.com/api/v2"
table set -subtable MIDEYE_SHIELD token tok-1 indefinite
proc due_in {secs} { set ::static::MIDEYE_SHIELD_vp_next_due [expr { $::NOW + $secs }] }

# --- not due ---------------------------------------------------------------------
due_in 100
assert {[closed] == 0} "a close that is not due does not throw"
assert {$::VPATCH_CALLS == 0 && [llength $::REQUESTS] == 0} "no call into VPATCH and no request"
assert {$::CLOCK_CALLS == 1} "one clock seconds on the VPATCH path"
assert {$::ORDER eq "flush"} "the flush still runs"
assert {$::static::MIDEYE_SHIELD_vp_next_due == $::NOW + 100} "and the due time is untouched"

# --- not due, with the ticked-Virtual-Server answer known --------------------------
# Nothing is due: no report and one housekeeping pass already ran this second.
set ::static::MIDEYE_SHIELD_vp_rep_due [expr { $::NOW + 3600 }]
set ::static::MIDEYE_SHIELD_tmm_second $::NOW
foreach in_use {0 1} {
    set ::static::MIDEYE_SHIELD_vpatch_in_use $in_use
    due_in 100
    assert {[closed] == 0 && $::VPATCH_CALLS == 0 && [llength $::REQUESTS] == 0} "not due, vpatch_in_use $in_use: no VPATCH call and no request"
    assert {$::ORDER eq "flush" && ![logged "DEBUG*refresh failed*"]} "not due, vpatch_in_use $in_use: the flush runs and nothing fails"
}
unset ::static::MIDEYE_SHIELD_vpatch_in_use ::static::MIDEYE_SHIELD_vp_rep_due ::static::MIDEYE_SHIELD_tmm_second

# --- due -------------------------------------------------------------------------
due_in -1
closed
assert {[llength $::REQUESTS] == 1} "one request when due"
assert {$::static::MIDEYE_SHIELD_vp_next_due >= $::NOW + 300 && $::static::MIDEYE_SHIELD_vp_next_due <= $::NOW + 360} "the due time moves"
assert {$::ORDER eq "request flush"} "the traffic flush runs after the refresh"
due_in 0
closed
assert {[llength $::REQUESTS] == 1} "due exactly now"

unset ::static::MIDEYE_SHIELD_vp_next_due
closed
assert {[llength $::REQUESTS] == 1 && [info exists ::static::MIDEYE_SHIELD_vp_next_due]} "never fetched: one request, due time created"

# --- the clock was stepped back ---------------------------------------------------
due_in 3600
closed
assert {[llength $::REQUESTS] == 1} "a due time an hour ahead fetches"
assert {$::static::MIDEYE_SHIELD_vp_next_due <= $::NOW + 360} "and the due time is back within one interval"
due_in 300
closed
assert {[llength $::REQUESTS] == 0} "a due time 300 s ahead does not"
due_in 360
closed
assert {[llength $::REQUESTS] == 0} "nor one at the largest interval and jitter"
due_in 361
closed
assert {[llength $::REQUESTS] == 1} "one second beyond fetches"

# --- reporting off ---------------------------------------------------------------
set static::MIDEYE_SHIELD_traffic_enabled 0
due_in -1
closed
assert {[llength $::REQUESTS] == 1} "the refresh still happens"
assert {![string match *flush* $::ORDER]} "and nothing else does"
due_in 100
closed
assert {[llength $::REQUESTS] == 0 && $::ORDER eq ""} "not due and off: nothing at all"
set static::MIDEYE_SHIELD_traffic_enabled 1

# --- single-flight ---------------------------------------------------------------
due_in -1
set ::ON_REQUEST {
    set ::INNER_CLOSES [expr { [info exists ::INNER_CLOSES] ? $::INNER_CLOSES + 1 : 1 }]
    set saved_order $::ORDER
    set saved_requests $::REQUESTS
    uplevel #0 $::EVENT_BODY(CLIENT_CLOSED)
    set ::ORDER $saved_order
    set ::REQUESTS $saved_requests
}
closed
assert {[llength $::REQUESTS] == 1 && $::INNER_CLOSES == 1} "a close during the first request's wait makes no second request"
set ::ON_REQUEST ""

# --- faults ----------------------------------------------------------------------
due_in -1
set ::CLOCK_THROWS 1
assert {[closed] == 0} "clock throwing does not throw out of CLIENT_CLOSED"
set ::CLOCK_THROWS 0
assert {[lsearch -exact $::ORDER flush] >= 0 && [llength $::REQUESTS] == 0} "the flush is still reached"
assert {[logged "DEBUG*refresh failed*"]} "and the failure is logged"

due_in -1
rename REFRESH_RULE_SET real_refresh
assert {[closed] == 0} "VPATCH missing does not throw"
assert {[lsearch -exact $::ORDER flush] >= 0} "the flush is still reached without VPATCH"
rename real_refresh REFRESH_RULE_SET

due_in -1
set ::HTTP_THROWS 1
assert {[closed] == 0} "a throwing sideband call does not throw"
assert {[lsearch -exact $::ORDER flush] >= 0 && [llength $::REQUESTS] == 1} "the flush is still reached after a failed fetch"
set ::HTTP_THROWS 0

finish
