# Each TMM reads the old-shape entry at most once a second: a session-table
# lookup waits for the TMM that holds the entry, which costs more than the
# whole per-connection budget. The switch and its end reach a TMM within a second.
source [file join [file dirname [info script]] fp_harness.tcl]

set ::ENQUEUED [list]
proc ENQUEUE_TRAFFIC {event_json} { lappend ::ENQUEUED $event_json }
set ::WARNINGS [list]
proc LOG_WARNING {args} { lappend ::WARNINGS [join $args] }

# The clock is ::NOW, which the table model also expires entries by.
proc clock {sub args} {
    switch -- $sub {
        seconds { return $::NOW }
        format  { return "2026-09-21T09:00:00+0200" }
    }
}
proc advance {secs} { incr ::NOW $secs }

namespace eval IP  { proc client_addr {} { return "203.0.113.7" } }
namespace eval SSL { proc cipher {args} { return "ECDHE-RSA-AES128-GCM-SHA256" } }
namespace eval HTTP {
    proc method  {} { return "GET" }
    proc version {} { return "1.1" }
    proc host    {} { return "example.com" }
    proc uri     {} { return "/login" }
    proc path    {} { return "/login" }
    proc status  {} { return 404 }
    proc header {args} {
        switch -- [lindex $args 0] {
            names   { return [list Host User-Agent] }
            exists  { return 1 }
            value   { return "probe/1" }
        }
    }
}
set static::MIDEYE_SHIELD_traffic_enabled         1
set static::MIDEYE_SHIELD_traffic_sensor_id       "bigip-lab-1"
set static::MIDEYE_SHIELD_traffic_device_hostname ""

set KEY "MIDEYE_SHIELD_TRAFFIC_OLD_SHAPE"
set ::LOOKUPS 0
set ::LOOKUP_THROWS 0
# Requests that reach this TMM while a lookup waits: run inside the lookup,
# each as another connection (the event's temporaries come back afterwards).
set ::BURST 0
set ::BURST_EVENTS [list]
proc burst {n} {
    set saved [list]
    foreach v [info globals] {
        if { [regexp {^(argc|argv0?|auto_.*|tcl_.*|env|errorCode|errorInfo)$} $v] || ![regexp {^[a-z]} $v] } { continue }
        if { [array exists ::$v] } { lappend saved $v 1 [array get ::$v] } else { lappend saved $v 0 [set ::$v] }
        unset ::$v
    }
    for { set i 0 } { $i < $n } { incr i } {
        uplevel #0 $::EVENT_BODY(HTTP_REQUEST)
        uplevel #0 $::EVENT_BODY(HTTP_RESPONSE)
    }
    lappend ::BURST_EVENTS {*}$::ENQUEUED
    set ::ENQUEUED [list]
    foreach v [info globals] {
        if { [regexp {^(argc|argv0?|auto_.*|tcl_.*|env|errorCode|errorInfo)$} $v] || ![regexp {^[a-z]} $v] } { continue }
        unset ::$v
    }
    foreach {v isarray val} $saved {
        if { $isarray } { array set ::$v $val } else { set ::$v $val }
    }
}
rename ::table ::table_real
proc ::table {op args} {
    if { $op eq "lookup" && [lsearch -exact $args $::KEY] >= 0 } {
        incr ::LOOKUPS
        if { $::LOOKUP_THROWS } { error "synthetic failure" }
        if { $::BURST > 0 } {
            set n $::BURST
            set ::BURST 0
            burst $n
        }
    }
    return [uplevel 1 [linsert $args 0 ::table_real $op]]
}

proc connect {} {
    set ::ENQUEUED [list]
    set ::WARNINGS [list]
    uplevel #0 {
        set ms_traffic_ja4 "t13d1516h2_8daaf6152771_e5627efa2ab1"
        set ms_traffic_reported 1
        unset -nocomplain ms_traffic_pend
    }
}
proc request_reported {} {
    set ::ENQUEUED [list]
    uplevel #0 $::EVENT_BODY(HTTP_REQUEST)
    uplevel #0 $::EVENT_BODY(HTTP_RESPONSE)
    return [lindex $::ENQUEUED 0]
}
proc old_shape_event {e} { return [string match {*"resource":\{"id":"/login"\}*} $e] }
proc new_shape_event {e} { return [string match {*"httpContext":\{"host":"example.com","uri":"/login"*} $e] }

# --- a TMM with no copy reads the entry once; the next request in that second reuses it ---
old_shape_reread
connect
set e [request_reported]
assert {$::LOOKUPS == 1}                  "the first request on a TMM reads the entry"
assert {[new_shape_event $e]}             "no entry: the new shape"
set e [request_reported]
assert {$::LOOKUPS == 1}                  "a second request in the same second does not read it again"
set e [request_reported]
assert {$::LOOKUPS == 1}                  "nor a third"

# --- an entry set inside the second is seen in the next second ---------------------------
table set $KEY 1 indefinite 3600
set e [request_reported]
assert {$::LOOKUPS == 1 && [new_shape_event $e]} "within the second the copy still says the new shape"
advance 1
set e [request_reported]
assert {$::LOOKUPS == 2}                  "the next second reads the entry again"
assert {[old_shape_event $e]}             "and picks up the old shape"
set e [request_reported]
assert {$::LOOKUPS == 2 && [old_shape_event $e]} "the old shape is held for the rest of that second"

# --- the entry ends: the next second gives the new shape ---------------------------------
advance 3600
set e [request_reported]
assert {$::LOOKUPS == 3}                  "a second later it reads again"
assert {[new_shape_event $e]}             "the entry has expired: the new shape"

# --- a lookup that throws stores the new shape for that second ---------------------------
advance 1
set ::LOOKUP_THROWS 1
set ::LOOKUPS 0
set e [request_reported]
assert {$::LOOKUPS == 1}                  "a throwing lookup is tried once"
assert {[new_shape_event $e]}             "and the event is in the new shape"
assert {$static::MIDEYE_SHIELD_traffic_tmm_old_shape == 0} "the copy holds 0"
assert {$static::MIDEYE_SHIELD_traffic_tmm_old_shape_second == $::NOW} "for this second"
set e [request_reported]
assert {$::LOOKUPS == 1}                  "a throw is not retried within the second"
assert {[llength $::WARNINGS] == 0}       "and nothing is warned about"
set ::LOOKUP_THROWS 0

# --- requests that arrive while the lookup waits do not each start their own -------------
# The lookup waits for the TMM that holds the entry; the second is claimed before it,
# so a burst at the start of a second costs one lookup.
advance 1
old_shape_reread
set ::LOOKUPS 0
set ::BURST 3
set ::BURST_EVENTS [list]
set e [request_reported]
assert {$::LOOKUPS == 1}                  "a burst at the start of a second does one lookup"
assert {[llength $::BURST_EVENTS] == 3}   "every request in the burst is reported"
foreach b $::BURST_EVENTS {
    assert {[new_shape_event $b]}         "a request that waits with no copy is sent the new shape"
}
assert {[llength $::WARNINGS] == 0}       "and nothing is warned about"
assert {$static::MIDEYE_SHIELD_traffic_tmm_old_shape_second == $::NOW} "the second is claimed"

# With a copy from an earlier second, the burst uses it until the lookup returns.
advance 1
table set $KEY 1 indefinite 3600
set ::LOOKUPS 0
set ::BURST 2
set ::BURST_EVENTS [list]
set e [request_reported]
assert {$::LOOKUPS == 1}                  "a burst after a copy exists does one lookup"
assert {[old_shape_event $e]}             "the request that read the entry is sent the old shape"
assert {[llength $::BURST_EVENTS] == 2}   "every request in the burst is reported"
foreach b $::BURST_EVENTS {
    assert {[new_shape_event $b]}         "a request that waited used the last copy, the new shape"
}
set e [request_reported]
assert {$::LOOKUPS == 1 && [old_shape_event $e]} "later requests in that second use what the lookup returned"

rename ::table ""
rename ::table_real ::table
finish
