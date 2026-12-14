# TRAFFIC calls the libraries of its own build, so a COMMON without a proc is not an
# expected pairing. The library may still lack a proc (a body the box kept under a
# reused name): upstream 1.0.5's COMMON has neither _SENSOR_ID nor _LOG_THROTTLED. The
# event still goes, without the source it cannot name, and a fault is still
# logged. A fault that stands is logged once in 10 seconds by each handler, not
# once per request, and no handler throws for it.
source [file join [file dirname [info script]] fp_harness.tcl]

set ::ENQUEUED [list]
set ::BUFFER_FAULT 0
proc ENQUEUE_TRAFFIC {event_json} {
    if { $::BUFFER_FAULT } { error "the buffer is unreachable" }
    lappend ::ENQUEUED $event_json
    return ""
}
set ::WARNINGS [list]
set ::LOG_FAULT 0
proc LOG_WARNING {args} {
    if { $::LOG_FAULT } { error "the log is unreachable" }
    lappend ::WARNINGS [lindex $args 0]
}
proc logged {pattern} { return [llength [lsearch -all -glob $::WARNINGS $pattern]] }

proc clock {sub args} {
    switch -- $sub {
        seconds { return $::NOW }
        format  { return "2026-09-21T09:00:00+0200" }
    }
}

set ::HTTP_VERSION 1.1
namespace eval IP  { proc client_addr {} { return $::CLIENT_IP } }
namespace eval SSL { proc cipher {args} { return "ECDHE-RSA-AES128-GCM-SHA256" } }
namespace eval HTTP {
    proc method  {} { return "GET" }
    proc version {} { return $::HTTP_VERSION }
    proc host    {} { return "example.com" }
    proc path    {} { return "/login" }
    proc uri     {} { return "/login" }
    proc status  {} { return 200 }
    proc cookie  {args} { return "" }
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

# Each connection comes from a client not seen before, so its first request is a full event.
set ::CLIENTS 0
proc connect {} {
    set ::CLIENT_IP "203.0.113.[incr ::CLIENTS]"
    uplevel #0 {
        unset -nocomplain ms_traffic_reported ms_traffic_pend
        set ms_traffic_ja4 "t13d1516h2_8daaf6152771_e5627efa2ab1"
    }
}
set ::ESCAPED [list]
proc fire {ev} {
    if { [catch { run_handlers MIDEYE_SHIELD_TRAFFIC $ev } err] } { lappend ::ESCAPED "$ev: $err" }
}
# One request the origin answers.
proc answered {} { connect; fire HTTP_REQUEST; fire HTTP_RESPONSE }
# One request the client abandons before the answer.
proc abandoned {} { connect; fire HTTP_REQUEST; fire CLIENT_CLOSED }
# Two requests on one connection: the box answered the first itself, so no HTTP_RESPONSE.
proc answered_by_the_box {} { connect; fire HTTP_REQUEST; fire HTTP_REQUEST }
# One HTTP/2 stream, whose event goes from HTTP_REQUEST.
proc stream {} { set ::HTTP_VERSION 2; connect; fire HTTP_REQUEST; set ::HTTP_VERSION 1.1 }

# --- the sensor --------------------------------------------------------------------
answered
assert {[llength $::ENQUEUED] == 1 && [string match {*"source":\{"id":"bigip-lab-1","type":"enforcement_point"\}*} [lindex $::ENQUEUED 0]]} \
    "control: beside the current COMMON the event names its sensor"

rename _SENSOR_ID _SENSOR_ID_of_this_version
set ::ENQUEUED [list]
answered
set ev [lindex $::ENQUEUED 0]
assert {[llength $::ENQUEUED] == 1} "a COMMON without _SENSOR_ID: the event still goes"
assert {$ev ne "" && ![string match {*"source"*} $ev]} "without source, which Shield shows as unattributed"
assert {[string match {*"tlsContext":\{"ja4":"t13d1516h2_8daaf6152771_e5627efa2ab1"*} $ev] && [string match {*"statusCode":200*} $ev]} \
    "and with its fingerprint and its status"
assert {$::WARNINGS eq {} && $::ESCAPED eq {}} "nothing is logged and no event throws: an older COMMON is not a fault"
rename _SENSOR_ID_of_this_version _SENSOR_ID

# --- a standing fault: the buffer throws on every event ----------------------------
set ::BUFFER_FAULT 1
set ::WARNINGS [list]
foreach i {1 2 3} { answered }
assert {[logged "traffic-intel: HTTP_RESPONSE capture failed -> 'the buffer is unreachable'"] == 1} \
    "three failed responses log one warning, with the error"
foreach i {1 2 3} { abandoned }
assert {[logged "traffic-intel: CLIENT_CLOSED report failed -> 'the buffer is unreachable'"] == 1} \
    "three failed closes log one warning, beside the responses' one"
foreach i {1 2 3} { answered_by_the_box }
assert {[logged "traffic-intel: HTTP_REQUEST capture failed -> 'the buffer is unreachable'"] == 1} \
    "three failed reports of an event the box answered log one warning"
foreach i {1 2 3} { stream }
assert {[logged "traffic-intel: HTTP_REQUEST capture failed -> 'the buffer is unreachable'"] == 2} \
    "three lost HTTP/2 events log one more: each handler has its own window"
assert {[llength $::WARNINGS] == 4 && $::ESCAPED eq {}} "nothing else is logged, and no event throws"

incr ::NOW 10
answered
assert {[logged "traffic-intel: HTTP_RESPONSE capture failed -> *"] == 2} "10 seconds on, the fault that still stands is logged again"

# --- a COMMON without _LOG_THROTTLED -----------------------------------------------
rename _LOG_THROTTLED ""
set ::WARNINGS [list]
foreach i {1 2 3} { answered }
assert {[logged "traffic-intel: HTTP_RESPONSE capture failed -> 'the buffer is unreachable'"] == 3} \
    "a COMMON without _LOG_THROTTLED: each failed response is still logged"
assert {$::ESCAPED eq {}} "and no event throws"

set ::LOG_FAULT 1
answered
abandoned
answered_by_the_box
stream
assert {$::ESCAPED eq {}} "a log that throws as well: no event throws, in any of the four handlers"

finish
