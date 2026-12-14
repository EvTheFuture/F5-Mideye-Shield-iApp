# A request-target that is not origin-form ("GET http://h/ HTTP/1.1",
# "GET * ", a scanner's junk) makes HTTP::path throw ERR_VAL on BIG-IP
# (F5 bug ID 1407885). The fingerprint is the point of the event, so the
# event must still ship, without the resource. The new shape reads HTTP::uri,
# which accepts every form, so it is the old shape that meets the throw.
source [file join [file dirname [info script]] fp_harness.tcl]

set ::ENQUEUED [list]
proc ENQUEUE_TRAFFIC {event_json} { lappend ::ENQUEUED $event_json }
set ::LOGGED [list]
proc LOG_DEBUG {args} { lappend ::LOGGED [join $args] }

proc clock {sub args} {
    switch -- $sub {
        seconds { return 1786000000 }
        format  { return "2026-08-13T09:00:00+0200" }
    }
}
namespace eval IP  { proc client_addr {} { return "203.0.113.7" } }
namespace eval SSL { proc cipher {args} { return "ECDHE-RSA-AES128-GCM-SHA256" } }
proc virtual {args} { return /Common/vs_test }
namespace eval HTTP {
    proc method  {} { return "GET" }
    proc version {} { return "1.1" }
    proc host    {} { return "example.com" }
    proc path    {} { error "ERR_VAL" }
    proc uri     {} { return $::URI }
    proc status  {} { return 400 }
    proc header {args} {
        switch -- [lindex $args 0] {
            names   { return [list Host User-Agent] }
            exists  { return 1 }
            value   { return "probe/1" }
        }
    }
}

set static::MIDEYE_SHIELD_traffic_enabled     1
set static::MIDEYE_SHIELD_traffic_sensor_id   "bigip-lab-1"
set static::MIDEYE_SHIELD_traffic_device_hostname ""
set ms_traffic_ja3 "cd08e31494f9531f560d64c695473da9"
set ms_traffic_ja4 "t13d1516h2_8daaf6152771_e5627efa2ab1"
set ms_traffic_tls_version "TLSv1.3"
set ms_traffic_alpn "h2"

set ::URI "http://h/x?a=1"
proc exchange {} {
    set ::ENQUEUED [list]
    set ::LOGGED [list]
    unset -nocomplain ::ms_traffic_reported
    array unset ::TBL
    old_shape_reread
}

table set MIDEYE_SHIELD_TRAFFIC_OLD_SHAPE 1
old_shape_reread
uplevel #0 $::EVENT_BODY(HTTP_REQUEST)
uplevel #0 $::EVENT_BODY(HTTP_RESPONSE)

assert {[llength $::ENQUEUED] == 1} "old shape: a request-target HTTP::path rejects still enqueues the event"
set ev [lindex $::ENQUEUED 0]
assert {[string match {*"ja4":"t13d1516h2_8daaf6152771_e5627efa2ab1"*} $ev]} "the event keeps the JA4"
assert {[string match {*"application":{"id":"/Common/vs_test"}*} $ev]}        "the event names the Virtual Server"
assert {![string match {*"resource":*} $ev]}                                  "no resource is reported for it"
assert {[lsearch -glob $::LOGGED "*capture failed*"] < 0}                     "it is not reported as a capture failure"
assert {[lsearch -glob $::LOGGED "*cut short*"] < 0}                           "nor as a cut: a rejected target is expected, not a throw"

# --- the new shape sends the target as the client wrote it ------------------------
foreach {target desc} {
    "http://h/x?a=1"  "an absolute-form target"
    "*"               "an asterisk-form target"
    "/p?a=1&b=2"      "an origin-form target with a query"
} {
    exchange
    set ::URI $target
    uplevel #0 $::EVENT_BODY(HTTP_REQUEST)
    uplevel #0 $::EVENT_BODY(HTTP_RESPONSE)
    assert {[llength $::ENQUEUED] == 1}                                        "$desc: the event is enqueued"
    assert {[string match "*\"uri\":\"[string map {* \*} $target]\"*" [lindex $::ENQUEUED 0]]} "$desc: the target is sent in uri"
    assert {![string match {*"resource":*} [lindex $::ENQUEUED 0]]}             "$desc: no resource"
    assert {[lsearch -glob $::LOGGED "*cut short*"] < 0}                        "$desc: nothing is cut short"
}

finish
