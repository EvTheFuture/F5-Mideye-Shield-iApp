# The full event carries the client's TCP values only as the API accepts them:
# one value it rejects costs the whole batch. A value in any other form is left
# out, and the event goes without it.
source [file join [file dirname [info script]] fp_harness.tcl]

set ::ENQUEUED [list]
proc ENQUEUE_TRAFFIC {event_json} { lappend ::ENQUEUED $event_json }
proc LOG_WARNING {args} {}

proc clock {sub args} {
    switch -- $sub {
        seconds { return 1786000000 }
        format  { return "2026-08-13T09:00:00+0200" }
    }
}

set ::CONN_TTL 64
set ::VER "1.1"
namespace eval IP  {
    proc client_addr {} { return "203.0.113.7" }
    proc ttl {} { return $::CONN_TTL }
}
namespace eval SSL { proc cipher {args} { return "ECDHE-RSA-AES128-GCM-SHA256" } }
namespace eval HTTP {
    proc method  {} { return "GET" }
    proc version {} { return $::VER }
    proc host    {} { return "example.com" }
    proc path    {} { return "/login" }
    proc uri     {} { return "/login" }
    proc status  {} { return 200 }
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

# A fresh connection from a client not seen before, in the new shape: a full event.
proc fire {} {
    array unset ::TBL
    old_shape_reread
    set ::ENQUEUED [list]
    uplevel #0 {
        unset -nocomplain ms_traffic_reported ms_traffic_pend
        set ms_traffic_ja3 "cd08e31494f9531f560d64c695473da9"
        set ms_traffic_ja4 "t13d1516h2_8daaf6152771_e5627efa2ab1"
        set ms_traffic_tls_version "TLSv1.3"
        set ms_traffic_alpn "h2"
    }
    uplevel #0 $::EVENT_BODY(HTTP_REQUEST)
    uplevel #0 $::EVENT_BODY(HTTP_RESPONSE)
    return [lindex $::ENQUEUED 0]
}
proc ttl_sent {value} {
    set ::CONN_TTL $value
    return [fire]
}

foreach v {1 64 128 255} {
    assert {[string match "*\"tcpContext\":\{\"ttl\":$v\}*" [ttl_sent $v]]} "TTL $v is sent"
}
foreach v {0 256 999 064 0x40 " 64" "64 " "64\n" "" -1 6.4 1e2 abc} {
    set ev [ttl_sent $v]
    assert {$ev ne "" && ![string match {*"tcpContext"*} $ev]} "TTL '$v' is left out, and the event still goes"
}
set ::VER "2"
assert {[string match {*"tcpContext":\{"ttl":64\}*} [ttl_sent 64]]} "an HTTP/2 stream's full event carries the TTL"
set ::VER "1.1"

finish
