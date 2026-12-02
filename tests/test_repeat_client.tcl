# A client's full fingerprint is sent once per five minutes, not once per
# connection: a browser opens several, and each would repeat the same kilobyte.
# Its other connections are named by their JA4, which the API joins to it.
source [file join [file dirname [info script]] fp_harness.tcl]

set ::ENQUEUED [list]
proc ENQUEUE_TRAFFIC {event_json} { lappend ::ENQUEUED $event_json }

proc clock {sub args} {
    switch -- $sub {
        seconds { return $::NOW }
        format  { return "2026-08-13T09:00:00+0200" }
    }
}
proc advance {secs} { incr ::NOW $secs }

set ::CLIENT_IP "203.0.113.7"
set ::TTL_READS 0
set ::UA_READS 0
namespace eval IP  {
    proc client_addr {} { return $::CLIENT_IP }
    proc ttl {} { incr ::TTL_READS; return 117 }
}
namespace eval SSL { proc cipher {args} { return "TLS_AES_128_GCM_SHA256" } }
namespace eval HTTP {
    proc method  {} { return "GET" }
    proc version {} { return "1.1" }
    proc host    {} { return "portal.example.com" }
    proc path    {} { return "/" }
    proc uri     {} { return "/" }
    proc status  {} { return 302 }
    proc header {args} {
        switch -- [lindex $args 0] {
            names   { return [list Host User-Agent Accept] }
            exists  { return [expr { [lindex $args 1] eq "User-Agent" && $::UA ne "" }] }
            value   { if { [lindex $args 1] eq "User-Agent" } { incr ::UA_READS; return $::UA } ; return "" }
        }
    }
}

set static::MIDEYE_SHIELD_traffic_enabled   1
set static::MIDEYE_SHIELD_traffic_sensor_id "bigip-lab-1"

set ::UA "Mozilla/5.0 Chrome/140"
set ::JA4 "t13d1517h2_8daaf6152771_a87ad97598a9"

# One request on a fresh connection, as CLIENT_ACCEPTED and CLIENT_DATA leave
# it; returns the event it reports.
proc connection {} {
    uplevel #0 {
        unset -nocomplain ms_traffic_reported ms_traffic_pend \n
        set ms_traffic_ja3 "cd08e31494f9531f560d64c695473da9"
        set ms_traffic_tls_version "TLSv1.3"
        set ms_traffic_alpn "h2"
        if { $::JA4 ne "" } { set ms_traffic_ja4 $::JA4 } else { unset -nocomplain ms_traffic_ja4 }
    }
    set ::ENQUEUED [list]
    uplevel #0 $::EVENT_BODY(HTTP_REQUEST)
    uplevel #0 $::EVENT_BODY(HTTP_RESPONSE)
    return [lindex $::ENQUEUED 0]
}
proc full {event} { return [string match {*"userAgent":*} $event] }
proc slim {event} {
    return [expr { ![full $event] && ![string match {*"headers":*} $event] && ![string match {*"ja3":*} $event]
                   && [string match "*\"ja4\":\"$::JA4\"*" $event] }]
}

set first [connection]
assert {[full $first]} "a client's first connection sends its full fingerprint"

set second [connection]
assert {[slim $second]} "its next connection sends only the JA4"
assert {[string match {*"tcpContext":\{"ttl":117\}*} $first] && ![string match {*"tcpContext"*} $second] && $::TTL_READS == 1} \
    "a seen client's next connection neither reads nor sends the TTL"
assert {[string match {*"statusCode":302*} $second] && [string match {*"uri":"/"*} $second]} \
    "which still carries the request itself"

advance 299
assert {[slim [connection]]} "for five minutes after the full one"
advance 1
assert {[full [connection]]} "after which the full fingerprint goes again"

set ::UA "Mozilla/5.0 Chrome/140 Macintosh"
assert {[full [connection]]} "another User-Agent at the same address is another client"

set ::UA "Mozilla/5.0 Chrome/140"
set ::CLIENT_IP "198.51.100.9"
assert {[full [connection]]} "another address with the same JA4 is another client"

# A browser's parallel connections: until the first full event is queued, the
# others go in full too. Marked at request time instead, their JA4-only events
# could reach the API ahead of it and join an older entry with that JA4.
set ::CLIENT_IP "192.0.2.44"
uplevel #0 {
    unset -nocomplain ms_traffic_reported ms_traffic_pend
    set ms_traffic_ja4 $::JA4
}
uplevel #0 $::EVENT_BODY(HTTP_REQUEST)
assert {[string match {*"userAgent":*} [uplevel #0 {join [lindex $ms_traffic_pend 1] ,}]]} "a connection's first request holds its full event"
assert {[full [connection]]} "a second connection while the first one's event is still held goes in full too"
assert {[slim [connection]]} "once a full event is queued, the next connection goes by its JA4"

# The key follows the event onto the queue, so a dropped event names nothing.
set ::CLIENT_IP "192.0.2.45"
set max $static::MIDEYE_SHIELD_traffic_max_event
set static::MIDEYE_SHIELD_traffic_max_event 10
assert {[connection] eq ""} "an oversized event is dropped"
set static::MIDEYE_SHIELD_traffic_max_event $max
assert {[full [connection]]} "and the next connection still sends the full fingerprint"

# The old shape follows the same rule and still carries the request as destination.
set ::CLIENT_IP "192.0.2.46"
table set MIDEYE_SHIELD_TRAFFIC_OLD_SHAPE 1
old_shape_reread
assert {[full [connection]]} "old shape: a new client sends its full fingerprint"
set old_second [connection]
assert {[slim $old_second]} "old shape: its next connection sends only the JA4"
assert {[string match {*"statusCode":302*} $old_second] && [string match {*"resource":\{"id":"/"\}*} $old_second]} \
    "old shape: with the request as destination"
table delete MIDEYE_SHIELD_TRAFFIC_OLD_SHAPE
old_shape_reread

# A User-Agent past the 4096-byte cap: the event carries the cut value, the
# client's mark is still keyed by the whole one.
set ::CLIENT_IP "192.0.2.47"
set ::UA "[string repeat a 4096]bcd"
set long [connection]
assert {[string length [lindex [regexp -inline {userAgent":"(a+)"} $long] 1]] == 4096} "a User-Agent over the cap is reported cut to 4096 bytes"
assert {[table lookup -subtable MIDEYE_SHIELD_TRAFFIC_SEEN "192.0.2.47 $::JA4 [zlib crc32 $::UA]"] ne ""} \
    "and the client's mark is keyed by the whole value"
assert {[slim [connection]]} "so its next connection goes by its JA4"
set ::UA_READS 0
connection
assert {$::UA_READS == 1} "a seen client's request reads the User-Agent once, for the key"
set ::CLIENT_IP "192.0.2.49"
set ::UA_READS 0
connection
assert {$::UA_READS == 1} "a first request reads the User-Agent once, for the key and the member"

set ::JA4 ""
set ::CLIENT_IP "192.0.2.48"
assert {[string length [lindex [regexp -inline {userAgent":"(a+)"} [connection]] 1]] == 4096} "with no JA4 the cut User-Agent is reported the same"

set ::JA4 ""
assert {[full [connection]]} "a connection with no JA4 sends its full fingerprint"
assert {[full [connection]]} "every time, since nothing would name it otherwise"

finish
