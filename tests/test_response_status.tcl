# The event built in HTTP_REQUEST is reported when its response arrives, with
# the status the origin answered - the fact that tells a probe for a path from
# a request the application serves. A status is attached only when it can be
# nobody else's; a request that never gets one is reported without, because
# absent claims nothing.
source [file join [file dirname [info script]] fp_harness.tcl]

set ::ENQUEUED [list]
proc ENQUEUE_TRAFFIC {event_json} { lappend ::ENQUEUED $event_json }
set ::DEBUGS   [list]
set ::WARNINGS [list]
proc LOG_DEBUG   {args} { lappend ::DEBUGS   [join $args] }
proc LOG_WARNING {args} { lappend ::WARNINGS [join $args] }

proc clock {sub args} {
    switch -- $sub {
        seconds { return 1786000000 }
        format  { return "2026-09-21T09:00:00+0200" }
    }
}

set ::STATUS 404
set ::VERSION "1.1"
set ::METHOD "GET"
# 1 builds the event in the shape an API that rejects the new one is sent.
set ::OLD 0
namespace eval IP  { proc client_addr {} { return "203.0.113.7" } }
namespace eval SSL { proc cipher {args} { return "ECDHE-RSA-AES128-GCM-SHA256" } }
proc virtual {args} { return $::VS }
namespace eval HTTP {
    proc method  {} { return $::METHOD }
    proc version {} {
        if { $::VERSION eq "unreadable" } { error "no version" }
        return $::VERSION
    }
    proc host    {} { return $::HOST }
    proc path    {} { return $::PATH }
    proc uri     {} { return $::PATH }
    proc status  {} { return $::STATUS }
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

proc connect {} {
    set ::ENQUEUED [list]
    set ::DEBUGS   [list]
    set ::WARNINGS [list]
    set ::HOST "example.com"
    set ::PATH "/login"
    set ::METHOD "GET"
    set ::VS "/Common/vs_test"
    uplevel #0 {
        set ms_traffic_ja4 "t13d1516h2_8daaf6152771_e5627efa2ab1"
        set ms_traffic_reported 1
        unset -nocomplain ms_traffic_pend
    }
    if { $::OLD } {
        table set MIDEYE_SHIELD_TRAFFIC_OLD_SHAPE 1
        old_shape_reread
    } else {
        table delete MIDEYE_SHIELD_TRAFFIC_OLD_SHAPE
        old_shape_reread
    }
}
# The request target of event i, as the current shape words it.
proc has_target {path {i 0}} {
    if { $::OLD } { return [string match "*\"resource\":\{\"id\":\"$path\"\}*" [event $i]] }
    return [string match "*\"uri\":\"$path\"*" [event $i]]
}
proc request  {} { uplevel #0 $::EVENT_BODY(HTTP_REQUEST) }
proc respond  {} { uplevel #0 $::EVENT_BODY(HTTP_RESPONSE) }
proc closed   {} { uplevel #0 $::EVENT_BODY(CLIENT_CLOSED) }
proc event {{i 0}} { return [lindex $::ENQUEUED $i] }

# HTTP/2 runs each stream in its own copy of the connection's variables: what a
# request sets is gone by its response, the close and the next stream.
proc in_stream {body} {
    set saved [list]
    foreach v [info globals ms_traffic_*] { lappend saved $v [set ::$v] }
    uplevel #0 $body
    foreach v [info globals ms_traffic_*] { unset ::$v }
    foreach {v val} $saved { set ::$v $val }
}

# --- the request alone reports nothing; the response reports it with the status --
connect
request
assert {[llength $::ENQUEUED] == 0}                                        "held until the response"
respond
assert {[llength $::ENQUEUED] == 1}                                        "reported at the response"
assert {[string match {*"httpContext":\{*"statusCode":404\}*} [event]]} \
    "the status sits inside httpContext"
assert {[string match {*"httpContext":\{"host":"example.com","uri":"/login","method":"GET","statusCode":404\},"destination":\{"application":\{"id":"/Common/vs_test"\}\},"source"*} [event]]} \
    "as its last member, the destination and the source after it"
assert {[string match {*"type":"enforcement_point"*} [event]]} "the source still closes the event"

# --- the old shape keeps the status inside destination -------------------------------
set ::OLD 1
connect
request; respond
assert {[string match {*"destination":{"application":{"id":"/Common/vs_test"},"resource":{"id":"/login"},"statusCode":404}*} [event]]} \
    "old shape: the status sits inside the destination"
set ::OLD 0

# --- the status is the origin's word, as an integer ----------------------------------
connect
set ::STATUS 200
request; respond
assert {[string match {*"statusCode":200*} [event]]}                      "a served path reports its 200"
set ::STATUS 404

# --- a status that is not one is left out ----------------------------------------------
# Hex, signed, padded or exponent forms read as integers, but are not JSON: one would void the batch.
foreach bad {"" "abc" 99 600 0x1F4 +404 " 404" 4e2 0404 4.04} {
    connect
    set ::STATUS $bad
    request; respond
    assert {[llength $::ENQUEUED] == 1}                                    "status '$bad': the event is reported"
    assert {![string match {*"statusCode":*} [event]]}                     "status '$bad': without a status"
}
set ::STATUS 404

# --- a request the box answered itself (a redirect, a logon page, a block page) fires
#     no HTTP_RESPONSE: the next request reports it without a status, then gets its own --
foreach o {0 1} {
    set ::OLD $o
    connect
    request
    set ::PATH "/second"
    request
    assert {[llength $::ENQUEUED] == 1}                                    "old=$o: the pending event is reported when the next request arrives"
    assert {[has_target /login]}                                           "old=$o: it is the first request"
    assert {![string match {*"statusCode":*} [event]]}                     "old=$o: without a status: absent claims nothing"
    respond
    assert {[llength $::ENQUEUED] == 2}                                    "old=$o: the second is reported at its response"
    assert {[has_target /second 1]}                                        "old=$o: it is the second request"
    assert {[string match {*"statusCode":404*} [event 1]]}                 "old=$o: with its status: the box answers one request at a time, so the response is its own"
    respond
    assert {[llength $::ENQUEUED] == 2}                                    "old=$o: a response with nothing pending reports nothing"
    assert {[llength $::WARNINGS] == 0}                                    "old=$o: and is not an error"
}
set ::OLD 0

# --- the client leaves before the response: reported at close, without a status -------
connect
request
closed
assert {[llength $::ENQUEUED] == 1}                                        "reported at close"
assert {![string match {*"statusCode":*} [event]]}                        "without a status"
assert {[llength $::WARNINGS] == 0}                                        "and nothing to warn about"

# --- no place for a status; the event is still reported ---------------------------------
set ::OLD 1
connect
set ::HOST ""
set ::PATH ""
set ::VS ""
request; respond
assert {[llength $::ENQUEUED] == 1}                                        "old shape: an event without a destination is reported"
assert {![string match {*"destination"*} [event]]}                         "old shape: with no destination"
assert {![string match {*"statusCode"*} [event]]}                          "old shape: and no status, which would name nothing"

# The httpContext alone makes the event in the old shape: no TLS state, no host.
connect
uplevel #0 { unset ms_traffic_ja4 }
set ::HOST ""
set ::PATH ""
set ::VS ""
request; respond
assert {[llength $::ENQUEUED] == 1}                                        "old shape: a request with only a method is reported"
assert {[string match {*"httpContext":{"method":"GET"}*} [event]]}         "old shape: as an httpContext"
assert {![string match {*"tlsContext"*} [event]]}                          "old shape: with no TLS context"

set ::OLD 0
connect
set ::HOST ""
set ::PATH ""
set ::VS ""
set ::METHOD ""
request; respond
assert {[llength $::ENQUEUED] == 1}                                        "an event with an empty httpContext is reported"
assert {![string match {*"httpContext"*} [event]]}                         "with no httpContext"
assert {![string match {*"statusCode"*} [event]]}                          "and no status, which would name nothing"

# --- a table lookup that fails means the new shape, not a lost event -------------------
rename ::table ::table_real
proc ::table {op args} {
    if { $op eq "lookup" && [lsearch -exact $args MIDEYE_SHIELD_TRAFFIC_OLD_SHAPE] >= 0 } {
        error "synthetic failure"
    }
    return [uplevel 1 [linsert $args 0 ::table_real $op]]
}
connect
request; respond
rename ::table ""
rename ::table_real ::table
assert {[llength $::ENQUEUED] == 1}                                        "a failing old-shape lookup still reports the event"
assert {[string match {*"httpContext":\{"host":"example.com","uri":"/login","method":"GET","statusCode":404\}*} [event]]} \
    "in the new shape"
assert {[llength $::WARNINGS] == 0}                                        "without a warning"

# --- the size bound is applied to the finished event, status included -------------------
connect
set static::MIDEYE_SHIELD_traffic_max_event_saved $static::MIDEYE_SHIELD_traffic_max_event
set static::MIDEYE_SHIELD_traffic_max_event 10
request; respond
assert {[llength $::ENQUEUED] == 0}                                        "over the bound the event is dropped"
assert {[lsearch -glob $::DEBUGS "*oversized event dropped*"] >= 0}        "and said so"
set static::MIDEYE_SHIELD_traffic_max_event $static::MIDEYE_SHIELD_traffic_max_event_saved

# --- HTTP/2: nothing held survives to the response, so the request reports itself ----
foreach o {0 1} {
    set ::OLD $o
    connect
    set ::VERSION "2.0"
    in_stream request
    assert {[llength $::ENQUEUED] == 1}                                    "old=$o: an HTTP/2 request is reported by the request itself"
    assert {[has_target /login]}                                           "old=$o: with its request target"
    assert {![string match {*"statusCode":*} [event]]}                     "old=$o: without a status: its response cannot find it"
    in_stream respond
    closed
    assert {[llength $::ENQUEUED] == 1}                                    "old=$o: and once: neither the response nor the close reports it again"
    set ::PATH "/second"
    in_stream request
    assert {[llength $::ENQUEUED] == 2}                                    "old=$o: every stream is reported"
    assert {[has_target /second 1]}                                        "old=$o: each with its own request"
    assert {[llength $::WARNINGS] == 0}                                    "old=$o: and nothing to warn about"
}
set ::OLD 0

foreach v {"2" "3.0" "unreadable"} {
    connect
    set ::VERSION $v
    in_stream request
    in_stream respond
    closed
    assert {[llength $::ENQUEUED] == 1}                                    "version '$v': reported by the request, not lost"
}

connect
set ::VERSION "1.0"
request
assert {[llength $::ENQUEUED] == 0}                                        "HTTP/1.0 still waits for its response"
respond
assert {[string match {*"statusCode":404*} [event]]}                      "and reports its status"
set ::VERSION "1.1"

# --- reporting disabled: the response handler is inert ----------------------------------
connect
set static::MIDEYE_SHIELD_traffic_enabled 0
request; respond
assert {[llength $::ENQUEUED] == 0}                                        "nothing reported when disabled"
set static::MIDEYE_SHIELD_traffic_enabled 1

finish
