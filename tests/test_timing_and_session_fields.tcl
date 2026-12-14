# The full event's TCP round-trip time (tcpContext.rttMs) and the time from
# the ClientHello to the connection's first request (tlsContext.handshakeMs),
# and every event's hash of the APM session
# cookie (sessionHash). The API rejects the whole batch for a value it cannot
# take, so each goes in the new shape only, and only as the API accepts it. A
# value that is not known leaves the event exactly as it was.
source [file join [file dirname [info script]] fp_harness.tcl]

set ::ENQUEUED [list]
proc ENQUEUE_TRAFFIC {event_json} { lappend ::ENQUEUED $event_json ; return "" }
set ::LOGS [list]
proc LOG_WARNING {args} { lappend ::LOGS [join $args] }
proc LOG_DEBUG   {args} { lappend ::LOGS [join $args] }

# The handshake is timed in milliseconds, and in nothing else.
set ::CLICKS ""
proc clock {sub args} {
    switch -- $sub {
        seconds { return 1786000000 }
        format  { return "2026-08-13T09:00:00+0200" }
        clicks  {
            if { $args ne "-milliseconds" } { error "clock clicks $args" }
            if { $::CLICKS eq "throw" } { error "no clock" }
            return $::CLICKS
        }
    }
}

# Each counts its reads; "throw" makes it throw.
set ::RTT        throw
set ::RTT_READS  0
set ::MRH        ""
set ::COOKIE_READS 0
set ::HASHES     0
set ::RELEASES   0
set ::REQ_NUM    1
rename sha256 sha256_openssl
proc sha256 {s} { incr ::HASHES ; return [sha256_openssl $s] }

namespace eval TCP {
    proc collect {args} {}
    proc release {} { incr ::RELEASES }
    proc payload {args} {
        if { [lindex $args 0] eq "length" } { return [string length $::HELLO] }
        return $::HELLO
    }
    proc rtt {} {
        incr ::RTT_READS
        if { $::RTT eq "throw" } { error "no TCP context" }
        return $::RTT
    }
}
namespace eval IP {
    proc client_addr {} { return "203.0.113.7" }
    proc ttl {} { return 64 }
}
namespace eval SSL { proc cipher {args} { return "TLS_AES_128_GCM_SHA256" } }
proc virtual {args} { return /Common/vs_portal }
namespace eval HTTP {
    proc method  {} { return "GET" }
    proc version {} {
        if { $::HTTP_VERSION eq "throw" } { error "no HTTP version" }
        return $::HTTP_VERSION
    }
    proc request_num {} {
        if { $::REQ_NUM eq "throw" } { error "no request number" }
        return $::REQ_NUM
    }
    proc host    {} { return "portal.example.com" }
    proc path    {} { return "/my.policy" }
    proc uri     {} { return "/my.policy" }
    proc status  {} { return 200 }
    proc header {args} {
        switch -- [lindex $args 0] {
            names   { return [list Host User-Agent Cookie] }
            exists  { return [expr { [lsearch -exact {Host User-Agent Cookie} [lindex $args 1]] >= 0 }] }
            value   {
                switch -- [string tolower [lindex $args 1]] {
                    host       { return "portal.example.com" }
                    user-agent { return "Mozilla/5.0 (X11; Linux x86_64) Firefox/120.0" }
                }
                return ""
            }
        }
    }
    proc cookie {args} {
        incr ::COOKIE_READS
        if { $args ne {value MRHSession} } { error "HTTP::cookie $args" }
        if { $::MRH eq "throw" } { error "malformed Cookie header" }
        return $::MRH
    }
}

set ::HELLO [corpus_base]
set static::MIDEYE_SHIELD_traffic_enabled         1
set static::MIDEYE_SHIELD_traffic_sensor_id       "bigip-lab-1"
set static::MIDEYE_SHIELD_traffic_device_hostname ""
set static::MIDEYE_SHIELD_traffic_max_rate        0

# A connection from a client not seen before: the ClientHello at HELLO_AT, its
# first request at FIRST_AT. old selects the shape after a 422.
set ::HTTP_VERSION "1.1"
set ::HELLO_AT 1795084247612
set ::FIRST_AT 1795084247632
proc connect {{old 0}} {
    array unset ::TBL
    if { $old } { table set MIDEYE_SHIELD_TRAFFIC_OLD_SHAPE 1 }
    old_shape_reread
    new_connection
    uplevel #0 $::EVENT_BODY(CLIENT_ACCEPTED)
    set ::CLICKS $::HELLO_AT
    uplevel #0 $::EVENT_BODY(CLIENT_DATA)
    set ::CLICKS $::FIRST_AT
}
# A request on it, answered: its event, and what building it read.
proc request {} {
    set ::ENQUEUED [list]
    set ::RTT_READS 0
    set ::COOKIE_READS 0
    set ::HASHES 0
    uplevel #0 $::EVENT_BODY(HTTP_REQUEST)
    uplevel #0 $::EVENT_BODY(HTTP_RESPONSE)
    return [lindex $::ENQUEUED 0]
}
proc known {} {
    set ::RTT      336
    set ::MRH      "0c7f2a9d5e3b4816a1f0d9c8b7e6a5d4"
    set ::HELLO_AT 1795084247612
    set ::FIRST_AT 1795084247632
    set ::HTTP_VERSION "1.1"
    set ::REQ_NUM 1
}
# The first 16 bytes of SHA-256 over the cookie above, from openssl.
set SESSION_HASH "ae7ed1ecb404136095b5f72bde833715"

# --- nothing known: the events of the rule before these fields ---------------------
set NEW_FULL {{"ipAddress":"203.0.113.7","observedAt":"2026-08-13T09:00:00+0200","tlsContext":{"ja4":"t13d0408h2_77f0cd3447db_df741e2b4edf","version":"TLSv1.3","ja3":"5ec88b991b1fa11b1ba258f8a261ee78","alpn":"h2","cipherSuite":"TLS_AES_128_GCM_SHA256"},"tcpContext":{"ttl":64},"httpContext":{"host":"portal.example.com","uri":"/my.policy","method":"GET","userAgent":"Mozilla/5.0 (X11; Linux x86_64) Firefox/120.0","headers":[{"name":"Host","value":"portal.example.com"},{"name":"User-Agent"},{"name":"Cookie"}],"httpVersion":"HTTP/1.1","statusCode":200},"destination":{"application":{"id":"/Common/vs_portal"}},"source":{"id":"bigip-lab-1","type":"enforcement_point"}}}
set NEW_SLIM {{"ipAddress":"203.0.113.7","observedAt":"2026-08-13T09:00:00+0200","tlsContext":{"ja4":"t13d0408h2_77f0cd3447db_df741e2b4edf"},"httpContext":{"host":"portal.example.com","uri":"/my.policy","method":"GET","statusCode":200},"destination":{"application":{"id":"/Common/vs_portal"}},"source":{"id":"bigip-lab-1","type":"enforcement_point"}}}
set OLD_FULL {{"ipAddress":"203.0.113.7","observedAt":"2026-08-13T09:00:00+0200","tlsContext":{"ja4":"t13d0408h2_77f0cd3447db_df741e2b4edf","version":"TLSv1.3","ja3":"5ec88b991b1fa11b1ba258f8a261ee78","alpn":"h2","cipherSuite":"TLS_AES_128_GCM_SHA256"},"httpContext":{"method":"GET","userAgent":{"rawValue":"Mozilla/5.0 (X11; Linux x86_64) Firefox/120.0"},"headers":[{"name":"Host","value":"portal.example.com"},{"name":"User-Agent","value":""},{"name":"Cookie","value":""}],"httpVersion":"HTTP/1.1"},"destination":{"application":{"id":"/Common/vs_portal"},"resource":{"id":"/my.policy"},"statusCode":200},"source":{"id":"bigip-lab-1","type":"enforcement_point"}}}
set OLD_SLIM {{"ipAddress":"203.0.113.7","observedAt":"2026-08-13T09:00:00+0200","tlsContext":{"ja4":"t13d0408h2_77f0cd3447db_df741e2b4edf"},"httpContext":{"method":"GET"},"destination":{"application":{"id":"/Common/vs_portal"},"resource":{"id":"/my.policy"},"statusCode":200},"source":{"id":"bigip-lab-1","type":"enforcement_point"}}}

set ::RTT throw
set ::MRH ""
set ::HELLO_AT ""
set ::FIRST_AT ""
connect
assert {[request] eq $NEW_FULL} "nothing known: the full event is byte for byte what it was"
assert {[request] eq $NEW_SLIM} "nothing known: the slim event is byte for byte what it was"
assert {![info exists ms_traffic_handshake_ms]} "nothing known: the connection keeps no time"

# --- all three known --------------------------------------------------------------
known
connect
assert {[info exists ms_traffic_hello_ms] && ![info exists ms_traffic_handshake_ms]} \
    "the ClientHello starts the clock, and nothing is timed before the first request"
set ev [request]
assert {![info exists ms_traffic_hello_ms]} "the start is gone once the first request has timed it"
assert {[info exists ms_traffic_handshake_ms] && $ms_traffic_handshake_ms == 20} \
    "the handshake time stays on the connection"
assert {[string match {*"cipherSuite":"TLS_AES_128_GCM_SHA256","handshakeMs":20\},*} $ev]} \
    "the full event carries the handshake time last in tlsContext"
assert {[string match {*"tcpContext":\{"ttl":64,"rttMs":10.5\},*} $ev]} \
    "and the round trip in tcpContext, 336/32 ms with one decimal"
assert {[string match "*,\"sessionHash\":\"$SESSION_HASH\",\"httpContext\":*" $ev]} \
    "and the session hash on the event, beside the contexts"
assert {[regexp {"sessionHash":"[0-9a-f]{32}"} $ev]} "the hash is 32 lowercase hex characters"
assert {[string first $::MRH $ev] < 0 && [string first $::MRH [join $::LOGS]] < 0} \
    "the cookie itself is neither sent nor logged"
assert {$::RTT_READS == 1 && $::COOKIE_READS == 1 && $::HASHES == 1} \
    "the full event reads the round trip and the cookie once, and hashes once"
assert {![info exists rtt_ms] && ![info exists ms_traffic_rtt_ms]} "the round trip is not kept past the request"
assert {![info exists mrh] && ![info exists sh]} "the cookie and its hash do not outlive the request"

set ev [request]
assert {[string match "*\"sessionHash\":\"$SESSION_HASH\"*" $ev]} "a later request's event carries the session hash too"
assert {![string match {*rttMs*} $ev] && ![string match {*handshakeMs*} $ev]} "but neither time"
assert {$::RTT_READS == 0 && $::COOKIE_READS == 1 && $::HASHES == 1} \
    "it reads no round trip, and the cookie and its hash once"

# --- the round trip: TCP::rtt counts 1/32 ms ----------------------------------------
foreach {raw sent} {1 0.0 22 0.7 256 8.0 1920000 60000.0} {
    known
    set ::RTT $raw
    connect
    assert {[string match "*\"tcpContext\":\{\"ttl\":64,\"rttMs\":$sent\}*" [request]]} \
        "a round trip of $raw/32 ms is sent as $sent"
}
foreach raw {0 -1 -32 1920001 99999999 "" abc 3.2 0x20 032 +32 1e3 " 32" "32 " "32\n" throw} {
    known
    set ::RTT $raw
    connect
    set ev [request]
    set shown [string map {"\n" "\\n"} $raw]
    assert {[string match {*"tcpContext":\{"ttl":64\},*} $ev] && [string match {*"handshakeMs":20*} $ev]} \
        "a round trip of '$shown' is left out, and the event goes with the rest"
}

# --- the handshake time: the ClientHello to the first request ----------------------
foreach took {0 1 20 60000} {
    known
    set ::FIRST_AT [expr { $::HELLO_AT + $took }]
    connect
    assert {[string match "*\"handshakeMs\":$took\}*" [request]]} "a handshake of $took ms is sent"
}
foreach took {-1 -5000 60001 3600000} {
    known
    set ::FIRST_AT [expr { $::HELLO_AT + $took }]
    connect
    set ev [request]
    assert {[string match {*"cipherSuite":"TLS_AES_128_GCM_SHA256"\},*} $ev] && [string match {*"rttMs":10.5*} $ev]} \
        "a handshake of $took ms is left out, and the event goes with the rest"
    assert {![info exists ms_traffic_handshake_ms]} "and the connection keeps no handshake time for $took ms"
}
foreach {at done label} {abc 1795084247632 "a clock that is not a number" \
                         1795084247612.5 1795084247632 "a clock that is not whole milliseconds" \
                         "" "" "a clock that reads nothing"} {
    known
    set ::HELLO_AT $at
    set ::FIRST_AT $done
    connect
    set ev [request]
    assert {![string match {*handshakeMs*} $ev] && [string match {*"rttMs":10.5*} $ev]} "$label: no handshake time"
}

# A later request on the connection leaves the first one's time.
known
connect
request
set ::CLICKS [expr { $::FIRST_AT + 5000 }]
request
assert {$ms_traffic_handshake_ms == 20} "a later request does not change the handshake time"

# APM's own URIs raise no HTTP_REQUEST here, so a first request this rule sees can be a later one on the
# connection: it is not timed, and the start is dropped.
foreach {num label} {2 "request 2 on the connection" 7 "request 7 on the connection" throw "a request number that cannot be read" 0 "request number 0"} {
    known
    connect
    set ::REQ_NUM $num
    set ev [request]
    assert {![string match {*handshakeMs*} $ev] && [string match {*"rttMs":10.5*} $ev]} \
        "$label: no handshake time, and the event goes with the rest"
    assert {![info exists ms_traffic_handshake_ms] && ![info exists ms_traffic_hello_ms]} \
        "$label: the connection keeps neither a time nor its start"
    set ::REQ_NUM 1
    assert {![string match {*handshakeMs*} [request]]} "$label: a later request does not time across the pages APM served"
}

# A clock that throws in CLIENT_DATA costs the time only: the record is still released.
known
set ::HELLO_AT throw
set ::RELEASES 0
connect
assert {$::RELEASES == 1} "a clock that throws at the ClientHello: the record is released"
assert {![info exists ms_traffic_hello_ms] && ![info exists ms_traffic_handshake_ms]} "and no start is kept"
assert {![string match {*handshakeMs*} [request]]} "and the event has no handshake time"
set ::HELLO_AT 1795084247612

# HTTP::request_num counts the streams of an HTTP/2 connection, so stream 1 is timed as HTTP/1.x request 1 is.
foreach {version label} {2.0 "HTTP/2 stream 1" 2 "HTTP/2 stream 1, its version read as 2"} {
    known
    set ::HTTP_VERSION $version
    connect
    assert {[string match {*"handshakeMs":20\}*} [request]]} "$label: the handshake time is sent"
    set ::REQ_NUM 2
    set ::CLICKS [expr { $::FIRST_AT + 5000 }]
    request
    assert {$ms_traffic_handshake_ms == 20} "$label: stream 2 keeps stream 1's time"
    set ::REQ_NUM 1
}

# APM served stream 1, so the first stream this rule sees is a later one.
known
set ::HTTP_VERSION 2.0
connect
set ::REQ_NUM 2
set ev [request]
assert {![string match {*handshakeMs*} $ev] && [string match {*"rttMs":10.5*} $ev]} \
    "HTTP/2 stream 2 first: no handshake time, and the event goes with the rest"
assert {![info exists ms_traffic_handshake_ms] && ![info exists ms_traffic_hello_ms]} \
    "HTTP/2 stream 2 first: the connection keeps neither a time nor its start"
set ::REQ_NUM 1

# HTTP/3 is not timed, and neither is a version that cannot be read or is older than 1.0.
foreach {version label} {3.0 "an HTTP/3 request" 3 "an HTTP/3 request read as 3" \
                         0.9 "an HTTP/0.9 request" throw "a request whose HTTP version cannot be read"} {
    known
    set ::HTTP_VERSION $version
    connect
    set ev [request]
    assert {![string match {*handshakeMs*} $ev] && [string match {*"rttMs":10.5*} $ev]} \
        "$label: no handshake time, and the event goes with the rest"
    assert {![info exists ms_traffic_handshake_ms] && ![info exists ms_traffic_hello_ms]} \
        "$label: the connection keeps neither a time nor its start"
}
set ::HTTP_VERSION "1.1"

# A record that is not a ClientHello is released untimed.
known
set saved_hello $::HELLO
set ::HELLO "GET / HTTP/1.1\r\nHost: portal.example.com\r\n\r\n"
connect
set ::HELLO $saved_hello
assert {![info exists ms_traffic_handshake_ms] && ![string match {*handshakeMs*} [request]]} \
    "no ClientHello captured, no handshake time"

# --- the session hash ---------------------------------------------------------------
foreach {cookie label} {"" "no MRHSession cookie" throw "a Cookie header HTTP::cookie throws on"} {
    known
    set ::MRH $cookie
    connect
    set ev [request]
    assert {![string match {*sessionHash*} $ev] && [string match {*"rttMs":10.5*} $ev]} \
        "$label: no session hash, and the event goes with the rest"
    assert {$::HASHES == 0} "$label: nothing is hashed"
}
known
set ::MRH "a"
connect
assert {[string match {*"sessionHash":"ca978112ca1bbdcafac231b39a23dc4d"*} [request]]} \
    "any cookie value is hashed whole: SHA-256 of a, first 16 bytes"

# COMMON's sign-in event hashes the access session ID: the same value gives the same key.
namespace eval ACCESS { proc session {op args} { if { $op eq "sid" } { return $::MRH } ; return "" } }
foreach value {"0c7f2a9d5e3b4816a1f0d9c8b7e6a5d4" "a" "ABCDEF0123456789abcdef"} {
    known
    set ::MRH $value
    connect
    set traffic_key ""
    set signin_key ""
    regexp {"sessionHash":"([0-9a-f]+)"} [request] -> traffic_key
    regexp {"sessionHash":"([0-9a-f]+)"} [_SIGNIN_CONTEXT [list "" "" "" ""]] -> signin_key
    assert {[string length $traffic_key] == 32 && $traffic_key eq $signin_key} \
        "the traffic and sign-in events give '$value' the same key"
}
# A value that is not all hex digits gives no key in either event: APM's logout sets placeholders like "deleted".
foreach value {deleted "0c7f2a9d5e3b4816a1f0d9c8b7e6a5dg" "Z9-session.value" "ab cd" "ab\n" "-"} {
    known
    set ::MRH $value
    connect
    set shown [string map {"\n" "\\n"} $value]
    set ev [request]
    assert {![string match {*sessionHash*} $ev] && [string match {*"rttMs":10.5*} $ev]} \
        "traffic: '$shown' gives no session key, and the event goes with the rest"
    assert {$::HASHES == 0} "traffic: '$shown' is not hashed"
    assert {[string first sessionHash [_SIGNIN_CONTEXT [list "" "" "" ""]]] < 0} \
        "sign-in: '$shown' gives no session key"
}
namespace delete ACCESS
unset traffic_key signin_key

# --- the old shape carries none of them, and reads none -------------------------------
known
connect 1
# Not "full": the event body runs at this level and unsets its own.
set old_full [request]
set old_full_reads [list $::RTT_READS $::COOKIE_READS $::HASHES]
set old_slim [request]
assert {$old_full eq $OLD_FULL && $old_slim eq $OLD_SLIM} "old shape: both events are byte for byte what they were"
assert {$old_full_reads eq {0 0 0} && $::COOKIE_READS == 0 && $::HASHES == 0} \
    "old shape: no round trip read, no cookie read, nothing hashed"

# --- a request past the budget builds no event, so it reads nothing -------------------
known
set static::MIDEYE_SHIELD_traffic_max_rate 1
set static::MIDEYE_SHIELD_tmm_ti(sec) 0
connect
request
request
assert {[request] eq "" && $::COOKIE_READS == 0 && $::HASHES == 0 && $::RTT_READS == 0} \
    "a request shed by the budget reads no cookie, hashes nothing and reads no round trip"
set static::MIDEYE_SHIELD_traffic_max_rate 0
set static::MIDEYE_SHIELD_tmm_ti(sec) 0

finish
