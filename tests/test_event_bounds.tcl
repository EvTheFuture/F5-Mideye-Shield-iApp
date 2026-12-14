# How large a reported event can get.
#
# traffic_batch_size and traffic_max_buffer bound how many events are held,
# never how large one is, and the size is not ours to choose: header names, the
# host and the target come from the client, and _JSON_ESCAPE turns every byte outside printable ASCII
# into six. So the bound has to be in bytes, and it has to be measured against
# the worst input the code can actually be handed rather than argued about.
#
# Every limit here is read from the iRule's own RULE_INIT, so raising one and
# forgetting the consequence fails this file rather than passing quietly.
source [file join [file dirname [info script]] fp_harness.tcl]

set ::ENQUEUED [list]
proc ENQUEUE_TRAFFIC {event_json} { lappend ::ENQUEUED $event_json }
proc LOG_DEBUG {args} {}

proc clock {sub args} {
    switch -- $sub {
        seconds { return 1786000000 }
        format  { return "2026-08-13T09:00:00+0200" }
        clicks  { return 1795084307612 }
    }
}
# The widest of each value the full event carries: the TTL, a round trip of 60 s,
# a handshake of 60 s and a session key, so the bounds hold with the largest contexts.
set ::CLIENT "203.0.113.7"
namespace eval IP  {
    proc client_addr {} { return $::CLIENT }
    proc ttl {} { return 255 }
}
namespace eval TCP { proc rtt {} { return 1920000 } }
# A Virtual Server name past the 256 characters sent; the typical sizes below use a short one.
set ::VS "/Common/[string repeat v 300]"
proc virtual {args} { return $::VS }
namespace eval SSL { proc cipher {args} { return $::REQ(cipher) } }
namespace eval HTTP {
    proc method  {} { return "GET" }
    proc version {} { return "1.1" }
    proc request_num {} { return 1 }
    proc cookie {args} { return "0c7f2a9d5e3b4816a1f0d9c8b7e6a5d4" }
    proc host    {} { return $::REQ(host) }
    proc path    {} { return $::REQ(path) }
    proc uri     {} { return $::REQ(path) }
    proc status  {} { return 200 }
    proc header {args} {
        switch -- [lindex $args 0] {
            names   { return $::REQ(hdr_order) }
            exists  { return [expr { [lsearch -exact $::REQ(hdr_order) [lindex $args 1]] >= 0 }] }
            value   {
                set k "hdr_[string tolower [lindex $args 1]]"
                if { [info exists ::REQ($k)] } { return $::REQ($k) }
                return ""
            }
        }
    }
}

set static::MIDEYE_SHIELD_traffic_enabled         1
set static::MIDEYE_SHIELD_traffic_sensor_id       "bigip-1"
set static::MIDEYE_SHIELD_traffic_device_hostname ""
set ms_traffic_ja3         "cd08e31494f9531f560d64c695473da9"
set ms_traffic_ja4         "t13d1516h2_8daaf6152771_e5627efa2ab1"
set ms_traffic_tls_version "TLSv1.3"

set MAX_EVENT   $static::MIDEYE_SHIELD_traffic_max_event
set MAX_HEADERS $static::MIDEYE_SHIELD_traffic_max_headers

# A fresh connection each time: the full shape is what carries the headers, so
# it is the shape the bound has to hold for.
proc fire_first {} {
    set ::ENQUEUED [list]
    uplevel #0 { unset -nocomplain ms_traffic_reported ms_traffic_handshake_ms; set ms_traffic_hello_ms 1795084247612 }
    uplevel #0 $::EVENT_BODY(HTTP_REQUEST)
    uplevel #0 $::EVENT_BODY(HTTP_RESPONSE)
    return [lindex $::ENQUEUED 0]
}

# Bytes that cost six characters each once escaped - the amplification the
# count limits cannot see.
proc hi {n} { return [string repeat \xe9 $n] }

proc set_request {host path ua cipher names} {
    array unset ::REQ
    array set ::REQ [list host $host path $path cipher $cipher hdr_order $names]
    set ::REQ(hdr_host) $host
    set ::REQ(hdr_user-agent) $ua
}

# --- an ordinary browser request is untouched by all of this ----------------
set_request "www.example.com" "/checkout" \
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0" \
    "ECDHE-RSA-AES128-GCM-SHA256" \
    [list Host User-Agent Accept Accept-Language Accept-Encoding Connection Cookie]
set ::REQ(hdr_accept-language) "sv-SE,sv;q=0.9"
set typical [fire_first]
assert {$typical ne ""}                                  "a typical request still reports"
assert {[string length $typical] < 2048}                 "a typical full event stays small"
assert {[string match {*"headers":*} $typical]}          "a typical event keeps its header names"
assert {[string match {*"userAgent":"Mozilla/5.0*} $typical]} "a typical event keeps its User-Agent as a string"
assert {[string match {*"ja3":*} $typical]}              "a typical event keeps its ja3"

# --- header names at the maximum a default HTTP profile allows through ------
# 64 headers (max-header-count) of 255 token characters each is ~16 kB on the
# wire, well inside max-header-size 32768, and ~16 kB in the event unbounded.
# (A name with a byte outside the token set is not reported at all.)
set names [list]
for { set i 0 } { $i < 64 } { incr i } { lappend names "[string repeat a 255]$i" }
set_request "www.example.com" "/" "Mozilla/5.0" "ECDHE-RSA-AES128-GCM-SHA256" $names
set heavy [fire_first]
assert {$heavy ne ""}                          "a header-heavy request still reports"
assert {[string length $heavy] <= $MAX_EVENT}  "a header-heavy event stays within traffic_max_event"
assert {[string match {*"tcpContext":\{"ttl":255,"rttMs":60000.0\}*} $heavy]} "the header-heavy event carries the widest TTL and round trip"
assert {[string match {*"handshakeMs":60000\}*} $heavy] && [regexp {"sessionHash":"[0-9a-f]{32}"} $heavy]}     "the header-heavy event carries the longest handshake time and a session key"
assert {[string match {*"headers":*} $heavy]}  "the header block is truncated, not discarded"
assert {[string match {*"ja4":*} $heavy]}      "the fingerprint survives truncation"
assert {[string first "\"application\":\{\"id\":\"[string range $::VS 0 255]\"\}" $heavy] >= 0} \
    "the header-heavy event carries the widest Virtual Server name"

# --- every field at its cap, every byte a six-character escape --------------
# The worst input this code can be handed. Nothing oversized may reach the
# buffer, because the buffer holds up to 1000 of them for one POST body.
# The device's own values at their widest too: the longest address the API
# takes and a sensor id at its cut, beside the widest Virtual Server name.
set ::CLIENT "ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255"
set static::MIDEYE_SHIELD_traffic_sensor_id [string repeat s 300]
set_request [hi 255] "/[hi 1022]" [hi 4095] [hi 200] $names
set worst [fire_first]
assert {$worst eq ""}                    "an event over the cap never reaches the buffer"
assert {[llength $::ENQUEUED] == 0}      "nothing is enqueued for it"

# The connection is not lost with it - later requests report the slim shape,
# which carries the JA4 and so still identifies the client.
set ::ENQUEUED [list]
uplevel #0 $::EVENT_BODY(HTTP_REQUEST)
uplevel #0 $::EVENT_BODY(HTTP_RESPONSE)
set after_drop [lindex $::ENQUEUED 0]
assert {$after_drop ne ""}                              "the connection keeps reporting after a drop"
assert {[string length $after_drop] <= $MAX_EVENT}      "the slim event is within the cap too"
assert {[string match {*"ja4":*} $after_drop]}          "a dropped full event still leaves the ja4"
assert {![string match {*"headers":*} $after_drop]}     "and does not retry the oversized shape"
assert {[string first "\"ipAddress\":\"$::CLIENT\"" $after_drop] >= 0 \
        && [string first "\"application\":\{\"id\":\"[string range $::VS 0 255]\"\}" $after_drop] >= 0 \
        && [string first "\"source\":\{\"id\":\"[string repeat s 256]\"" $after_drop] >= 0} \
    "the slim event fits with the widest address, Virtual Server name and sensor id"
set ::CLIENT "203.0.113.7"
set static::MIDEYE_SHIELD_traffic_sensor_id "bigip-1"

# --- the old shape holds the same bounds -------------------------------------
array unset ::TBL
table set MIDEYE_SHIELD_TRAFFIC_OLD_SHAPE 1
old_shape_reread
set_request "www.example.com" "/checkout" \
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0" \
    "ECDHE-RSA-AES128-GCM-SHA256" [list Host User-Agent Accept]
set old_typical [fire_first]
assert {[string match {*"userAgent":\{"rawValue":"Mozilla/5.0*} $old_typical]} "old shape: User-Agent is an object"
assert {[string match {*"resource":\{"id":"/checkout"\}*} $old_typical]}      "old shape: the path is a resource"
set_request [hi 255] "/[hi 1022]" [hi 4095] [hi 200] $names
assert {[fire_first] eq ""} "old shape: an event over the cap never reaches the buffer"
table delete MIDEYE_SHIELD_TRAFFIC_OLD_SHAPE
old_shape_reread

# --- what the bound buys, stated in the units that matter -------------------
# _FLUSH_EVENTS puts at most 1000 events in one body, so this is the ceiling
# on a single POST. Left as an assertion so raising the cap has to be a
# deliberate change to a number someone can see.
assert {$MAX_EVENT * 1000 <= 10 * 1024 * 1024} \
    "a full batch cannot exceed 10 MB ([expr {$MAX_EVENT * 1000 / 1048576}] MB at 1000 events)"
assert {$MAX_HEADERS < $MAX_EVENT} "the header budget leaves room for the rest of the event"

# --- the typical sizes the docs quote ----------------------------------------
# docs/traffic-intelligence.md quotes these lengths: a full event, then the
# slim event of the next request on the same connection. The client is new
# again: the sections above marked it as seen.
array unset ::TBL
catch { unset static::MIDEYE_SHIELD_tmm_seen }
set ::VS "/Common/vs_portal"
set_request "www.example.com" "/checkout" \
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0" \
    "ECDHE-RSA-AES128-GCM-SHA256" \
    [list Host User-Agent Accept Accept-Language Accept-Encoding Connection Cookie]
set ::REQ(hdr_accept-language) "sv-SE,sv;q=0.9"
set sized_full [fire_first]
set ::ENQUEUED [list]
uplevel #0 $::EVENT_BODY(HTTP_REQUEST)
uplevel #0 $::EVENT_BODY(HTTP_RESPONSE)
set sized_slim [lindex $::ENQUEUED 0]
assert {[string match {*"headers":*} $sized_full] && ![string match {*"headers":*} $sized_slim]} \
    "a typical browser connection sends a full event, then slim ones"
puts "SIZE  typical full event [string length $sized_full] bytes, slim event [string length $sized_slim] bytes"

finish
