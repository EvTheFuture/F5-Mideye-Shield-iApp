# Each traffic event batch sends an Idempotency-Key: the API drops a request
# whose body it has seen, and two TMMs that flush one equal event in the same
# second send equal bodies. The key is made once per batch. A failed batch is
# never sent again, so no key is ever sent twice.
source [file join [file dirname [info script]] common_harness.tcl]

set SUB "MIDEYE_SHIELD_TRAFFIC"
set ::LOGS    [list]
set ::HEADERS [list]
set ::BODIES  [list]
set ::HASHED  [list]
set ::STATUS  201
set ::TOKEN   "tok-123"
set ::SHA_THROW 0
set ::CLICKS_FIXED 0
set ::CLICKS 100
proc _GET_VALID_TOKEN {} { return $::TOKEN }
proc _BUILD_HSSR_ARGS {varname method uri {token ""} {extra {}}} {
    upvar 1 $varname a
    set a [list -method $method -uri $uri -headers $extra]
}
proc http_req {reqargs} {
    array set o $reqargs
    lappend ::BODIES  $o(-body)
    lappend ::HEADERS $o(-headers)
    return $::STATUS
}
proc LOG_WARNING {args} { lappend ::LOGS [join $args] }
proc LOG_DEBUG   {args} {}
proc LOG_INFO    {args} {}
proc sha256 {s} {
    lappend ::HASHED $s
    if { $::SHA_THROW } { error "no sha256" }
    return [binary format H* [lindex [exec openssl dgst -sha256 -r << $s] 0]]
}
# The harness clock, with clicks: a new number each time, or one number.
proc clock {sub args} {
    switch -- $sub {
        seconds { return $::NOW }
        format  { return "2026-08-14T09:00:00+0200" }
        clicks  { if { $::CLICKS_FIXED } { return 5 }; return [incr ::CLICKS] }
    }
}
set static::MIDEYE_SHIELD_api_timeout     5000
set static::MIDEYE_SHIELD_api_base_url    "https://shield.example.com/api"
set static::MIDEYE_SHIELD_api_retry_after 30
set static::MIDEYE_SHIELD_max_batch_bytes 921600
set static::MIDEYE_SHIELD_traffic_sensor_id "bigip-lab-1"

proc reset {} {
    array unset ::TBL
    array unset ::TBL_EXP
    set ::LOGS [list]; set ::HEADERS [list]; set ::BODIES [list]; set ::HASHED [list]
    set ::STATUS 201; set ::TOKEN "tok-123"; set ::SHA_THROW 0; set ::CLICKS_FIXED 0
    reset_tmm
}
proc key_of {i} {
    array set h [lindex $::HEADERS $i]
    if { [info exists h(Idempotency-Key)] } { return $h(Idempotency-Key) }
    return "NONE"
}
proc flush_one {sub {n 1}} {
    for { set i 0 } { $i < $n } { incr i } { _ENQUEUE_EVENT_DEFERRED $sub {{"e":1}} 1000 10 5000 }
    return [_FLUSH_EVENTS $sub]
}

# --- the header: events- and 32 lowercase hex characters --------------------
reset
flush_one $SUB
assert {[llength $::HEADERS] == 1}                                        "one POST"
assert {[regexp {^events-[0-9a-f]{32}$} [key_of 0]]}                       "the key is events- and 32 lowercase hex characters"
assert {[llength [lindex $::HEADERS 0]] == 2}                              "and it is the only extra header"
assert {[lindex $::BODIES 0] eq {{"events":[{"e":1}]}}}                    "the body is the batch, unchanged"
set IN [lindex $::HASHED end]
assert {[string first "$SUB " $IN] == 0 && [string first "bigip-lab-1" $IN] > 0 && [regexp { 1 1$} $IN]} \
    "the hash covers the buffer, the sensor ID, the clock, a random number and the first and last number"

# --- two TMMs, equal event, same second, same clock reading: two keys ------------
reset
set ::CLICKS_FIXED 1
flush_one $SUB
reset_tmm
flush_one $SUB
assert {[lindex $::BODIES 0] eq [lindex $::BODIES 1]}                      "the two bodies are byte for byte equal"
assert {[key_of 0] ne [key_of 1]}                                          "and their keys differ, by the random number alone"

# --- the next batch: a new key, and the batch's own numbers ----------------------
reset
flush_one $SUB
flush_one $SUB 3
assert {[key_of 0] ne [key_of 1] && [regexp {^events-} [key_of 1]]}        "the next batch gets a new key"
assert {[regexp { 2 4$} [lindex $::HASHED end]]}                           "from its own first and last number"

# --- no resend: a rejected or failed batch is dropped, never sent again -----------
foreach {status label} {422 "a 422" 500 "a 500" 408 "a timeout"} {
    reset
    set ::STATUS $status
    flush_one $SUB
    set ::STATUS 201
    flush_one $SUB 0
    assert {[llength $::BODIES] == 1}                                      "$label: the batch is sent once"
    advance 61
    flush_one $SUB
    assert {[llength $::BODIES] == 2 && [key_of 0] ne [key_of 1]}          "$label: the next batch has a new key"
}
# A missing token keeps the events and sends nothing: the key comes with the batch that goes.
reset
set ::TOKEN ""
_ENQUEUE_EVENT_DEFERRED $SUB {{"e":1}} 1000 10 5000
_FLUSH_EVENTS $SUB
assert {[llength $::BODIES] == 0}                                          "no token: nothing is sent"
set ::TOKEN "tok-123"
advance 61
_FLUSH_EVENTS $SUB
assert {[llength $::BODIES] == 1 && [regexp {^events-[0-9a-f]{32}$} [key_of 0]]} "the kept events go later with a key"

# --- the hash step throws: the batch still goes, with no key ----------------------
reset
set ::SHA_THROW 1
flush_one $SUB
assert {[llength $::BODIES] == 1 && [key_of 0] eq "NONE"}                  "a hash that throws sends the batch with no key"
assert {[llength [lindex $::HEADERS 0]] == 0}                              "and no empty header"

# --- two buffers of one TMM, same numbers: the buffer is in the hash --------------
reset
set ::CLICKS_FIXED 1
# Last: this pins rand() for the rest of the run.
proc tcl::mathfunc::rand {} { return 0.5 }
flush_one "MIDEYE_SHIELD_TRAFFIC"
flush_one "MIDEYE_SHIELD_BLOCKS"
assert {[key_of 0] ne [key_of 1]}                                          "two buffers with equal numbers and clock get two keys"

finish
