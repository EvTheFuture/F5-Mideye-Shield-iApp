# The Shield API validates a whole batch and rejects it when one event is bad.
# A header name it cannot take must therefore never leave the device: it reads
# a name from its Latin-1 form and repairs it to UTF-8 before it compares the
# name with its forbidden list, so bytes E2 84 AA after "X-Api-" spell X-Api-Key
# there (U+212A lowercases to k) although the iRule saw a different name.
# Only an RFC 9110 token is reported, in both event shapes.
source [file join [file dirname [info script]] fp_harness.tcl]

set ::ENQUEUED [list]
proc ENQUEUE_TRAFFIC {event_json} { lappend ::ENQUEUED $event_json }

proc clock {sub args} {
    switch -- $sub {
        seconds { return 1786000000 }
        format  { return "2026-09-21T09:00:00+0200" }
    }
}

set ::NAMES [list]
namespace eval IP  { proc client_addr {} { return "203.0.113.7" } }
namespace eval SSL { proc cipher {args} { return "ECDHE-RSA-AES128-GCM-SHA256" } }
namespace eval HTTP {
    proc method  {} { return "GET" }
    proc version {} { return "1.1" }
    proc host    {} { return "example.com" }
    proc uri     {} { return "/login" }
    proc path    {} { return "/login" }
    proc status  {} { return 200 }
    proc header {args} {
        switch -- [lindex $args 0] {
            names   { return $::NAMES }
            exists  { return 1 }
            value   { return "probe/1" }
        }
    }
}
set static::MIDEYE_SHIELD_traffic_enabled         1
set static::MIDEYE_SHIELD_traffic_sensor_id       "bigip-lab-1"
set static::MIDEYE_SHIELD_traffic_device_hostname ""

# The names a request sends, in the order the event carries them.
proc reported_names {names old} {
    set ::NAMES $names
    set ::ENQUEUED [list]
    array unset ::TBL
    if { $old } { table set MIDEYE_SHIELD_TRAFFIC_OLD_SHAPE 1 }
    old_shape_reread
    uplevel #0 {
        set ms_traffic_ja4 "t13d1516h2_8daaf6152771_e5627efa2ab1"
        unset -nocomplain ms_traffic_reported ms_traffic_pend
    }
    uplevel #0 $::EVENT_BODY(HTTP_REQUEST)
    uplevel #0 $::EVENT_BODY(HTTP_RESPONSE)
    set event [lindex $::ENQUEUED 0]
    set ::LAST $event
    set out [list]
    foreach {all n} [regexp -all -inline {"name":"([^"]*)"} $event] { lappend out $n }
    return $out
}

# Byte strings as TMM hands them over: one character per byte.
set kelvin   "X-Api-\xe2\x84\xaaey"
set latin1   "Caf\xe9"
set tchars   "x_good.1~!#\$%&'*+^`|-"
set hostile [list $kelvin $latin1 "X Space" "X:Colon" "X\"Quote" [format X%cBack 92] "X\x00Nul" "X\nNewline" \
    "K-Key" "X\x7fDel" "(Paren)" "X,Comma" "X;Semi" "X=Eq" "\[Br\]" "\{Brace\}" "X/Slash" "<Lt>" "?Q" "@At" ""]
set mixed [list Host]
foreach h $hostile { lappend mixed $h }
lappend mixed X-Good $tchars User-Agent

foreach old {0 1} {
    set label [expr { $old ? "old shape" : "new shape" }]
    set got [reported_names $mixed $old]
    assert {$got eq [list Host X-Good $tchars User-Agent]} "$label: only the tokens are reported, in order (got: $got)"
    assert {[reported_names [list $kelvin] $old] eq ""} "$label: a name that reads as X-Api-Key after the API's repair is not reported"
    assert {[reported_names [list $latin1 "X Space"] $old] eq ""} "$label: a request with no token name reports no headers"
    assert {[reported_names [list Authorization X-Api-Key Cookie] $old] eq "Cookie"} "$label: forbidden names stay out"
    assert {[reported_names [list X-Api-Key] $old] eq ""} "$label: the plain forbidden name too"
    assert {[reported_names [list [string repeat a 300]] $old] eq [list [string repeat a 256]]} "$label: a long token is cut to 256"
}
array unset ::TBL
old_shape_reread

# The event is still sent, without a headers member, when no name qualifies.
reported_names [list $kelvin] 0
assert {$::LAST ne "" && ![string match {*"headers"*} $::LAST]} "no headers member when every name was skipped"
assert {[string match {*"ja4"*} $::LAST]} "and the rest of the event is intact"
array unset ::TBL
old_shape_reread

finish
