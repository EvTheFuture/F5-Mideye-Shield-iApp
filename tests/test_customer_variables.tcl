# A variable set in a handler is shared by every iRule on the Virtual Server. A customer iRule that
# sets `ip` or `uri` in one event and reads it in a later one must find its own value after
# MIDEYE_SHIELD_TRAFFIC has run. This sets each plain name TRAFFIC used before it carried the
# ms_t_ prefix (the names a handler of the old rule set, unset or bound) to a sentinel, drives
# every handler of TRAFFIC on its paths, and asserts each sentinel comes through unchanged.
source [file join [file dirname [info script]] fp_harness.tcl]

# Every plain name in a `when` body of MIDEYE_SHIELD_TRAFFIC at version 0.3.6, from
# test_prefixed_temporaries.tcl's reader. RULE_INIT's ti_f is left out: its context is not a connection's.
set ::CUSTOMER_NAMES {
    ti_now ti_ip payload plen content_type rlen total_needed hello hello_fields err
    hs_ms ti_skip ip now ts full seen seen_ua old_shape tls tp ae csm tcp tcpp ttl rtt rtt32 rtt_ms
    hp host he uri ure method me ua ue hitems hcount hbytes name ne hval cap hitem hv herr http
    dp path pe derr src sid sie ep mrh sh hold pend status sent
    vp_vs vp_refused vp_now vp_seen vp_uri vp_match vp_path vp_key vp_pend vp_err
}

# One event in a frame of its own, standing in for the connection's: what a handler keeps comes in
# with the next one. Returns the customer names whose value changed or went.
set ::CONN [list]
proc event {__body} {
    foreach {__k __v} $::CONN { set $__k $__v }
    catch $__body
    set ::CONN [list]
    foreach __n [info locals] {
        if { [string match __* $__n] } { continue }
        if { [string match ms_traffic_* $__n] || [lsearch -exact $::CUSTOMER_NAMES $__n] >= 0 } {
            lappend ::CONN $__n [set $__n]
        }
    }
    set __broken [list]
    foreach __n $::CUSTOMER_NAMES {
        if { ![info exists $__n] || [set $__n] ne "customer:$__n" } { lappend __broken $__n }
    }
    return $__broken
}

# A new connection: the customer's variables, set in an earlier event, and what TRAFFIC kept.
proc connection {args} {
    set ::CONN [list]
    foreach n $::CUSTOMER_NAMES { lappend ::CONN $n "customer:$n" }
    foreach {k v} $args { lappend ::CONN $k $v }
}

proc unchanged {label broken} {
    assert {[llength $broken] == 0} "$label[expr { [llength $broken] ? " - changed: $broken" : "" }]"
}

# --- iRule command stubs ------------------------------------------------------
proc clock {sub args} {
    switch -- $sub {
        seconds { return 1786000000 }
        format  { return "2026-08-13T09:00:00+0200" }
        clicks  { return $::CLICKS }
    }
}
set ::CLICKS 1795084247632
set ::SENT [list]
proc ENQUEUE_TRAFFIC {event_json} { lappend ::SENT $event_json }
proc LOG_WARNING {args} {}
set ::PAYLOAD ""
namespace eval TCP {
    proc collect {args} {}
    proc release {} {}
    proc payload {args} {
        if { [lindex $args 0] eq "length" } { return [string length $::PAYLOAD] }
        return $::PAYLOAD
    }
    proc rtt {} { return 320 }
}
namespace eval IP {
    proc client_addr {} { return "203.0.113.7" }
    proc ttl {} { return 64 }
}
proc virtual {sub} { return /Common/vs_test }
namespace eval SSL { proc cipher {args} { return "ECDHE-ECDSA-AES128-GCM-SHA256" } }
set ::HDRS [list Host User-Agent Accept Accept-Language Cookie]
array set ::HVAL [list host app.example.com accept-language "sv-SE,sv;q=0.9" \
    user-agent "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"]
namespace eval HTTP {
    proc method  {} { return GET }
    proc version {} { return "1.1" }
    proc request_num {} { return 1 }
    proc host    {} { return "app.example.com" }
    proc path    {} { return "/login" }
    proc status  {} { return 200 }
    proc uri     {} { return "/home?id=17" }
    proc respond {args} {}
    proc cookie {args} { return "0c7f2a9d5e3b4816a1f0d9c8b7e6a5d4" }
    proc header {args} {
        switch -- [lindex $args 0] {
            names   { return $::HDRS }
            exists  { return [expr { [lsearch -exact $::HDRS [lindex $args 1]] >= 0 }] }
            value   {
                set k [string tolower [lindex $args 1]]
                if { [info exists ::HVAL($k)] } { return $::HVAL($k) }
                return ""
            }
        }
    }
}

# The virtual patching check and the close housekeeping call into FILTER and VPATCH: stubs that
# refuse the request and count nothing, so the handlers' own variables are all that is under test.
proc _BUILD_BYTE_STRING {s} { return $s }
proc _UPPER_CASE {s} { return [string toupper $s] }
proc APPLY_MATCHES {args} { return 1 }
proc READ_AND_EVALUATE_REQUEST {args} { return {} }
proc DECODE_EVALUATE_AND_APPLY {args} { return 1 }
proc COUNT_EVALUATED_NETWORK {args} {}
proc _COUNT_VPATCH {args} {}
proc _LOG_THROTTLED {args} {}
proc REFRESH_RULE_SET {} {}
proc _HOUSEKEEP {now} {}
proc CLAIM_AND_SEND_DUE_REPORT {now} {}
proc _FLUSH_IF_DUE {args} { return "" }

set static::MIDEYE_SHIELD_traffic_enabled 1
set static::MIDEYE_SHIELD_traffic_sensor_id "bigip-lab-1"
set static::MIDEYE_SHIELD_traffic_device_hostname ""
set static::MIDEYE_SHIELD_vpatch_vs([virtual name]) 1
set static::MIDEYE_SHIELD_vpatch_in_use 1
set static::MIDEYE_SHIELD_vp_idx_until 1786001000
set static::MIDEYE_SHIELD_vp_idx_exact(/home) 1
# FILTER is not loaded here: the lookup finds the one held exact path.
proc _FIND_CANDIDATE_RULES {resolved waypoints} {
    if { [info exists ::static::MIDEYE_SHIELD_vp_idx_exact([lindex $resolved 0])] } { return 0 }
    return {}
}

array set TRAFFIC [array get ::EVENT_BODY]
set HELLO [corpus_base]
set FP [list ms_traffic_ch_pending 0 \
    ms_traffic_ja3 "cd08e31494f9531f560d64c695473da9" \
    ms_traffic_ja4 "t13d1516h2_8daaf6152771_e5627efa2ab1" \
    ms_traffic_tls_version "TLSv1.3" ms_traffic_alpn "h2"]

# --- CLIENT_ACCEPTED: with and without a budget --------------------------------
foreach {label max} {"no budget" 0 "a budget" 10} {
    set static::MIDEYE_SHIELD_tmm_ti(max) $max
    set static::MIDEYE_SHIELD_tmm_ti(sec) 1786000000
    set static::MIDEYE_SHIELD_tmm_ti(conns) 0
    connection
    unchanged "CLIENT_ACCEPTED, $label" [event $TRAFFIC(CLIENT_ACCEPTED)]
}
set static::MIDEYE_SHIELD_tmm_ti(max) 0

# --- CLIENT_DATA: a whole hello ------------------------------------------------
connection ms_traffic_ch_pending 1
set ::PAYLOAD $HELLO
unchanged "CLIENT_DATA, a whole hello" [event $TRAFFIC(CLIENT_DATA)]
array set KEPT $::CONN
assert {[info exists KEPT(ms_traffic_ja4)] && [info exists KEPT(ms_traffic_hello_ms)]} "and it still keeps the fingerprint"

# --- HTTP_REQUEST, HTTP_RESPONSE, CLIENT_CLOSED ---------------------------------
unset -nocomplain static::MIDEYE_SHIELD_traffic_tmm_old_shape static::MIDEYE_SHIELD_traffic_tmm_old_shape_second
connection {*}$FP ms_traffic_hello_ms 1795084247612
unchanged "HTTP_REQUEST, a first request, the check refuses it" [event $TRAFFIC(HTTP_REQUEST)]
array set HELD $::CONN
assert {[info exists HELD(ms_traffic_reported)] && [info exists HELD(ms_traffic_handshake_ms)]} "and it records the request and the handshake time"
assert {[llength $::SENT] == 1 && [string match {*"statusCode":403*} [lindex $::SENT 0]]} "and the refusal is reported with its status"
unchanged "HTTP_REQUEST, a later request" [event $TRAFFIC(HTTP_REQUEST)]

# A Virtual Server the check does not cover.
set ::SENT [list]
connection {*}$FP
unset static::MIDEYE_SHIELD_vpatch_vs([virtual name])
unchanged "HTTP_REQUEST, on a Virtual Server the check skips" [event $TRAFFIC(HTTP_REQUEST)]
set static::MIDEYE_SHIELD_vpatch_vs([virtual name]) 1

# The check passes the request, so its event waits for the response.
set static::MIDEYE_SHIELD_vp_idx_exact(/other) 1
unset static::MIDEYE_SHIELD_vp_idx_exact(/home)
connection {*}$FP
unchanged "HTTP_REQUEST, a request the check passes" [event $TRAFFIC(HTTP_REQUEST)]
unchanged "HTTP_RESPONSE, the status of the request held" [event $TRAFFIC(HTTP_RESPONSE)]
set static::MIDEYE_SHIELD_vp_idx_exact(/home) 1

# The old shape builds destination and path.
set static::MIDEYE_SHIELD_traffic_tmm_old_shape_second 1786000000
set static::MIDEYE_SHIELD_traffic_tmm_old_shape 1
connection {*}$FP
unchanged "HTTP_REQUEST, the old shape" [event $TRAFFIC(HTTP_REQUEST)]
unset static::MIDEYE_SHIELD_traffic_tmm_old_shape static::MIDEYE_SHIELD_traffic_tmm_old_shape_second

# CLIENT_CLOSED: the request still held, a refresh due, and housekeeping with a report due.
foreach {label due} {"a refresh due" -1 "housekeeping" 100} {
    set static::MIDEYE_SHIELD_vp_next_due [expr { 1786000000 + $due }]
    set static::MIDEYE_SHIELD_vp_rep_due 1786000000
    unset -nocomplain ::static::MIDEYE_SHIELD_tmm_second
    connection {*}$FP
    event $TRAFFIC(HTTP_REQUEST)
    unchanged "CLIENT_CLOSED, $label, a request held" [event $TRAFFIC(CLIENT_CLOSED)]
}

finish
