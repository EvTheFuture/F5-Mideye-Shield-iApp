# An iRule variable lives until its connection closes, so a temporary an event
# leaves set is memory held for every open connection. Each event must leave
# only what a later event reads. These drive the real event bodies, on each
# of their paths, and list what they leave behind.
source [file join [file dirname [info script]] fp_harness.tcl]

# What lives across events, and nothing else. A name added here is memory on
# every open connection: it must be one a later event reads.
set ::KEPT {
    ms_traffic_ch_pending ms_traffic_ja3 ms_traffic_ja4 ms_traffic_tls_version
    ms_traffic_alpn ms_traffic_reported ms_traffic_shed
    ms_traffic_pend
    ms_traffic_pend_ep ms_traffic_pend_dp ms_traffic_pend_hp ms_traffic_pend_src ms_traffic_pend_seen
    ms_traffic_hello_ms ms_traffic_handshake_ms
    # The breaker identity of the connection: a later request reads it instead of working it out again.
    ms_vpatch_net
}

# One event in a frame of its own, standing in for the connection's: the state
# earlier events kept comes in, and the state this one keeps goes on to the
# next. Returns the other names it left. The frame's own names start with __.
set ::CONN [list]
proc event {__body} {
    foreach {__k __v} $::CONN { set $__k $__v }
    catch $__body
    set ::CONN [list]
    set __left [list]
    foreach __n [info locals] {
        if { [string match __* $__n] } { continue }
        if { [lsearch -exact $::KEPT $__n] >= 0 } {
            lappend ::CONN $__n [set $__n]
        } else {
            lappend __left $__n
        }
    }
    return [lsort $__left]
}

proc leaves_nothing {label left} {
    assert {[llength $left] == 0} "$label[expr { [llength $left] ? " - left: $left" : "" }]"
}

# --- iRule command stubs ----------------------------------------------------
proc clock {sub args} {
    switch -- $sub {
        seconds { return 1786000000 }
        format  { return "2026-08-13T09:00:00+0200" }
        clicks  { return $::CLICKS }
    }
}
set ::CLICKS 1795084247612
proc ENQUEUE_TRAFFIC {event_json} {}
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
set ::ADDR_THROWS 0
namespace eval IP {
    proc client_addr {} {
        if { $::ADDR_THROWS } { error "synthetic failure" }
        return "203.0.113.7"
    }
    proc ttl {} { return 64 }
}
proc virtual {sub} { return /Common/vs_test }
namespace eval SSL { proc cipher {args} { return "ECDHE-ECDSA-AES128-GCM-SHA256" } }

set ::HTTP_VERSION "1.1"
set ::REQ_NUM 1
set ::URI /home
set ::URI_THROWS 0
set ::HDRS [list Host User-Agent Accept Accept-Language Cookie]
array set ::HVAL [list host app.example.com accept-language "sv-SE,sv;q=0.9" \
    user-agent "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"]
namespace eval HTTP {
    proc method  {} { return GET }
    proc version {} { return $::HTTP_VERSION }
    proc request_num {} { return $::REQ_NUM }
    proc host    {} { return "app.example.com" }
    proc path    {} { return "/login" }
    proc status  {} { return 200 }
    proc uri     {} {
        if { $::URI_THROWS } { error "synthetic failure" }
        return $::URI
    }
    proc respond {args} {}
    proc cookie {args} { return "0c7f2a9d5e3b4816a1f0d9c8b7e6a5d4" }
    proc header {args} {
        switch -- [lindex $args 0] {
            names   { return $::HDRS }
            values  { return [list "app.example.com"] }
            exists  { return [expr { [lsearch -exact $::HDRS [lindex $args 1]] >= 0 }] }
            value   {
                set k [string tolower [lindex $args 1]]
                if { [info exists ::HVAL($k)] } { return $::HVAL($k) }
                return ""
            }
        }
    }
}

set static::MIDEYE_SHIELD_traffic_enabled 1
set static::MIDEYE_SHIELD_traffic_sensor_id "bigip-lab-1"
set static::MIDEYE_SHIELD_traffic_device_hostname ""

# CONNECTION and APM reuse event names, so keep TRAFFIC's bodies apart.
array set TRAFFIC [array get ::EVENT_BODY]
set HELLO [corpus_base]

# The hello as two records: the first holds n bytes of the handshake.
proc two_records {rec n} {
    set ver  [string range $rec 1 2]
    set body [string range $rec 5 end]
    return "\x16$ver[be16 $n][string range $body 0 [expr { $n - 1 }]]\x16$ver[be16 [expr { [string length $body] - $n }]][string range $body $n end]"
}

# --- TRAFFIC: CLIENT_ACCEPTED and CLIENT_DATA ---------------------------------
set ::CONN [list]
leaves_nothing "CLIENT_ACCEPTED: starts the collect" [event $TRAFFIC(CLIENT_ACCEPTED)]
assert {$::CONN eq "ms_traffic_ch_pending 1"} "and keeps only the collect's mark"

foreach {label bytes} [list \
    "under 5 bytes, collects more"    "\x16\x03" \
    "not a TLS record, released"      "GET / HTTP/1.1\r\nHost: app.example.com\r\n\r\n" \
    "part of a record, collects more" [string range $HELLO 0 29] \
    "a whole hello, fingerprinted"    $HELLO \
    "a hello the parser refuses"      [build_hello [base_ciphers] [list [ext_sni] [ext_sv]] A "" 0x0303 "junk"] \
    "a hello in two records, fingerprinted" [two_records $HELLO 60] \
    "a hello in two records, the second still arriving" [string range [two_records $HELLO 60] 0 80] \
    "a second record that is not a handshake, refused" "[string range [two_records $HELLO 60] 0 64]\x17\x03\x01\x00\x01a" \
] {
    set ::CONN [list ms_traffic_ch_pending 1]
    set ::PAYLOAD $bytes
    leaves_nothing "CLIENT_DATA: $label" [event $TRAFFIC(CLIENT_DATA)]
}

set ::CONN [list ms_traffic_ch_pending 1]
set ::PAYLOAD $HELLO
event $TRAFFIC(CLIENT_DATA)
array set FP $::CONN
assert {[info exists FP(ms_traffic_ja4)] && [info exists FP(ms_traffic_ja3)]} \
    "CLIENT_DATA still keeps the fingerprint for the requests"

set ::CONN [list]
leaves_nothing "CLIENT_DATA: a collect another iRule started" [event $TRAFFIC(CLIENT_DATA)]

rename _FINGERPRINT_HELLO _FINGERPRINT_HELLO_real
proc _FINGERPRINT_HELLO {hello_list} { error "synthetic failure" }
set ::CONN [list ms_traffic_ch_pending 1]
leaves_nothing "CLIENT_DATA: a throw in the fingerprint" [event $TRAFFIC(CLIENT_DATA)]
rename _FINGERPRINT_HELLO ""
rename _FINGERPRINT_HELLO_real _FINGERPRINT_HELLO

# --- TRAFFIC: HTTP_REQUEST and HTTP_RESPONSE ----------------------------------
# A connection with its fingerprint, as CLIENT_DATA leaves it.
proc fingerprinted {} {
    set ::CONN [list ms_traffic_ch_pending 0 \
        ms_traffic_ja3 "cd08e31494f9531f560d64c695473da9" \
        ms_traffic_ja4 "t13d1516h2_8daaf6152771_e5627efa2ab1" \
        ms_traffic_tls_version "TLSv1.3" ms_traffic_alpn "h2"]
}

fingerprinted
leaves_nothing "HTTP_REQUEST: the first request, held for its status" [event $TRAFFIC(HTTP_REQUEST)]
array set HELD $::CONN
assert {[info exists HELD(ms_traffic_pend)] && [info exists HELD(ms_traffic_reported)]} \
    "and it keeps the event held for HTTP_RESPONSE"
assert {[string match {*"rttMs":*} $HELD(ms_traffic_pend)] && [string match {*"sessionHash":*} $HELD(ms_traffic_pend)]} \
    "and it read the round trip and hashed the session cookie"
leaves_nothing "HTTP_RESPONSE: the status of the request held" [event $TRAFFIC(HTTP_RESPONSE)]
leaves_nothing "HTTP_RESPONSE: nothing held" [event $TRAFFIC(HTTP_RESPONSE)]
leaves_nothing "HTTP_REQUEST: a later request" [event $TRAFFIC(HTTP_REQUEST)]
leaves_nothing "HTTP_REQUEST: one after a request the box answered itself" [event $TRAFFIC(HTTP_REQUEST)]

fingerprinted
set ::HTTP_VERSION "2.0"
leaves_nothing "HTTP_REQUEST: HTTP/2, reported at once" [event $TRAFFIC(HTTP_REQUEST)]
set ::HTTP_VERSION "1.1"

fingerprinted
set ::ADDR_THROWS 1
leaves_nothing "HTTP_REQUEST: a throw that loses the event" [event $TRAFFIC(HTTP_REQUEST)]
set ::ADDR_THROWS 0

# The connection's first request ends the handshake time and drops its start.
set ::CLICKS 1795084247632
set ::REQ_NUM 1
foreach {label start version num} {
    "timed"                        1795084247612 1.1 1
    "longer than the API takes"    1795084187612 1.1 1
    "a start that is not a number" abc           1.1 1
    "on an HTTP/2 stream"          1795084247612 2.0 1
    "after APM pages"              1795084247612 1.1 3
} {
    fingerprinted
    lappend ::CONN ms_traffic_hello_ms $start
    set ::HTTP_VERSION $version
    set ::REQ_NUM $num
    leaves_nothing "HTTP_REQUEST: the handshake time, $label" [event $TRAFFIC(HTTP_REQUEST)]
    assert {[lsearch -exact $::CONN ms_traffic_hello_ms] < 0} "and drops the start: $label"
}
set ::HTTP_VERSION "1.1"
set ::REQ_NUM 1
fingerprinted
lappend ::CONN ms_traffic_hello_ms 1795084247612
event $TRAFFIC(HTTP_REQUEST)
array set TIMED $::CONN
assert {[info exists TIMED(ms_traffic_handshake_ms)] && $TIMED(ms_traffic_handshake_ms) == 20} \
    "the first request keeps the handshake time"
set ::CLICKS 1795084247612

# --- TRAFFIC: CLIENT_CLOSED ---------------------------------------------------
proc _FLUSH_IF_DUE {args} {}
proc REFRESH_RULE_SET {} { if { $::REFRESH_THROWS } { error "synthetic failure" } }
set ::REFRESH_THROWS 0
foreach {label due throws pending} {
    "not due"                      0 0 0
    "due"                          1 0 0
    "due, the refresh throws"      1 1 0
    "not due, a request still held" 0 0 1
    "due, a request still held"    1 0 1
} {
    set ::static::MIDEYE_SHIELD_vp_next_due [expr { 1786000000 + ($due ? -1 : 100) }]
    set ::REFRESH_THROWS $throws
    set ::CONN [list]
    if { $pending } {
        fingerprinted
        event $TRAFFIC(HTTP_REQUEST)
    }
    leaves_nothing "CLIENT_CLOSED: $label" [event $TRAFFIC(CLIENT_CLOSED)]
}
unset -nocomplain ::static::MIDEYE_SHIELD_vp_next_due
set ::CONN [list]
leaves_nothing "CLIENT_CLOSED: nothing ever fetched" [event $TRAFFIC(CLIENT_CLOSED)]

# A connection that holds an event from the previous rule version has no
# ms_traffic_pend_hp: every place that restores the hold must cope.
rename ENQUEUE_TRAFFIC ENQUEUE_TRAFFIC_quiet
rename LOG_WARNING LOG_WARNING_quiet
set ::SENT [list]
set ::WARNED [list]
proc ENQUEUE_TRAFFIC {event_json} { lappend ::SENT $event_json }
proc LOG_WARNING {args} { lappend ::WARNED [join $args] }
proc held_by_previous_version {} {
    set ::SENT [list]
    set ::WARNED [list]
    set ::CONN [list ms_traffic_reported 1 \
        ms_traffic_pend_ep [list {"ipAddress":"203.0.113.7"} {"observedAt":"2026-08-13T09:00:00+0200"} {"httpContext":{"method":"GET"}}] \
        ms_traffic_pend_dp [list {"application":{"id":"app.example.com"}}] \
        ms_traffic_pend_src {"source":{"id":"bigip-lab-1","type":"enforcement_point"}}]
}
held_by_previous_version
event $TRAFFIC(HTTP_RESPONSE)
assert {[llength $::SENT] == 1 && [llength $::WARNED] == 0} "HTTP_RESPONSE: an event held by the previous version is flushed"
assert {[string match {*"destination":{"application":{"id":"app.example.com"},"statusCode":200}*} [lindex $::SENT 0]]} \
    "with its status inside destination, as that version built it"
held_by_previous_version
event $TRAFFIC(CLIENT_CLOSED)
assert {[llength $::SENT] == 1 && [llength $::WARNED] == 0} "CLIENT_CLOSED: an event held by the previous version is flushed"
held_by_previous_version
event $TRAFFIC(HTTP_REQUEST)
assert {[llength $::WARNED] == 0 && [llength $::SENT] >= 1} "HTTP_REQUEST: an event held by the previous version is flushed, the request still handled"
rename ENQUEUE_TRAFFIC ""
rename ENQUEUE_TRAFFIC_quiet ENQUEUE_TRAFFIC
rename LOG_WARNING ""
rename LOG_WARNING_quiet LOG_WARNING
set ::CONN [list]
set static::MIDEYE_SHIELD_traffic_enabled 0
leaves_nothing "CLIENT_CLOSED: reporting off" [event $TRAFFIC(CLIENT_CLOSED)]
set static::MIDEYE_SHIELD_traffic_enabled 1

# --- CONNECTION: CLIENT_ACCEPTED ------------------------------------------------
# The connection check keeps nothing for later.
proc reject {} {}
proc LOG_FAIL_OPEN {args} {}
proc VALIDATE_CONNECTION {ip} { return [verdict] }
proc VALIDATE_LOGIN {ip}      { return [verdict] }
proc REPORT_AUTH_RESULT {args} {}
proc verdict {} {
    if { $::VERDICT eq "throw" } { error "synthetic failure" }
    return $::VERDICT
}

array unset ::EVENT_BODY
source [file join [file dirname [info script]] .. iRules MIDEYE_SHIELD_CONNECTION.tcl]
foreach {v label} {1 "an allow" 0 "a deny" throw "an error in the check"} {
    set ::CONN [list]
    set ::VERDICT $v
    leaves_nothing "CONNECTION CLIENT_ACCEPTED: $label" [event $::EVENT_BODY(CLIENT_ACCEPTED)]
}

# --- APM: ACCESS_POLICY_AGENT_EVENT -------------------------------------------
namespace eval ACCESS {
    proc policy {op} { return $::AGENT_ID }
    proc session {op dir key {value ""}} { return "" }
}
array unset ::EVENT_BODY
source [file join [file dirname [info script]] .. iRules MIDEYE_SHIELD_APM.tcl]
foreach {id v label} {
    mideye_shield-validate_ip        1     "the login check, an allow"
    mideye_shield-validate_ip        throw "the login check, an error"
    mideye_shield-report_auth_result 1     "the result report"
    other_agent                      1     "another agent's event"
} {
    set ::CONN [list]
    set ::AGENT_ID $id
    set ::VERDICT $v
    leaves_nothing "APM ACCESS_POLICY_AGENT_EVENT: $label" [event $::EVENT_BODY(ACCESS_POLICY_AGENT_EVENT)]
}

# --- the check in TRAFFIC's HTTP_REQUEST, and TRAFFIC's CLIENT_CLOSED -------------
# VPATCH holds what FILTER reads. Its refresh stays the stub above.
array unset ::EVENT_BODY
source [file join [file dirname [info script]] .. iRules MIDEYE_SHIELD_VPATCH.tcl]
proc REFRESH_RULE_SET {} { if { $::REFRESH_THROWS } { error "synthetic failure" } }
source [file join [file dirname [info script]] .. iRules MIDEYE_SHIELD_FILTER.tcl]
# The request check runs from TRAFFIC's HTTP_REQUEST, with the capture off, on the ticked Virtual Server.
source [file join [file dirname [info script]] .. iRules MIDEYE_SHIELD_TRAFFIC_LIB.tcl]
source [file join [file dirname [info script]] .. iRules MIDEYE_SHIELD_TRAFFIC.tcl]
set static::MIDEYE_SHIELD_traffic_enabled 0
set static::MIDEYE_SHIELD_vpatch_vs([virtual name]) 1
set static::MIDEYE_SHIELD_vpatch_in_use 1
# Level 1 runs the handler in the frame of event, so its locals land where event counts them.
set FILTER_REQUEST {run_handlers MIDEYE_SHIELD_TRAFFIC HTTP_REQUEST 1}
set FILTER_CLOSE   {run_handlers MIDEYE_SHIELD_TRAFFIC CLIENT_CLOSED 1}

set ::NOW_SECONDS 1786000000
proc filter_rule {id mode expires match value} {
    return [list $id $mode reject $expires {} [list [list type path match $match value $value]]]
}
# Hold an index of three rules that ends at until; the set itself ends later.
proc hold_filter_index {until} {
    set applied [list \
        [filter_rule vp-0001 block [expr { $::NOW_SECONDS + 5000 }] exact /admin/panel] \
        [filter_rule vp-0002 monitor [expr { $::NOW_SECONDS + 5000 }] prefix /api/login]]
    set directives {off 0 monitor 0 skip {} monitorRules {}}
    set static::MIDEYE_SHIELD_vpatch_monitor_only 0
    set static::MIDEYE_SHIELD_vp_applied $applied
    set static::MIDEYE_SHIELD_vp_directives $directives
    set static::MIDEYE_SHIELD_vp_expires [expr { $::NOW_SECONDS + 5000 }]
    _HOLD_FILTER_INDEX [_BUILD_FILTER_INDEX $applied $directives $until $::NOW_SECONDS {off 0 monitor_only 0} {}]
}
proc drop_filter_index {} {
    foreach v [info vars ::static::MIDEYE_SHIELD_vp_*] { unset $v }
}
set ::CONN [list]

drop_filter_index
leaves_nothing "FILTER HTTP_REQUEST: no index" [event $FILTER_REQUEST]

set static::MIDEYE_SHIELD_vpatch_breaker_cap 4096
hold_filter_index [expr { $::NOW_SECONDS + 1000 }]
foreach {label uri} {
    "a miss on the fast path"      /home
    "a monitor hit on the fast path" /api/login/reset
    "a block on the fast path"     /admin/panel
    "the slow path"                /admin/./panel
    "the slow path, a query"       /home?id=17
} {
    set ::URI $uri
    leaves_nothing "FILTER HTTP_REQUEST: $label" [event $FILTER_REQUEST]
}
assert {$static::MIDEYE_SHIELD_vp_brk_seen_n == 1 && ![info exists static::MIDEYE_SHIELD_tmm_n(stat_vp_breaker_errors)]} "FILTER HTTP_REQUEST: the breaker counted the network"
set ::URI /admin/panel

hold_filter_index $::NOW_SECONDS
leaves_nothing "FILTER HTTP_REQUEST: the index is rebuilt at its expiry" [event $FILTER_REQUEST]

hold_filter_index [expr { $::NOW_SECONDS + 1000 }]
set ::URI_THROWS 1
leaves_nothing "FILTER HTTP_REQUEST: an error" [event $FILTER_REQUEST]
set ::URI_THROWS 0

hold_filter_index $::NOW_SECONDS
set static::MIDEYE_SHIELD_vp_applied "{"
leaves_nothing "FILTER HTTP_REQUEST: a rebuild that throws" [event $FILTER_REQUEST]
drop_filter_index

foreach {label next_due second throws} {
    "due"                      -1  0 0
    "due, the refresh throws"  -1  0 1
    "housekeeping"            100  0 0
    "nothing to do"           100  1 0
} {
    drop_filter_index
    set static::MIDEYE_SHIELD_vp_rep_due [expr { $::NOW_SECONDS + 3600 }]
    unset -nocomplain ::static::MIDEYE_SHIELD_tmm_second
    set static::MIDEYE_SHIELD_vp_next_due [expr { $::NOW_SECONDS + $next_due }]
    if { $second } { set static::MIDEYE_SHIELD_tmm_second $::NOW_SECONDS }
    set ::REFRESH_THROWS $throws
    leaves_nothing "TRAFFIC CLIENT_CLOSED: $label" [event $FILTER_CLOSE]
}
set ::REFRESH_THROWS 0
rename _HOUSEKEEP _HOUSEKEEP_real
proc _HOUSEKEEP {now} { error "synthetic failure" }
unset -nocomplain ::static::MIDEYE_SHIELD_tmm_second
leaves_nothing "TRAFFIC CLIENT_CLOSED: housekeeping fails" [event $FILTER_CLOSE]
rename _HOUSEKEEP ""
rename _HOUSEKEEP_real _HOUSEKEEP

# The report check: the real procs, with no sender stub, so the send fails and is caught.
drop_filter_index
set static::MIDEYE_SHIELD_vp_next_due [expr { $::NOW_SECONDS + 100 }]
set static::MIDEYE_SHIELD_tmm_second $::NOW_SECONDS
unset -nocomplain ::static::MIDEYE_SHIELD_vp_rep_due
table set -subtable MIDEYE_SHIELD_vp_rep next [expr { $::NOW_SECONDS - $::NOW_SECONDS % 300 - 300 }] indefinite indefinite
leaves_nothing "TRAFFIC CLIENT_CLOSED: a report due" [event $FILTER_CLOSE]
assert {$static::MIDEYE_SHIELD_vp_rep_due == $::NOW_SECONDS + 1} "TRAFFIC CLIENT_CLOSED: the next report check is set"
rename CLAIM_AND_SEND_DUE_REPORT CLAIM_AND_SEND_DUE_REPORT_real
proc CLAIM_AND_SEND_DUE_REPORT {now} { error "synthetic failure" }
unset -nocomplain ::static::MIDEYE_SHIELD_vp_rep_due
leaves_nothing "TRAFFIC CLIENT_CLOSED: a report due, the claim throws" [event $FILTER_CLOSE]
rename CLAIM_AND_SEND_DUE_REPORT ""
rename CLAIM_AND_SEND_DUE_REPORT_real CLAIM_AND_SEND_DUE_REPORT

# The one name FILTER's request check keeps: the breaker identity, which a later request of the connection reads.
assert {[llength $::CONN] == 2 && [lindex $::CONN 0] eq "ms_vpatch_net" && [lindex $::CONN 1] eq "/Common/vs_test 203.0.113."} "FILTER keeps only the breaker identity across events: $::CONN"

finish
