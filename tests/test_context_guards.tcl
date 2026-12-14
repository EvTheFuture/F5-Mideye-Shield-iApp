# An iRule command that throws inside HTTP_REQUEST costs only the context it
# was building, never the event: the fingerprint is the point. Only a throw
# outside every context loses the event, and that is said as a warning.
source [file join [file dirname [info script]] fp_harness.tcl]

set ::ENQUEUED [list]
proc ENQUEUE_TRAFFIC {event_json} { lappend ::ENQUEUED $event_json }
set ::DEBUGS   [list]
set ::WARNINGS [list]
proc LOG_DEBUG   {args} { lappend ::DEBUGS   [join $args] }
proc LOG_WARNING {args} { lappend ::WARNINGS [join $args]; throws LOG_WARNING }

proc clock {sub args} {
    switch -- $sub {
        seconds { return 1786000000 }
        format  { return "2026-08-13T09:00:00+0200" }
    }
}

# Every stubbed command throws when its name is in ::THROWS.
set ::THROWS [list]
set ::THROWN 0
proc throws {name} { if { [lsearch -exact $::THROWS $name] >= 0 } { incr ::THROWN; error "ERR_VAL" } }
# A table command throws by its subcommand, as HTTP::header does: "table lookup".
rename table table_model
proc table {args} { throws "table [lindex $args 0]"; return [uplevel 1 [linsert $args 0 table_model]] }
# TMOS refuses every request read once the iRule has answered.
set ::RESPONDED [list]
set ::ORDER [list]
set ::HTTP_VERSION 1.1
proc after_respond {} { if { $::RESPONDED ne {} } { error "Can't call after responding - ERR_NOT_SUPPORTED" } }
namespace eval IP {
    proc client_addr {} { throws IP::client_addr; return "203.0.113.7" }
    proc ttl {} { throws IP::ttl; return 64 }
}
namespace eval SSL { proc cipher {args} { throws SSL::cipher; return "ECDHE-RSA-AES128-GCM-SHA256" } }
namespace eval TCP { proc rtt {} { throws TCP::rtt; return 320 } }
proc virtual {sub args} { throws "virtual name"; return /Common/vs_test }
namespace eval HTTP {
    proc cookie {args} { after_respond; throws HTTP::cookie; return "0c7f2a9d5e3b4816a1f0d9c8b7e6a5d4" }
    proc method  {} { after_respond; throws HTTP::method;  return "GET" }
    proc version {} { after_respond; lappend ::ORDER version; throws HTTP::version; return $::HTTP_VERSION }
    proc request_num {} { after_respond; throws HTTP::request_num; return 1 }
    proc host    {} { after_respond; throws HTTP::host;    return "example.com" }
    proc path    {} { after_respond; throws HTTP::path;    return "/login" }
    proc uri     {} { after_respond; throws HTTP::uri;     return "/login?next=x" }
    proc status  {} { throws HTTP::status;  return 404 }
    proc header {args} {
        after_respond
        throws HTTP::header
        throws "HTTP::header [lindex $args 0]"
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

# A fresh connection from a client not seen before each time: the full shape,
# so every context is built. old selects the shape an API that rejects the new
# one is sent.
proc fire {throwing {old 0}} {
    set ::THROWS   [list $throwing]
    set ::THROWN   0
    array unset ::TBL
    old_shape_reread
    if { $old } { table set MIDEYE_SHIELD_TRAFFIC_OLD_SHAPE 1 }
    set ::ENQUEUED [list]
    set ::DEBUGS   [list]
    set ::WARNINGS [list]
    uplevel #0 {
        unset -nocomplain ms_traffic_reported
        set ms_traffic_ja3 "cd08e31494f9531f560d64c695473da9"
        set ms_traffic_ja4 "t13d1516h2_8daaf6152771_e5627efa2ab1"
        set ms_traffic_tls_version "TLSv1.3"
        set ms_traffic_alpn "h2"
    }
    uplevel #0 $::EVENT_BODY(HTTP_REQUEST)
    uplevel #0 $::EVENT_BODY(HTTP_RESPONSE)
}
proc event {} { return [lindex $::ENQUEUED 0] }
proc debugged {pat} { expr { [lsearch -glob $::DEBUGS $pat] >= 0 } }

# --- nothing throws: the full shape, as a baseline for the cuts below ---------
fire {}
assert {[llength $::ENQUEUED] == 1}                            "baseline: one event"
assert {[string match {*"headers":*} [event]]}                 "baseline: header names"
assert {[string match {*"httpVersion":"HTTP/1.1"*} [event]]}   "baseline: HTTP version"
assert {[string match {*"uri":"/login?next=x"*} [event]]}      "baseline: uri"
assert {[string match {*"host":"example.com"*} [event]]}       "baseline: host"
assert {[string match {*"tcpContext":\{"ttl":64,"rttMs":10.0\}*} [event]]}  "baseline: TTL and round trip"
assert {[string match {*"sessionHash":*} [event]]}             "baseline: session hash"

# --- HTTP::header throws: httpContext keeps what came before it ----------------
fire {HTTP::header}
assert {[llength $::ENQUEUED] == 1}                              "a header throw still enqueues the event"
assert {[string match {*"ja4":*} [event]]}                       "with the JA4"
assert {[string match {*"method":"GET"*} [event]]}               "and the method built before the throw"
assert {![string match {*"headers":*} [event]]}                  "without the header names"
assert {[string match {*"host":"example.com"*} [event]]}         "and the host is untouched"
assert {[string match {*"uri":"/login?next=x"*} [event]]}        "and so is the uri"
assert {[debugged "*httpContext cut short*"]}                    "the cut is logged at debug level"
assert {[llength $::WARNINGS] == 0}                              "and not as a loss"

# --- one header subcommand throws: httpContext keeps what came before it ------------
fire {HTTP::header exists}
assert {[llength $::ENQUEUED] == 1}                              "a header exists throw still enqueues the event"
assert {[string match {*"method":"GET"*} [event]]}               "with the method built before the throw"
assert {![string match {*"userAgent":*} [event]]}                "without the user agent"
assert {![string match {*"headers":*} [event]]}                  "and without the header names"
assert {[string match {*"host":"example.com"*} [event]]}         "the host is untouched"
assert {[string match {*"ja4":*} [event]]}                       "and so is the TLS context"
assert {[string match {*"ttl":64*} [event]]}                     "and the TCP context"
assert {[debugged "*httpContext cut short*"]}                    "the cut is logged at debug level"
assert {[llength $::WARNINGS] == 0}                              "and not as a loss"

fire {HTTP::header value}
assert {[llength $::ENQUEUED] == 1}                              "a header value throw still enqueues the event"
assert {[string match {*"method":"GET"*} [event]]}               "with the method built before the throw"
assert {![string match {*"userAgent":*} [event]]}                "without the user agent"
assert {![string match {*"headers":*} [event]]}                  "and without the header names"
assert {[string match {*"host":"example.com"*} [event]]}         "the host is untouched"
assert {[string match {*"ja4":*} [event]]}                       "and so is the TLS context"
assert {[string match {*"ttl":64*} [event]]}                     "and the TCP context"
assert {[debugged "*httpContext cut short*"]}                    "the cut is logged at debug level"
assert {[llength $::WARNINGS] == 0}                              "and not as a loss"

fire {HTTP::header names}
assert {[llength $::ENQUEUED] == 1}                              "a header names throw still enqueues the event"
assert {[string match {*"userAgent":"probe/1"*} [event]]}        "with the user agent read before the throw"
assert {![string match {*"headers":*} [event]]}                  "without the header names"
assert {![string match {*"httpVersion":*} [event]]}              "and without the HTTP version"
assert {[string match {*"host":"example.com"*} [event]]}         "the host is untouched"
assert {[string match {*"ja4":*} [event]]}                       "and so is the TLS context"
assert {[string match {*"ttl":64*} [event]]}                     "and the TCP context"
assert {[debugged "*httpContext cut short*"]}                    "the cut is logged at debug level"
assert {[llength $::WARNINGS] == 0}                              "and not as a loss"

# --- table lookup throws ----------------------------------------------------------
fire {table lookup}
assert {$::THROWN > 0}                                         "the stub threw"
assert {[llength $::ENQUEUED] == 1}                              "a table lookup throw still enqueues the event"
assert {[string match {*"headers":*} [event]]}                   "with the header names"
assert {[string match {*"ja4":*} [event]]}                       "and the TLS context"
assert {[string match {*"ttl":64*} [event]]}                     "and the TCP context"
assert {[llength $::WARNINGS] == 0}                              "and not as a loss"

# --- HTTP::version throws: only the version is missing ---------------------------
fire {HTTP::version}
assert {[llength $::ENQUEUED] == 1}                              "a version throw still enqueues the event"
assert {[string match {*"headers":*} [event]]}                   "with the header names"
assert {![string match {*"httpVersion":*} [event]]}              "without the HTTP version"

# --- HTTP::host throws: the event goes without a host, and keeps the rest ---------
fire {HTTP::host}
assert {[llength $::ENQUEUED] == 1}                              "a host throw still enqueues the event"
assert {![string match {*"host":*} [event]]}                     "without a host"
assert {[string match {*"uri":"/login?next=x"*} [event]]}        "with the uri"
assert {[string match {*"method":"GET"*} [event]]}               "and the method"
assert {[string match {*"destination":\{"application":\{"id":"/Common/vs_test"\}\}*} [event]]} "and the destination names the Virtual Server, not the host"

# --- HTTP::uri throws: the event goes without a uri, and keeps the rest -----------
fire {HTTP::uri}
assert {[llength $::ENQUEUED] == 1}                              "a uri throw still enqueues the event"
assert {![string match {*"uri":*} [event]]}                      "without a uri"
assert {[string match {*"host":"example.com"*} [event]]}         "with the host"
assert {[string match {*"method":"GET"*} [event]]}               "and the method"

# --- HTTP::method throws: host and uri are read first and survive ----------------
fire {HTTP::method}
assert {[llength $::ENQUEUED] == 1}                              "a method throw still enqueues the event"
assert {[string match {*"httpContext":\{"host":"example.com","uri":"/login?next=x"*} [event]]} "with the host and uri"
assert {![string match {*"method":*} [event]]}                   "without the method"
assert {[string match {*"tlsContext":*} [event]]}                "with the TLS context"

# --- old shape, HTTP::host throws: the old shape never reads it ------------------
fire {HTTP::host} 1
assert {$::THROWN == 0 && [string match {*"application":\{"id":"/Common/vs_test"\}*} [event]]} \
    "old shape: a host throw changes nothing, the Virtual Server names the application"

# --- virtual name throws: the event loses only the Virtual Server ------------------
fire {virtual name}
assert {[llength $::ENQUEUED] == 1}                              "a Virtual Server name throw still enqueues the event"
assert {![string match {*"destination":*} [event]]}              "without a destination"
assert {[string match {*"httpContext":\{"host":"example.com"*} [event]]} "with the HTTP context"
fire {virtual name} 1
assert {[llength $::ENQUEUED] == 1}                              "old shape: a Virtual Server name throw still enqueues the event"
assert {[string match {*"destination":\{"resource":\{"id":"/login"\},"statusCode":404\}*} [event]]} \
    "old shape: the destination keeps the path"
assert {![debugged "*cut short*"]}                               "old shape: and no cut is logged"

# --- old shape, HTTP::method throws: no HTTP context at all, the rest intact -----
fire {HTTP::method} 1
assert {[llength $::ENQUEUED] == 1}                              "old shape: a method throw still enqueues the event"
assert {![string match {*"httpContext":*} [event]]}              "old shape: without an HTTP context"
assert {[string match {*"tlsContext":*} [event]]}                "old shape: with the TLS context"
assert {[string match {*"destination":*} [event]]}               "old shape: and the destination"

# --- old shape, HTTP::path throws: a known rejection (F5 ID 1407885), not a cut --
fire {HTTP::path} 1
assert {[llength $::ENQUEUED] == 1}                              "old shape: a path throw still enqueues the event"
assert {[string match {*"application":{"id":"/Common/vs_test"}*} [event]]} "old shape: with the Virtual Server"
assert {![string match {*"resource":*} [event]]}                 "old shape: without a resource"
assert {![debugged "*cut short*"]}                               "old shape: and no cut is logged: the rejection is expected"

# --- old shape, the path's escape throws: the destination keeps the Virtual Server --
rename _JSON_ESCAPE _JSON_ESCAPE_REAL
proc _JSON_ESCAPE {value} {
    if { $value eq "/login" } { throws "_JSON_ESCAPE path" }
    return [_JSON_ESCAPE_REAL $value]
}
fire {_JSON_ESCAPE path} 1
rename _JSON_ESCAPE ""
rename _JSON_ESCAPE_REAL _JSON_ESCAPE
assert {[llength $::ENQUEUED] == 1}                              "old shape: an escape throw on the path still enqueues the event"
assert {[string match {*"destination":\{"application":\{"id":"/Common/vs_test"\},"statusCode":404\}*} [event]]} \
    "old shape: the destination keeps the Virtual Server and the status"
assert {[debugged "*destination cut short*"]}                    "old shape: the cut is logged"

# --- the new shape never calls HTTP::path -------------------------------------------
fire {HTTP::path}
assert {[string match {*"uri":"/login?next=x"*} [event]]}        "a path throw changes nothing in the new shape"

# --- SSL::cipher throws (a plaintext Virtual Server): the TLS context loses only it --
fire {SSL::cipher}
assert {[llength $::ENQUEUED] == 1}                              "a cipher throw still enqueues the event"
assert {[string match {*"ja4":*} [event]]}                       "with the JA4"
assert {![string match {*"cipherSuite":*} [event]]}              "without the cipher suite"

# --- IP::ttl throws: the tcpContext keeps the round trip ---------------------------
fire {IP::ttl}
assert {[llength $::ENQUEUED] == 1}                              "a TTL throw still enqueues the event"
assert {[string match {*"tcpContext":\{"rttMs":10.0\}*} [event]]} "with the round trip and no TTL"
assert {[string match {*"headers":*} [event]]}                   "and with the rest of the event"
assert {[llength $::WARNINGS] == 0}                              "and is not a loss"

# --- TCP::rtt throws: the tcpContext keeps the TTL --------------------------------
fire {TCP::rtt}
assert {[llength $::ENQUEUED] == 1}                              "a round-trip throw still enqueues the event"
assert {[string match {*"tcpContext":\{"ttl":64\}*} [event]]}  "with the TTL and no round trip"
assert {[llength $::WARNINGS] == 0}                              "and is not a loss"

# --- HTTP::request_num throws: no handshake time, the rest stays ------------------
fire {HTTP::request_num}
assert {[llength $::ENQUEUED] == 1}                              "a request-number throw still enqueues the event"
assert {![string match {*handshakeMs*} [event]] && [string match {*"headers":*} [event]]}     "without a handshake time and with the rest of the event"
assert {[llength $::WARNINGS] == 0}                              "and is not a loss"

# --- HTTP::cookie throws: the event goes without a session hash, silently -------
fire {HTTP::cookie}
assert {[llength $::ENQUEUED] == 1}                              "a cookie throw still enqueues the event"
assert {![string match {*"sessionHash"*} [event]]}              "without a session hash"
assert {[string match {*"headers":*} [event]]}                   "and with the rest of the event"
assert {[llength $::WARNINGS] == 0 && [llength $::DEBUGS] == 0}  "and nothing is logged: the error could name the cookie"

# --- a throw outside every context: the event is lost, and said so --------------
fire {IP::client_addr}
assert {[llength $::ENQUEUED] == 0}                              "no address, no event"
assert {[lsearch -glob $::WARNINGS "*capture failed*"] >= 0}     "and the loss is a warning"

# --- a later request on the same connection keeps trying the full shape ----------
fire {HTTP::header}
set ::THROWS [list]; set ::ENQUEUED [list]
uplevel #0 $::EVENT_BODY(HTTP_REQUEST)
uplevel #0 $::EVENT_BODY(HTTP_RESPONSE)
assert {[llength $::ENQUEUED] == 1}                              "the next request enqueues"
assert {![string match {*"headers":*} [event]]}                  "as the slim shape: the cut event still counted as reported"

# --- HTTP::status throws: the event is reported, without a status ----------------
fire {HTTP::status}
assert {[llength $::ENQUEUED] == 1}                              "a throwing HTTP::status keeps the event"
assert {![string match {*"statusCode":*} [event]]}               "and costs only the status"
assert {[llength $::WARNINGS] == 0}                              "silently: the status is a context, not the event"

# --- TRAFFIC checks the request against the rule set, after it read it -----------------
# The stubs stand in for FILTER's procs: what they answer and in what order is the test.
namespace eval HTTP {
    proc respond {args} { throws HTTP::respond; lappend ::RESPONDED $args }
    proc has_responded {} { throws HTTP::has_responded; return [expr { $::RESPONDED ne {} }] }
}
# What the check counts and logs when it fails.
set ::VP_COUNTED [list]
set ::VP_LOGGED [list]
proc _COUNT_VPATCH {stat} { lappend ::VP_COUNTED $stat }
proc _LOG_THROTTLED {args} { throws _LOG_THROTTLED; lappend ::VP_LOGGED $args }
proc _BUILD_BYTE_STRING {text} { return $text }
proc _UPPER_CASE {text} { return GET }
set ::REFUSES 1
proc READ_AND_EVALUATE_REQUEST {args} { throws READ_AND_EVALUATE_REQUEST; return m }
proc APPLY_MATCHES {now matches} {
    lappend ::ORDER apply
    if { $::REFUSES } { HTTP::respond 403 content "" noserver }
    return $::REFUSES
}
set ::REPORTED [list]
proc REPORT_EVENT {pend status} { throws REPORT_EVENT; lappend ::REPORTED [list $pend $status] }
set static::MIDEYE_SHIELD_vp_idx_until [expr { 1786000000 + 100 }]
set static::MIDEYE_SHIELD_vp_idx_exact(/login) 1
# FILTER is not loaded here: the lookup finds the one held exact path.
proc _FIND_CANDIDATE_RULES {resolved waypoints} {
    if { [info exists ::static::MIDEYE_SHIELD_vp_idx_exact([lindex $resolved 0])] } { return 0 }
    return {}
}
set static::MIDEYE_SHIELD_vpatch_vs(/Common/vs_test) 1
set static::MIDEYE_SHIELD_traffic_enabled 1

# One request through the real HTTP_REQUEST, on a fresh connection as fire sets it up.
# throwing names the stubs that throw, for this request only.
proc fire_all {{throwing {}}} {
    array unset ::TBL
    old_shape_reread
    set ::RESPONDED [list]
    set ::REPORTED [list]
    set ::ORDER [list]
    set ::VP_COUNTED [list]; set ::VP_LOGGED [list]
    set ::THROWS $throwing
    uplevel #0 {
        unset -nocomplain ms_traffic_pend ms_traffic_shed ms_traffic_reported
        set ms_traffic_ja3 "cd08e31494f9531f560d64c695473da9"
        set ms_traffic_ja4 "t13d1516h2_8daaf6152771_e5627efa2ab1"
        set ms_traffic_tls_version "TLSv1.3"
        set ms_traffic_alpn "h2"
    }
    set code [catch { run_handlers MIDEYE_SHIELD_TRAFFIC HTTP_REQUEST } msg]
    set ::THROWS [list]
    return $code
}
set refused_403 [list {403 content {} noserver}]

fire_all
assert {$::RESPONDED eq $refused_403 && [llength $::REPORTED] == 1 && [lindex $::REPORTED 0 1] == 403 && ![info exists ::ms_traffic_pend]} "a refused request is reported at once, with status 403"
assert {[string match {*"uri":"/login?next=x"*} [lindex $::REPORTED 0 0]] && [string match {*"method":"GET"*} [lindex $::REPORTED 0 0]]} "and with the request fields TRAFFIC read before the refusal"
assert {[lsearch $::ORDER version] >= 0 && [lsearch $::ORDER version] < [lsearch $::ORDER apply]} "TRAFFIC reads the request before the check"
assert {[llength [info vars ::ms_vp_*]] == 0} "and the check leaves nothing behind"

set ::REFUSES 0
fire_all
assert {$::RESPONDED eq {} && $::REPORTED eq {} && [info exists ::ms_traffic_pend]} "a request the check lets through is held for its response"
set ::REFUSES 1

set ::HTTP_VERSION 2
fire_all
assert {$::RESPONDED eq $refused_403 && [llength $::REPORTED] == 1 && [lindex $::REPORTED 0 1] eq {}} "HTTP/2: the event goes at once without a status, and a refusal does not report it twice"
set ::HTTP_VERSION 1.1

fire_all READ_AND_EVALUATE_REQUEST
assert {$::RESPONDED eq {} && [info exists ::ms_traffic_pend]} "a throw in the check keeps the traffic event"
assert {$::VP_COUNTED eq {stat_vp_eval_errors} && [llength $::VP_LOGGED] == 1} "and an unanswered request that fails its check is counted and logged once"

assert {[fire_all REPORT_EVENT] == 0 && $::RESPONDED eq $refused_403 && [llength [info vars ::ms_vp_*]] == 0} "a throw in the refusal report keeps the 403, ends the event normally and leaves nothing behind"

# Another iRule, at a priority below 100, answers first. On TMOS 21.1 every request read then throws.
set ::EVENT_BODY(MIDEYE_SHIELD_TRAFFIC,HTTP_REQUEST,50) {HTTP::respond 301 Location https://example.com/}
set ::ENQUEUED [list]; set ::WARNINGS [list]
set early_code [fire_all]
unset ::EVENT_BODY(MIDEYE_SHIELD_TRAFFIC,HTTP_REQUEST,50)
assert {$early_code == 0} "an earlier answer: TRAFFIC's handler ends normally, no read throws out of it"
assert {$::RESPONDED eq {{301 Location https://example.com/}}} "and TRAFFIC adds no answer of its own"
assert {[llength [info vars ::ms_vp_*]] == 0} "and the check leaves nothing behind"
assert {$::VP_COUNTED eq {} && $::VP_LOGGED eq {}} "an answered request is not checked: no error counted, nothing logged"
assert {[llength $::REPORTED] == 1 && ![info exists ::ms_traffic_pend]} "the traffic event goes at once, as no version could be read"
set early_event [lindex $::REPORTED 0 0]
assert {[string match {*"ipAddress":"203.0.113.7"*} $early_event] && [string match {*"tlsContext":*} $early_event]} "with what was read before the answer"
foreach field {uri host method headers httpVersion sessionHash resource} {
    assert {![string match "*\"$field\":*" $early_event]} "and without $field, which is read after it"
}

# HTTP::has_responded itself throws: the request is taken as not answered and checked, as before.
assert {[fire_all HTTP::has_responded] == 0 && $::RESPONDED eq $refused_403 && [llength $::REPORTED] == 1} "has_responded throws on an open request: it is checked and refused"
set ::EVENT_BODY(MIDEYE_SHIELD_TRAFFIC,HTTP_REQUEST,50) {HTTP::respond 301 Location https://example.com/}
set early_code [fire_all HTTP::has_responded]
unset ::EVENT_BODY(MIDEYE_SHIELD_TRAFFIC,HTTP_REQUEST,50)
assert {$early_code == 0 && $::VP_COUNTED eq {stat_vp_eval_errors}} "has_responded throws on an answered request: the check runs as today and counts its error"

# One request on a connection that still holds an event, as an earlier request left it.
proc fire_held {} {
    set ::RESPONDED [list]; set ::REPORTED [list]
    set ::THROWS [list]
    set code [catch { run_handlers MIDEYE_SHIELD_TRAFFIC HTTP_REQUEST } msg]
    return $code
}
set held_event [list {{"uri":"/earlier"}} {} {} {} {}]

# Reporting is turned off after a request is held: the next, refused request does not report the earlier one as 403.
fire_all
set ::REFUSES 0
fire_all
set ::REFUSES 1
set static::MIDEYE_SHIELD_traffic_enabled 0
assert {[fire_held] == 0 && $::RESPONDED eq $refused_403 && $::REPORTED eq {} && [info exists ::ms_traffic_pend]} "reporting off: a refusal does not report a held event with 403, and leaves it held"
set static::MIDEYE_SHIELD_traffic_enabled 1
set ::ms_traffic_shed 1
assert {[fire_held] == 0 && $::RESPONDED eq $refused_403 && $::REPORTED eq {} && [info exists ::ms_traffic_pend]} "a shed connection: a refusal does not report a held event with 403, and leaves it held"
unset -nocomplain ::ms_traffic_shed ::ms_traffic_pend

# A throwing log line costs only the line: the event ends normally and the check still runs.
set ::ms_traffic_pend $held_event
set ::THROWS [list]
set ::RESPONDED [list]; set ::REPORTED [list]
set ::THROWS {REPORT_EVENT _LOG_THROTTLED LOG_WARNING}
set code [catch { run_handlers MIDEYE_SHIELD_TRAFFIC HTTP_REQUEST } msg]
set ::THROWS [list]
assert {$code == 0 && $::RESPONDED eq $refused_403} "a throwing warning after a failed report of the held event still ends the event and checks the request"
unset -nocomplain ::ms_traffic_pend
assert {[fire_all {IP::client_addr _LOG_THROTTLED LOG_WARNING}] == 0 && $::RESPONDED eq $refused_403} "a throwing warning after a lost event still ends the event and checks the request"

set static::MIDEYE_SHIELD_traffic_enabled 0
fire_all
assert {$::RESPONDED eq $refused_403 && $::REPORTED eq {} && ![info exists ::ms_traffic_pend]} "traffic off: still checked, no traffic event"
set static::MIDEYE_SHIELD_traffic_enabled 1
set ::ms_traffic_shed 1
set ::RESPONDED [list]; set ::REPORTED [list]; set ::ORDER [list]
uplevel #0 {unset -nocomplain ms_traffic_pend}
run_handlers MIDEYE_SHIELD_TRAFFIC HTTP_REQUEST
assert {$::RESPONDED eq $refused_403 && $::REPORTED eq {} && ![info exists ::ms_traffic_pend]} "a shed connection: still checked, no traffic event"
unset -nocomplain ::ms_traffic_shed

finish
