# A TMM command that throws inside HTTP_REQUEST costs the request its check,
# never the request: it passes, one error is counted, and the log holds the
# fixed text. test_command_coverage.tcl requires a case here for each command
# MIDEYE_SHIELD_FILTER calls.
source [file join [file dirname [info script]] filter_event_harness.tcl]

# The control: with nothing throwing, the guard request is refused on its second arrival.
fresh_tmm
hold_guard_rules
send_request GET $::GUARD_TARGET $::GUARD_HEADERS
assert {$::RESPONDED eq {} && [tmm_count stat_vp_refused] == 0} "control: the first arrival in a rate window is counted, not refused"
send_request GET $::GUARD_TARGET $::GUARD_HEADERS
assert {$::RESPONDED eq {{403 content {} noserver}} && [tmm_count stat_vp_eval_errors] == 0} "control: the second arrival is refused"

# The guard request with cmd throwing, and what must hold after it.
proc fire_filter {cmd} {
    if { $cmd eq "HTTP::version" } {
        # Read for the answer only: a throw means the version is not known, so the 403 goes out as for HTTP/2.
        set escaped [send_guard_request $cmd]
        assert {$escaped == 0 && $::RESPONDED eq {{403 content {} noserver}} && $::RESPOND_HEADERS eq {{}} && $::EVENT_CALLS eq {}} "$cmd: the request is still refused, with no Connection header and no event call"
        assert {[tmm_count stat_vp_refused] == 1 && [tmm_count stat_vp_eval_errors] == 0 && [logged_count *ERR_VAL*] == 0} "$cmd: counted as refused, no error, nothing logged"
        return
    }
    if { $cmd eq "event HTTP_REQUEST" } {
        # The command follows the answer: a throw leaves the 403 and the count as they are.
        set escaped [send_guard_request $cmd]
        assert {$escaped == 0 && $::RESPONDED eq {{403 content {} noserver}} && $::RESPOND_HEADERS eq {{Connection close}}} "$cmd: the request is still refused with Connection close"
        assert {[tmm_count stat_vp_refused] == 1 && [tmm_count stat_vp_eval_errors] == 0 && [logged_count *ERR_VAL*] == 0} "$cmd: counted as refused, no error, nothing logged"
        return
    }
    set escaped [send_guard_request $cmd]
    assert {$escaped == 0} "$cmd: no error leaves the event"
    assert {[tmm_count stat_vp_eval_errors] == 1} "$cmd: one error is counted"
    assert {$::RESPONDED eq {} && [tmm_count stat_vp_refused] == 0} "$cmd: the request is not answered"
    # The log throttle reads the same table, so a failing table lookup silences it too.
    set expected_logs 1
    if { $cmd eq "table lookup" } { set expected_logs 0 }
    assert {[logged_count "WARNING virtual patching: a request passed unchecked after an error"] == $expected_logs} "$cmd: the fixed text is logged when the log can be reached"
    assert {[logged_count *ERR_VAL*] == 0} "$cmd: the error text is not logged"
    assert {[event_leftovers] eq {}} "$cmd: nothing is left behind"
    if { $cmd eq "IP::client_addr" || $cmd eq "table add" } {
        assert {[tmm_count stat_vp_breaker_errors] >= 1} "$cmd: the denominator's failure is counted"
    }
}

fire_filter {HTTP::uri}
fire_filter {HTTP::method}
fire_filter {HTTP::header names}
fire_filter {HTTP::header values}
fire_filter {HTTP::respond}
fire_filter {event HTTP_REQUEST}
fire_filter {HTTP::version}
fire_filter {IP::client_addr}
fire_filter {table lookup}
fire_filter {table add}
fire_filter {table incr}

# A Block match with cmd throwing in the breaker: the request passes in
# Monitor, never refused and never unchecked.
proc fire_breaker {cmd} {
    fresh_tmm
    hold_json_rules [list [json_rule vp-0001 block [list [c_path prefix /p]]]]
    send_request GET /other [list] 198.18.1.1
    set ::RESPONDED [list]
    set ::LOGS [list]
    array unset ::static::MIDEYE_SHIELD_tmm_n
    set ::THROWS [list $cmd]
    set escaped [send_request GET /p [list] 198.18.1.1]
    assert {$escaped == 0} "breaker $cmd: no error leaves the event"
    assert {[tmm_count stat_vp_eval_errors] == 0} "breaker $cmd: the request was checked"
    assert {$::RESPONDED eq {} && [tmm_count stat_vp_refused] == 0} "breaker $cmd: the request is not answered"
    assert {[tmm_count stat_vp_monitor_matched] == 1} "breaker $cmd: it counts as a Monitor match"
    assert {[tmm_count stat_vp_breaker_errors] >= 1} "breaker $cmd: the error is counted"
    set expected_logs 1
    if { $cmd eq "table lookup" } { set expected_logs 0 }
    assert {[logged_count "WARNING virtual patching: a Block match passed in Monitor after a breaker error"] == $expected_logs} "breaker $cmd: the fixed text is logged when the log can be reached"
    assert {[logged_count *ERR_VAL*] == 0} "breaker $cmd: the error text is not logged"
    assert {[event_leftovers] eq {}} "breaker $cmd: nothing is left behind"
}

fire_breaker {table lookup}
fire_breaker {table add}
fire_breaker {table keys}
fire_filter {virtual name}
fire_breaker {IP::client_addr}

fresh_tmm
hold_json_rules [list [json_rule vp-0002 monitor [list [c_path prefix /p]]]]
set ::THROWS {IP::client_addr}
assert {[send_request GET /p {}] == 0 && [tmm_count stat_vp_monitor_matched] == 1 && [tmm_count stat_vp_eval_errors] == 0} "report count IP::client_addr: the Monitor match stands"
assert {$::RESPONDED eq {} && $::static::MIDEYE_SHIELD_vp_rep_n(lost) == 1 && [event_leftovers] eq {}} "report count IP::client_addr: counted in lost.counters, nothing left behind"
set ::THROWS [list]

fresh_tmm
hold_json_rules [list [json_rule vp-0001 block [list [c_path prefix /p]]] [json_rule vp-0002 monitor [list [c_path prefix /p]]]]
rename _COUNT_REPORT_MATCHES _COUNT_REPORT_MATCHES__real
proc _COUNT_REPORT_MATCHES {args} { error "ERR_VAL" }
catch { send_request GET /p {} }
rename _COUNT_REPORT_MATCHES ""
rename _COUNT_REPORT_MATCHES__real _COUNT_REPORT_MATCHES
assert {$::RESPONDED eq {{403 content {} noserver}} && [tmm_count stat_vp_refused] == 1 && [tmm_count stat_vp_eval_errors] == 0} "report count failure: the Block match still refuses"
assert {$::static::MIDEYE_SHIELD_vp_rep_n(lost) == 2 && [logged_count *ERR_VAL*] == 0} "report count failure: counted in lost.counters, the error text is not logged"

fresh_tmm
hold_json_rules [list [json_rule vp-0001 monitor [list [c_path prefix /p]]] [json_rule vp-0002 monitor [list [c_path prefix /p]]] [json_rule vp-0003 monitor [list [c_path prefix /p]]]]
set ::static::MIDEYE_SHIELD_vp_rep_hits_size 1024
set ::static::MIDEYE_SHIELD_vp_rep_addresses_size 0
set ::static::MIDEYE_SHIELD_vp_rep_over_size 1
set ::static::MIDEYE_SHIELD_vp_rep_over([list vp-0002 monitor]) not-a-count
catch { send_request GET /p {} }
assert {[info exists ::static::MIDEYE_SHIELD_vp_rep_over([list vp-0001 monitor])] && $::static::MIDEYE_SHIELD_vp_rep_over([list vp-0001 monitor]) == 1} "report count throws part-way: the match before it is counted"
assert {$::static::MIDEYE_SHIELD_vp_rep_n(lost) == 2 && [logged_count *ERR_VAL*] == 0} "report count throws part-way: only the match that threw and the one after it are lost"

fresh_tmm
hold_json_rules [list [json_rule vp-0001 monitor [list [c_path prefix /p]]] [json_rule vp-0002 monitor [list [c_path prefix /p]]] [json_rule vp-0003 monitor [list [c_path prefix /p]]]]
set ::static::MIDEYE_SHIELD_vp_rep_hits_size 1024
set ::static::MIDEYE_SHIELD_vp_rep_addresses_size 0
set ::static::MIDEYE_SHIELD_vp_rep_over_size 200
set ::static::MIDEYE_SHIELD_vp_rep_over([list vp-0002 monitor]) not-a-count
catch { send_request GET /p {} }
assert {$::static::MIDEYE_SHIELD_vp_rep_n(lost) == 3} "report count throws after a match lost at the entry cap: that match is lost once"

# The stale-entry write of a trip fails on the 20th hit.
fresh_tmm
hold_json_rules [list [json_rule vp-0001 block [list [c_path prefix /p]]] [json_rule vp-0002 monitor [list [c_path prefix /p]]]]
table set -subtable MIDEYE_SHIELD_vp_demoted vp-0001 "[expr { $::NOW - 10 }] 5" 3600 3600
for { set n 0 } { $n <= 18 } { incr n } { send_from_network $n /p }
assert {[tmm_count stat_vp_refused] == 19} "table set: 19 hits are refused"
set ::RESPONDED [list]
array unset ::static::MIDEYE_SHIELD_tmm_n
set ::THROWS [list "table set"]
set escaped [send_from_network 19 /p]
assert {$escaped == 0 && [tmm_count stat_vp_eval_errors] == 0} "table set: no error leaves the event"
assert {$::RESPONDED eq {} && [tmm_count stat_vp_monitor_matched] == 1 && [tmm_count stat_vp_breaker_errors] == 1} "table set: the 20th request passes in Monitor and one breaker error is counted"
assert {[event_leftovers] eq {}} "table set: nothing is left behind"


# --- CLIENT_CLOSED: the report check -----------------------------------------------------
# A close that reaches the claim and the send with the commands in cmds throwing.
set ::SENT [list]
proc http_req {reqargs} {
    array set o $reqargs
    if { $o(-method) eq "POST" } { lappend ::SENT $o(-body); return 202 }
    upvar 1 $o(-rbody) body $o(-rheaders) headers
    set body ""
    set headers {}
    return 304
}
proc fire_close {cmds} {
    fresh_tmm
    set ::static::MIDEYE_SHIELD_api_base_url "https://shield.example.com/api/v2"
    set ::static::MIDEYE_SHIELD_traffic_sensor_id "bigip-lab-1"
    table set -subtable MIDEYE_SHIELD token tok-1 indefinite
    unset ::static::MIDEYE_SHIELD_vp_rep_due
    set ::NOW 1786000230
    set ::static::MIDEYE_SHIELD_vp_next_due [expr { $::NOW + 100 }]
    table set -subtable MIDEYE_SHIELD_vp_rep next 1785999900 indefinite indefinite
    set ::SENT [list]
    set ::THROWS $cmds
    set escaped [close_connection]
    set ::THROWS [list]
    assert {$escaped == 0} "close with $cmds: no error leaves the event"
    assert {[logged_count *ERR_VAL*] == 0} "close with $cmds: the error text is not logged"
    assert {[event_leftovers] eq {}} "close with $cmds: nothing is left behind"
}
fire_close {}
assert {[llength $::SENT] == 1} "close control: the due window is sent"
foreach cmds {{table add} {table lookup} {table set} {table incr} {table keys} {table delete} {{table set} {table delete}}} {
    fire_close $cmds
}

# Another iRule, at a priority below TRAFFIC's 100, answers first: on TMOS 21.1 every request read then throws.
# The request is answered, so nothing passed unchecked: no error counted, nothing logged, no rate count taken.
proc send_answered_first {} {
    set ::EVENT_BODY(MIDEYE_SHIELD_TRAFFIC,HTTP_REQUEST,50) {HTTP::respond 301 Location https://example.com/}
    set escaped [send_request GET $::GUARD_TARGET $::GUARD_HEADERS]
    unset ::EVENT_BODY(MIDEYE_SHIELD_TRAFFIC,HTTP_REQUEST,50)
    return $escaped
}
fresh_tmm
hold_guard_rules
assert {[send_answered_first] == 0} "answered before TRAFFIC: no error leaves the event"
assert {$::RESPONDED eq {{301 Location https://example.com/}} && [tmm_count stat_vp_refused] == 0} "answered before TRAFFIC: only that answer is sent"
assert {[tmm_count stat_vp_eval_errors] == 0 && [logged_count "WARNING virtual patching*"] == 0} "answered before TRAFFIC: no error counted, nothing logged"
assert {![info exists ::static::MIDEYE_SHIELD_vp_rep_evaluated]} "answered before TRAFFIC: the request is not counted as evaluated"
assert {[event_leftovers] eq {}} "answered before TRAFFIC: nothing is left behind"
send_request GET $::GUARD_TARGET $::GUARD_HEADERS
assert {$::RESPONDED eq {} && [tmm_count stat_vp_eval_errors] == 0} "the next, open request is checked: it is the first arrival, so counted, not refused"
send_request GET $::GUARD_TARGET $::GUARD_HEADERS
assert {$::RESPONDED eq {{403 content {} noserver}}} "and the one after is refused"

# HTTP::has_responded throws: the request is taken as open and checked as before.
proc fire_open {cmd} {
    fresh_tmm
    hold_guard_rules
    set ::THROWS [list $cmd]
    send_request GET $::GUARD_TARGET $::GUARD_HEADERS
    set escaped [send_request GET $::GUARD_TARGET $::GUARD_HEADERS]
    set ::THROWS [list]
    assert {$escaped == 0} "open request, $cmd: no error leaves the event"
    assert {$::RESPONDED eq {{403 content {} noserver}} && [tmm_count stat_vp_eval_errors] == 0} "open request, $cmd: the check runs and refuses as before"
    assert {[event_leftovers] eq {}} "open request, $cmd: nothing is left behind"
}
fire_open {HTTP::has_responded}

finish
