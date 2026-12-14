# The request check with its fast and slow paths, the 403, monitor counting and
# fail open, run from MIDEYE_SHIELD_TRAFFIC's HTTP_REQUEST on the ticked Virtual
# Servers; and MIDEYE_SHIELD_TRAFFIC's close, which fetches the rule set, flushes
# the counters and sends the hit report.
source [file join [file dirname [info script]] filter_event_harness.tcl]

set ::T0 1786000000
set ::STD_RULES [list \
    [json_rule vp-0001 block [list [c_path exact /admin/panel]]] \
    [json_rule vp-0002 monitor [list [c_path prefix /api/login]]]]

proc standard_tmm {} {
    fresh_tmm
    hold_json_rules $::STD_RULES
    set ::CALLS [list]
}
proc refused_once {} {
    return [expr { $::RESPONDED eq {{403 content {} noserver}} }]
}

foreach name {READ_AND_BUILD_CANDIDATES READ_AND_EVALUATE_REQUEST REBUILD_FILTER_INDEX _BUILD_BYTE_STRING \
    HTTP::uri HTTP::method HTTP::header HTTP::respond IP::client_addr table clock _HOUSEKEEP REFRESH_RULE_SET CLAIM_AND_SEND_DUE_REPORT virtual} {
    count_calls $name
}

# The rule-set fetch: a sideband stub that answers 304, and the inputs it needs.
set ::REQUESTS [list]
proc http_req {reqargs} {
    array set o $reqargs
    upvar 1 $o(-rbody) body $o(-rheaders) headers
    lappend ::REQUESTS $reqargs
    set headers {}
    set body ""
    return 304
}
proc prepare_close_inputs {} {
    set ::static::MIDEYE_SHIELD_api_base_url "https://shield.example.com/api/v2"
    set ::static::MIDEYE_SHIELD_traffic_sensor_id "bigip-lab-1"
    table set -subtable MIDEYE_SHIELD token tok-1 indefinite
}
proc close_tmm {} {
    fresh_tmm
    prepare_close_inputs
    set ::REQUESTS [list]
    set ::CALLS [list]
}

# --- no index ----------------------------------------------------------------
fresh_tmm
set ::CALLS [list]
assert {[send_request GET /admin/panel {}] == 0} "no index: the event ends"
assert {$::CALLS eq {}} "no index: none of the counted procs is called"
assert {$::RESPONDED eq {} && [event_leftovers] eq {}} "no index: nothing answered, nothing left behind"

# --- the fast path -------------------------------------------------------------
standard_tmm
send_request GET /Admin/Panel/?x=1 {}
assert {[refused_once]} "fast path: a folded path with a trailing slash and a query matches"
assert {[calls_of READ_AND_BUILD_CANDIDATES] == 0} "fast path: the hit makes no slow-path call"
assert {[calls_of READ_AND_EVALUATE_REQUEST] == 1 && [calls_of _BUILD_BYTE_STRING] == 1} "fast path: a hit evaluates once and converts the target once"
assert {[tmm_count stat_vp_refused] == 1 && [event_leftovers] eq {}} "fast path: counted once, nothing left behind"

standard_tmm
send_request GET /home {}
assert {[calls_of READ_AND_EVALUATE_REQUEST] == 0 && [calls_of READ_AND_BUILD_CANDIDATES] == 0} "fast path: a miss evaluates nothing"
assert {[calls_of _BUILD_BYTE_STRING] == 0 && [calls_of HTTP::method] == 0} "fast path: a miss converts nothing and reads no method"
assert {[calls_of IP::client_addr] == 2} "fast path: a miss reads the address twice: for the denominator key and in COUNT_EVALUATED_NETWORK"
assert {$::RESPONDED eq {} && [tmm_count stat_vp_eval_errors] == 0 && [event_leftovers] eq {}} "fast path: a miss passes cleanly"

standard_tmm
send_request GET /api/login/reset {}
assert {$::RESPONDED eq {} && [tmm_count stat_vp_monitor_matched] == 1 && [tmm_count stat_vp_refused] == 0} "fast path: a prefix hit in monitor is counted, not refused"

# An index with prefix rules only holds an empty exact array.
fresh_tmm
hold_json_rules [list [json_rule vp-0003 block [list [c_path prefix /internal]]]]
send_request GET /internal/status {}
assert {[refused_once] && [tmm_count stat_vp_eval_errors] == 0} "fast path: an empty exact array is tested by element"
set ::RESPONDED [list]
send_request GET /home {}
assert {$::RESPONDED eq {} && [tmm_count stat_vp_eval_errors] == 0} "fast path: and a miss on it passes"

fresh_tmm
hold_json_rules [list \
    [json_rule vp-0004 block [list [c_path suffix .php]]] \
    [json_rule vp-0005 monitor [list [c_path contains /etc/passwd]]]]
set ::CALLS [list]
send_request GET /a/index.php {}
assert {[refused_once] && [calls_of READ_AND_BUILD_CANDIDATES] == 0} "fast path: a suffix hit"
send_request GET /x/etc/passwd/y {}
assert {[tmm_count stat_vp_monitor_matched] == 1 && [calls_of READ_AND_BUILD_CANDIDATES] == 0} "fast path: a contains hit"

# --- what leaves the fast path ---------------------------------------------------
set slow_targets [list \
    {/a%2fb} {/a\b} {/a;b} {/a//b} {/./a} {/a/.} {/.env} \
    "/a b" "/a\x7f" "/a\x80" "/caf\xe9" "/a\x00" "/[format %c 193][format %c 161]dmin" \
    {?a=1} * http://h.example/admin]
foreach target $slow_targets {
    standard_tmm
    send_request GET $target {}
    assert {[calls_of READ_AND_BUILD_CANDIDATES] == 1 && [event_leftovers] eq {}} "slow path: the target with bytes [binary encode hex $target] makes one slow call"
}
foreach header_name {X-Original-URL x-rewrite-url X.Rewrite.URL} {
    standard_tmm
    send_request GET /x [list $header_name /admin/panel]
    assert {[calls_of READ_AND_BUILD_CANDIDATES] == 1 && [refused_once]} "slow path: $header_name takes it and its target matches"
    standard_tmm
    send_request GET /admin [list $header_name /admin/panel]
    assert {[calls_of READ_AND_BUILD_CANDIDATES] == 1} "slow path: /admin with $header_name makes one slow call"
}
standard_tmm
send_request GET /x [list Accept */* X-ORIGINAL-URL /home accept-encoding gzip x-Original-Url /admin/panel]
assert {[calls_of READ_AND_BUILD_CANDIDATES] == 1 && [refused_once]} "slow path: a repeated mixed-case routing header is found among others"
standard_tmm
send_request GET "/[format %c 193][format %c 161]dmin/panel" {}
assert {[refused_once]} "slow path: an overlong byte pair folds to the rule's letter"

standard_tmm
send_request CONNECT /admin/panel {}
assert {[calls_of READ_AND_BUILD_CANDIDATES] == 1 && $::RESPONDED eq {}} "CONNECT: a canonical target takes the slow path and matches nothing"
assert {[calls_of _BUILD_BYTE_STRING] >= 1 && [event_leftovers] eq {}} "CONNECT: and leaves nothing behind"

# --- expiry --------------------------------------------------------------------
fresh_tmm
hold_json_rules [list \
    [json_rule vp-0010 block [list [c_path exact /admin/panel]] 2026-08-06T07:08:20Z] \
    [json_rule vp-0011 block [list [c_path exact /admin/users]] 2027-01-10T00:00:00Z]]
set until $::static::MIDEYE_SHIELD_vp_idx_until
assert {$until == $::T0 + 100} "expiry: the index lasts until the first rule expires"
set ::NOW [expr { $until - 1 }]
set ::CALLS [list]
send_request GET /admin/panel {}
assert {[calls_of REBUILD_FILTER_INDEX] == 0 && [refused_once]} "expiry: before the time, no rebuild and the rule applies"
set ::RESPONDED [list]
set ::NOW $until
send_request GET /admin/panel {}
assert {[calls_of REBUILD_FILTER_INDEX] == 1 && $::RESPONDED eq {}} "expiry: at the time, one rebuild and the expired rule is gone"
send_request GET /admin/users {}
assert {[calls_of REBUILD_FILTER_INDEX] == 1 && [refused_once]} "expiry: the next request does not rebuild, and the live rule applies"

fresh_tmm
hold_json_rules $::STD_RULES
set ::NOW $::static::MIDEYE_SHIELD_vp_idx_until
set ::CALLS [list]
send_request GET /admin/panel {}
assert {[calls_of REBUILD_FILTER_INDEX] == 1 && $::RESPONDED eq {} && ![info exists ::static::MIDEYE_SHIELD_vp_idx_until]} "expiry: a set that ended leaves no index and passes the request"
send_request GET /admin/panel {}
assert {[calls_of REBUILD_FILTER_INDEX] == 1 && [calls_of HTTP::uri] == 0} "expiry: and the next request ends before reading anything"

# A malformed static makes the rebuild throw: the request passes and is counted.
fresh_tmm
hold_json_rules [list [json_rule vp-0010 block [list [c_path exact /admin/panel]] 2026-08-06T07:08:20Z]]
set ::NOW $::static::MIDEYE_SHIELD_vp_idx_until
assert {$::NOW < $::static::MIDEYE_SHIELD_vp_expires} "expiry: the rule ends before the set, so a rebuild reads the held rules"
set ::static::MIDEYE_SHIELD_vp_applied "{"
send_request GET /admin/panel {}
assert {$::RESPONDED eq {} && [tmm_count stat_vp_eval_errors] == 1 && [event_leftovers] eq {}} "expiry: a rebuild that throws fails open"

# --- Monitor against Block --------------------------------------------------------
fresh_tmm
hold_json_rules [list [json_rule vp-0001 block [list [c_path exact /admin/panel]]]] 1
send_request GET /admin/panel {}
assert {$::RESPONDED eq {} && [tmm_count stat_vp_monitor_matched] == 1 && [tmm_count stat_vp_refused] == 0} "monitor-only device: a block rule answers nothing and is counted as monitor"

fresh_tmm
hold_json_rules [list [json_rule vp-0001 block [list [c_path exact /admin/panel]]]]
send_request GET /admin/panel {}
assert {$::RESPONDED eq {{403 content {} noserver}}} "block: the answer is a 403 with no content and no server header"
assert {[tmm_count stat_vp_refused] == 1 && [tmm_count stat_vp_monitor_matched] == 0} "block: counted as refused once"

fresh_tmm
hold_json_rules [list \
    [json_rule vp-0020 monitor [list [c_path prefix /admin]]] \
    [json_rule vp-0021 block [list [c_path exact /admin/panel]]] \
    [json_rule vp-0022 block [list [c_path prefix /admin/p]]]]
send_request GET /admin/panel {}
assert {[refused_once] && [tmm_count stat_vp_refused] == 1 && [tmm_count stat_vp_monitor_matched] == 1} "a monitor and two block matches: one 403, each counter once"

# --- the device switches, changed while a set is held ------------------------------
proc run_common_init {monitor_only} {
    uplevel #0 [string map [list __vpatch__off__ 0 __vpatch__monitor_only__ $monitor_only] $::EVENT_BODY(MIDEYE_SHIELD_SETTINGS,RULE_INIT)]
    uplevel #0 $::EVENT_BODY(MIDEYE_SHIELD_COMMON,RULE_INIT)
    # SETTINGS' RULE_INIT clears the ticked list and the traffic switch: the template fills them again.
    tick /Common/vs_test
    set ::static::MIDEYE_SHIELD_traffic_enabled 0
}
fresh_tmm
hold_json_rules [list [json_rule vp-0001 block [list [c_path exact /admin/panel]]]]
set held_until $::static::MIDEYE_SHIELD_vp_idx_until
send_request GET /admin/panel {}
assert {[refused_once]} "switch change: a block rule refuses before the change"
set ::RESPONDED [list]
run_common_init 1
assert {$::static::MIDEYE_SHIELD_vp_idx_until == 0} "switch change: a reload of the settings marks the held index for a rebuild"
set ::CALLS [list]
send_request GET /admin/panel {}
assert {$::RESPONDED eq {} && [calls_of REBUILD_FILTER_INDEX] == 1} "switch change: Monitor only turned on, the next request is not refused"
assert {$::static::MIDEYE_SHIELD_vp_idx_until == $held_until && [tmm_count stat_vp_monitor_matched] == 1} "switch change: the index is rebuilt and the match counts as monitor"
run_common_init 0
send_request GET /admin/panel {}
assert {[refused_once] && [tmm_count stat_vp_refused] == 2} "switch change: Monitor only turned off, the rule refuses again"

fresh_tmm
set ::static::MIDEYE_SHIELD_vpatch_off 1
hold_json_rules [list [json_rule vp-0001 block [list [c_path exact /admin/panel] [c_rate 1 10]]]]
assert {[info exists ::static::MIDEYE_SHIELD_vp_applied] && ![info exists ::static::MIDEYE_SHIELD_vp_idx_until]} "device off: the set is kept and no index is held"
send_request GET /admin/panel {}
send_request GET /admin/panel {}
assert {$::RESPONDED eq {} && [array names ::TBL] eq {} && [array names ::static::MIDEYE_SHIELD_tmm_n] eq {}} "device off: a request on the rule's path is not answered, leaves no table key and no stat"
close_tmm
set ::static::MIDEYE_SHIELD_vpatch_off 1
assert {[close_connection] == 0 && [calls_of REFRESH_RULE_SET] == 1} "device off: a due close still refreshes the rule set"

fresh_tmm
set ::static::MIDEYE_SHIELD_dry_run 1
hold_json_rules [list [json_rule vp-0001 block [list [c_path exact /admin/panel]]]]
send_request GET /admin/panel {}
assert {$::RESPONDED eq {} && [tmm_count stat_vp_monitor_matched] == 1 && [tmm_count stat_vp_refused] == 0} "dry run: Monitor only answered No still only monitors"
set ::static::MIDEYE_SHIELD_dry_run 0

# --- overflow --------------------------------------------------------------------
set deep_path /a/../b/../c/../d/../e/../f/../g/../h/../i/../j
assert {[lindex [_BUILD_CANDIDATE_PATHS GET $deep_path {}] 2] > 0} "overflow: the path used below overflows the waypoints"
standard_tmm
send_request GET $deep_path {}
assert {[tmm_count stat_vp_path_overflow] == 1 && [calls_of READ_AND_BUILD_CANDIDATES] == 1} "overflow: counted once for the request"
standard_tmm
send_request GET /a/b {}
assert {[tmm_count stat_vp_path_overflow] == 0} "overflow: an ordinary path counts none"

# --- fail open ---------------------------------------------------------------------
standard_tmm
set ::THROWS {HTTP::uri}
set ::RESPONDED [list]
assert {[send_request GET /admin/panel {}] == 0} "fail open: no error leaves the event"
assert {$::RESPONDED eq {} && [tmm_count stat_vp_eval_errors] == 1} "fail open: no answer, one error counted"
assert {[logged_count "WARNING virtual patching: a request passed unchecked after an error"] == 1} "fail open: the fixed text is logged once"
assert {[logged_count *ERR_VAL*] == 0 && [event_leftovers] eq {}} "fail open: the error text is not logged and nothing is left behind"
send_request GET /admin/panel {}
assert {[tmm_count stat_vp_eval_errors] == 2 && [logged_count "WARNING virtual patching*"] == 1} "fail open: counted every time, logged once in the window"

# Without FILTER's RULE_INIT the fold maps are missing: a request that reaches a header condition passes
# unchecked as an error, and the fast path, which folds nothing, still answers.
standard_tmm
hold_json_rules [list [json_rule vp-0001 block [list [c_path exact /admin/panel]]] [json_rule vp-0002 block [list [c_name header X-Token]]]]
set saved_maps [list $::static::MIDEYE_SHIELD_fold_ascii_map $::static::MIDEYE_SHIELD_fold_name_map]
unset ::static::MIDEYE_SHIELD_fold_ascii_map ::static::MIDEYE_SHIELD_fold_name_map
set ::RESPONDED [list]
assert {[send_request GET /a//b [list X-Token 1]] == 0} "no fold maps: no error leaves the event"
assert {$::RESPONDED eq {} && [tmm_count stat_vp_eval_errors] == 1 && [tmm_count stat_vp_refused] == 0} "no fold maps: a header condition off the fast path passes, one error counted"
assert {[logged_count "WARNING virtual patching: a request passed unchecked after an error"] == 1} "no fold maps: the fixed text is logged once"
set ::RESPONDED [list]
send_request GET /admin/panel {}
assert {[refused_once] && [tmm_count stat_vp_eval_errors] == 1} "no fold maps: the fast path still answers"
lassign $saved_maps ::static::MIDEYE_SHIELD_fold_ascii_map ::static::MIDEYE_SHIELD_fold_name_map

# --- debug ---------------------------------------------------------------------------
standard_tmm
set ::static::MIDEYE_SHIELD_log_debug 1
send_request GET /admin/panel {}
assert {$::LOGS eq {{DEBUG virtual patching: rule vp-0001 matched in block}}} "debug on: the only log is the rule and its mode"
standard_tmm
send_request GET /admin/panel {}
assert {$::LOGS eq {}} "debug off: nothing is logged"

# --- no request value in a log or a table entry ------------------------------------
set ::PROBE 7f3a9c
set ::SEEN_LOGS [list]
set ::SEEN_TABLE [list]
proc harvest {} {
    foreach line $::LOGS { lappend ::SEEN_LOGS $line }
    lappend ::SEEN_TABLE [array get ::TBL]
}
proc probe_scenario {label rules args} {
    fresh_tmm
    hold_json_rules $rules
    set ::static::MIDEYE_SHIELD_log_debug 1
    prepare_close_inputs
    foreach step $args { uplevel #0 $step }
    harvest
    assert {[event_leftovers] eq {}} "probe: $label leaves nothing behind"
}
set probe_target "/admin/$::PROBE?q=$::PROBE"
set probe_headers [list X-Token $::PROBE Cookie session=$::PROBE]
set block_rule [json_rule vp-0030 block [list [c_path prefix /admin] [c_name header x_token] [c_name cookie session] [c_name query q] [c_rate 1 10]]]
set monitor_rule [json_rule vp-0031 monitor [list [c_path prefix /admin]]]
probe_scenario "a monitor match" [list $monitor_rule] {send_request GET $probe_target $probe_headers}
probe_scenario "a block match" [list $block_rule] {send_request GET $probe_target $probe_headers} {send_request GET $probe_target $probe_headers}
probe_scenario "a slow-path match" [list $block_rule] {send_request GET "$probe_target/." $probe_headers} {send_request GET "$probe_target/." $probe_headers}
probe_scenario "a close" [list $block_rule] {send_request GET $probe_target $probe_headers} {close_connection}
foreach thrown {HTTP::uri HTTP::method {HTTP::header names} {HTTP::header values} HTTP::respond IP::client_addr {table lookup} {table add} {table incr}} {
    probe_scenario "a throw in $thrown" [list $block_rule] \
        [list send_request GET $probe_target $probe_headers] \
        [list set ::THROWS [list $thrown]] \
        [list send_request GET $probe_target $probe_headers] \
        [list set ::THROWS [list]] \
        {close_connection}
}
probe_scenario "a close that fails" [list $block_rule] {set ::THROWS {{table lookup}}} {close_connection}
assert {[llength $::SEEN_LOGS] > 10} "probe: the scenarios logged something to look at"
set probe_hits 0
foreach line $::SEEN_LOGS { if { [string first $::PROBE $line] >= 0 } { incr probe_hits } }
foreach dump $::SEEN_TABLE { if { [string first $::PROBE $dump] >= 0 } { incr probe_hits } }
assert {$probe_hits == 0} "probe: no log line and no table entry holds a request value"

# --- the match vectors through the event ----------------------------------------------
proc vector_strings {value} {
    set out [list]
    foreach item [lindex $value 1] { lappend out [vector_bytes $item] }
    return $out
}
proc is_true {value} { return [expr { [lindex $value 0] eq "t" }] }
proc request_parts {req} {
    set method [vector_bytes [_GET_JSON_MEMBER $req method]]
    set target [vector_bytes [_GET_JSON_MEMBER $req target]]
    set headers [list]
    set pairs [_GET_JSON_MEMBER $req headers]
    if { $pairs ne "" } { set headers [vector_pairs $pairs] }
    return [list $method $target $headers]
}

set run 0
set skipped 0
foreach vec [lindex [_GET_JSON_MEMBER [load_vectors] match] 1] {
    set name [vector_bytes [_GET_JSON_MEMBER $vec name]]
    set rules [_GET_JSON_MEMBER $vec rules]
    set rule_ids [list]
    foreach raw [lindex $rules 1] { lappend rule_ids [vector_bytes [_GET_JSON_MEMBER $raw id]] }
    set switches [_GET_JSON_MEMBER $vec switches]
    set device_off 0
    set monitor_only 0
    if { $switches ne "" } {
        set device_off [is_true [_GET_JSON_MEMBER $switches off]]
        set monitor_only [is_true [_GET_JSON_MEMBER $switches monitorOnly]]
    }
    set demoted [list]
    if { [_GET_JSON_MEMBER $vec demoted] ne "" } { set demoted [vector_strings [_GET_JSON_MEMBER $vec demoted]] }

    fresh_tmm
    set now [_PARSE_UTC_TIME [vector_bytes [_GET_JSON_MEMBER $vec now]]]
    set ::NOW $now
    foreach id $demoted { table set -subtable MIDEYE_SHIELD_vp_demoted $id "[expr { $now + 3600 }] 1" 3600 3600 }
    set ::static::MIDEYE_SHIELD_vpatch_off $device_off
    set caps [_GET_JSON_MEMBER $vec capabilities]
    if { [lindex $caps 0] eq "s" } {
        set ::static::MIDEYE_SHIELD_vpatch_capabilities $::ALL_CAPABILITIES
    } else {
        set ::static::MIDEYE_SHIELD_vpatch_capabilities [vector_strings $caps]
    }
    set ::static::MIDEYE_SHIELD_vpatch_monitor_only $monitor_only
    set directives [_GET_JSON_MEMBER $vec directives]
    if { $directives eq "" } { set directives [_PARSE_JSON $::FULL_DIRECTIVES] }
    hold_rules $rules $directives $now

    set expect [_GET_JSON_MEMBER $vec expect]
    set source [vector_bytes [_GET_JSON_MEMBER $vec source]]
    set request [_GET_JSON_MEMBER $vec request]
    set before [_GET_JSON_MEMBER $vec before]
    if { $before ne "" } {
        foreach entry [lindex $before 1] {
            set repeat 1
            if { [_GET_JSON_MEMBER $entry repeat] ne "" } { set repeat [lindex [_GET_JSON_MEMBER $entry repeat] 1] }
            set entry_request $request
            if { [_GET_JSON_MEMBER $entry request] ne "" } { set entry_request [_GET_JSON_MEMBER $entry request] }
            set parts [request_parts $entry_request]
            set ::NOW [_PARSE_UTC_TIME [vector_bytes [_GET_JSON_MEMBER $entry now]]]
            for { set i 0 } { $i < $repeat } { incr i } {
                send_request [lindex $parts 0] [lindex $parts 1] [lindex $parts 2] [vector_bytes [_GET_JSON_MEMBER $entry source]]
            }
        }
    }
    set ::NOW $now
    set ::RESPONDED [list]
    array unset ::static::MIDEYE_SHIELD_tmm_n
    set parts [request_parts $request]
    set escaped [send_request [lindex $parts 0] [lindex $parts 1] [lindex $parts 2] $source]

    set refused 0
    set monitored 0
    foreach pair [lindex [_GET_JSON_MEMBER $expect matches] 1] {
        set pair [vector_strings $pair]
        if { [lindex $pair 1] eq "block" } { set refused 1 } else { set monitored 1 }
    }
    assert {$escaped == 0 && [event_leftovers] eq {} && [tmm_count stat_vp_eval_errors] == 0} "$name: the event ends cleanly"
    assert {[is_true [_GET_JSON_MEMBER $expect refused]] == $refused} "$name: the vector's refused flag agrees with its matches"
    if { $refused } {
        assert {$::RESPONDED eq {{403 content {} noserver}} && [tmm_count stat_vp_refused] == 1} "$name: refused with one 403"
    } else {
        assert {$::RESPONDED eq {} && [tmm_count stat_vp_refused] == 0} "$name: not refused"
    }
    assert {[tmm_count stat_vp_monitor_matched] == $monitored} "$name: monitor matches counted as expected"
    incr run
}
assert {$run == 60 && $skipped == 0} "all 60 match vectors run"

# --- TRAFFIC: ticked Virtual Servers ---------------------------------------------
proc evaluated {} {
    if { [info exists ::static::MIDEYE_SHIELD_vp_rep_evaluated] } { return $::static::MIDEYE_SHIELD_vp_rep_evaluated }
    return 0
}
standard_tmm; send_request GET /admin/panel {}
assert {[refused_once] && [tmm_count stat_vp_refused] == 1} "TRAFFIC alone refuses a Block match on a ticked Virtual Server"
standard_tmm; set ::VIRTUAL_NAME /Common/vs_other; set before [evaluated]
assert {[send_request GET /admin/panel {}] == 0 && $::RESPONDED eq {} && [calls_of HTTP::uri] == 0} "a Virtual Server nobody ticked checks nothing"
assert {[evaluated] == $before && [event_leftovers] eq {}} "and counts nothing, leaving nothing behind"
fresh_tmm; set ::static::MIDEYE_SHIELD_vpatch_off 1; hold_json_rules $::STD_RULES; send_request GET /admin/panel {}
assert {$::RESPONDED eq {} && [array names ::static::MIDEYE_SHIELD_tmm_n] eq {}} "device off: a ticked Virtual Server checks nothing"
standard_tmm; array unset ::static::MIDEYE_SHIELD_vpatch_vs
assert {[send_request GET /admin/panel {}] == 0 && $::RESPONDED eq {}} "a COMMON without the ticked list checks nothing, and no error leaves the event"
standard_tmm; array unset ::static::MIDEYE_SHIELD_vpatch_vs
assert {[send_request GET /admin/panel {}] == 0 && $::RESPONDED eq {} && [calls_of virtual] == 0 && [calls_of HTTP::uri] == 0 && [event_leftovers] eq {}} "nothing ticked, list absent: not even the Virtual Server name is read"
standard_tmm; set ::static::MIDEYE_SHIELD_vpatch_vs(/Common/vs_test) 1; unset ::static::MIDEYE_SHIELD_vpatch_vs(/Common/vs_test)
assert {[send_request GET /admin/panel {}] == 0 && $::RESPONDED eq {} && [calls_of virtual] == 0 && [calls_of HTTP::uri] == 0 && [event_leftovers] eq {}} "nothing ticked, list empty: not even the Virtual Server name is read"
standard_tmm; set ::VIRTUAL_NAME /Common/vs_other
assert {[send_request GET /admin/panel {}] == 0 && [calls_of virtual] == 1 && [event_leftovers] eq {}} "another server ticked: one name lookup, nothing left behind"

# Some Virtual Server is ticked and this one is not: nothing of the check runs.
set ::VP_SET {}
proc note_vp_set {args} { lappend ::VP_SET $args }
proc commands_of_request {} {
    set before [info cmdcount]
    send_request GET /admin/panel {}
    return [expr { [info cmdcount] - $before }]
}
# The name lookup is a single command here, so the count is TRAFFIC's own.
rename virtual virtual_counted
proc virtual {args} { return $::VIRTUAL_NAME }
standard_tmm; array unset ::static::MIDEYE_SHIELD_vpatch_vs; tick /Common/vs_other
trace add variable ::ms_vp_refused {write} note_vp_set
set unticked_commands [commands_of_request]
trace remove variable ::ms_vp_refused {write} note_vp_set
assert {$::VP_SET eq {} && [event_leftovers] eq {} && $::RESPONDED eq {}} "another server ticked, this one not: ms_vp_refused is never set and no ms_vp_ variable is left"
assert {[calls_of clock] == 0 && [calls_of HTTP::uri] == 0 && [calls_of REBUILD_FILTER_INDEX] == 0 && [evaluated] == 0} "and nothing is read, built or counted"
standard_tmm; array unset ::static::MIDEYE_SHIELD_vpatch_vs
set no_check_commands [commands_of_request]
rename virtual {}
rename virtual_counted virtual
assert {$unticked_commands - $no_check_commands <= 8} "an unticked Virtual Server costs at most 8 commands more than a device with nothing ticked ($unticked_commands against $no_check_commands)"

# --- the close -----------------------------------------------------------------------------
close_tmm
assert {[close_connection] == 0} "close: a due close ends"
assert {[llength $::REQUESTS] == 1} "close: TRAFFIC alone fetches when due"
assert {$::static::MIDEYE_SHIELD_vp_next_due > $::NOW && [event_leftovers] eq {}} "close: the next due time is set and nothing is left behind"
set ::CALLS [list]
close_connection
assert {[llength $::REQUESTS] == 1 && [calls_of _HOUSEKEEP] == 0} "close: a second close in the same second makes no fetch and no housekeeping"
advance 1
close_connection
assert {[llength $::REQUESTS] == 1 && [calls_of _HOUSEKEEP] == 1} "close: the next second housekeeps without fetching"
set ::CALLS [list]
close_connection
assert {[calls_of _HOUSEKEEP] == 0} "close: and only once in that second"

# An attached FILTER adds no close work.
close_tmm
close_connection
catch { run_handlers MIDEYE_SHIELD_FILTER CLIENT_CLOSED }
assert {[llength $::REQUESTS] == 1} "an attached FILTER adds no close work: one close makes one fetch"

close_tmm
set ::static::MIDEYE_SHIELD_vp_next_due [expr { $::NOW + 3600 }]
close_connection
assert {[llength $::REQUESTS] == 1} "close: a due time beyond the interval and jitter (a clock stepped back) fetches"
close_tmm
set ::static::MIDEYE_SHIELD_vp_next_due [expr { $::NOW + 100 }]
close_connection
assert {[llength $::REQUESTS] == 0} "close: a due time ahead of the clock does not fetch"

# Counters reach the session table at a close, once.
close_tmm
hold_json_rules [list [json_rule vp-0001 block [list [c_path exact /admin/panel]]]]
set ::static::MIDEYE_SHIELD_vp_next_due [expr { $::NOW + 100 }]
send_request GET /admin/panel {}
assert {[table lookup -subtable MIDEYE_SHIELD stat_vp_refused] eq ""} "close: before it, the count is only in this TMM"
advance 1
close_connection
assert {[table lookup -subtable MIDEYE_SHIELD stat_vp_refused] == 1 && [llength $::REQUESTS] == 0} "close: not due, yet the 403 count reaches the session table"
advance 1
close_connection
assert {[table lookup -subtable MIDEYE_SHIELD stat_vp_refused] == 1} "close: and is not sent twice"

# --- TRAFFIC's close ---------------------------------------------------------------------------
proc report_due_close {in_use} {
    close_tmm
    set ::static::MIDEYE_SHIELD_vpatch_in_use $in_use
    set ::static::MIDEYE_SHIELD_vp_next_due [expr { $::NOW + 100 }]
    set ::static::MIDEYE_SHIELD_tmm_second $::NOW
    set ::static::MIDEYE_SHIELD_vp_rep_due [expr { $::NOW - 1 }]
}
report_due_close 0
assert {[close_connection] == 0 && [calls_of CLAIM_AND_SEND_DUE_REPORT] == 0 && [calls_of _HOUSEKEEP] == 0} "nothing ticked: no housekeeping and no hit report"
close_tmm
set ::static::MIDEYE_SHIELD_vpatch_in_use 0
assert {[close_connection] == 0 && [calls_of REFRESH_RULE_SET] == 1} "nothing ticked: the rule set is still fetched"
report_due_close 1
assert {[close_connection] == 0 && [calls_of CLAIM_AND_SEND_DUE_REPORT] == 1 && [event_leftovers] eq {}} "TRAFFIC's close sends a due hit report"
close_tmm
set ::static::MIDEYE_SHIELD_vp_rep_due [expr { $::NOW - 1 }]
close_connection
assert {[calls_of REFRESH_RULE_SET] == 1 && [calls_of CLAIM_AND_SEND_DUE_REPORT] == 0} "one close makes at most one sideband call"
report_due_close 1
set ::static::MIDEYE_SHIELD_traffic_enabled 1
set ::ms_traffic_shed 1
close_connection
unset -nocomplain ::ms_traffic_shed
assert {[calls_of CLAIM_AND_SEND_DUE_REPORT] == 1} "a shed connection still reports"
report_due_close 1
set ::static::MIDEYE_SHIELD_vpatch_off 1
close_connection
assert {[calls_of CLAIM_AND_SEND_DUE_REPORT] == 1} "Turn Off still reports"
report_due_close 1
unset ::static::MIDEYE_SHIELD_vpatch_in_use
assert {[close_connection] == 0 && [calls_of CLAIM_AND_SEND_DUE_REPORT] == 0} "a COMMON without vpatch_in_use sends no report, and no error leaves the close"

# --- the close fails open ---------------------------------------------------------------------
close_tmm
set ::THROWS {{table lookup}}
assert {[close_connection] == 0 && [event_leftovers] eq {}} "close: a throwing table command does not escape"
set ::THROWS [list]

close_tmm
rename _HOUSEKEEP _HOUSEKEEP__real_counted
proc _HOUSEKEEP {now} { error "ERR_VAL" }
set ::static::MIDEYE_SHIELD_vp_next_due [expr { $::NOW + 100 }]
assert {[close_connection] == 0 && [event_leftovers] eq {}} "close: a failing housekeeping does not escape"
assert {[logged_count "WARNING virtual patching: the close housekeeping failed"] == 1 && [logged_count *ERR_VAL*] == 0} "close: the fixed text is logged and the error text is not"
rename _HOUSEKEEP ""
rename _HOUSEKEEP__real_counted _HOUSEKEEP

# --- a refusal closes the connection and stops later iRules' HTTP_REQUEST ---------------
fresh_tmm
hold_json_rules $::STD_RULES
send_request GET /admin/panel {}
assert {[refused_once] && [tmm_count stat_vp_refused] == 1 && [tmm_count stat_vp_eval_errors] == 0} "refusal: one 403, counted once"
assert_refusal_closes "refusal"
assert {[close_connection] == 0} "refusal: the close that follows ends cleanly"

# A request not refused: a miss, a Monitor match and a Monitor-only device.
fresh_tmm
hold_json_rules $::STD_RULES
send_request GET /public {}
assert_no_refusal_effects "a miss"
send_request GET /api/login {}
assert {[tmm_count stat_vp_monitor_matched] == 1}  "a Monitor match is counted"
assert_no_refusal_effects "a Monitor match"
fresh_tmm
hold_json_rules [list [json_rule vp-0001 block [list [c_path exact /admin/panel]]]] 1
send_request GET /admin/panel {}
assert {[tmm_count stat_vp_monitor_matched] == 1}  "Monitor only: counted as Monitor"
assert_no_refusal_effects "Monitor only"

# By protocol version: only HTTP/1.x closes and disables.
assert_version_cases "refusal" {fresh_tmm; hold_json_rules $::STD_RULES} {send_request GET /admin/panel {}}

# A throwing event command costs nothing: the request is still refused and counted.
fresh_tmm
hold_json_rules $::STD_RULES
set ::THROWS [list "event HTTP_REQUEST"]
set escaped [send_request GET /admin/panel {}]
assert {$escaped == 0 && [refused_once] && $::RESPOND_HEADERS eq {{Connection close}}} "a throwing event: still one 403 with Connection close"
assert {[tmm_count stat_vp_refused] == 1 && [tmm_count stat_vp_eval_errors] == 0 && $::EVENT_CALLS eq {}} "a throwing event: counted as refused, no error"
assert {[logged_count *ERR_VAL*] == 0 && [event_leftovers] eq {}} "a throwing event: nothing logged or left behind"

finish
