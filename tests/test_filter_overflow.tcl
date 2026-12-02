# A request whose dot-segments overflow the waypoints fails closed: refused when
# a Block rule has a path condition, counted as a Monitor match when only a
# Monitor rule has one. Duplicate waypoints do not spend the build cap.
source [file join [file dirname [info script]] filter_event_harness.tcl]

set ::ROW1 /admin/x/../../public
set ::ROW2 "/[string repeat a/../ 12]admin/x/../../public"
set ::ROW3 "/a/../b/../c/../d/../e/../f/../g/../h/../i/../j/../k/../l/../m/../admin/x/../../public"
set ::DUPES "/[string repeat a/../ 13]public"

proc refused_once {} { return [expr { $::RESPONDED eq {{403 content {} noserver}} }] }
proc hold_one {mode match {monitor_only 0}} {
    fresh_tmm
    hold_json_rules [list [json_rule vp-0001 $mode [list [c_path $match /admin]]]] $monitor_only
    set ::CALLS [list]
}
proc brk_state {} {
    return [list [info exists ::static::MIDEYE_SHIELD_vp_brk_hit_n] \
        [expr { [info exists ::static::MIDEYE_SHIELD_vp_brk_hit_n] ? $::static::MIDEYE_SHIELD_vp_brk_hit_n : 0 }] \
        [array names ::static::MIDEYE_SHIELD_vp_brk_hit] [array names ::static::MIDEYE_SHIELD_vp_brk_demoted] \
        [array names ::TBL MIDEYE_SHIELD_vp_hit_*] [array names ::TBL MIDEYE_SHIELD_vp_demoted*]]
}

# --- the candidate paths ---------------------------------------------------------
set c [_BUILD_CANDIDATE_PATHS GET $::ROW1 {}]
assert {[lindex $c 0] eq {/public} && [lindex $c 1] eq {/admin/x/ /admin/} && [lindex $c 2] == 0} "row 1: two waypoints, no overflow"
set c [_BUILD_CANDIDATE_PATHS GET $::ROW2 {}]
assert {[lindex $c 2] == 0 && [lsearch -exact [lindex $c 1] /admin/] >= 0} "row 2: the repeated a/../ spends no cap, /admin/ is kept, no overflow"
set c [_BUILD_CANDIDATE_PATHS GET $::ROW3 {}]
assert {[lindex $c 2] > 0 && [lsearch -exact [lindex $c 1] /admin/] < 0} "row 3: distinct junk directories still overflow and /admin/ is lost"
set c [_BUILD_CANDIDATE_PATHS GET $::DUPES {}]
assert {[lindex $c 2] == 0 && [lindex $c 1] eq {/a/}} "13 repeats of a/../ alone: one waypoint, no overflow"
assert {[_REMOVE_DOT_SEGMENTS "/[string repeat a/../ 20]p" 13] eq [list /p /a/ 0]} "duplicates are not builds: 20 repeats stay under the cap of 13"
set c [_BUILD_CANDIDATE_PATHS GET /a/b/c/../../x/../y {} ]
assert {[lindex $c 2] == 0} "an ordinary request overflows nothing"

# --- Block rule on /admin: refused on overflow ------------------------------------
foreach match {exact prefix} {
    foreach {label target overflow} [list row1 $::ROW1 0 row2 $::ROW2 0 row3 $::ROW3 1] {
        hold_one block $match
        send_request GET $target {}
        assert {[refused_once] && [tmm_count stat_vp_refused] == 1} "block $match, $label: refused once"
        assert {[tmm_count stat_vp_path_overflow] == $overflow && [tmm_count stat_vp_monitor_matched] == 0} "block $match, $label: overflow counted $overflow, no monitor match"
        assert {[event_leftovers] eq {}} "block $match, $label: no temporary is left"
        assert_refusal_closes "block $match, $label"
    }
}

# By protocol version: only HTTP/1.x closes and disables.
assert_version_cases "overflow" {hold_one block prefix} {send_request GET $::ROW3 {}}

# The overflow's own refusal, with event throwing.
hold_one block prefix
set ::THROWS [list "event HTTP_REQUEST"]
set escaped [send_request GET $::ROW3 {}]
assert {$escaped == 0 && [refused_once] && $::RESPOND_HEADERS eq {{Connection close}}} "overflow, event throws: still one 403 with Connection close"
assert {[tmm_count stat_vp_refused] == 1 && [tmm_count stat_vp_eval_errors] == 0} "overflow, event throws: counted as refused, no error"

# An ordinary request is unchanged.
hold_one block exact
send_request GET /public {}
assert {$::RESPONDED eq {} && [tmm_count stat_vp_refused] == 0 && [tmm_count stat_vp_path_overflow] == 0} "an ordinary request is let through, no count"
send_request GET /a/../admin {}
assert {[refused_once] && [tmm_count stat_vp_path_overflow] == 0} "an ordinary request on the rule's path is refused by the rule"

# The repeated a/../ with no other traversal is let through and not overflow.
hold_one block exact
send_request GET $::DUPES {}
assert {$::RESPONDED eq {} && [tmm_count stat_vp_path_overflow] == 0 && [tmm_count stat_vp_refused] == 0} "13 repeats of a/../: let through, no overflow"

# --- Monitor rule only: counted as a Monitor match, let through ------------------
foreach match {exact prefix} {
    hold_one monitor $match
    send_request GET $::ROW3 {}
    assert {$::RESPONDED eq {} && [tmm_count stat_vp_refused] == 0} "monitor $match, row 3: let through"
    assert {[tmm_count stat_vp_monitor_matched] == 1 && [tmm_count stat_vp_path_overflow] == 1} "monitor $match, row 3: one Monitor match and one overflow"
}

# --- Monitor only with a Block rule ------------------------------------------------
hold_one block prefix 1
send_request GET $::ROW3 {}
assert {$::RESPONDED eq {} && [tmm_count stat_vp_refused] == 0} "Monitor only: row 3 is let through"
assert_no_refusal_effects "Monitor only, row 3"
assert {[tmm_count stat_vp_monitor_matched] == 1 && [tmm_count stat_vp_path_overflow] == 1} "Monitor only: one Monitor match and one overflow"

# --- a rule with no path condition ---------------------------------------------------
fresh_tmm
hold_json_rules [list [json_rule vp-0001 block [list [c_name header X-Token]]]]
send_request GET $::ROW3 {}
assert {$::RESPONDED eq {} && [tmm_count stat_vp_refused] == 0 && [tmm_count stat_vp_monitor_matched] == 0} "header-only rule: nothing is refused or matched"
# FILTER called with no index (as an older TRAFFIC with no index would): overflow only.
fresh_tmm
set_request GET $::ROW3 {} 192.0.2.1
assert {[DECODE_EVALUATE_AND_APPLY $::NOW [_BUILD_BYTE_STRING $::ROW3]] == 0} "no path rule: not refused"
assert {$::RESPONDED eq {} && [tmm_count stat_vp_path_overflow] == 1 && [tmm_count stat_vp_monitor_matched] == 0 && [tmm_count stat_vp_refused] == 0} "no path rule: overflow only"

# --- Off and an unticked Virtual Server check nothing -------------------------------------
hold_one block exact
set ::static::MIDEYE_SHIELD_vpatch_off 1
hold_json_rules [list [json_rule vp-0001 block [list [c_path exact /admin]]]]
send_request GET $::ROW3 {}
assert {$::RESPONDED eq {} && [tmm_count stat_vp_path_overflow] == 0} "Turn Off Virtual Patching: nothing is checked"
hold_one block exact
set ::VIRTUAL_NAME /Common/vs_other
send_request GET $::ROW3 {}
assert {$::RESPONDED eq {} && [tmm_count stat_vp_path_overflow] == 0 && [tmm_count stat_vp_refused] == 0} "an unticked Virtual Server: nothing is checked"
set ::VIRTUAL_NAME /Common/vs_test

# --- the breaker ------------------------------------------------------------------------------
hold_one block prefix
set before [brk_state]
for { set n 0 } { $n < 40 } { incr n } { send_from_network $n $::ROW3 }
assert {[tmm_count stat_vp_refused] == 40 && [tmm_count stat_vp_path_overflow] == 40} "40 networks are refused on overflow"
assert {[brk_state] eq $before} "no rule's breaker count or demotion moved: [brk_state]"
assert {[tmm_count stat_vp_breaker_errors] == 0} "and no breaker error"
send_from_network 41 /admin
assert {[refused_once] && [lindex [brk_state] 1] == 1 && [llength [lindex [brk_state] 4]] == 1} "a real rule match still counts for the breaker"

finish
