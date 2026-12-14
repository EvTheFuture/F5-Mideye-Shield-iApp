# Accept or reject a rule-set answer, and what stays held either way.
source [file join [file dirname [info script]] vpatch_harness.tcl]
source [file join [file dirname [info script]] table_model.tcl]
source [file join [file dirname [info script]] .. iRules MIDEYE_SHIELD_SETTINGS.tcl]
source [file join [file dirname [info script]] .. iRules MIDEYE_SHIELD_COMMON.tcl]
source [file join [file dirname [info script]] .. iRules MIDEYE_SHIELD_EVENT_BUFFER.tcl]

proc LOG_INFO    {args} { lappend ::LOGS "INFO [join $args]" }
proc LOG_WARNING {args} { lappend ::LOGS "WARNING [join $args]" }
proc LOG_ERROR   {args} { lappend ::LOGS "ERROR [join $args]" }
proc LOG_DEBUG   {args} { lappend ::LOGS "DEBUG [join $args]" }

set rule1 {{"id":"vp-0007","mode":"monitor","action":"reject","expiresAt":"2027-01-10T00:00:00Z","requires":["method","path.suffix","query.name"],"conditions":[{"type":"method","in":["POST"]},{"type":"path","match":"suffix","value":"/upload.php"},{"type":"query.name","name":"filename"}]}}
set rule2 {{"id":"vp-0008","mode":"block","action":"reject","expiresAt":"2027-01-10T00:00:00Z","requires":["path.exact"],"conditions":[{"type":"path","match":"exact","value":"/a"}]}}
set rule3 {{"id":"vp-0009","mode":"block","action":"reject","expiresAt":"2027-01-10T00:00:00Z","requires":[],"conditions":[{"type":"method","in":["PUT"]}]}}

set ::BAD "{\"a\":"
proc fresh {} {
    reset_vp
    array unset ::TBL
    array unset ::TBL_EXP
    set ::static::MIDEYE_SHIELD_vpatch_capabilities [list]
}
# Every held static except the failure record and the due time.
proc snapshot {} {
    set out [list]
    foreach v [lsort [info vars ::static::MIDEYE_SHIELD_vp_*]] {
        if { [string match *last_failure* $v] || [string match *next_due $v] } { continue }
        lappend out $v [set $v]
    }
    return $out
}
proc held {name} { return [set ::static::MIDEYE_SHIELD_vp_$name] }
proc count {stat} {
    if { [info exists ::static::MIDEYE_SHIELD_tmm_n($stat)] } { return $::static::MIDEYE_SHIELD_tmm_n($stat) }
    return 0
}
proc accept {payload_text {directives ""} {etag {"abc"}}} {
    if { $directives eq "" } { set directives $::FULL_DIRECTIVES }
    return [CHECK_AND_HOLD_ANSWER 200 [list Content-Type x ETag $etag] [make_answer $payload_text $directives]]
}
proc good {args} { return [make_set -rules "\[$::rule1,$::rule2,$::rule3\]" {*}$args] }

# --- a good set is held ---------------------------------------------------------
fresh
set issued [expr { $::NOW - 3600 }]
assert {[accept [good]] eq ""} "a good set is accepted"
assert {[held version] == $issued} "version"
assert {[held expires] == $issued + 604800} "expires"
assert {[held etag] eq {"abc"}} "ETag held with its quotes"
assert {[llength [held rules]] == 3} "three rules"
assert {[llength [held applied]] == 1 && [lindex [lindex [held applied] 0] 0] eq "vp-0009"} "only the rule with no requires applies"
assert {[held left_out] == 2} "two left out"
assert {[held directives] eq {off 0 monitor 0 skip {} monitorRules {}}} "default directives"
assert {[logged "INFO version $issued, 3 rules, 1 applied, 2 left out"] == 1 && [logged "INFO*"] == 1} "one INFO line"
assert {[count stat_vp_fetch_200] == 1} "200 counted"
assert {[_HAS_LIVE_SET] == 1} "live set"

# --- capabilities ---------------------------------------------------------------
fresh
set ::static::MIDEYE_SHIELD_vpatch_capabilities {method path.suffix query.name}
accept [good]
assert {[llength [held applied]] == 2 && [held left_out] == 1} "the spec rule applies whole with its capabilities"
assert {[lindex [held applied] 0] eq [lindex [held rules] 0]} "applied shares the record"
fresh
set ::static::MIDEYE_SHIELD_vpatch_capabilities {method path.suffix}
accept [good]
assert {[llength [held applied]] == 1 && [held left_out] == 2} "one missing name leaves the rule out"
assert {[_SELECT_APPLIED_RULES [list [list a m r 0 {x y} {}]] {x}] eq [list {} 1]} "two names, one declared"
assert {[_SELECT_APPLIED_RULES [list [list a m r 0 {x} {}]] {xx}] eq [list {} 1]} "whole names only"

# --- malformed and rejected -----------------------------------------------------
fresh
accept [good]
set before [snapshot]
set got [CHECK_AND_HOLD_ANSWER 200 {} [make_answer $::BAD "{}"]]
assert {$got eq "the payload is not UTF-8 JSON"} "bad JSON reason"
assert {[snapshot] eq $before} "bad JSON changes nothing held"
assert {[logged "WARNING*the payload is not UTF-8 JSON*"] == 1} "WARNING with the reason"
assert {[held last_failure] eq "the payload is not UTF-8 JSON" && [held last_failure_time] == $::NOW} "failure recorded"
assert {[count stat_vp_set_rejected] == 1} "rejection counted"
fresh
CHECK_AND_HOLD_ANSWER 200 {} [make_answer $::BAD "{}"]
assert {[llength [snapshot]] == 0 && [_HAS_LIVE_SET] == 0} "nothing becomes held"

fresh
accept [good]
set before [snapshot]
assert {[accept [good -issued [expr { $issued - 100 }]] {{"off":true,"monitor":false,"skip":[],"monitorRules":[]}} {"new"}] eq "the version is lower than the one held"} "lower version rejected"
assert {[snapshot] eq $before && [held etag] eq {"abc"}} "held set, ETag and directives stay"
accept [make_set -issued $issued -rules "\[$rule3\]"] $::FULL_DIRECTIVES {"eq"}
assert {[llength [held rules]] == 1 && [held etag] eq {"eq"}} "an equal version replaces the set and ETag"
assert {[accept [make_set -issued [expr { $::NOW - 7200 }] -expires [expr { $::NOW - 10 }]]] eq "expiresAt has passed"} "an expired 200 is rejected"

# --- expiry ---------------------------------------------------------------------
fresh
accept [good]
set ::NOW [expr { $issued + 604800 }]
assert {[_HAS_LIVE_SET] == 0} "not live at expiry"
set ::LOGS [list]
_DROP_EXPIRED_SET
foreach n {version expires etag rules applied left_out directives} {
    assert {![info exists ::static::MIDEYE_SHIELD_vp_$n]} "$n dropped"
}
assert {[held last_failure] eq "expiresAt has passed"} "drop recorded"
assert {[logged "WARNING*expiresAt has passed*"] == 1} "dropped set logged"
accept [make_set -issued [expr { $::NOW - 100 }] -expires [expr { $::NOW + 5 }]]
assert {[_HAS_LIVE_SET] == 1} "a new set is live"
incr ::NOW 6
_DROP_EXPIRED_SET
assert {[logged "WARNING*expiresAt has passed*"] == 1 && ![info exists ::static::MIDEYE_SHIELD_vp_rules]} "a second drop within 10 s drops but logs nothing"
fresh
_DROP_EXPIRED_SET
assert {[logged "*"] == 0} "nothing held, nothing dropped"

# Without RULE_INIT's index names the index cannot be cleared, but the drop still records and logs it.
fresh
accept [good]
set ::NOW [expr { $issued + 604800 }]
set ::LOGS [list]
set names $::static::MIDEYE_SHIELD_vpatch_index_names
unset ::static::MIDEYE_SHIELD_vpatch_index_names
catch { _DROP_EXPIRED_SET }
set ::static::MIDEYE_SHIELD_vpatch_index_names $names
assert {![info exists ::static::MIDEYE_SHIELD_vp_expires] && [info exists ::static::MIDEYE_SHIELD_vp_last_failure] && [held last_failure] eq "expiresAt has passed" && [held last_failure_time] == $::NOW} "no index names: the drop is still recorded"
assert {[logged "WARNING*expiresAt has passed*"] == 1} "no index names: the drop is still logged"

# --- 304, 401, other ------------------------------------------------------------
fresh
accept [good]
set before [snapshot]
assert {[CHECK_AND_HOLD_ANSWER 304 {} ""] eq ""} "304 is accepted"
assert {[snapshot] eq $before && [count stat_vp_fetch_304] == 1} "304 changes nothing and is counted"
table set -subtable MIDEYE_SHIELD token abc 60
assert {[CHECK_AND_HOLD_ANSWER 401 {} ""] ne ""} "401 is a failure"
assert {[table lookup -subtable MIDEYE_SHIELD token] eq "" && [snapshot] eq $before} "401 drops the token only"
assert {[count stat_vp_fetch_failed] == 1} "401 counted failed"
foreach s {555 500 404} { CHECK_AND_HOLD_ANSWER $s {} "" }
assert {[count stat_vp_fetch_failed] == 4 && [snapshot] eq $before} "other statuses keep the set"
assert {[CHECK_AND_HOLD_ANSWER 200 {} {{"directives":{}}}] ne "" && [count stat_vp_set_rejected] == 1 && [snapshot] eq $before} "a 200 with no payload"
assert {[CHECK_AND_HOLD_ANSWER 200 {} "not json"] ne "" && [snapshot] eq $before} "a 200 that is not JSON"
assert {[CHECK_AND_HOLD_ANSWER "" {} ""] eq "the API did not answer"} "no status says no answer came"
assert {[CHECK_AND_HOLD_ANSWER abc {} ""] eq "the API did not answer"} "a status that is not a number says no answer came"
assert {[CHECK_AND_HOLD_ANSWER 555 {} ""] eq "the API did not answer"} "HSSR's local failure says no answer came"
assert {[CHECK_AND_HOLD_ANSWER 500 {} ""] eq "the API answered 500"} "a real status is named"
rename _DECODE_PAYLOAD real_decode_payload
proc _DECODE_PAYLOAD {args} { error "" }
assert {[CHECK_AND_HOLD_ANSWER 200 {} [make_answer [good] "{}"]] eq "the answer was refused"} "a callee that throws with no message is still a refusal"
assert {[snapshot] eq $before} "and changes nothing held"
rename _DECODE_PAYLOAD ""
rename real_decode_payload _DECODE_PAYLOAD

# An expired set that has not been dropped yet does not guard against a lower version.
fresh
set short_issued [expr { $::NOW - 3600 }]
accept [make_set -issued $short_issued -expires [expr { $::NOW + 5 }]]
incr ::NOW 6
assert {[_HAS_LIVE_SET] == 0 && [info exists ::static::MIDEYE_SHIELD_vp_version]} "the held set has expired and is still held"
set lower [expr { $short_issued - 100 }]
assert {[accept [make_set -issued $lower -expires [expr { $::NOW + 100 }]]] eq ""} "a lower version replaces an expired held set"
assert {[held version] == $lower && [_HAS_LIVE_SET] == 1} "the lower version is held and live"

# --- directives -----------------------------------------------------------------
fresh
accept [good] $::FULL_DIRECTIVES
assert {[held directives] eq {off 0 monitor 0 skip {} monitorRules {}}} "the full default object is held"
accept [good] {{"off":true,"monitor":true,"skip":["a","b"],"monitorRules":["c"],"extra":5}}
assert {[held directives] eq {off 1 monitor 1 skip {a b} monitorRules c}} "all four members held, extra ignored"
set payload_only "{\"payload\":\"[string map [list \n ""] [binary encode base64 [good]]]\"}"
foreach {label body} [list \
    "a non-text skip element" [make_answer [good] {{"off":true,"monitor":true,"skip":["a",1,"b"],"monitorRules":["c"]}}] \
    "a wrong-typed off" [make_answer [good] {{"off":"yes","monitor":false,"skip":[],"monitorRules":[]}}] \
    "a text skip" [make_answer [good] {{"off":false,"monitor":false,"skip":"a","monitorRules":[]}}] \
    "a partial object" [make_answer [good] {{"off":true}}] \
    "no directives" $payload_only] {
    set before [snapshot]
    set rejected [count stat_vp_set_rejected]
    assert {[CHECK_AND_HOLD_ANSWER 200 {} $body] eq "the directives are not readable"} "$label is refused"
    assert {[snapshot] eq $before && [count stat_vp_set_rejected] == $rejected + 1} "$label changes nothing held and is counted"
}
accept [good] {{"off":true,"monitor":false,"skip":[],"monitorRules":[]}}
set before [held directives]
accept [good -issued [expr { $issued - 50 }]] $::FULL_DIRECTIVES
assert {[held directives] eq $before} "a rejected 200 keeps directives"
CHECK_AND_HOLD_ANSWER 304 {} ""
assert {[held directives] eq $before} "304 keeps directives"
assert {[catch {_BUILD_DIRECTIVES ""} msg] && $msg eq "the directives are not readable"} "absent directives throw"

# --- headers --------------------------------------------------------------------
assert {[_FIND_HEADER {X-A 1 etag {"q"} ETag no} ETAG] eq {"q"}} "header names ignore case, first wins"
assert {[_FIND_HEADER {X-A 1} etag] eq ""} "absent header"
assert {[_FIND_HEADER "" etag] eq ""} "no headers"

# --- counters -------------------------------------------------------------------
fresh
_COUNT_VPATCH stat_vp_fetch_304
assert {$::static::MIDEYE_SHIELD_tmm_n(stat_vp_fetch_304) == 1} "created as 1"
_COUNT_VPATCH stat_vp_fetch_304
assert {$::static::MIDEYE_SHIELD_tmm_n(stat_vp_fetch_304) == 2} "then incremented"
foreach k {stat_vp_fetch_200 stat_vp_fetch_304 stat_vp_fetch_failed stat_vp_set_rejected stat_vp_breaker_trips stat_vp_breaker_errors} {
    assert {[lsearch -exact [_STAT_KEYS] $k] >= 0} "$k is a stat key"
}

# --- bodies that are not JSON are refused before they are parsed ------------------
proc must_not_parse {name} {
    rename $name real_$name
    proc $name {args} "set ::PARSED 1; error {parsed}"
}
proc may_parse_again {name} {
    rename $name ""
    rename real_$name $name
}
foreach {label body} [list \
    "an HTML page" "<html><body>502 Bad Gateway</body></html>" \
    "blank space then HTML" "  [format %c 10]<html></html>" \
    "a large body that is not an object" "[string repeat {1,} 100000]1" \
    "an array" {[{"payload":"x"}]}] {
    fresh
    accept [good]
    set before [snapshot]
    set ::PARSED 0
    must_not_parse _PARSE_JSON
    set got [CHECK_AND_HOLD_ANSWER 200 {} $body]
    may_parse_again _PARSE_JSON
    assert {$got eq "the answer is not JSON" && $::PARSED == 0} "$label: refused without parsing"
    assert {[snapshot] eq $before && [count stat_vp_set_rejected] == 1} "$label: held set kept and counted"
}
foreach {label text} {
    "an HTML page" "<html></html>"
    "an array" "[1]"
    "plain text" "not json"
} {
    fresh
    accept [good]
    set before [snapshot]
    set ::PARSED 0
    must_not_parse _PARSE_RULE_SET
    set got [CHECK_AND_HOLD_ANSWER 200 {} [make_answer $text "{}"]]
    may_parse_again _PARSE_RULE_SET
    assert {$got eq "the payload is not UTF-8 JSON" && $::PARSED == 0} "payload $label: refused without parsing"
    assert {[snapshot] eq $before} "payload $label: held set kept"
}
fresh
assert {[CHECK_AND_HOLD_ANSWER 200 {} "  [format %c 10][make_answer [good] $::FULL_DIRECTIVES]"] eq ""} "a body with leading blank space is still accepted"
fresh
assert {[CHECK_AND_HOLD_ANSWER 200 {} [make_answer "  [format %c 10][good]" $::FULL_DIRECTIVES]] eq ""} "a payload with leading blank space is still accepted"

# --- the ETag is held only when it is safe to send back ------------------------------
fresh
accept [good] $::FULL_DIRECTIVES {W/"abc"}
assert {[held etag] eq {W/"abc"}} "a weak ETag is held"
fresh
accept [good] $::FULL_DIRECTIVES [string repeat e 256]
assert {[held etag] eq [string repeat e 256]} "a 256-character ETag is held"
foreach {label etag} [list \
    "a lone CR" "ab[format %c 13]c" \
    "a line feed" "ab[format %c 10]c" \
    "a space" "a b" \
    "a non-ASCII character" "ab[format %c 233]" \
    "257 characters" [string repeat e 257]] {
    fresh
    accept [good] $::FULL_DIRECTIVES {"old"}
    assert {[held etag] eq {"old"}} "$label: an ETag is held first"
    assert {[accept [good -issued [expr { $::NOW - 100 }]] $::FULL_DIRECTIVES $etag] eq ""} "$label: the set is accepted"
    assert {[held version] == $::NOW - 100 && ![info exists ::static::MIDEYE_SHIELD_vp_etag]} "$label: the ETag is not held, the old one is gone"
}

# --- faults ---------------------------------------------------------------------
fresh
accept [good]
set before [snapshot]
set body [make_answer [good -issued [expr { $issued + 5 }]] $::FULL_DIRECTIVES]
rename b64decode real_b64decode
proc b64decode {t} { error unavailable }
set err [catch { CHECK_AND_HOLD_ANSWER 200 {} $body } got]
assert {$err == 0 && $got ne "" && [snapshot] eq $before} "b64decode throws"
set raw [string map [list \\ \\\\ \" \\\"] [good -issued [expr { $issued + 5 }]]]
set err [catch { CHECK_AND_HOLD_ANSWER 200 {} "\{\"payload\":\"$raw\",\"directives\":\{\}\}" } got]
assert {$err == 0 && $got eq "the payload is not UTF-8 JSON" && [snapshot] eq $before} \
    "a payload that is valid rule-set JSON but not base64 is refused"
rename b64decode ""
rename real_b64decode b64decode
rename clock real_clock
proc clock {args} { error unavailable }
set err [catch { CHECK_AND_HOLD_ANSWER 200 {} $body } got]
assert {$err == 0 && $got ne "" && [snapshot] eq $before} "clock throws"
rename clock ""
rename real_clock clock
rename _LOG_THROTTLED real_log_throttled
proc _LOG_THROTTLED {args} { error unavailable }
set err [catch { CHECK_AND_HOLD_ANSWER 200 {} [make_answer $::BAD "{}"] } got]
assert {$err == 0 && $got ne "" && [snapshot] eq $before} "_LOG_THROTTLED throws on a rejection"
set err [catch { CHECK_AND_HOLD_ANSWER 200 {} $body } got]
assert {$err == 0 && $got eq "" && [held version] == $issued + 5} "_LOG_THROTTLED is not needed to accept"
rename _LOG_THROTTLED ""
rename real_log_throttled _LOG_THROTTLED

# --- the device switches and demotions ------------------------------------------
proc held_mode {} { return [lindex [lindex $::static::MIDEYE_SHIELD_vp_idx_rules 0] 1] }
fresh
set ::static::MIDEYE_SHIELD_vpatch_capabilities {path.exact}
unset ::static::MIDEYE_SHIELD_vpatch_monitor_only
set err [catch { accept [good] } got]
assert {$err == 0 && $got eq "" && [held version] == $issued} "a set is accepted when the Monitor only static is missing"
assert {[held_mode] eq "monitor"} "a block rule is held as monitor when the Monitor only static is missing"
fresh
set ::static::MIDEYE_SHIELD_vpatch_capabilities {path.exact}
set ::static::MIDEYE_SHIELD_vpatch_monitor_only 0
accept [good]
assert {[held_mode] eq "block"} "a block rule is held as block when Monitor only is 0"

fresh
set ::static::MIDEYE_SHIELD_vpatch_capabilities {path.exact}
set ::static::MIDEYE_SHIELD_vpatch_monitor_only 0
set ::static::MIDEYE_SHIELD_vp_brk_demoted(vp-0008) [expr { $::NOW + 3600 }]
accept [good]
assert {[held_mode] eq "monitor"} "a demoted rule is held as monitor"
set got [accept [good -issued [expr { $issued + 10 }]]]
assert {$got eq "" && [held version] == $issued + 10 && [held_mode] eq "monitor"} "a new version with the same rule id keeps the demotion"
assert {[array get ::static::MIDEYE_SHIELD_vp_brk_demoted] eq [list vp-0008 [expr { $::NOW + 3600 }]]} "and the demotion's end"

finish
