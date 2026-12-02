# The breaker's denominator: the distinct networks the filter evaluated on a
# virtual server in a 900 s window, counted only while a Block rule is held.
source [file join [file dirname [info script]] filter_event_harness.tcl]

proc hold_block_rule {} {
    hold_json_rules [list [json_rule vp-0001 block [list [c_path prefix /p]]]]
}
proc window_start {} { return [expr { $::NOW - $::NOW % 900 }] }
proc subtable_for {vs {start ""}} {
    if { $start eq "" } { set start [window_start] }
    return MIDEYE_SHIELD_vp_net_${start}_$vs
}
proc network_keys {vs {start ""}} { return [table keys -subtable [subtable_for $vs $start]] }
proc net_key_count {} { return [llength [array names ::TBL MIDEYE_SHIELD_vp_net_*]] }
proc send_networks {from to target} {
    for { set n $from } { $n <= $to } { incr n } { send_from_network $n $target }
}

count_calls COUNT_EVALUATED_NETWORK
count_calls IP::client_addr

# --- no Block rule held, no breaker work -------------------------------------
foreach {label rules monitor_only} {
    "a Block rule under Monitor only" {block} 1
    "only Monitor rules" {monitor} 0
} {
    fresh_tmm
    set ::CALLS [list]
    hold_json_rules [list [json_rule vp-0001 $rules [list [c_path prefix /p]]]] $monitor_only
    send_networks 0 29 /p
    assert {[info vars ::static::MIDEYE_SHIELD_vp_brk_*] eq ""} "$label: no breaker static exists"
    assert {[array names ::TBL MIDEYE_SHIELD_vp_net_*] eq ""} "$label: no network is counted"
    assert {[calls_of COUNT_EVALUATED_NETWORK] == 0} "$label: COUNT_EVALUATED_NETWORK is never called"
    assert {[calls_of IP::client_addr] == 30} "$label: the client address is read only by the report count, once per match"
    assert {[tmm_count stat_vp_breaker_errors] == 0} "$label: no breaker error is counted"
}

# --- one sighting per network, virtual server and window ---------------------
fresh_tmm
set ::CALLS [list]
hold_block_rule
send_request GET /other [list] 198.18.1.1
send_request GET /other [list] 198.18.1.2
send_request GET /other [list] 198.18.1.1
assert {[network_keys /Common/vs_test] eq "198.18.1.0/24"} "one key for one network"
assert {[calls_of COUNT_EVALUATED_NETWORK] == 1} "the network is counted once"
assert {$::static::MIDEYE_SHIELD_vp_brk_seen_n == 1} "and sighted once"
assert {$::static::MIDEYE_SHIELD_vp_brk_window == [window_start]} "the window is the current one"
set ::VIRTUAL_NAME /Common/vs_other
tick /Common/vs_other
send_request GET /other [list] 198.18.1.1
assert {[network_keys /Common/vs_other] eq "198.18.1.0/24"} "a second virtual server counts the network too"
assert {$::static::MIDEYE_SHIELD_vp_brk_seen_n == 2} "as its own sighting"

set old_start [window_start]
incr ::NOW 900
set ::VIRTUAL_NAME /Common/vs_test
send_request GET /other [list] 198.18.1.1
assert {[network_keys /Common/vs_test [window_start]] eq "198.18.1.0/24" && [window_start] == $old_start + 900} "the next window counts the network again"
assert {$::static::MIDEYE_SHIELD_vp_brk_seen_n == 1} "and sightings restart from 1"

fresh_tmm
hold_block_rule
send_networks 0 9 /other
send_networks 10 19 /p
assert {[table keys -subtable [subtable_for /Common/vs_test] -count] == 20} "requests that match and requests that do not both count"

# --- two TMMs share the count ------------------------------------------------
fresh_tmm
hold_block_rule
send_from_network 1 /other
switch_tmm B
hold_block_rule
send_from_network 1 /other
send_from_network 2 /other
assert {[table keys -subtable [subtable_for /Common/vs_test] -count] == 2} "two TMMs hold two keys for two networks"
assert {$::static::MIDEYE_SHIELD_vp_brk_seen_n == 2} "B sighted both"
switch_tmm A
assert {$::static::MIDEYE_SHIELD_vp_brk_seen_n == 1} "A sighted only its own"

# --- the seen cap ------------------------------------------------------------
fresh_tmm
set ::static::MIDEYE_SHIELD_vpatch_breaker_cap 8
hold_block_rule
send_networks 0 7 /other
set ::CALLS [list]
send_from_network 8 /other
assert {[table keys -subtable [subtable_for /Common/vs_test] -count] == 8} "the 9th network adds no key"
assert {[calls_of COUNT_EVALUATED_NETWORK] == 0} "and does not call COUNT_EVALUATED_NETWORK"
incr ::NOW 900
send_from_network 8 /other
assert {[table keys -subtable [subtable_for /Common/vs_test] -count] == 1} "the next window counts again"

# --- a rotation during a suspension ------------------------------------------
fresh_tmm
hold_block_rule
send_from_network 0 /other
set ::TABLE_HOOK {
    incr ::NOW 900
    _START_BREAKER_WINDOW [expr { $::NOW - $::NOW % 900 }]
}
send_from_network 1 /other
assert {[array size ::static::MIDEYE_SHIELD_vp_brk_seen] == 0} "the old window's sighting is not recorded"
assert {$::static::MIDEYE_SHIELD_vp_brk_seen_n == 0} "and the count is 0"

fresh_tmm
hold_block_rule
send_from_network 0 /p
send_from_network 1 /other
set ::HOOK_RUNS 0
set ::TABLE_HOOK {
    incr ::HOOK_RUNS
    incr ::NOW 900
    _START_BREAKER_WINDOW [expr { $::NOW - $::NOW % 900 }]
}
send_from_network 1 /p
assert {$::HOOK_RUNS == 1 && $::TABLE_HOOK eq ""} "the rotation ran inside the hit's table command"
assert {[array size ::static::MIDEYE_SHIELD_vp_brk_hit] == 0} "the old window's hit is not recorded"
assert {$::static::MIDEYE_SHIELD_vp_brk_hit_n == 0} "and the hit count is 0"

# --- _BUILD_NETWORK ----------------------------------------------------------
foreach {address want} {
    192.0.2.77 192.0.2.0/24
    192.0.2.77%3 192.0.2.0/24
    ::ffff:192.0.2.77 192.0.2.0/24
    2001:db8:1:2::5 2001:db8:1::/48
    2001:db8::1 2001:db8:0::/48
} {
    assert {[_BUILD_NETWORK $address] eq $want} "$address is in $want"
}
assert {[catch {_BUILD_NETWORK not-an-address}]} "an unreadable address throws"
# A rate source this proc cannot cut a network from is an error that says so, not a missing variable.
rename _BUILD_RATE_SOURCE _BUILD_RATE_SOURCE_real
proc _BUILD_RATE_SOURCE {address} { return "no-source" }
set failed [catch {_BUILD_NETWORK 192.0.2.77} message]
assert {$failed && $message eq "no network for the rate source no-source"} "a rate source without a network throws a clear error: $message"
rename _BUILD_RATE_SOURCE {}
rename _BUILD_RATE_SOURCE_real _BUILD_RATE_SOURCE

# --- an unreadable virtual server -----------------------------------------------
# TRAFFIC reads it first, to see whether the check runs: a throw there is one evaluation error and no check.
fresh_tmm
hold_block_rule
set ::THROWS [list "virtual name"]
send_request GET /p/admin [list] 198.18.1.1
assert {$::RESPONDED eq {} && [tmm_count stat_vp_refused] == 0} "a Block match passes unchecked when the virtual server cannot be read"
assert {[tmm_count stat_vp_eval_errors] == 1 && [tmm_count stat_vp_breaker_errors] == 0} "one evaluation error, and the breaker is not reached"
assert {[logged_count "WARNING virtual patching: a request passed unchecked after an error"] == 1} "the fixed text is logged once"
assert {[logged_count *ERR_VAL*] == 0 && [event_leftovers] eq {}} "the error text is not logged, and nothing is left behind"

# --- the numerator and the trip ----------------------------------------------
proc hit_table {{id vp-0001} {vs /Common/vs_test} {start ""}} {
    if { $start eq "" } { set start [window_start] }
    return MIDEYE_SHIELD_vp_hit_${start}_${id}_$vs
}
proc hit_count {} { return [table keys -subtable [hit_table] -count] }
proc alert_count {} { return [logged_count "ALERT *"] }
# Sends the request and returns 1 when it was answered 403.
proc sends_refused {n target} {
    set ::RESPONDED [list]
    send_from_network $n $target
    return [expr { $::RESPONDED eq {{403 content {} noserver}} }]
}
# Trips vp-0001: 79 networks that match nothing, then 20 that match.
proc trip_rule {} {
    send_networks 0 78 /other
    for { set n 79 } { $n <= 98 } { incr n } { sends_refused $n /p }
}

fresh_tmm
hold_block_rule
send_networks 0 78 /other
set refused 0
for { set n 79 } { $n <= 97 } { incr n } { incr refused [sends_refused $n /p] }
assert {$refused == 19 && [alert_count] == 0} "the first 19 matching networks are refused"
set ::RESPONDED [list]
array unset ::static::MIDEYE_SHIELD_tmm_n
set ::CLOCK_FORMATS [list]
rename clock clock_stub
proc clock {sub args} {
    if { $sub eq "format" } { lappend ::CLOCK_FORMATS $args }
    return [eval [list clock_stub $sub] $args]
}
send_from_network 98 /p
rename clock ""
rename clock_stub clock
assert {[lsearch -exact $::CLOCK_FORMATS [list [expr { $::NOW + 3600 }] -format {%Y-%m-%d %H:%M:%S} -gmt 1]] >= 0} "the alert gives the demotion's end in UTC"
assert {$::RESPONDED eq {}} "the 20th network is not answered"
assert {[tmm_count stat_vp_monitor_matched] == 1 && [tmm_count stat_vp_refused] == 0} "and counts as a Monitor match"
assert {[alert_count] == 1 && [logged_count "ALERT *rule vp-0001 is in Monitor until *: it matched requests from 20 of 99 networks on /Common/vs_test*"] == 1} "one alert names the counts"
assert {[tmm_count stat_vp_breaker_trips] == 1 && [tmm_count stat_vp_breaker_errors] == 0} "one trip and no error"
assert {[lindex [table lookup -subtable MIDEYE_SHIELD_vp_demoted vp-0001] 0] == $::NOW + 3600} "the table holds the end"
assert {$::static::MIDEYE_SHIELD_vp_brk_demoted(vp-0001) == $::NOW + 3600} "and this TMM holds it"
assert {![sends_refused 99 /p]} "later requests pass in Monitor"

fresh_tmm
hold_block_rule
send_networks 0 79 /other
set refused 0
for { set n 80 } { $n <= 99 } { incr n } { incr refused [sends_refused $n /p] }
assert {$refused == 20 && [alert_count] == 0 && [tmm_count stat_vp_breaker_trips] == 0} "exactly 20% of the networks does not trip"
assert {![sends_refused 100 /p] && [tmm_count stat_vp_breaker_trips] == 1} "one more network trips (105 > 101)"
assert {[logged_count "ALERT *: it matched requests from 21 of 101 networks*"] == 1} "with those counts"

fresh_tmm
hold_block_rule
set refused 0
for { set n 0 } { $n <= 18 } { incr n } { incr refused [sends_refused $n /p] }
assert {$refused == 19 && [tmm_count stat_vp_breaker_trips] == 0} "19 networks are refused and do not trip"
assert {![sends_refused 19 /p] && [tmm_count stat_vp_breaker_trips] == 1} "the 20th trips"

fresh_tmm
hold_block_rule
set refused 0
for { set host 1 } { $host <= 20 } { incr host } {
    set ::RESPONDED [list]
    send_request GET /p [list] 198.18.5.$host
    incr refused [expr { $::RESPONDED eq {{403 content {} noserver}} }]
}
assert {$refused == 20 && [tmm_count stat_vp_breaker_trips] == 0} "20 requests from one network do not trip"
assert {[table keys -subtable [hit_table]] eq "198.18.5.0/24"} "and make one key"

fresh_tmm
hold_json_rules [list [json_rule vp-0001 block [list [c_path prefix /p]]] [json_rule vp-0002 monitor [list [c_path prefix /m]]]]
send_networks 0 29 /m
assert {[tmm_count stat_vp_monitor_matched] == 30 && [tmm_count stat_vp_breaker_trips] == 0} "a Monitor rule matched from 30 networks does not trip"
assert {[array names ::TBL MIDEYE_SHIELD_vp_hit_*] eq ""} "and counts no hit"

fresh_tmm
hold_block_rule
for { set n 0 } { $n <= 18 } { incr n } { sends_refused $n /p }
advance [expr { 900 - $::NOW % 900 }]
assert {[sends_refused 19 /p] && [tmm_count stat_vp_breaker_trips] == 0} "hits of an earlier window do not add up: refused, no trip"
assert {[hit_count] == 1} "the new window counts from 1"

fresh_tmm
hold_block_rule
set ::VIRTUAL_NAME /Common/vs_a
tick /Common/vs_a /Common/vs_b
send_networks 0 9 /p
set ::VIRTUAL_NAME /Common/vs_b
send_networks 10 19 /p
assert {[tmm_count stat_vp_breaker_trips] == 0} "10 networks on each of two virtual servers do not trip"
set ::VIRTUAL_NAME /Common/vs_a
send_networks 20 29 /p
assert {[tmm_count stat_vp_breaker_trips] == 1 && [logged_count "ALERT *on /Common/vs_a in the current*"] == 1} "20 networks on one of them trip"
set ::VIRTUAL_NAME /Common/vs_b
assert {![sends_refused 30 /p]} "the other virtual server passes in Monitor too"

fresh_tmm
hold_block_rule
trip_rule
advance 3599
assert {![sends_refused 200 /p]} "one second before the end: Monitor"
advance 1
assert {[sends_refused 201 /p]} "at the end: refused again"
assert {[array names ::static::MIDEYE_SHIELD_vp_brk_demoted] eq ""} "the held demotion is gone"
assert {[hit_count] == 1 && [tmm_count stat_vp_breaker_trips] == 1} "counting starts again"

fresh_tmm
hold_block_rule
trip_rule
set end $::static::MIDEYE_SHIELD_vp_brk_demoted(vp-0001)
hold_json_rules [list [json_rule vp-0001 block [list [c_path prefix /p]]]]
assert {![sends_refused 300 /p]} "a new rule set with the same rule id stays in Monitor"
assert {$::static::MIDEYE_SHIELD_vp_brk_demoted(vp-0001) == $end} "until the original end"
assert {![info exists ::static::MIDEYE_SHIELD_vp_idx_blocks]} "and the rebuilt index holds the rule as Monitor"

fresh_tmm
hold_block_rule
send_networks 0 9 /p
switch_tmm B
hold_block_rule
send_networks 10 19 /p
assert {[tmm_count stat_vp_breaker_trips] == 1 && [alert_count] == 1} "the TMM that adds the 20th network trips"
set end_b $::static::MIDEYE_SHIELD_vp_brk_demoted(vp-0001)
set trips_b [tmm_count stat_vp_breaker_trips]
switch_tmm A
assert {![info exists ::static::MIDEYE_SHIELD_vp_brk_demoted(vp-0001)]} "the other TMM does not know yet"
assert {[sends_refused 0 /p]} "and it refuses in the second it has already checked"
advance 1
assert {![sends_refused 0 /p]} "the next second it passes in Monitor"
assert {$::static::MIDEYE_SHIELD_vp_brk_demoted(vp-0001) == $end_b} "holding B's end"
assert {[alert_count] == 1 && $trips_b + [tmm_count stat_vp_breaker_trips] == 1} "one alert and one trip for both"

fresh_tmm
hold_block_rule
DEMOTE_RULE_AND_LOG vp-0001 $::NOW "one"
set end_a $::static::MIDEYE_SHIELD_vp_brk_demoted(vp-0001)
set trips_a [tmm_count stat_vp_breaker_trips]
switch_tmm B
hold_block_rule
DEMOTE_RULE_AND_LOG vp-0001 $::NOW "two"
assert {$::static::MIDEYE_SHIELD_vp_brk_demoted(vp-0001) == $end_a} "two TMMs hold the same end"
assert {[alert_count] == 1 && $trips_a + [tmm_count stat_vp_breaker_trips] == 1} "one alert, one trip"

fresh_tmm
hold_block_rule
table set -subtable MIDEYE_SHIELD_vp_demoted vp-0001 "[expr { $::NOW - 10 }] 5" 3600 3600
trip_rule
assert {[alert_count] == 1 && [tmm_count stat_vp_breaker_trips] == 1} "a stale entry is replaced and trips once"
assert {[lindex [table lookup -subtable MIDEYE_SHIELD_vp_demoted vp-0001] 0] == $::NOW + 3600} "with the new end"

fresh_tmm
set ::static::MIDEYE_SHIELD_vpatch_breaker_cap 8
hold_block_rule
send_networks 0 7 /p
assert {[tmm_count stat_vp_breaker_trips] == 0 && $::static::MIDEYE_SHIELD_vp_brk_hit_n == 8} "8 hit networks fill the count"
assert {![sends_refused 8 /p] && [tmm_count stat_vp_breaker_trips] == 1} "the 9th trips"
assert {[logged_count "ALERT *: the breaker's count of matched networks is full"] == 1} "and says why"

fresh_tmm
set ::static::MIDEYE_SHIELD_log_debug 1
hold_block_rule
trip_rule
assert {[logged_count "DEBUG virtual patching: rule vp-0001 matched in block"] == 19} "19 matches were Block"
assert {[logged_count "DEBUG virtual patching: rule vp-0001 matched in monitor"] == 1} "the tripping match is logged as Monitor"

finish
