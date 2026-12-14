# Each TMM counts its window of evaluated requests and rule matches for the
# virtual-patching hit report.
source [file join [file dirname [info script]] filter_event_harness.tcl]
source [file join [file dirname [info script]] utc_text.tcl]

proc rep_static {name} {
    if { [info exists ::static::MIDEYE_SHIELD_vp_rep_$name] } { return [set ::static::MIDEYE_SHIELD_vp_rep_$name] }
    return ""
}
proc rep_n {name} {
    if { [info exists ::static::MIDEYE_SHIELD_vp_rep_n($name)] } { return $::static::MIDEYE_SHIELD_vp_rep_n($name) }
    return 0
}
proc rep_hit {id mode address} {
    set key [list $id $mode $address]
    if { [info exists ::static::MIDEYE_SHIELD_vp_rep_hits($key)] } { return $::static::MIDEYE_SHIELD_vp_rep_hits($key) }
    return 0
}
proc rep_over {id mode} {
    set key [list $id $mode]
    if { [info exists ::static::MIDEYE_SHIELD_vp_rep_over($key)] } { return $::static::MIDEYE_SHIELD_vp_rep_over($key) }
    return 0
}

proc use_tcl84_incr {} {
    rename incr ::tcl86_incr
    proc ::incr {name {by 1}} {
        upvar 1 $name v
        if { ![info exists v] } { error "can't read \"$name\": no such variable" }
        return [::tcl86_incr v $by]
    }
}
proc use_tcl86_incr {} { rename ::incr ""; rename ::tcl86_incr ::incr }

fresh_tmm
hold_json_rules [list [json_rule vp-0001 block [list [c_path exact /admin/panel]]] [json_rule vp-0002 monitor [list [c_path prefix /api/login]]]]
assert {[rep_static evaluated] eq ""} "holding an index counts nothing"
send_request GET /home {}
assert {[rep_static evaluated] == 1 && [array size ::static::MIDEYE_SHIELD_vp_rep_hits] == 0} "a fast-path miss is evaluated and is no hit"
foreach i {1 2 3} { send_request GET /admin/panel {} 192.0.2.1 }
send_request GET /api/login {} 192.0.2.1
assert {[rep_hit vp-0001 block 192.0.2.1] == 3 && [rep_over vp-0001 block] == 0} "one source matching three times is one key carrying 3"
assert {[rep_hit vp-0002 monitor 192.0.2.1] == 1 && [rep_static evaluated] == 5} "a Monitor match counts under monitor"

fresh_tmm
hold_json_rules [list [json_rule vp-0001 block [list [c_path exact /admin/panel]]]] 1
send_request GET /admin/panel {} 192.0.2.1
assert {[rep_hit vp-0001 monitor 192.0.2.1] == 1 && [rep_hit vp-0001 block 192.0.2.1] == 0} "monitor only: the match counts under monitor, no block key"

fresh_tmm
hold_json_rules [list [json_rule vp-0001 block [list [c_path exact /admin/panel]]]]
unset -nocomplain ::static::MIDEYE_SHIELD_vp_rep_evaluated
use_tcl84_incr
assert {[catch { incr ::static::no_such_counter }] == 1} "the Tcl 8.4 incr is in place"
send_request GET /admin/panel {} 192.0.2.1
use_tcl86_incr
assert {$::RESPONDED eq {{403 content {} noserver}} && [tmm_count stat_vp_eval_errors] == 0 && [rep_static evaluated] == 1} "an index held without the counter: the counter is created, the request is checked"

fresh_tmm
hold_json_rules [list [json_rule vp-0001 block [list [c_path exact /admin/panel]]]]
send_request GET /admin/panel {} 192.0.2.1
DEMOTE_RULE_AND_LOG vp-0001 $::NOW test
send_request GET /admin/panel {} 192.0.2.1
assert {[rep_hit vp-0001 block 192.0.2.1] == 1 && [rep_hit vp-0001 monitor 192.0.2.1] == 1} "a demotion in the window: each effective mode has its own key"

fresh_tmm
hold_json_rules [list [json_rule vp-0003 monitor [list [c_path exact /p]]]]
for { set n 0 } { $n < 130 } { incr n } { send_from_network $n /p }
assert {[array size ::static::MIDEYE_SHIELD_vp_rep_addresses] == 128 && [rep_over vp-0003 monitor] == 2} "128 addresses are kept, the other two are overflow"
send_from_network 0 /p
assert {[rep_hit vp-0003 monitor 198.18.0.1] == 2} "a kept address is still counted"

fresh_tmm
set rules [list]
for { set n 10 } { $n <= 18 } { incr n } { lappend rules [json_rule vp-00$n monitor [list [c_path exact /p]]] }
hold_json_rules $rules
for { set n 0 } { $n < 128 } { incr n } { send_from_network $n /p }
set overflow 0
for { set n 10 } { $n <= 18 } { incr n } { incr overflow [rep_over vp-00$n monitor] }
assert {[array size ::static::MIDEYE_SHIELD_vp_rep_hits] == 1024 && $overflow == 128} "1,024 hit keys are kept, the rest is overflow"
assert {[rep_static hits_size] == 1024 && [rep_static addresses_size] == 114 && [rep_static over_size] == 9} "the size counters match the arrays"
send_from_network 128 /p
assert {[array size ::static::MIDEYE_SHIELD_vp_rep_hits] == 1024 && [array size ::static::MIDEYE_SHIELD_vp_rep_addresses] == 114 && [rep_static hits_size] == 1024 && [rep_static addresses_size] == 114 && [rep_over vp-0010 monitor] == 15} "the 1,025th key goes to the overflow, and a new address is not kept"

fresh_tmm
set pairs [list]
for { set n 0 } { $n <= 200 } { incr n } { lappend pairs [list vp-1[format %03d $n] monitor] }
_COUNT_REPORT_MATCHES $pairs 192.0.2.1
assert {[array size ::static::MIDEYE_SHIELD_vp_rep_over] == 200 && [rep_n lost] == 1} "200 entries are kept, the 201st is lost"
_COUNT_REPORT_MATCHES [list [list vp-1000 monitor]] 192.0.2.1
assert {[rep_hit vp-1000 monitor 192.0.2.1] == 2 && [rep_n lost] == 1} "another match for a kept entry is still counted"

fresh_tmm
_COUNT_VPATCH stat_vp_eval_errors
assert {[rep_n errors] == 1 && [tmm_count stat_vp_eval_errors] == 1} "eval errors copy into the window"
_COUNT_VPATCH stat_vp_eval_errors
assert {[rep_n errors] == 2} "the window copy adds up"
_COUNT_VPATCH stat_vp_rate_lost
_COUNT_VPATCH stat_vp_path_overflow
assert {[rep_n rate_lost] == 1 && [rep_n paths_lost] == 1} "rate and path losses copy into the window"
array unset ::static::MIDEYE_SHIELD_vp_rep_n
_COUNT_VPATCH stat_vp_refused
assert {[array size ::static::MIDEYE_SHIELD_vp_rep_n] == 0} "other stats add no window key"

fresh_tmm
hold_json_rules [list [json_rule vp-0001 block [list [c_path exact /admin/panel]]]]
DEMOTE_RULE_AND_LOG vp-0001 $::NOW test
assert {[rep_static trips] eq [list [list vp-0001 [expr { $::NOW + 3600 }]]]} "a trip is recorded with its end"
DEMOTE_RULE_AND_LOG vp-0001 $::NOW test
assert {[llength [rep_static trips]] == 1} "a second call, without the lock, adds nothing"
set trips [list]
for { set n 0 } { $n < 200 } { incr n } { lappend trips [list vp-2$n 1] }
set ::static::MIDEYE_SHIELD_vp_rep_trips $trips
_RECORD_REPORT_TRIP vp-0001 5
assert {[llength [rep_static trips]] == 200 && [rep_n lost] == 1} "a trip over 200 is lost"

fresh_tmm
hold_json_rules [list [json_rule vp-0001 block [list [c_path exact /admin/panel]]]]
send_request GET /home {}
send_request GET /admin/panel {} 192.0.2.1
uplevel #0 $::EVENT_BODY(MIDEYE_SHIELD_VPATCH,RULE_INIT)
uplevel #0 $::EVENT_BODY(MIDEYE_SHIELD_SETTINGS,RULE_INIT)
uplevel #0 $::EVENT_BODY(MIDEYE_SHIELD_COMMON,RULE_INIT)
# SETTINGS' RULE_INIT clears the ticked list and the traffic switch: the template fills them again.
tick /Common/vs_test
set ::static::MIDEYE_SHIELD_traffic_enabled 0
hold_json_rules [list [json_rule vp-0001 block [list [c_path exact /admin/panel]]]]
send_request GET /home {}
assert {[rep_static evaluated] == 3 && [rep_hit vp-0001 block 192.0.2.1] == 1} "a reload keeps the counts"

set ::CLICKS 0
proc clock {sub args} {
    switch -- $sub {
        seconds { return $::NOW }
        clicks  { return [incr ::CLICKS] }
        format  {
            if { [lrange $args 1 end] ne {-format %Y-%m-%dT%H:%M:%SZ -gmt 1} } { error "clock format $args is not stubbed" }
            return [utc_text [lindex $args 0]]
        }
        default { return "fmt:$args" }
    }
}
set ::W0 1785999900

proc window_entries {window} {
    set out [list]
    foreach key [table keys -subtable MIDEYE_SHIELD_vp_rep_$window] {
        lappend out [table lookup -notouch -subtable MIDEYE_SHIELD_vp_rep_$window $key]
    }
    return $out
}
proc hold_and_count_one {} {
    fresh_tmm
    hold_json_rules [list [json_rule vp-0001 block [list [c_path exact /admin/panel]]]]
    send_request GET /admin/panel {} 192.0.2.1
}

fresh_tmm
_HOUSEKEEP [expr { $::W0 + 100 }]
_HOUSEKEEP [expr { $::W0 + 305 }]
assert {[table keys -subtable MIDEYE_SHIELD_vp_rep_$::W0 -count] == 0 && [rep_static window] eq "" && [rep_static evaluated] eq ""} "nothing held: nothing is written and no window starts"

fresh_tmm
hold_json_rules [list [json_rule vp-0001 block [list [c_path exact /admin/panel]]]]
foreach i {1 2 3} { send_request GET /admin/panel {} 192.0.2.1 }
send_request GET /home {}
_HOUSEKEEP $::NOW
set ::NOW [expr { $::W0 + 305 }]
_HOUSEKEEP $::NOW
assert {[llength [window_entries $::W0]] == 1} "an ended window is written once"
array set e [lindex [window_entries $::W0] 0]
assert {$e(evaluated) == 4 && $e(hits) eq [list [list vp-0001 block 192.0.2.1] 3] && $e(over) eq [list [list vp-0001 block] 0]} "the entry carries the window's counts"
assert {[rep_static evaluated] == 0 && ![info exists ::static::MIDEYE_SHIELD_vp_rep_hits] && [rep_static window] == $::W0 + 300} "the window's counts are cleared and the next window starts"
incr ::NOW
_HOUSEKEEP $::NOW
assert {[llength [window_entries $::W0]] == 1} "the next second writes no second entry"
assert {$::TBL_EXP(MIDEYE_SHIELD_vp_rep_$::W0/[lindex [table keys -subtable MIDEYE_SHIELD_vp_rep_$::W0] 0]) == $::NOW - 1 + 7200} "the entry lives 7200 seconds from its write"

fresh_tmm
hold_json_rules [list [json_rule vp-0001 block [list [c_path exact /admin/panel]]]]
send_request GET /home {}
foreach a {192.0.2.1 192.0.2.1%3 ::ffff:192.0.2.1 2001:db8:0:1::1 2001:DB8:0:1:abcd::2 not-an-address} {
    _COUNT_REPORT_MATCHES [list [list vp-0001 block]] $a
}
_HOUSEKEEP $::NOW
_HOUSEKEEP [expr { $::W0 + 305 }]
array unset e
array set e [lindex [window_entries $::W0] 0]
array set h $e(hits)
assert {[array size h] == 2 && $h([list vp-0001 block 192.0.2.1]) == 3 && $h([list vp-0001 block 2001:db8:0:1::/64]) == 2} "addresses convert to a source and add up"
assert {$e(over) eq [list [list vp-0001 block] 1]} "an unreadable address is overflow"

fresh_tmm
hold_json_rules [list [json_rule vp-0001 block [list [c_path exact /admin/panel]]]]
send_request GET /home {}
foreach a {192.0.2.1 not-an-address} {
    _COUNT_REPORT_MATCHES [list [list vp-0001 block] [list vp-0002 monitor]] $a
}
set ::CONVERSIONS 0
rename _BUILD_REPORT_SOURCE real_build_report_source
proc _BUILD_REPORT_SOURCE {address} { incr ::CONVERSIONS; return [real_build_report_source $address] }
_HOUSEKEEP $::NOW
_HOUSEKEEP [expr { $::W0 + 305 }]
rename _BUILD_REPORT_SOURCE ""
rename real_build_report_source _BUILD_REPORT_SOURCE
array unset e
array set e [lindex [window_entries $::W0] 0]
array set h2 $e(hits)
array set o2 $e(over)
assert {$::CONVERSIONS == 2} "two rules sharing an address, one readable and one not: each address is converted once"
assert {[array size h2] == 2 && $h2([list vp-0001 block 192.0.2.1]) == 1 && $h2([list vp-0002 monitor 192.0.2.1]) == 1 && $o2([list vp-0001 block]) == 1 && $o2([list vp-0002 monitor]) == 1} "the cache keeps each rule's own counts and overflow"

assert {[_BUILD_REPORT_SOURCE 192.0.2.1] eq "192.0.2.1"} "an IPv4 report source has no mask"
assert {[_BUILD_REPORT_SOURCE ::FFFF:c000:201] eq "192.0.2.1"} "a mapped address gives the IPv4 address"
assert {[_BUILD_REPORT_SOURCE 2001:db8:0:1::1%2] eq "2001:db8:0:1::/64"} "an IPv6 report source is its /64"
assert {[catch { _BUILD_REPORT_SOURCE 999.1.1.1 }] == 1} "an unreadable address throws"

hold_and_count_one
_HOUSEKEEP [expr { $::W0 + 100 }]
_HOUSEKEEP [expr { $::W0 + 325 }]
assert {[llength [window_entries $::W0]] == 0 && [rep_static window] == $::W0 + 300 && [rep_hit vp-0001 block 192.0.2.1] == 1} "a late writer writes nothing and keeps its counts"
_HOUSEKEEP [expr { $::W0 + 605 }]
array unset e
array set e [lindex [window_entries [expr { $::W0 + 300 }]] 0]
assert {[llength [window_entries [expr { $::W0 + 300 }]]] == 1 && $e(evaluated) == 1} "the carried counts are written under the current window"

hold_and_count_one
_HOUSEKEEP [expr { $::W0 + 100 }]
_HOUSEKEEP [expr { $::W0 - 50 }]
assert {[llength [window_entries $::W0]] == 0 && [rep_static window] == $::W0 && [rep_static evaluated] == 1} "a clock stepped back writes nothing and keeps the counts"
_HOUSEKEEP [expr { $::W0 + 305 }]
assert {[llength [window_entries $::W0]] == 1} "the counts are written when the window ends"

hold_and_count_one
_HOUSEKEEP [expr { $::W0 + 100 }]
foreach i {1 2} { _COUNT_REPORT_MATCHES [list [list vp-0001 block]] 192.0.2.1 }
set ::static::MIDEYE_SHIELD_vp_rep_over([list vp-0001 block]) 1
set ::static::MIDEYE_SHIELD_vp_rep_n(lost) 2
set ::THROWS {{table add}}
_WRITE_OR_CARRY_REPORT_WINDOW [expr { $::W0 + 305 }]
set ::THROWS [list]
assert {[llength [window_entries $::W0]] == 0 && [rep_n lost] == 6} "a throw in the add counts every held match and the held lost count as lost"

hold_and_count_one
_HOUSEKEEP [expr { $::W0 + 100 }]
set ::TABLE_HOOK [string map [list @W $::W0] {foreach k [table keys -subtable MIDEYE_SHIELD_vp_rep_@W] { table set -subtable MIDEYE_SHIELD_vp_rep_@W $k other }}]
_WRITE_OR_CARRY_REPORT_WINDOW [expr { $::W0 + 305 }]
assert {[rep_n lost] == 1} "another value read back under the key counts the held matches as lost"

hold_and_count_one
array set ::static::MIDEYE_SHIELD_vp_rep_n {errors 5 rate_lost 6 paths_lost 7 lost 8}
set ::static::MIDEYE_SHIELD_vp_rep_trips [list [list vp-0001 1786003600]]
_HOUSEKEEP [expr { $::W0 + 100 }]
_HOUSEKEEP [expr { $::W0 + 305 }]
array unset e
array set e [lindex [window_entries $::W0] 0]
assert {$e(errors) == 5 && $e(rate_lost) == 6 && $e(paths_lost) == 7 && $e(lost) == 8 && $e(trips) eq [list [list vp-0001 1786003600]]} "the entry carries the error, loss and trip counts"

hold_and_count_one
assert {[rep_static hits_size] == 1 && [rep_static addresses_size] == 1 && [rep_static over_size] == 1} "one match: one new key, address and entry"
_HOUSEKEEP [expr { $::W0 + 100 }]
set ::SIZES_SEEN ""
set ::TABLE_HOOK {set ::SIZES_SEEN [list [info exists ::static::MIDEYE_SHIELD_vp_rep_hits_size] [info exists ::static::MIDEYE_SHIELD_vp_rep_addresses_size] [info exists ::static::MIDEYE_SHIELD_vp_rep_over_size]]}
_WRITE_OR_CARRY_REPORT_WINDOW [expr { $::W0 + 305 }]
assert {$::SIZES_SEEN eq {0 0 0} && [llength [window_entries $::W0]] == 1} "the size counters are cleared with the arrays, before the first table call returns"
_COUNT_REPORT_MATCHES [list [list vp-0001 block]] 192.0.2.1
assert {[rep_static hits_size] == 1 && [rep_static addresses_size] == 1 && [rep_static over_size] == 1} "after the window write the counters start again"

hold_and_count_one
_HOUSEKEEP [expr { $::W0 + 100 }]
set ::TABLE_HOOK {_COUNT_REPORT_MATCHES [list [list vp-0001 block]] 192.0.2.9; incr ::static::MIDEYE_SHIELD_vp_rep_evaluated}
_WRITE_OR_CARRY_REPORT_WINDOW [expr { $::W0 + 305 }]
array unset e
array set e [lindex [window_entries $::W0] 0]
assert {$e(hits) eq [list [list vp-0001 block 192.0.2.1] 1] && [rep_hit vp-0001 block 192.0.2.9] == 1 && [rep_static evaluated] == 1} "a match counted while the add suspends lands in the next window"

hold_and_count_one
array set ::static::MIDEYE_SHIELD_vp_rep_n {errors 5 rate_lost 6 paths_lost 7}
set ::static::MIDEYE_SHIELD_vp_rep_trips [list [list vp-0001 1] [list vp-0002 2]]
_HOUSEKEEP [expr { $::W0 + 100 }]
set ::THROWS {{table add}}
_WRITE_OR_CARRY_REPORT_WINDOW [expr { $::W0 + 305 }]
set ::THROWS [list]
assert {[rep_n errors] == 5 && [rep_n rate_lost] == 6 && [rep_n paths_lost] == 7 && [rep_n lost] == 3 && [rep_static evaluated] == 0 && [rep_static trips] eq ""} "a failed add puts the loss counts back, counts the trips as lost and drops evaluated"

hold_and_count_one
array set ::static::MIDEYE_SHIELD_vp_rep_n {errors 5}
_HOUSEKEEP [expr { $::W0 + 100 }]
set ::THROWS {{table lookup}}
_WRITE_OR_CARRY_REPORT_WINDOW [expr { $::W0 + 305 }]
set ::THROWS [list]
assert {[llength [window_entries $::W0]] == 1 && [rep_n lost] == 0 && [rep_n errors] == 0} "an add that succeeded counts as written when the read-back throws"

hold_and_count_one
_HOUSEKEEP [expr { $::W0 + 100 }]
_HOUSEKEEP [expr { $::W0 + 319 }]
assert {[llength [window_entries $::W0]] == 1} "20 seconds after the window's end is still on time at 319"

hold_and_count_one
_HOUSEKEEP [expr { $::W0 + 100 }]
_HOUSEKEEP [expr { $::W0 + 320 }]
assert {[llength [window_entries $::W0]] == 0 && [rep_static window] == $::W0 + 300 && [rep_static evaluated] == 1} "at W+320 exactly the window is late and its counts carry"

hold_and_count_one
send_request GET /admin/panel {} 192.0.2.1
_HOUSEKEEP [expr { $::W0 + 100 }]
switch_tmm B
hold_json_rules [list [json_rule vp-0001 block [list [c_path exact /admin/panel]]]]
send_request GET /admin/panel {} 192.0.2.1
_HOUSEKEEP [expr { $::W0 + 100 }]
_WRITE_OR_CARRY_REPORT_WINDOW [expr { $::W0 + 305 }]
switch_tmm A
_WRITE_OR_CARRY_REPORT_WINDOW [expr { $::W0 + 305 }]
assert {[llength [window_entries $::W0]] == 2} "two TMMs write two entries"

# --- the merged window and the report body ------------------------------------------

proc keep_body {name body} {
    if { ![info exists ::env(REPORT_BODY_DIR)] || $body eq "" } { return }
    set f [open $::env(REPORT_BODY_DIR)/$name.json w]
    fconfigure $f -encoding utf-8
    puts -nonewline $f $body
    close $f
}
proc merged {args} {
    array set e [list evaluated 0 errors 0 rate_lost 0 paths_lost 0 lost 0 hits [list] over [list] trips [list]]
    array set e $args
    return [list evaluated $e(evaluated) errors $e(errors) rate_lost $e(rate_lost) paths_lost $e(paths_lost) lost $e(lost) \
        hits $e(hits) over $e(over) trips $e(trips)]
}
proc hold_report_state {} {
    fresh_tmm
    set ::static::MIDEYE_SHIELD_vp_version 7
    set ::static::MIDEYE_SHIELD_vp_etag {"abc"}
    set ::static::MIDEYE_SHIELD_vp_expires [expr { $::NOW + 3600 }]
    set ::static::MIDEYE_SHIELD_traffic_sensor_id bigip-lab-1
}
proc body_of {name m {lost 0}} {
    set b [_BUILD_REPORT_BODY $::W0 $m $lost]
    keep_body $name $b
    return $b
}
proc count_of {pattern body} { return [llength [regexp -all -inline $pattern $body]] }
proc sum_of {pattern body} {
    set sum 0
    foreach {all n} [regexp -all -inline $pattern $body] { incr sum $n }
    return $sum
}

hold_report_state
set body [body_of monitor_and_block [merged evaluated 4 \
    hits [list [list vp-0001 block 192.0.2.1] 3 [list vp-0002 monitor 192.0.2.1] 1] \
    over [list [list vp-0001 block] 0 [list vp-0002 monitor] 0]]]
set ::EXPECTED {{"schema":1,"sourceId":"bigip-lab-1","windowStart":"2026-08-06T07:05:00Z","ruleSet":{"version":7,"etag":"\"abc\""},"requestsEvaluated":4,"rules":[{"id":"vp-0001","mode":"block","sources":[{"source":"192.0.2.1","count":3}],"overflowCount":0},{"id":"vp-0002","mode":"monitor","sources":[{"source":"192.0.2.1","count":1}],"overflowCount":0}],"breakerTrips":[],"lost":{"reports":0,"counters":0,"rateSources":0,"candidatePaths":0},"evaluationErrors":0}}
assert {$body eq $::EXPECTED} "a Monitor and a Block entry give the exact body"

hold_report_state
set body [body_of hits_without_over_key [merged evaluated 4 hits [list [list vp-0001 block 192.0.2.1] 3] over [list [list vp-0009 monitor] 2]]]
assert {[count_of {"id":"vp-0001","mode":"block","sources":\[\{"source":"192.0.2.1","count":3\}\],"overflowCount":0} $body] == 1 \
    && [count_of {"id":"vp-0009","mode":"monitor","sources":\[\],"overflowCount":2} $body] == 1} "the entries are the union of the hit keys and the over-keys"

hold_report_state
set body [body_of loss_fields [merged errors 11 rate_lost 22 paths_lost 33 lost 44] 5]
assert {[string first {"lost":{"reports":5,"counters":44,"rateSources":22,"candidatePaths":33},"evaluationErrors":11} $body] > 0} "each loss count lands in its own field"

hold_report_state
set hits [list]
for { set i 0 } { $i <= 50 } { incr i } { lappend hits [list vp-0001 monitor 10.0.$i.1] [expr { $i + 1 }] }
set body [body_of fifty_one_sources [merged hits $hits over [list [list vp-0001 monitor] 5]]]
assert {[count_of {"source":} $body] == 50 && [count_of {"overflowCount":6} $body] == 1 \
    && [string first "\"sources\":\[\{\"source\":\"10.0.50.1\",\"count\":51\}," $body] > 0 && [count_of {"count":2\}\]} $body] == 1 && [count_of {"count":1\}} $body] == 0} "the 51st source goes to the overflow"

hold_report_state
set hits [list]
set input 0
for { set ent 0 } { $ent < 11 } { incr ent } {
    for { set s 0 } { $s < 50 } { incr s } {
        set n [expr { $ent * 50 + $s + 1 }]
        lappend hits [list [format vp-%04d $ent] monitor 10.$ent.$s.1] $n
        incr input $n
    }
}
set body [body_of eleven_full_entries [merged hits $hits]]
set listed [sum_of {"count":([0-9]+)} $body]
set overflow [sum_of {"overflowCount":([0-9]+)} $body]
assert {[count_of {"source":} $body] == 500 && $overflow == 1275 && $listed + $overflow == $input} "500 sources are listed and the 50 lowest counts become overflow"

hold_report_state
set hits [list]
set input 0
for { set ent 0 } { $ent < 10 } { incr ent } {
    for { set s 0 } { $s < 50 } { incr s } {
        set n [expr { $ent * 50 + $s + 1 }]
        lappend hits [list [format vp-%04d $ent] monitor 10.$ent.$s.1] $n
        incr input $n
    }
}
lappend hits [list vp-0010 monitor 10.10.0.1] 100000
incr input 100000
set body [body_of five_hundred_and_one_sources [merged hits $hits]]
set listed [sum_of {"count":([0-9]+)} $body]
set overflow [sum_of {"overflowCount":([0-9]+)} $body]
assert {[count_of {"source":} $body] == 500 && $overflow == 1 && $listed + $overflow == $input} "the 501st source goes to the overflow"

hold_report_state
set hits [list]
for { set n 0 } { $n <= 200 } { incr n } { lappend hits [list vp-1[format %03d $n] monitor 192.0.2.1] [expr { $n + 1 }] }
set body [body_of entries_over_200 [merged hits $hits]]
assert {[count_of {"id":} $body] == 200 && [string first "\"lost\":\{\"reports\":0,\"counters\":1," $body] > 0 && [string first {"id":"vp-1000"} $body] < 0} "201 entries: 200 are listed and the lowest total is lost"

hold_report_state
set body [body_of source_order [merged hits [list [list vp-0001 monitor 10.0.0.2] 4 [list vp-0001 monitor 10.0.0.10] 4 [list vp-0001 monitor 10.0.0.3] 9 [list vp-0001 monitor 10.0.0.1] 1]]]
assert {[string first {"sources":[{"source":"10.0.0.3","count":9},{"source":"10.0.0.10","count":4},{"source":"10.0.0.2","count":4},{"source":"10.0.0.1","count":1}]} $body] > 0} "sources sort by count, then by source text"

hold_report_state
foreach k {a b} n {2 3} {
    table set -subtable MIDEYE_SHIELD_vp_rep_$::W0 $k [merged evaluated $n errors 1 lost 1 hits [list [list vp-0001 block 192.0.2.1] $n] over [list [list vp-0001 block] 0] trips [list [list vp-0001 1786003600]]]
}
table set -subtable MIDEYE_SHIELD_vp_rep_$::W0 c garbage
table set -subtable MIDEYE_SHIELD_vp_rep_$::W0 d [list evaluated x hits [list [list vp-0001 block 192.0.2.1] 9]]
table set -subtable MIDEYE_SHIELD_vp_rep_$::W0 e [list evaluated 1 hits [list [list vp-0001 block] 9]]
set m [_READ_AND_MERGE_REPORT_WINDOW $::W0]
array set e $m
assert {$e(evaluated) == 5 && $e(errors) == 2 && $e(lost) == 5 && [llength $e(trips)] == 2} "two TMM entries add up; each of three entries that do not parse is skipped and counted as lost"
set body [body_of two_tmm_entries $m]
assert {[count_of {"source":"192.0.2.1","count":5\}} $body] == 1 && [count_of {"source":"192.0.2.1"} $body] == 1} "the two TMMs' counts for one source are listed once, summed"
assert {[_READ_AND_MERGE_REPORT_WINDOW 1] eq [merged]} "a window with no entry merges to zeros"

# A hit Shield would refuse makes its entry unusable: it is skipped and counted, and the rest of the window is kept.
hold_report_state
set good_sources {192.0.2.1 255.255.255.255 0.0.0.0 2001:db8:0:1::/64 0:0:0:0::/64 ffff:ffff:ffff:ffff::/64}
set window 10
foreach source $good_sources {
    incr window
    table set -subtable MIDEYE_SHIELD_vp_rep_$window a [merged evaluated 1 hits [list [list vp-0001 block $source] 1]]
    array unset e
    array set e [_READ_AND_MERGE_REPORT_WINDOW $window]
    assert {$e(lost) == 0 && $e(hits) eq [list [list vp-0001 block $source] 1]} "the source $source is accepted"
}
set bad_sources [list "x y" [string repeat 9 10240] 256.1.1.1 192.0.2.01 192.0.2.1/32 192.0.2.1.5 2001:db8::/64 2001:db8:0:1::/65 2001:DB8:0:1::/64 \
    2001:db8:0:1:: 0001:db8:0:1::/64 "" "192.0.2.1\n" "192.0.2.1%eth0" 2001:db8:0:1:0:0:0:1]
foreach source $bad_sources {
    incr window
    table set -subtable MIDEYE_SHIELD_vp_rep_$window a [merged evaluated 2 hits [list [list vp-0001 block 192.0.2.1] 2]]
    table set -subtable MIDEYE_SHIELD_vp_rep_$window b [merged evaluated 5 lost 1 hits [list [list vp-0001 block $source] 3]]
    array unset e
    array set e [_READ_AND_MERGE_REPORT_WINDOW $window]
    assert {$e(lost) == 1 && $e(evaluated) == 2 && $e(hits) eq [list [list vp-0001 block 192.0.2.1] 2]} "the source [string range $source 0 20] is skipped and counted as lost, the other entry is kept"
}
incr window
table set -subtable MIDEYE_SHIELD_vp_rep_$window a [merged hits [list [list [string repeat a 64] block 192.0.2.1] 2] over [list [list [string repeat b 64] monitor] 1]]
array unset e
array set e [_READ_AND_MERGE_REPORT_WINDOW $window]
assert {$e(lost) == 0 && [llength $e(hits)] == 2 && [llength $e(over)] == 2} "a merged entry with a 64-character id is kept"

# An id Shield refuses survives the merge and is kept out of the body by the builder, which counts it.
hold_report_state
set long_id [string repeat a 65]
incr window
table set -subtable MIDEYE_SHIELD_vp_rep_$window a [merged evaluated 2 hits [list [list $long_id block 192.0.2.1] 3 [list "vp-" block 192.0.2.1] 4 [list vp-0001 block 192.0.2.1] 1]]
set m [_READ_AND_MERGE_REPORT_WINDOW $window]
array unset e
array set e $m
assert {$e(lost) == 0 && [llength $e(hits)] == 6} "a merged hit with a refused id does not drop its entry"
set body [body_of merged_refused_ids $m]
assert {[count_of {"id":} $body] == 1 && [string first {"counters":7,} $body] > 0 && [string first $long_id $body] < 0} "the body leaves a 65-character id and a control character out and counts them in lost.counters"

hold_report_state
set ::static::MIDEYE_SHIELD_vp_idx_rules [list [list vp-0001 monitor {}]]
set ::static::MIDEYE_SHIELD_vp_idx_until [expr { $::NOW + 300 }]
set body [body_of mode_change [merged hits [list [list vp-0001 block 192.0.2.1] 2 [list vp-0001 monitor 192.0.2.1] 1]]]
assert {[count_of {"id":"vp-0001"} $body] == 2} "a rule counted in two modes is two entries"

hold_report_state
set ::static::MIDEYE_SHIELD_vp_idx_rules [list [list vp-0005 monitor {}] [list vp-0006 block {}]]
set ::static::MIDEYE_SHIELD_vp_idx_until [expr { $::NOW + 300 }]
set body [body_of index_without_counts [merged]]
assert {[string first {"rules":[{"id":"vp-0005","mode":"monitor","sources":[],"overflowCount":0},{"id":"vp-0006","mode":"block","sources":[],"overflowCount":0}]} $body] > 0} "index rules with no counts are listed empty"
set ::static::MIDEYE_SHIELD_vp_idx_until $::NOW
set body [body_of expired_index [merged hits [list [list vp-0005 monitor 192.0.2.1] 2]]]
assert {[string first {"rules":[{"id":"vp-0005","mode":"monitor","sources":[{"source":"192.0.2.1","count":2}],"overflowCount":0}]} $body] > 0 && [string first vp-0006 $body] < 0} "an expired index lists no rule of its own; a rule with counts is still listed"

hold_report_state
unset ::static::MIDEYE_SHIELD_vp_etag
set body [body_of no_etag [merged]]
assert {[string first {"ruleSet":{"version":7,"etag":""}} $body] > 0} "a set held without an ETag reports an empty one"
set ::static::MIDEYE_SHIELD_vp_expires [expr { $::NOW - 1 }]
assert {[string first {"ruleSet"} [_BUILD_REPORT_BODY $::W0 [merged] 0]] < 0} "an expired set is not reported"
unset ::static::MIDEYE_SHIELD_vp_expires
assert {[string first {"ruleSet"} [_BUILD_REPORT_BODY $::W0 [merged] 0]] < 0} "no set held: no ruleSet"
hold_report_state
set ::static::MIDEYE_SHIELD_vp_version abc
assert {[string first {"ruleSet"} [_BUILD_REPORT_BODY $::W0 [merged] 0]] < 0 && [_BUILD_REPORT_BODY $::W0 [merged] 0] ne ""} "a version that is no integer: no ruleSet"

hold_report_state
set ::static::MIDEYE_SHIELD_vp_version -3
assert {[string first "\"ruleSet\":\{\"version\":-3," [_BUILD_REPORT_BODY $::W0 [merged] 0]] > 0} "a negative version is a JSON integer and is reported"
set ::static::MIDEYE_SHIELD_vp_etag [string repeat e 256]
assert {[string first "\"etag\":\"[string repeat e 256]\"" [_BUILD_REPORT_BODY $::W0 [merged] 0]] > 0} "an ETag of 256 characters is reported"
set ::static::MIDEYE_SHIELD_vp_etag [string repeat e 257]
set body [_BUILD_REPORT_BODY $::W0 [merged evaluated 4] 0]
assert {[string first {"ruleSet"} $body] < 0 && [string first {"requestsEvaluated":4} $body] > 0} "an ETag of 257 characters: no ruleSet, the rest of the report goes out"
foreach etag [list "ab\x01c" "ab\ncd" "ab\x7fcd"] {
    set ::static::MIDEYE_SHIELD_vp_etag $etag
    assert {[string first {"ruleSet"} [_BUILD_REPORT_BODY $::W0 [merged] 0]] < 0} "an ETag with a control character: no ruleSet"
}

hold_report_state
set long_id [string repeat a 65]
set body [body_of ids_shield_refuses [merged hits [list [list $long_id monitor 192.0.2.1] 4 [list "vp-\x01" block 192.0.2.1] 6 [list vp-0001 block 192.0.2.1] 1] \
    over [list [list $long_id monitor] 1 [list "" monitor] 2]]]
assert {[count_of {"id":} $body] == 1 && [string first {"counters":13,} $body] > 0} "an id of 65 characters, a control character or none is left out and counted"

hold_report_state
set trips [list]
for { set n 0 } { $n <= 200 } { incr n } { lappend trips [list vp-3[format %03d $n] 1786003600] }
set body [body_of trips_over_200 [merged trips $trips]]
assert {[count_of {"ruleId":} $body] == 200 && [string first {"counters":1,} $body] > 0 && [string first {"ruleId":"vp-3000","until":"2026-08-06T08:06:40Z"} $body] > 0} "of 201 trips 200 are listed and one is lost"
set body [body_of trip_bad_id [merged trips [list [list [string repeat b 65] 1786003600] [list vp-0001 1786003600]]]]
assert {[count_of {"ruleId":} $body] == 1 && [string first {"counters":1,} $body] > 0} "a trip with an invalid id is left out and counted"

hold_report_state
set ::static::MIDEYE_SHIELD_vp_last_failure_time $::NOW
set reason "[string repeat a 10]\t[string repeat b 10]\n[string repeat c 118]"
set ::static::MIDEYE_SHIELD_vp_last_failure $reason
regsub -all {[\x00-\x1f\x7f]} $reason " " cleaned
set body [body_of fetch_failure [merged]]
set expected_failure [string map [list @R [string range $cleaned 0 127]] {"lastFetchFailure":{"at":"2026-08-06T07:06:40Z","reason":"@R"}}]
assert {[string length $reason] == 140 && [string first $expected_failure $body] > 0} "the failure's reason is cut to 128 characters, control characters as spaces"
unset ::static::MIDEYE_SHIELD_vp_last_failure_time
assert {[string first lastFetchFailure [_BUILD_REPORT_BODY $::W0 [merged] 0]] < 0} "a failure without its time is not reported"

hold_report_state
set body [body_of clamped [merged evaluated 1000000001 hits [list [list vp-0001 block 192.0.2.1] 2000000000]] -3]
assert {[string first {"requestsEvaluated":1000000000,} $body] > 0 && [string first {"reports":0,} $body] > 0 && [string first {"count":1000000000} $body] > 0} "counts are clamped to 0 .. 1000000000"

hold_report_state
set ::static::MIDEYE_SHIELD_traffic_sensor_id [string repeat s 300]
set body [body_of long_sensor_id [merged]]
assert {[regexp {"sourceId":"([^"]*)"} $body -> sid] && [string length $sid] == 256 && [string trim $sid s] eq ""} "a sensor id is cut to 256 characters"
set ::static::MIDEYE_SHIELD_traffic_sensor_id "bigip\x01"
assert {[_BUILD_REPORT_BODY $::W0 [merged] 0] eq ""} "a sensor id with a control character gives no body"
rename _SENSOR_ID real_sensor_id
proc _SENSOR_ID {} { return "" }
set empty_body [_BUILD_REPORT_BODY $::W0 [merged] 0]
rename _SENSOR_ID ""
rename real_sensor_id _SENSOR_ID
assert {$empty_body eq ""} "an empty sensor id gives no body"

hold_report_state
set escaped_id "v\"p\\[format %c 233]"
set body [body_of escaped_id [merged hits [list [list $escaped_id monitor 192.0.2.1] 1]]]
set bs [format %c 92]
set expected_id "\"id\":\"v${bs}\"p${bs}${bs}${bs}u00e9\""
assert {[string first $expected_id $body] > 0} "a quote, a backslash and a non-ASCII letter in an id are escaped"

hold_report_state
foreach k {a b} { table set -subtable MIDEYE_SHIELD_vp_rep_$::W0 $k [merged evaluated 2 hits [list [list vp-0001 block 192.0.2.1] 2]] }
set ::THROWS {{table lookup}}
set m [_READ_AND_MERGE_REPORT_WINDOW $::W0]
set ::THROWS [list]
array unset e
array set e $m
assert {$e(evaluated) == 0 && $e(lost) == 2} "an entry whose lookup throws is skipped and counted as lost"
set body [body_of lookup_throws $m]
assert {[string first "\"counters\":2," $body] > 0} "the report carries that loss in counters"

hold_report_state
set body [body_of unknown_mode [merged hits [list [list vp-0001 weird 192.0.2.1] 4 [list vp-0002 monitor 192.0.2.1] 1] over [list [list vp-0001 weird] 2]]]
assert {[count_of {"id":} $body] == 1 && [string first "\"counters\":6," $body] > 0} "an entry with a mode other than monitor or block is left out and counted"

hold_report_state
set id64 [string repeat a 64]
set body [body_of id_length_limit [merged hits [list [list $id64 monitor 192.0.2.1] 1 [list ${id64}b monitor 192.0.2.1] 7]]]
assert {[count_of {"id":} $body] == 1 && [string first "\"id\":\"$id64\"" $body] > 0 && [string first "\"counters\":7," $body] > 0} "a 64-character id is kept and a 65-character id is not"

hold_report_state
set hits [list]
for { set n 0 } { $n <= 200 } { incr n } { lappend hits [list vp-1[format %03d $n] monitor 192.0.2.1] 1 }
set body [body_of entry_ties [merged hits $hits]]
assert {[count_of {"id":} $body] == 200 && [string first {"id":"vp-1199"} $body] > 0 && [string first {"id":"vp-1200"} $body] < 0 && [string first "\"counters\":1," $body] > 0} "equal totals at the 200-entry cut: the highest id is cut"

hold_report_state
set hits [list]
set names [list]
for { set i 0 } { $i <= 50 } { incr i } { lappend hits [list vp-0001 monitor 10.0.$i.1] 1; lappend names 10.0.$i.1 }
set cut_source [lindex [lsort $names] end]
set body [body_of source_ties [merged hits $hits]]
assert {[count_of {"source":} $body] == 50 && [string first "\"source\":\"$cut_source\"" $body] < 0 && [string first "\"overflowCount\":1" $body] > 0} "equal counts at the 50-source cut: the last source text is cut"

hold_report_state
set hits [list]
for { set ent 0 } { $ent < 11 } { incr ent } {
    for { set s 0 } { $s < 50 } { incr s } { lappend hits [list [format vp-%04d $ent] monitor 10.$ent.$s.1] 1 }
}
set body [body_of listed_source_ties [merged hits $hits]]
assert {[count_of {"source":} $body] == 500 && [string first {"id":"vp-0010","mode":"monitor","sources":[],"overflowCount":50} $body] > 0} "equal counts at the 500-source cut: the last entry's sources are cut"

hold_report_state
set body [body_of counters_clamped [merged lost 1500000000]]
assert {[string first {"counters":1000000000,} $body] > 0} "lost.counters above 1000000000 is clamped"

hold_report_state
set body [body_of ipv6_source [merged hits [list [list vp-0001 monitor 2001:db8:0:1::/64] 3]]]
assert {[string first {"source":"2001:db8:0:1::/64","count":3} $body] > 0} "an IPv6 /64 source reaches the body"

# --- claiming a due window and sending its report ------------------------------------
set ::POSTS [list]
set ::POST_ARGS [list]
set ::DURING_POST ""
set ::POST_THROWS 0
set ::POST_STATUS 202
set ::REQUESTS [list]
proc http_req {reqargs} {
    array set o $reqargs
    if { $o(-method) eq "POST" } {
        lappend ::POSTS $o(-body)
        lappend ::POST_ARGS $reqargs
        if { $::DURING_POST ne "" } { uplevel #0 $::DURING_POST }
        if { $::POST_THROWS } { error "ERR_VAL" }
        return $::POST_STATUS
    }
    lappend ::REQUESTS $reqargs
    if { [info exists o(-rbody)] } { upvar 1 $o(-rbody) body $o(-rheaders) headers; set headers {}; set body "" }
    return 304
}

proc report_tmm {} {
    fresh_tmm
    set ::static::MIDEYE_SHIELD_api_base_url "https://shield.example.com/api/v2"
    set ::static::MIDEYE_SHIELD_traffic_sensor_id "bigip-lab-1"
    table set -subtable MIDEYE_SHIELD token tok-1 indefinite
    unset -nocomplain ::static::MIDEYE_SHIELD_vp_rep_due
    set ::POSTS [list]
    set ::POST_ARGS [list]
    set ::REQUESTS [list]
    set ::DURING_POST ""
    set ::POST_THROWS 0
    set ::POST_STATUS 202
    set ::SEEN_NEXT [list]
}
proc report_close {} {
    set ::static::MIDEYE_SHIELD_vp_next_due [expr { $::NOW + 100 }]
    return [close_connection]
}
proc set_pointer {window} { table set -subtable MIDEYE_SHIELD_vp_rep next $window indefinite indefinite }
proc rep_table {key} { return [table lookup -notouch -subtable MIDEYE_SHIELD_vp_rep $key] }
proc report_hold_rules {} { hold_json_rules [list [json_rule vp-0001 block [list [c_path exact /admin/panel]]]] }
proc window_text {window} { return "\"windowStart\":\"[utc_text $window]\"" }
proc posted_windows {} {
    set out [list]
    foreach b $::POSTS { regexp {"windowStart":"([^"]*)"} $b -> w; lappend out $w }
    return $out
}
proc due_tmm {} {
    report_tmm
    report_hold_rules
    set_pointer $::W0
    set ::NOW [expr { $::W0 + 330 }]
}

report_tmm
report_hold_rules
assert {[report_close] == 0 && [llength $::POSTS] == 0} "the first start sends no report: the window open at the start was not counted in full"
assert {[rep_table next] == $::W0 + 300 && $::static::MIDEYE_SHIELD_vp_rep_due == $::W0 + 630} "the first start seeds the pointer at the window after the current one"
set ::NOW [expr { $::W0 + 629 }]
report_close
assert {[llength $::POSTS] == 0} "nothing is sent for the last window or the current one"
set ::NOW [expr { $::W0 + 630 }]
report_close
assert {[posted_windows] eq [list [utc_text [expr { $::W0 + 300 }]]] && [rep_table next] == $::W0 + 600} "the window after the start is sent at its start plus 630, and the pointer moves past it"
array set pa [lindex $::POST_ARGS 0]
assert {$pa(-uri) eq "https://shield.example.com/api/v2/virtual-patching/reports" && $pa(-type) eq "application/json" && $pa(-method) eq "POST"} "it posts JSON to the reports path"
keep_body first_start [lindex $::POSTS 0]

report_tmm
report_hold_rules
set_pointer $::W0
set ::NOW [expr { $::W0 + 329 }]
report_close
assert {[llength $::POSTS] == 0 && $::static::MIDEYE_SHIELD_vp_rep_due == $::W0 + 330 && [rep_table next] == $::W0} "a window is not due 329 seconds after its start: the next check waits for W+330"
set ::NOW [expr { $::W0 + 330 }]
report_close
assert {[llength $::POSTS] == 1 && [string first [window_text $::W0] [lindex $::POSTS 0]] > 0} "it is due at W+330"

due_tmm
set ::DURING_POST {lappend ::SEEN_NEXT [table lookup -notouch -subtable MIDEYE_SHIELD_vp_rep next]}
report_close
assert {$::SEEN_NEXT == [list [expr { $::W0 + 300 }]]} "the pointer has moved when the send starts"

due_tmm
report_close
switch_tmm B
report_hold_rules
report_close
assert {[llength $::POSTS] == 1} "a second TMM finds the window claimed and sends nothing"
switch_tmm A

due_tmm
set ::TABLE_HOOK [string map [list @W $::W0] {table set -subtable MIDEYE_SHIELD_vp_rep claim_@W other-token 7200 7200}]
CLAIM_AND_SEND_DUE_REPORT $::NOW
assert {[llength $::POSTS] == 0 && [rep_table next] == $::W0} "a claim another token took while this one waited sends nothing and leaves the pointer"
assert {$::static::MIDEYE_SHIELD_vp_rep_due == $::NOW + 10} "a claim held by another TMM: the next check is 10 seconds away"
set ::NOW [expr { $::NOW + 9 }]
report_close
assert {[llength $::POSTS] == 0 && [rep_table claim_$::W0] eq "other-token" && $::static::MIDEYE_SHIELD_vp_rep_due == $::NOW - 9 + 10} "a close before then does not touch the claim again"

report_tmm
report_hold_rules
send_request GET /admin/panel {} 192.0.2.1
set ::NOW [expr { $::W0 + 100 }]
_HOUSEKEEP $::NOW
set ::NOW [expr { $::W0 + 305 }]
_HOUSEKEEP $::NOW
switch_tmm B
report_hold_rules
send_request GET /admin/panel {} 192.0.2.1
set ::NOW [expr { $::W0 + 100 }]
_HOUSEKEEP $::NOW
set ::NOW [expr { $::W0 + 305 }]
_HOUSEKEEP $::NOW
set_pointer $::W0
set ::NOW [expr { $::W0 + 330 }]
report_close
assert {[llength $::POSTS] == 1 && [count_of {"source":"192.0.2.1","count":2\}} [lindex $::POSTS 0]] == 1} "two TMMs' counts for one source are sent as one"
keep_body two-tmms [lindex $::POSTS 0]
switch_tmm A

# 202: the report carries what was lost before it, and a loss counted while it was in flight stays.
due_tmm
table set -subtable MIDEYE_SHIELD_vp_rep lost_total 2 indefinite indefinite
table set -subtable MIDEYE_SHIELD_vp_rep lost_acked 0 indefinite indefinite
set ::DURING_POST {_COUNT_LOST_REPORTS 1}
report_close
assert {[string first {"reports":2,} [lindex $::POSTS 0]] > 0 && [rep_table lost_total] == 3 && [rep_table lost_acked] == 2} "202: the report carries 2, the loss during the send stays, the accepted mark is 2"
set ::DURING_POST ""
set ::NOW [expr { $::W0 + 630 }]
report_close
assert {[llength $::POSTS] == 2 && [string first {"reports":1,} [lindex $::POSTS 1]] > 0 && [rep_table lost_acked] == 3} "202: the next report carries the 1 that came after"
assert {[logged_count "WARNING virtual patching: the hit report was answered*"] == 0} "202 logs no answer"

due_tmm
table set -subtable MIDEYE_SHIELD_vp_rep lost_total 5 indefinite indefinite
table set -subtable MIDEYE_SHIELD_vp_rep lost_acked 7 indefinite indefinite
report_close
assert {[string first {"reports":0,} [lindex $::POSTS 0]] > 0 && [rep_table lost_acked] == 7} "an accepted mark above the total carries 0 and is not lowered"

# A total or mark that is no count is reset, so later losses count again.
foreach bad {abc -1 007 1.5 1000000000000} {
    due_tmm
    table set -subtable MIDEYE_SHIELD_vp_rep lost_total $bad indefinite indefinite
    table set -subtable MIDEYE_SHIELD_vp_rep lost_acked 3 indefinite indefinite
    report_close
    assert {[llength $::POSTS] == 1 && [string first {"reports":0,} [lindex $::POSTS 0]] > 0 && [rep_table lost_total] == 0 && [rep_table lost_acked] == 0} "a lost_total of \"$bad\" is reset to 0 with its mark"
    _COUNT_LOST_REPORTS 2
    assert {[rep_table lost_total] == 2} "a lost_total of \"$bad\": a later loss counts"
}
due_tmm
table set -subtable MIDEYE_SHIELD_vp_rep lost_total 999999999999 indefinite indefinite
table set -subtable MIDEYE_SHIELD_vp_rep lost_acked 0 indefinite indefinite
assert {[_READ_LOST_REPORTS] eq {999999999999 999999999999}} "a total of 12 digits is a count"
due_tmm
table set -subtable MIDEYE_SHIELD_vp_rep lost_total 4 indefinite indefinite
table set -subtable MIDEYE_SHIELD_vp_rep lost_acked abc indefinite indefinite
assert {[_READ_LOST_REPORTS] eq {4 4} && [rep_table lost_acked] == 0} "a mark that is no count is reset to 0 and the whole total is carried"
due_tmm
assert {[_READ_LOST_REPORTS] eq {{} 0} && [rep_table lost_total] eq "" && [rep_table lost_acked] eq ""} "a total never written is not known, and nothing is written"

due_tmm
set ::POST_STATUS 401
report_close
assert {[table lookup -subtable MIDEYE_SHIELD token] eq "" && [rep_table lost_total] == 1} "401: the token is forgotten and the report is counted"
assert {[logged_count "WARNING virtual patching: the hit report was answered 401"] == 1} "401 logs once"

foreach status {403 404 422} {
    due_tmm
    set ::POST_STATUS $status
    report_close
    assert {[llength $::POSTS] == 1 && [rep_table lost_total] == 1 && [rep_table hold] == 1} "$status: counted and held"
    assert {[logged_count "WARNING virtual patching: the hit report was answered $status"] == 1} "$status logs once"
    set ::NOW [expr { $::W0 + 630 }]
    report_close
    assert {[llength $::POSTS] == 1 && [rep_table lost_total] == 2} "$status: the next due window is claimed, not sent, and counted"
    advance 3601
    report_close
    assert {[llength $::POSTS] == 2} "$status: a window is sent again once the hold has ended"
}

foreach status {500 555} {
    due_tmm
    set ::POST_STATUS $status
    report_close
    assert {[llength $::POSTS] == 1 && [rep_table lost_total] == 1 && [rep_table hold] eq ""} "$status: counted, no hold"
    assert {[logged_count "WARNING virtual patching: the hit report was answered $status"] == 1} "$status logs once"
    set ::NOW [expr { $::W0 + 630 }]
    report_close
    assert {[llength $::POSTS] == 2} "$status: the next window is sent"
}

due_tmm
set ::POST_THROWS 1
assert {[report_close] == 0 && [event_leftovers] eq {}} "a throwing sender: the close ends and leaves nothing"
assert {[rep_table lost_total] == 1 && [logged_count "WARNING virtual patching: the hit report failed"] == 1 && [logged_count *ERR_VAL*] == 0} "a throwing sender: counted once, logged without the error text"

# After the 202 a throw counts nothing; a log that throws does not count a second time.
due_tmm
table set -subtable MIDEYE_SHIELD_vp_rep lost_total 2 indefinite indefinite
table set -subtable MIDEYE_SHIELD_vp_rep lost_acked 0 indefinite indefinite
set ::DURING_POST {set ::THROWS {{table set}}}
report_close
set ::THROWS [list]
assert {[rep_table lost_total] == 2} "a throw after the 202 counts nothing"
due_tmm
set ::POST_STATUS 500
set ::DURING_POST {set ::THROWS {{table set}}}
report_close
set ::THROWS [list]
assert {[rep_table lost_total] == 1 && [event_leftovers] eq {}} "a log that throws does not count the report again"

# Throwing table calls on the claim and send path: what is sent, and what is counted.
foreach {cmd posts lost_after} {{table add} 0 ""  {table lookup} 0 "" {table set} 0 "" {table incr} 1 "" {table keys} 0 1} {
    due_tmm
    set ::THROWS [list $cmd]
    set escaped [catch { CLAIM_AND_SEND_DUE_REPORT $::NOW }]
    set ::THROWS [list]
    assert {$escaped == 0 && [event_leftovers] eq {} && [llength $::POSTS] == $posts && [rep_table lost_total] eq $lost_after} "$cmd: nothing escapes, $posts sent, lost '$lost_after'"
    assert {[logged_count *ERR_VAL*] == 0} "$cmd: the error text is not logged"
    if { $posts == 0 && $lost_after eq "" } {
        assert {[rep_table next] == $::W0} "$cmd: the pointer stays"
        incr ::NOW 60
        report_close
        assert {[llength $::POSTS] == 1 && [string first [window_text $::W0] [lindex $::POSTS 0]] > 0} "$cmd: the next second sends the window"
    }
    due_tmm
    set ::THROWS [list $cmd]
    set escaped [report_close]
    set ::THROWS [list]
    assert {$escaped == 0 && [event_leftovers] eq {}} "$cmd: a close through it ends and leaves nothing"
}

due_tmm
set ::POST_STATUS 500
set ::THROWS {{table incr}}
set escaped [catch { CLAIM_AND_SEND_DUE_REPORT $::NOW }]
set ::THROWS [list]
assert {$escaped == 0 && [rep_table lost_total] == 0 && [logged_count "WARNING virtual patching: the hit report failed"] == 1} "a count that cannot be written is logged and ends the close"

due_tmm
rename _GET_VALID_TOKEN real_get_valid_token
proc _GET_VALID_TOKEN {} { return "" }
report_close
rename _GET_VALID_TOKEN ""
rename real_get_valid_token _GET_VALID_TOKEN
assert {[llength $::POSTS] == 0 && [rep_table lost_total] == 1} "no token: nothing is sent and the report is counted"

due_tmm
rename _SENSOR_ID real_sensor_id
proc _SENSOR_ID {} { return "" }
report_close
rename _SENSOR_ID ""
rename real_sensor_id _SENSOR_ID
assert {[llength $::POSTS] == 0 && [rep_table lost_total] == 1} "an empty body: nothing is sent and the report is counted"

# Catch-up: windows up to an hour old are sent, older ones are counted.
report_tmm
report_hold_rules
set_pointer [expr { $::W0 - 6000 }]
report_close
assert {[llength $::POSTS] == 0 && [rep_table lost_total] == 8 && [rep_table next] == $::W0 - 3600} "catch-up: the windows older than an hour are counted and skipped"
incr ::NOW
report_close
assert {[llength $::POSTS] == 1 && [string first [window_text [expr { $::W0 - 3600 }]] [lindex $::POSTS 0]] > 0 && [string first {"reports":8,} [lindex $::POSTS 0]] > 0} "catch-up: the next second claims the oldest window and reports the skipped ones"

# A throw on the claim's own add stores no claim: nothing is sent or counted, and the check 60 seconds on sends the window once.
due_tmm
set ::TABLE_HOOK {set ::THROWS {{table add}}}
set escaped [catch { CLAIM_AND_SEND_DUE_REPORT $::NOW }]
set ::THROWS [list]
set ::TABLE_HOOK ""
assert {$escaped == 0 && [llength $::POSTS] == 0 && [rep_table lost_total] eq "" && [rep_table claim_$::W0] eq "" && [rep_table next] == $::W0} "a throw on the claim's add: nothing sent or counted, no claim stored"
assert {$::static::MIDEYE_SHIELD_vp_rep_due == $::NOW + 60} "a throw on the claim's add: the next check is 60 seconds away"
set ::NOW [expr { $::NOW + 59 }]
report_close
assert {[llength $::POSTS] == 0} "a throw on the claim's add: nothing is tried before then"
incr ::NOW
report_close
assert {[llength $::POSTS] == 1 && [string first [window_text $::W0] [lindex $::POSTS 0]] > 0} "a throw on the claim's add: the check 60 seconds on sends the window once"
incr ::NOW
report_close
assert {[llength $::POSTS] == 1} "a throw on the claim's add: and not again"

# A throw on the read-back of a stored claim counts nothing and deletes nothing: the claim may be another TMM's.
# No report is sent until the claim ends, and then the window is sent once.
due_tmm
set ::TABLE_HOOK {set ::TABLE_HOOK {set ::THROWS {{table lookup}}}}
set claimed_at $::NOW
set escaped [catch { CLAIM_AND_SEND_DUE_REPORT $::NOW }]
set ::THROWS [list]
set ::TABLE_HOOK ""
assert {$escaped == 0 && [llength $::POSTS] == 0 && [rep_table lost_total] eq "" && [rep_table claim_$::W0] ne "" && [rep_table next] == $::W0} "a throw on the claim's read-back: nothing sent or counted, the claim stays"
assert {[info exists ::TBL_EXP(MIDEYE_SHIELD_vp_rep/claim_$::W0)] && $::TBL_EXP(MIDEYE_SHIELD_vp_rep/claim_$::W0) == $claimed_at + 600} "the claim lives 600 seconds"
set ::NOW [expr { $claimed_at + 599 }]
report_close
assert {[llength $::POSTS] == 0 && $::static::MIDEYE_SHIELD_vp_rep_due == $claimed_at + 609} "a throw on the claim's read-back: nothing is sent while the claim lives, the next check is 10 seconds away"
set ::NOW [expr { $claimed_at + 609 }]
report_close
assert {[llength $::POSTS] == 1 && [string first [window_text $::W0] [lindex $::POSTS 0]] > 0} "a throw on the claim's read-back: the window is sent once when the claim has ended"
incr ::NOW
report_close
assert {[llength [lsearch -all -exact [posted_windows] [utc_text $::W0]]] == 1} "a throw on the claim's read-back: and not again"

# A pointer ahead of the clock waits and is never moved back; the next check is at most an hour away.
foreach {ahead due_offset} {300 530 3600 3600 3900 3600 5700 3600} {
    report_tmm
    report_hold_rules
    set_pointer [expr { $::W0 + $ahead }]
    report_close
    assert {[llength $::POSTS] == 0 && [rep_table next] == $::W0 + $ahead && $::static::MIDEYE_SHIELD_vp_rep_due == $::NOW + $due_offset} "a pointer $ahead seconds ahead waits and stays, the next check is [expr { $due_offset }] seconds away"
}

# The close housekeeps before it claims.
report_tmm
report_hold_rules
set ::ORDER [list]
foreach name {_HOUSEKEEP CLAIM_AND_SEND_DUE_REPORT} {
    rename $name ${name}__real
    proc $name {args} [string map [list @N $name] {
        lappend ::ORDER @N
        return [uplevel 1 [linsert $args 0 @N__real]]
    }]
}
report_close
foreach name {_HOUSEKEEP CLAIM_AND_SEND_DUE_REPORT} { rename $name ""; rename ${name}__real $name }
assert {$::ORDER eq {_HOUSEKEEP CLAIM_AND_SEND_DUE_REPORT}} "a close housekeeps first, then checks the report"

# A throw when the pointer skips a stale window frees the claim and counts nothing; the next close skips.
report_tmm
report_hold_rules
set_pointer [expr { $::W0 - 6000 }]
set ::THROWS {{table set}}
set escaped [catch { CLAIM_AND_SEND_DUE_REPORT $::NOW }]
set ::THROWS [list]
assert {$escaped == 0 && [llength $::POSTS] == 0 && [rep_table lost_total] eq "" && [rep_table claim_[expr { $::W0 - 6000 }]] eq "" && [rep_table next] == $::W0 - 6000} "a throw on the skip: no claim left, nothing counted, the pointer stays"
incr ::NOW 60
report_close
assert {[rep_table lost_total] == 8 && [rep_table next] == $::W0 - 3600} "a throw on the skip: the next close skips"

# A reset that finds the pointer already moved leaves it alone.
report_tmm
report_hold_rules
set_pointer abc
set ::TABLE_HOOK [string map [list @W $::W0] {set ::TABLE_HOOK {table set -subtable MIDEYE_SHIELD_vp_rep next @W indefinite indefinite}}]
CLAIM_AND_SEND_DUE_REPORT $::NOW
set ::TABLE_HOOK ""
assert {[llength $::POSTS] == 0 && [rep_table next] == $::W0} "a stale reset does not undo a pointer another TMM moved"

# A clock stepped back 5400 seconds: the pointer is ahead of the clock. No window is sent twice and none is sent with false zeros;
# the counts made meanwhile go to the window open when the clock reaches the pointer.
report_tmm
report_hold_rules
set_pointer [expr { $::W0 + 5700 }]
set ::STEP_DUES [list]
for { set k 0 } { $k <= 20 } { incr k } {
    set ::NOW [expr { $::W0 + 10 + 300 * $k }]
    report_close
    lappend ::STEP_DUES [expr { $::static::MIDEYE_SHIELD_vp_rep_due - $::NOW }]
    if { $k < 20 } { send_request GET /home {} }
    if { $k == 19 } { send_request GET /home {} }
}
assert {[llength $::POSTS] == 0 && [rep_table next] == $::W0 + 5700} "a clock stepped back 5400 seconds: no report is sent before the clock reaches the pointer's window"
assert {[lindex $::STEP_DUES 0] == 3600 && [lindex $::STEP_DUES end] == 20} "a clock stepped back: the first check is an hour away, the last waits for the window"
set ::NOW [expr { $::W0 + 6029 }]
report_close
assert {[llength $::POSTS] == 0} "a clock stepped back: the window is not due before its start plus 330"
set ::NOW [expr { $::W0 + 6030 }]
report_close
assert {[posted_windows] eq [list [utc_text [expr { $::W0 + 5700 }]]] && [string first {"requestsEvaluated":2,} [lindex $::POSTS 0]] > 0} "a clock stepped back: that window is sent once, with the counts made meanwhile"
incr ::NOW
report_close
assert {[llength $::POSTS] == 1 && [rep_table next] == $::W0 + 6000} "a clock stepped back: and not again"

# A check time far ahead after a step back does not hold the check off.
report_tmm
report_hold_rules
set_pointer [expr { $::W0 - 300 }]
set ::static::MIDEYE_SHIELD_vp_rep_due [expr { $::NOW + 5000 }]
report_close
assert {[llength $::POSTS] == 1} "a check time more than 3930 seconds ahead is ignored"
set ::static::MIDEYE_SHIELD_vp_rep_due [expr { $::NOW + 3900 }]
set_pointer [expr { $::W0 - 300 }]
table delete -subtable MIDEYE_SHIELD_vp_rep claim_[expr { $::W0 - 300 }]
set ::POSTS [list]
incr ::NOW
report_close
assert {[llength $::POSTS] == 0} "a check time 3900 seconds ahead still waits, though a window is due"
report_tmm
report_hold_rules
set_pointer [expr { $::W0 - 300 }]
set ::static::MIDEYE_SHIELD_vp_rep_due [expr { $::NOW + 3931 }]
report_close
assert {[llength $::POSTS] == 1} "a check time 3931 seconds ahead is ignored"

# A throwing housekeeping does not skip the report check.
report_tmm
report_hold_rules
rename _HOUSEKEEP _HOUSEKEEP__real
proc _HOUSEKEEP {now} { error "ERR_VAL" }
set_pointer [expr { $::W0 - 300 }]
report_close
rename _HOUSEKEEP ""
rename _HOUSEKEEP__real _HOUSEKEEP
assert {[llength $::POSTS] == 1 && [logged_count "WARNING virtual patching: the close housekeeping failed"] == 1 && [logged_count "*the close check failed"] == 0 && [logged_count *ERR_VAL*] == 0} "housekeeping that throws is logged as such and the report is still sent"

# A table call on the pointer that throws, or a pointer that cannot be moved, waits 60 seconds: the check is not retried every second.
set ::FAIL [list]
set ::TABLE_CALLS 0
rename table table_unfailing
proc table {op args} {
    incr ::TABLE_CALLS
    set at [lsearch -exact $args -subtable]
    if { $at >= 0 && [lsearch -exact $::FAIL "$op [lindex $args [expr { $at + 2 }]]"] >= 0 } { error "ERR_VAL" }
    return [uplevel 1 [linsert $args 0 table_unfailing $op]]
}
proc close_and_expect_wait {fails what} {
    set ::FAIL $fails
    set ::TABLE_CALLS 0
    set escaped [catch { report_close }]
    set ::FAIL [list]
    assert {$escaped == 0 && [llength $::POSTS] == 0 && $::static::MIDEYE_SHIELD_vp_rep_due == $::NOW + 60} "$what: nothing escapes, nothing is sent, the next check is 60 seconds away"
    set ::NOW [expr { $::NOW + 59 }]
    set ::TABLE_CALLS 0
    report_close
    assert {$::TABLE_CALLS == 0} "$what: a close in the same minute makes no table call"
    set ::NOW [expr { $::NOW - 59 }]
}

due_tmm
close_and_expect_wait {{add next}} "a throw on the pointer's add"
assert {[rep_table claim_$::W0] eq "" && [rep_table next] == $::W0} "a throw on the pointer's add: no claim is made, the pointer stays"

due_tmm
close_and_expect_wait {{lookup next}} "a throw on the pointer's read"
assert {[rep_table claim_$::W0] eq "" && [rep_table next] == $::W0} "a throw on the pointer's read: no claim is made, the pointer stays"

due_tmm
set_pointer abc
close_and_expect_wait {{set next}} "a throw on the reset of a bad pointer"
assert {[rep_table claim_$::W0] eq "" && [rep_table next] eq "abc"} "a throw on the reset of a bad pointer: no claim is made"

due_tmm
close_and_expect_wait {{set next}} "a pointer move that throws"
assert {[rep_table claim_$::W0] eq "" && [rep_table next] == $::W0 && [rep_table lost_total] eq ""} "a pointer move that throws: the claim is deleted, nothing is counted"

due_tmm
set_pointer [expr { $::W0 - 6000 }]
close_and_expect_wait {{set next}} "a pointer move that throws on a window too old"
assert {[rep_table claim_[expr { $::W0 - 6000 }]] eq "" && [rep_table next] == $::W0 - 6000 && [rep_table lost_total] eq ""} "a pointer move that throws on a window too old: the claim is deleted, no lost count is added"

# After the minute the window is sent once the table works again.
due_tmm
close_and_expect_wait {{set next}} "a pointer move that throws, then recovery"
set ::NOW [expr { $::NOW + 60 }]
report_close
assert {[llength $::POSTS] == 1 && [string first [window_text $::W0] [lindex $::POSTS 0]] > 0} "the window is sent once the table works again"

rename table ""
rename table_unfailing table

# A pointer that is no aligned whole number is reset to the window after the current one; no window is reported for it.
foreach bad {abc 0 -300 301 1.5 {}} {
    report_tmm
    report_hold_rules
    table set -subtable MIDEYE_SHIELD_vp_rep claim_[expr { $::W0 - 300 }] other-token 600 600
    set_pointer $bad
    report_close
    assert {[llength $::POSTS] == 0 && [rep_table next] == $::W0 + 300 && $::static::MIDEYE_SHIELD_vp_rep_due == $::W0 + 630 && [rep_table claim_[expr { $::W0 - 300 }]] eq "other-token"} "a pointer of \"$bad\" is reset to the window after the current one, nothing is sent, no claim is deleted"
    set ::NOW [expr { $::W0 + 630 }]
    report_close
    assert {[posted_windows] eq [list [utc_text [expr { $::W0 + 300 }]]]} "a pointer of \"$bad\": the window after the current one is sent at its start plus 330"
}

# A clock stepped back waits and never sends a window twice.
report_tmm
report_hold_rules
set_pointer [expr { $::W0 + 300 }]
set ::NOW [expr { $::W0 - 200 }]
report_close
assert {[llength $::POSTS] == 0 && $::static::MIDEYE_SHIELD_vp_rep_due == $::W0 + 630 && [rep_table next] == $::W0 + 300} "a clock stepped back: no report, the check waits for the pointer's window"
set ::NOW [expr { $::W0 + 630 }]
report_close
assert {[posted_windows] eq [list [utc_text [expr { $::W0 + 300 }]]]} "the window after the step is sent once and W0 never"

report_tmm
set ::static::MIDEYE_SHIELD_vpatch_off "1"
set_pointer [expr { $::W0 - 300 }]
report_close
assert {[llength $::POSTS] == 1 && [string first {"rules":[],} [lindex $::POSTS 0]] > 0 && [string first {"requestsEvaluated":0} [lindex $::POSTS 0]] > 0 && [string first {"ruleSet"} [lindex $::POSTS 0]] < 0} "a quiet device reports an empty window"
keep_body quiet [lindex $::POSTS 0]

# A close that polls sends no report.
report_tmm
report_hold_rules
set_pointer [expr { $::W0 - 300 }]
set ::static::MIDEYE_SHIELD_vp_rep_due [expr { $::NOW - 1 }]
unset -nocomplain ::static::MIDEYE_SHIELD_vp_next_due
assert {[close_connection] == 0 && [llength $::REQUESTS] == 1 && [llength $::POSTS] == 0} "a close that polls fetches and sends no report"
incr ::NOW
report_close
assert {[llength $::POSTS] == 1} "the next close sends it"

# --- each cap site applies its own static: rules and trips differ here, both 200 on a device ---------
set ::saved_rules $::static::MIDEYE_SHIELD_vpatch_rep_max_rules
set ::saved_trips $::static::MIDEYE_SHIELD_vpatch_rep_max_trips
set ::static::MIDEYE_SHIELD_vpatch_rep_max_rules 3
set ::static::MIDEYE_SHIELD_vpatch_rep_max_trips 5
hold_report_state
set rule_hits [list]
for { set n 0 } { $n < 6 } { incr n } { lappend rule_hits [list vp-4$n monitor 192.0.2.1] [expr { $n + 1 }] }
set trips [list]
for { set n 0 } { $n < 7 } { incr n } { lappend trips [list vp-5$n 1786003600] }
set body [body_of own_caps [merged hits $rule_hits trips $trips]]
assert {[count_of {"id":} $body] == 3} "the report lists as many rules as the rule cap, not the trip cap"
assert {[string first {"counters":8,} $body] > 0} "the rules past the rule cap are lost with their counts, and the 2 trips past the trip cap"
assert {[count_of {"ruleId":} $body] == 5} "the report lists as many trips as the trip cap, not the rule cap"
hold_report_state
set ::static::MIDEYE_SHIELD_vp_rep_trips [list]
for { set n 0 } { $n < 7 } { incr n } { _RECORD_REPORT_TRIP vp-6$n 5 }
assert {[llength [rep_static trips]] == 5} "a window holds as many trips as the trip cap, not the rule cap"
set ::static::MIDEYE_SHIELD_vpatch_rep_max_rules $::saved_rules
set ::static::MIDEYE_SHIELD_vpatch_rep_max_trips $::saved_trips

finish
