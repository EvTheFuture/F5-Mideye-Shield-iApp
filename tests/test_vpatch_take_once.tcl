# A window entry is merged once: the merge and a late writer each try the
# entry's mark, and the one that gets it decides where the counts go.
source [file join [file dirname [info script]] filter_event_harness.tcl]

set ::CLICKS 0
proc clock {sub args} {
    switch -- $sub {
        seconds { return $::NOW }
        clicks  { return [incr ::CLICKS] }
        default { return "fmt:$args" }
    }
}
set ::W0 1785999900
set ::ENTRIES MIDEYE_SHIELD_vp_rep_$::W0
set ::MARKS MIDEYE_SHIELD_vp_rep_taken_$::W0

# Every table command in a coroutine first yields, so a test steps two procs
# command by command. A command that matches a ::FAIL_ONCE pattern, "op subtable key",
# throws once.
set ::FAIL_ONCE [list]
rename table table_steps
proc table {args} {
    if { [info coroutine] ne "" } { yield }
    if { [llength $::FAIL_ONCE] > 0 } {
        set sub ""
        set rest [lrange $args 1 end]
        while { [lindex $rest 0] in {-notouch -subtable} } {
            if { [lindex $rest 0] eq "-subtable" } { set sub [lindex $rest 1]; set rest [lrange $rest 2 end] } else { set rest [lrange $rest 1 end] }
        }
        set text "[lindex $args 0] $sub [lindex $rest 0]"
        set at -1
        for { set i 0 } { $i < [llength $::FAIL_ONCE] } { incr i } {
            if { [string match [lindex $::FAIL_ONCE $i] $text] } { set at $i; break }
        }
        if { $at >= 0 } {
            set ::FAIL_ONCE [lreplace $::FAIL_ONCE $at $at]
            error "ERR_VAL"
        }
    }
    return [uplevel 1 [linsert $args 0 table_steps]]
}

proc rep_static {name} {
    if { [info exists ::static::MIDEYE_SHIELD_vp_rep_$name] } { return [set ::static::MIDEYE_SHIELD_vp_rep_$name] }
    return ""
}
proc rep_n {name} {
    if { [info exists ::static::MIDEYE_SHIELD_vp_rep_n($name)] } { return $::static::MIDEYE_SHIELD_vp_rep_n($name) }
    return 0
}
proc rep_hit {} {
    set key [list vp-0001 block 192.0.2.1]
    if { [info exists ::static::MIDEYE_SHIELD_vp_rep_hits($key)] } { return $::static::MIDEYE_SHIELD_vp_rep_hits($key) }
    return 0
}
proc marks_count {} { return [table keys -subtable $::MARKS -count] }

# One TMM that holds one request, one hit and one trip in window W0, with the
# pointer still at W0.
proc reset_race {} {
    fresh_tmm
    set ::FAIL_ONCE [list]
    set ::MERGED ""
    set ::static::MIDEYE_SHIELD_vp_rep_evaluated 1
    set ::static::MIDEYE_SHIELD_vp_rep_window $::W0
    set ::static::MIDEYE_SHIELD_vp_rep_hits([list vp-0001 block 192.0.2.1]) 1
    set ::static::MIDEYE_SHIELD_vp_rep_addresses(192.0.2.1) 1
    set ::static::MIDEYE_SHIELD_vp_rep_over([list vp-0001 block]) 7
    set ::static::MIDEYE_SHIELD_vp_rep_n(errors) 2
    set ::static::MIDEYE_SHIELD_vp_rep_n(rate_lost) 3
    set ::static::MIDEYE_SHIELD_vp_rep_n(paths_lost) 4
    set ::static::MIDEYE_SHIELD_vp_rep_n(lost) 5
    set ::static::MIDEYE_SHIELD_vp_rep_hits_size 1
    set ::static::MIDEYE_SHIELD_vp_rep_addresses_size 1
    set ::static::MIDEYE_SHIELD_vp_rep_over_size 1
    set ::static::MIDEYE_SHIELD_vp_rep_trips [list [list vp-0001 1786003600]]
    table set -subtable MIDEYE_SHIELD_vp_rep next $::W0 indefinite indefinite
}
proc write_window {} { _WRITE_OR_CARRY_REPORT_WINDOW [expr { $::W0 + 305 }] }
proc claim_and_merge {} {
    table set -subtable MIDEYE_SHIELD_vp_rep next [expr { $::W0 + 300 }] indefinite indefinite
    set ::MERGED [_READ_AND_MERGE_REPORT_WINDOW $::W0]
}
# A merge of the build before this one: it reads every entry and sets no mark.
proc claim_and_merge_old {} {
    table set -subtable MIDEYE_SHIELD_vp_rep next [expr { $::W0 + 300 }] indefinite indefinite
    set evaluated 0
    set trips 0
    foreach key [table keys -subtable $::ENTRIES] {
        array set e [table lookup -notouch -subtable $::ENTRIES $key]
        incr evaluated $e(evaluated)
        incr trips [llength $e(trips)]
    }
    set ::MERGED [list evaluated $evaluated errors 0 rate_lost 0 paths_lost 0 lost 0 hits {} over {} trips [lrepeat_trips $trips]]
}
proc lrepeat_trips {n} {
    set out [list]
    for { set i 0 } { $i < $n } { incr i } { lappend out x }
    return $out
}

# What the merge reported, summed with what the TMM holds again.
proc merged {name} {
    if { $::MERGED eq "" } { return 0 }
    array set m $::MERGED
    if { $name eq "hits" } {
        set n 0
        foreach {k c} $m(hits) { incr n $c }
        return $n
    }
    if { $name eq "trips" } { return [llength $m(trips)] }
    if { $name eq "over" } {
        set n 0
        foreach {k c} $m(over) { incr n $c }
        return $n
    }
    return $m($name)
}
proc rep_over {} {
    set n 0
    foreach k [array names ::static::MIDEYE_SHIELD_vp_rep_over] { incr n $::static::MIDEYE_SHIELD_vp_rep_over($k) }
    return $n
}
# The seeded counts (reset_race) are in the merge's report or in the live counters, each once.
proc counted_once {} {
    return [expr { [merged evaluated] + [rep_static evaluated] == 1 && [merged hits] + [rep_hit] == 1 \
        && [merged trips] + [llength [rep_static trips]] == 1 && [merged lost] + [rep_n lost] == 5 \
        && [merged errors] + [rep_n errors] == 2 && [merged rate_lost] + [rep_n rate_lost] == 3 \
        && [merged paths_lost] + [rep_n paths_lost] == 4 && [merged over] + [rep_over] == 7 }]
}
# The writer counted the entry as lost: 1 hit + 7 over + 5 lost + 1 trip, and nothing put back.
proc counted_lost {} {
    return [expr { [merged evaluated] == 0 && [rep_static evaluated] == 0 && [rep_hit] == 0 && [rep_n lost] == 14 \
        && [rep_n errors] == 0 && [rep_n rate_lost] == 0 && [rep_n paths_lost] == 0 && [rep_over] == 0 && [llength [rep_static trips]] == 0 }]
}

# --- the normal case: the write lands before the claim ---------------------------------
reset_race
write_window
assert {[llength [table keys -subtable $::ENTRIES]] == 1 && [marks_count] == 0 && [rep_static evaluated] == 0} "a write before the claim: the pointer is at the window, the writer takes no mark"
claim_and_merge
assert {[merged evaluated] == 1 && [merged hits] == 1 && [merged lost] == 5 && [merged errors] == 2 && [merged over] == 7 && [marks_count] == 2} "the merge takes the entry's mark and merges it: one mark, and marks_on"
assert {[table lookup -notouch -subtable $::MARKS marks_on] ne "" && $::TBL_EXP($::MARKS/marks_on) == $::NOW + 7200} "marks_on lives 7200 seconds"
set key [lindex [table keys -subtable $::ENTRIES] 0]
assert {$::TBL_EXP($::MARKS/$key) == $::NOW + 7200 && $::TBL_EXP($::ENTRIES/$key) == $::NOW + 7200} "the mark lives as long as the entry"
assert {[counted_once]} "the normal case counts once"

# --- the late write: the merge has run, then the write lands -----------------------------
reset_race
claim_and_merge
assert {[merged evaluated] == 0 && [merged lost] == 0 && [table lookup -notouch -subtable $::MARKS marks_on] ne ""} "a merge of an empty window sets the flag"
write_window
assert {[rep_static evaluated] == 1 && [rep_hit] == 1 && [rep_static trips] eq [list [list vp-0001 1786003600]]} "a late write: the writer takes the mark and puts every count back, evaluated and the hit included"
assert {[rep_n errors] == 2 && [rep_n rate_lost] == 3 && [rep_n paths_lost] == 4 && [rep_n lost] == 5 && [rep_over] == 7} "a late write puts back errors, rate_lost, paths_lost, lost and the over counts"
assert {[rep_static hits_size] == 1 && [rep_static addresses_size] == 1 && [rep_static over_size] == 1 && [array size ::static::MIDEYE_SHIELD_vp_rep_hits] == 1} "the size counters match the restored arrays"
assert {[counted_once]} "the late write counts once"
# The restored counts add to what the next window has counted meanwhile.
reset_race
claim_and_merge
set ::TABLE_HOOK {
    set ::TABLE_HOOK ""
    set ::static::MIDEYE_SHIELD_vp_rep_evaluated 5
    set ::static::MIDEYE_SHIELD_vp_rep_hits([list vp-0001 block 192.0.2.1]) 2
    set ::static::MIDEYE_SHIELD_vp_rep_hits_size 1
    set ::static::MIDEYE_SHIELD_vp_rep_addresses(192.0.2.1) 1
    set ::static::MIDEYE_SHIELD_vp_rep_addresses_size 1
    set ::static::MIDEYE_SHIELD_vp_rep_over([list vp-0001 block]) 0
    set ::static::MIDEYE_SHIELD_vp_rep_over_size 1
}
write_window
assert {[rep_static evaluated] == 6 && [rep_hit] == 3 && [rep_static hits_size] == 1 && [rep_static over_size] == 1 && [rep_static addresses_size] == 1} "the restored counts add to the open window's, and the size counters stay right"
# The next window reports them once.
reset_race
claim_and_merge
write_window
set ::NOW [expr { $::W0 + 605 }]
_WRITE_OR_CARRY_REPORT_WINDOW $::NOW
set next [_READ_AND_MERGE_REPORT_WINDOW [expr { $::W0 + 300 }]]
array set nx $next
assert {$nx(evaluated) == 1 && $nx(hits) eq [list [list vp-0001 block 192.0.2.1] 1] && $nx(trips) eq [list [list vp-0001 1786003600]] && $nx(lost) == 5 && $nx(errors) == 2 && [rep_static evaluated] == 0} "the restored counts are in the next window's entry, once"

# --- a window the merge listed and the writer then reaches in either order ---------------
# Every interleaving of the writer's table commands with the claim's, the pointer move and the merge's.
proc run_schedule {schedule writer merger} {
    reset_race
    coroutine WCO $writer
    coroutine MCO $merger
    foreach c [split $schedule ""] {
        if { $c eq "W" } { set first WCO; set second MCO } else { set first MCO; set second WCO }
        if { [llength [info commands $first]] } { $first } elseif { [llength [info commands $second]] } { $second }
    }
    foreach co {WCO MCO} {
        while { [llength [info commands $co]] } { $co }
    }
}
proc all_schedules {length} {
    set out [list ""]
    for { set i 0 } { $i < $length } { incr i } {
        set next [list]
        foreach s $out { lappend next ${s}W ${s}M }
        set out $next
    }
    return $out
}
set schedules [all_schedules 12]
set wrong 0
set restored 0
set merged_once 0
foreach s $schedules {
    run_schedule $s write_window claim_and_merge
    if { ![counted_once] } { incr wrong; if { $wrong <= 3 } { puts "  not once: $s merged=$::MERGED static=[rep_static evaluated]/[rep_hit]/[rep_n lost]" } }
    if { [rep_static evaluated] == 1 } { incr restored } else { incr merged_once }
}
assert {$wrong == 0} "[llength $schedules] interleavings of the writer and the merge: every one counts the entry once"
assert {$restored > 0 && $merged_once > 0} "both outcomes occur: $restored put back, $merged_once merged"

# The two orders of the race by name. The writer's commands: add, read-back, flag, mark add, mark read.
# The merge's: pointer move, flag, keys, mark add, mark read, entry read.
proc steps {order} {
    reset_race
    coroutine WCO write_window
    coroutine MCO claim_and_merge
    foreach c $order {
        set co [expr { $c eq "W" ? "WCO" : "MCO" }]
        if { [llength [info commands $co]] } { $co }
    }
    foreach co {WCO MCO} {
        while { [llength [info commands $co]] } { $co }
    }
}
steps {W W M M M W W W W}
assert {[rep_static evaluated] == 1 && [merged evaluated] == 0 && [merged lost] == 0 && [rep_n lost] == 5 && [counted_once]} "the writer takes the mark between the merge's listing and its mark: the merge skips the entry, the counts stay with the TMM"
steps {W W M M M M M M}
assert {[rep_static evaluated] == 0 && [merged evaluated] == 1 && [counted_once]} "the merge takes the mark first: the writer keeps nothing"

# --- an older merge: no flag, no marks ----------------------------------------------------
set wrong 0
set doubled 0
foreach s $schedules {
    run_schedule $s write_window claim_and_merge_old
    if { [rep_static evaluated] != 0 || [marks_count] != 0 } { incr doubled }
    if { [merged evaluated] + [rep_static evaluated] > 1 } { incr wrong }
}
assert {$doubled == 0 && $wrong == 0} "[llength $schedules] interleavings with an older merge: the writer takes no mark and puts nothing back, never counted twice"
reset_race
claim_and_merge_old
write_window
assert {[rep_static evaluated] == 0 && [merged evaluated] == 0 && [marks_count] == 0} "an older merge, a late write: nothing more is done, as before"
reset_race
write_window
claim_and_merge_old
assert {[merged evaluated] == 1 && [rep_static evaluated] == 0} "an older merge, a write in time: merged once"

# --- an older writer with this merge ------------------------------------------------------
rename _TAKE_LATE_REPORT_ENTRY take_late_real
proc _TAKE_LATE_REPORT_ENTRY {window key} { return 0 }
reset_race
write_window
claim_and_merge
assert {[merged evaluated] == 1 && [merged hits] == 1 && [merged lost] == 5 && [rep_static evaluated] == 0} "an older writer, a write in time: merged as before"
set wrong 0
foreach s $schedules {
    run_schedule $s write_window claim_and_merge
    if { [merged evaluated] + [rep_static evaluated] > 1 || [rep_static evaluated] != 0 || ([merged lost] != 0 && [merged lost] != 5) || [rep_n lost] != 0 } { incr wrong }
}
assert {$wrong == 0} "[llength $schedules] interleavings with an older writer: never counted twice, nothing put back"
rename _TAKE_LATE_REPORT_ENTRY ""
rename take_late_real _TAKE_LATE_REPORT_ENTRY

# --- a throw on each table call of the writer -----------------------------------------------
# The writer's late path: flag read, mark add, mark read-back, then one re-read of the mark.
proc late_write_with_throw {patterns} {
    reset_race
    claim_and_merge
    set ::FAIL_ONCE $patterns
    write_window
    set left $::FAIL_ONCE
    set ::FAIL_ONCE [list]
    return $left
}
set MARK_ANY "$::MARKS \[0-9\]*"
assert {[late_write_with_throw [list "lookup $::MARKS marks_on"]] eq "" && [rep_static evaluated] == 0 && [rep_n lost] == 0 && [rep_n errors] == 0} "a throw on the writer's flag read: nothing is done, as before the marks"
assert {[late_write_with_throw [list "add $MARK_ANY"]] eq "" && [counted_lost]} "a throw on the writer's mark add, then an empty re-read: counted as lost, nothing put back"
assert {[late_write_with_throw [list "add $MARK_ANY" "lookup $MARK_ANY"]] eq "" && [counted_lost]} "a throw on the mark add and on the re-read: counted as lost, nothing put back"
assert {[late_write_with_throw [list "lookup $MARK_ANY"]] eq "" && [rep_static evaluated] == 1 && [rep_hit] == 1 && [counted_once]} "a throw on the writer's read-back, then its own token on the re-read: every count put back"
assert {[late_write_with_throw [list]] eq "" && [counted_once]} "no throw: the late writer puts every count back"
assert {[llength [table keys -subtable $::ENTRIES]] == 1} "and the entry is stored"

# The holder's token on the writer's re-read: the writer puts nothing back, the merge merges.
proc writer_after_merge_with_throw {patterns} {
    reset_race
    coroutine WCO write_window
    WCO
    WCO
    claim_and_merge
    set ::FAIL_ONCE $patterns
    while { [llength [info commands WCO]] } { WCO }
    set left $::FAIL_ONCE
    set ::FAIL_ONCE [list]
    return $left
}
assert {[writer_after_merge_with_throw [list "lookup $MARK_ANY"]] eq "" && [merged evaluated] == 1 && [rep_static evaluated] == 0 && [counted_once]} "a throw on the writer's read-back, the holder's token on the re-read: the writer does nothing, the entry is merged once"
assert {[writer_after_merge_with_throw [list]] eq "" && [counted_once] && [rep_static evaluated] == 0} "the writer reads the holder's token: it does nothing"

# --- a throw on each table call of the merge -------------------------------------------------
proc merge_with_throw {patterns} {
    reset_race
    write_window
    set ::FAIL_ONCE $patterns
    claim_and_merge
    set left $::FAIL_ONCE
    set ::FAIL_ONCE [list]
    return $left
}
assert {[merge_with_throw [list "set $::MARKS marks_on"]] eq "" && [merged evaluated] == 1 && [counted_once]} "a throw on the merge's flag: the entry is still taken by mark and merged"
assert {[merge_with_throw [list "add $MARK_ANY"]] eq "" && [merged evaluated] == 1 && [counted_once]} "a throw on the merge's mark add: the re-read is empty, the second add takes the mark, the entry is merged"
assert {[merge_with_throw [list "lookup $MARK_ANY"]] eq "" && [merged evaluated] == 1 && [counted_once]} "a throw on the merge's read-back: the re-read shows its own token, the entry is merged"
assert {[merge_with_throw [list "add $MARK_ANY" "lookup $MARK_ANY"]] eq "" && [merged evaluated] == 1 && [counted_once]} "a throw on the add and the re-read: the second add takes the mark, the entry is merged"
assert {[merge_with_throw [list "add $MARK_ANY" "lookup $MARK_ANY" "add $MARK_ANY"]] eq "" && [merged evaluated] == 0 && [merged lost] == 1 && [rep_n lost] == 0} "three table failures in a row: the entry is counted as lost"
assert {[merge_with_throw [list "add $MARK_ANY" "lookup $MARK_ANY" "lookup $MARK_ANY"]] eq "" && [merged evaluated] == 0 && [merged lost] == 1} "a throw on the add, the re-read and the second read-back: the entry is counted as lost"

# Two entries: only the one whose mark fails three times is lost.
reset_race
write_window
table set -subtable $::ENTRIES second [list evaluated 3 errors 0 rate_lost 0 paths_lost 0 lost 0 hits {} over {} trips {}]
set ::FAIL_ONCE [list "add $MARK_ANY" "lookup $MARK_ANY" "add $MARK_ANY"]
claim_and_merge
assert {[merged lost] == 1 && [merged evaluated] == 3} "a failing entry does not stop the other"

# --- the schedules of the reviewer's probe, and the holder's re-read against a writer ----------
# F sets the throws and takes a writer step, G sets them and takes a merge step.
proc steps_fail {order patterns} {
    reset_race
    coroutine WCO write_window
    coroutine MCO claim_and_merge
    foreach c $order {
        if { $c eq "F" } { set ::FAIL_ONCE $patterns; set c W }
        if { $c eq "G" } { set ::FAIL_ONCE $patterns; set c M }
        set co [expr { $c eq "W" ? "WCO" : "MCO" }]
        if { [llength [info commands $co]] } { $co }
    }
    foreach co {WCO MCO} { while { [llength [info commands $co]] } { $co } }
    set ::FAIL_ONCE [list]
}
steps_fail {W W M M M W W W F M M M} [list "lookup $MARK_ANY"]
assert {[counted_once]} "probe: the writer takes the mark, the merge's read-back throws: counted once"
steps_fail {W W M M M W W F M M M} [list "lookup $MARK_ANY"]
assert {[counted_once] && [rep_static evaluated] == 1} "probe: the writer's read-back throws after its add: put back once, never lost"
steps_fail {W W M M M W F M M M} [list "add $MARK_ANY"]
assert {[counted_lost] || [counted_once]} "probe: the writer's mark add throws: counted lost or merged, never both"
steps_fail {W W M M M F M M M} [list "add $MARK_ANY"]
assert {[counted_once] && [merged evaluated] == 1 && [rep_static evaluated] == 0 && [rep_n lost] == 0} "probe: the merge's mark add throws before the writer's mark: the merge takes the mark on its second add, nothing lost or put back"
# The holder's add throws, a late writer takes the free mark between its re-read and its second add.
steps_fail {W W M M M G M W W W M M M} [list "add $MARK_ANY"]
assert {[counted_once] && [merged lost] == 0 && [rep_static evaluated] == 1} "the writer takes the mark after the holder's re-read: the holder skips without counting"

finish
