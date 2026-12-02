# A TMM that wrote no window on time carries its counts into a later window,
# for at most an hour: older held counts are counted as lost.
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
set ::FAIL_ADD 0
rename table table_steps
proc table {args} {
    if { $::FAIL_ADD && [lindex $args 0] eq "add" } { error "ERR_VAL" }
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
proc held_since {} {
    if { [info exists ::static::MIDEYE_SHIELD_vp_rep_held_since] } { return $::static::MIDEYE_SHIELD_vp_rep_held_since }
    return MISSING
}
proc written {window} { return [llength [table keys -subtable MIDEYE_SHIELD_vp_rep_$window]] }

# One TMM holding one request and one hit in window W0.
proc reset {} {
    fresh_tmm
    set ::FAIL_ADD 0
    set ::static::MIDEYE_SHIELD_vp_rep_evaluated 1
    set ::static::MIDEYE_SHIELD_vp_rep_window $::W0
    set ::static::MIDEYE_SHIELD_vp_rep_hits([list vp-0001 block 192.0.2.1]) 1
    set ::static::MIDEYE_SHIELD_vp_rep_addresses(192.0.2.1) 1
    set ::static::MIDEYE_SHIELD_vp_rep_hits_size 1
    set ::static::MIDEYE_SHIELD_vp_rep_addresses_size 1
    set ::static::MIDEYE_SHIELD_vp_rep_over_size 0
}
proc at {offset} { _WRITE_OR_CARRY_REPORT_WINDOW [expr { $::W0 + $offset }] }
# A request lands in the window the TMM is in, so the next carry has something to hold.
proc any_written {} {
    foreach w { 0 300 600 900 1200 1500 1800 2100 2400 2700 3000 3300 3600 3900 4200 4500 4800 } {
        if { [written [expr { $::W0 + $w }]] > 0 } { return 1 }
    }
    return 0
}

reset
at 400
assert {[rep_hit] == 1 && [rep_static window] == $::W0 + 300 && [held_since] == $::W0 && [rep_n lost] == 0 && ![any_written]} "a carry under an hour keeps the counts, labels them with the later window and notes the oldest"
at 900
assert {[rep_hit] == 1 && [held_since] == $::W0 && [rep_static window] == $::W0 + 900 && ![any_written]} "a second carry keeps the oldest window"
at 3600
assert {[rep_hit] == 1 && [held_since] == $::W0 && [rep_n lost] == 0 && [rep_static window] == $::W0 + 3600} "held exactly 3,600 s: still carried"
at 3950
assert {[rep_hit] == 0 && [rep_n lost] == 1 && [held_since] eq "" && [rep_static window] == $::W0 + 3900 && ![any_written]} "held more than 3,600 s: counted as lost, nothing reported under the late window"

# A TMM quiet for the whole span: one carry is already past the bound.
reset
at 3900
assert {[rep_hit] == 0 && [rep_n lost] == 1 && [rep_static window] == $::W0 + 3900 && [held_since] eq ""} "a first carry of more than 3,600 s: counted as lost, and the window moves on"
reset
at 3600
assert {[rep_hit] == 1 && [held_since] == $::W0 && [rep_n lost] == 0} "a first carry of exactly 3,600 s is carried"

# An on-time write clears the mark, so the next carry starts afresh.
reset
at 400
assert {[held_since] == $::W0} "setup: a carry notes the window"
at 605
assert {[written [expr { $::W0 + 300 }]] == 1 && [held_since] eq ""} "an on-time write of the carried window clears the mark"
set ::static::MIDEYE_SHIELD_vp_rep_evaluated 1
set ::static::MIDEYE_SHIELD_vp_rep_hits([list vp-0001 block 192.0.2.1]) 1
set ::static::MIDEYE_SHIELD_vp_rep_hits_size 1
at 1300
assert {[held_since] == $::W0 + 600 && [rep_hit] == 1} "the next carry starts afresh from its own window"

# A failed write clears the mark and counts the held counts as lost.
reset
at 400
set ::FAIL_ADD 1
at 605
assert {[held_since] eq "" && [rep_n lost] == 1 && [rep_hit] == 0} "a failed write clears the mark"

# The put-back sets it to the restored window.
reset
set ::static::MIDEYE_SHIELD_vp_rep_held_since [expr { $::W0 - 600 }]
table set -subtable MIDEYE_SHIELD_vp_rep_taken_$::W0 marks_on 1 indefinite indefinite
rename _TAKE_LATE_REPORT_ENTRY _take_real
proc _TAKE_LATE_REPORT_ENTRY {window key} { return 1 }
at 305
assert {[held_since] == $::W0 && [rep_hit] == 1 && [rep_n lost] == 0} "a put-back sets the mark to the restored window"
rename _TAKE_LATE_REPORT_ENTRY ""
rename _take_real _TAKE_LATE_REPORT_ENTRY

# An empty carry counts nothing and notes nothing.
fresh_tmm
set ::static::MIDEYE_SHIELD_vp_rep_evaluated 0
set ::static::MIDEYE_SHIELD_vp_rep_window $::W0
at 4500
assert {[rep_n lost] == 0 && [held_since] eq "MISSING" && [rep_static window] == $::W0 + 4500} "an empty carry counts nothing and notes nothing"

# The state of an older COMMON: no mark at all.
reset
unset -nocomplain ::static::MIDEYE_SHIELD_vp_rep_held_since
at 400
assert {[held_since] == $::W0 && [rep_hit] == 1} "a missing mark is read as none"

finish
