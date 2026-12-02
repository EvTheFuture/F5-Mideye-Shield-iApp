# Each TMM keeps its own event buffer in static:: variables, so buffering an
# event and checking at close whether a flush is due send no message to another
# TMM. These drive two or more TMMs over one session table and one API.
source [file join [file dirname [info script]] tmm_harness.tcl]

set UA "Mozilla/5.0 Chrome/140"
set JA4 "t13d1517h2_8daaf6152771_a87ad97598a9"

proc events_from {tmm} {
    set n 0
    foreach p $::POSTS { if { [lindex $p 0] eq $tmm } { incr n } }
    return $n
}
proc posted_by {tmm pattern} {
    foreach p $::POSTS {
        if { [lindex $p 0] eq $tmm && [string match $pattern [lindex $p 2]] } { return 1 }
    }
    return 0
}

# --- each TMM flushes its own buffer -------------------------------------------
tmm_new tmm1
tmm_new tmm2
connection tmm1 203.0.113.1 $UA $JA4
assert {[events_from tmm1] == 1} "a TMM's first event leaves with its own close"
connection tmm1 203.0.113.2 $UA $JA4
assert {[events_from tmm1] == 1} "the next one, inside the interval, stays in that TMM's buffer"
connection tmm2 203.0.113.3 $UA $JA4
assert {[posted_by tmm2 *203.0.113.3*] && ![posted_by tmm2 *203.0.113.2*]} \
    "another TMM's close sends its own event, and leaves the first TMM's"
advance 10
connection tmm1 203.0.113.4 $UA $JA4
assert {[posted_by tmm1 *203.0.113.2*] && [posted_by tmm1 *203.0.113.4*]} \
    "the first TMM sends what it held at its own next due close"
assert {[llength [array names ::TBL MIDEYE_SHIELD_TRAFFIC/*]] == 0} \
    "and no event passed through the session table"

# --- the box's batch size and cap are shared out over its TMMs -----------------
# So the box as a whole buffers what one shared buffer did, and a TMM's cap
# holds a quarter of the memory on a box of four.
set ::POSTS [list]
tmm_new q1 4
q1 eval { set static::MIDEYE_SHIELD_traffic_batch_size 8 }
connection q1 198.51.100.1 $UA $JA4
connection q1 198.51.100.2 $UA $JA4
assert {[events_from q1] == 1} "on a box of four, one event is under a TMM's share of a batch of eight"
connection q1 198.51.100.3 $UA $JA4
assert {[events_from q1] == 2} "and two fill it"
assert {[q1 eval { _LIMITS 9 10 5001 }] eq "3 10 1251"} "a share is rounded up"

q1 eval { set static::MIDEYE_SHIELD_tmm_buf(MIDEYE_SHIELD_TRAFFIC,lock) [expr { [clock seconds] + 5 }] }
q1 eval { set static::MIDEYE_SHIELD_traffic_max_buffer 8 }
foreach ip {198.51.100.4 198.51.100.5 198.51.100.6} { connection q1 $ip $UA $JA4 }
assert {[q1 eval { set static::MIDEYE_SHIELD_tmm_buf(MIDEYE_SHIELD_TRAFFIC,dropped) }] == 1} \
    "a TMM's share of a cap of eight holds two while a flush is under way"

tmm_new q2 4
q2 eval { rename TMM::cmp_count "" }
assert {[q2 eval { _LIMITS 8 10 8 }] eq "8 10 8"} "a TMM that cannot read the TMM count keeps the box's figures"

# --- a reconfigure keeps what is buffered --------------------------------------
set ::POSTS [list]
tmm_new r1
connection r1 192.0.2.1 $UA $JA4
connection r1 192.0.2.2 $UA $JA4
reload r1
advance 10
connection r1 192.0.2.3 $UA $JA4
assert {[posted_by r1 *192.0.2.2*]} "an event buffered before a reconfigure is sent after it"

# --- the seen mark ---------------------------------------------------------------
# The API joins a client's JA4-only events to the entry its full event
# creates, so none may reach it first. One TMM queues them behind the
# full event in its own buffer. Another TMM sends them only once the API has
# accepted the batch with the full event.
proc client_events {ip} {
    set out [list]
    foreach e [accepted_events] {
        if { [string match "*\"ipAddress\":\"$ip\"*" $e] } { lappend out [full_event $e] }
    }
    return $out
}
proc ordered {ip} {
    set ev [client_events $ip]
    return [expr { [llength $ev] > 0 && [lindex $ev 0] == 1 }]
}
proc last_full {ip} { return [lindex [client_events $ip] end] }
proc seen_on {tmm ip} {
    return [$tmm eval [list array names static::MIDEYE_SHIELD_tmm_seen "$ip *"]]
}

# A TMM that has just flushed holds the full event; another sends next.
set ::POSTS [list]
tmm_new m1
tmm_new m2
connection m1 203.0.113.50 $UA $JA4
connection m1 203.0.113.60 $UA $JA4
connection m2 203.0.113.60 $UA $JA4
advance 10
connection m1 203.0.113.51 $UA $JA4
assert {[ordered 203.0.113.60]} "a client's first event at the API carries its full fingerprint, whichever TMM sends first"

# Once the API has the full event, every TMM names the client by its JA4.
tmm_new m3
connection m3 203.0.113.60 $UA $JA4
connection m3 203.0.113.60 $UA $JA4
advance 10
connection m3 203.0.113.52 $UA $JA4
assert {[client_events 203.0.113.60] eq {1 1 0 0}} "a TMM that finds the box mark sends JA4-only events from its first connection"
assert {[llength [seen_on m3 203.0.113.60]] == 1} "and keeps a copy, so it looks the box mark up once"

# The copy keeps the box mark's own end, five minutes after the full event:
# copied 10 s in, it is gone 5 s after the box mark is.
advance 285
connection m3 203.0.113.60 $UA $JA4
assert {[last_full 203.0.113.60] == 1} "a copied mark ends when the box mark does"

# A failed POST loses the full event, so the client's next connection sends it again.
set ::POSTS [list]
tmm_new f1
set ::POST_RESULT 500
connection f1 198.51.100.70 $UA $JA4
set ::POST_RESULT 201
assert {[llength [seen_on f1 198.51.100.70]] == 0} "a failed POST clears the marks of the full events it lost"
advance 31
connection f1 198.51.100.70 $UA $JA4
assert {[client_events 198.51.100.70] eq {1}} "and the client's next connection sends its full fingerprint again"
assert {[table lookup -subtable MIDEYE_SHIELD_TRAFFIC_SEEN "198.51.100.70 $JA4 [zlib crc32 $UA]"] ne ""} \
    "which sets the box mark once the API accepts it"

# An event dropped at the cap was never queued, so it marks nothing.
tmm_new c1
c1 eval { set static::MIDEYE_SHIELD_traffic_max_buffer 1 }
connection c1 198.51.100.80 $UA $JA4
c1 eval { set static::MIDEYE_SHIELD_tmm_buf(MIDEYE_SHIELD_TRAFFIC,lock) [expr { [clock seconds] + 5 }] }
connection c1 198.51.100.81 $UA $JA4
connection c1 198.51.100.82 $UA $JA4
assert {[llength [seen_on c1 198.51.100.82]] == 0} "an event dropped at the cap leaves no mark"

# The marks are capped like the score copies, and emptied at the cap.
tmm_new k1
k1 eval { for { set i 0 } { $i < 10000 } { incr i } { _SET_TMM_MARK $i 0 } }
connection k1 198.51.100.90 $UA $JA4
assert {[k1 eval { array size static::MIDEYE_SHIELD_tmm_seen }] == 1} "a TMM's marks are emptied at 10,000"
assert {[k1 eval { set static::MIDEYE_SHIELD_tmm_seen_n }] == 1} "and counted again from one, without sizing the array"

# A mark from before the clock stepped back ends more than five minutes ahead,
# and names nothing.
set ::POSTS [list]
tmm_new s1
connection s1 198.51.100.40 $UA $JA4
connection s1 198.51.100.41 $UA $JA4
advance -3600
connection s1 198.51.100.41 $UA $JA4
assert {[client_events 198.51.100.41] eq {1 1}} "a TMM mark from before the clock stepped back does not hold"
advance 3600

# Marks a flush's result does not cover: above its last, they wait for the
# flush that takes them; below its first, a flush whose result was lost took
# them, and they count as lost.
tmm_new u1
u1 eval {
    set static::MIDEYE_SHIELD_tmm_seen(low)  [expr { [clock seconds] + 100 }]
    set static::MIDEYE_SHIELD_tmm_seen(high) [expr { [clock seconds] + 100 }]
    set static::MIDEYE_SHIELD_tmm_mark(3) [list [expr { [clock seconds] + 100 }] low]
    set static::MIDEYE_SHIELD_tmm_mark(9) [list [expr { [clock seconds] + 100 }] high]
    _FLUSHED "1 5 8"
}
assert {![u1 eval { info exists static::MIDEYE_SHIELD_tmm_seen(low) }]} \
    "a mark below a flush's first is cleared, as one a lost flush took"
assert {[u1 eval { info exists static::MIDEYE_SHIELD_tmm_mark(9) }] && [table lookup -subtable MIDEYE_SHIELD_TRAFFIC_SEEN high] eq ""} \
    "a mark above its last waits for its own flush"

# The mark keeps its own end, so emptying the marks at the cap does not lose
# the box mark of a full event still in the buffer.
set ::POSTS [list]
tmm_new v1
connection v1 198.51.100.60 $UA $JA4
connection v1 198.51.100.61 $UA $JA4
v1 eval { unset static::MIDEYE_SHIELD_tmm_seen }
advance 10
connection v1 198.51.100.62 $UA $JA4
assert {[table lookup -subtable MIDEYE_SHIELD_TRAFFIC_SEEN "198.51.100.61 $JA4 [zlib crc32 $UA]"] ne ""} \
    "a flush the API accepts sets the box mark even when the TMM's marks were emptied meanwhile"
# The flush ran ten seconds after the full event, so the mark has 290 seconds left.
advance 295
assert {[table lookup -subtable MIDEYE_SHIELD_TRAFFIC_SEEN "198.51.100.61 $JA4 [zlib crc32 $UA]"] eq ""} \
    "and that mark ends five minutes after the full event, not five minutes after the flush"

# --- the upgrade ---------------------------------------------------------------
# A COMMON before 0.9.26 kept one buffer for every TMM in the session table,
# under the same subtable name. Once the API accepts a TMM's flush, what the
# old buffer still holds joins that TMM's buffer, once, and goes with its next
# flush.
proc old_buffer {seq cursor events} {
    table set -subtable MIDEYE_SHIELD_TRAFFIC seq $seq indefinite indefinite
    table set -subtable MIDEYE_SHIELD_TRAFFIC cursor $cursor indefinite indefinite
    foreach {n e} $events { table set -subtable MIDEYE_SHIELD_TRAFFIC evt_$n $e 86400 86400 }
}
array unset ::TBL
array unset ::TBL_EXP
set ::POSTS [list]
old_buffer 3 1 {2 {{"old":2}} 3 {{"old":3}}}
tmm_new g1
tmm_new g2
connection g1 192.0.2.80 $UA $JA4
assert {[table lookup -subtable MIDEYE_SHIELD_TRAFFIC flush_lock] eq ""} "the drain releases the old buffer's lock"
advance 10
connection g1 192.0.2.85 $UA $JA4
assert {[posted_by g1 {*{"old":2},{"old":3}*}]} "after the upgrade, a TMM's next flush sends what the old buffer held"
connection g2 192.0.2.81 $UA $JA4
assert {![posted_by g2 {*"old":*}]} "and no other TMM sends it again"
assert {[table lookup -subtable MIDEYE_SHIELD_TRAFFIC seq] eq "" && [table lookup -subtable MIDEYE_SHIELD_TRAFFIC evt_3] eq ""} \
    "the old buffer is emptied"

# A rule still running on a connection open since the upgrade may flush the
# old buffer itself, under its lock. Until it is done, the drain waits.
array unset ::TBL
array unset ::TBL_EXP
set ::POSTS [list]
old_buffer 2 1 {2 {{"old":2}}}
table set -subtable MIDEYE_SHIELD_TRAFFIC flush_lock 7 10 10
tmm_new h1
connection h1 192.0.2.82 $UA $JA4
assert {[table lookup -subtable MIDEYE_SHIELD_TRAFFIC evt_2] ne ""} "the old buffer's lock, held, keeps the drain off it"
table delete -subtable MIDEYE_SHIELD_TRAFFIC flush_lock
advance 10
connection h1 192.0.2.83 $UA $JA4
advance 10
connection h1 192.0.2.86 $UA $JA4
assert {[posted_by h1 {*"old":2*}]} "and a flush takes it once the lock is free"

# While the API refuses, the old buffer stays where it is.
array unset ::TBL
array unset ::TBL_EXP
set ::POSTS [list]
old_buffer 2 1 {2 {{"old":2}}}
tmm_new e1
set ::POST_RESULT 500
connection e1 192.0.2.87 $UA $JA4
set ::POST_RESULT 201
assert {[table lookup -subtable MIDEYE_SHIELD_TRAFFIC evt_2] ne ""} "a flush the API refused leaves the old buffer alone"

# A large old buffer goes 1000 events a flush, so one close does not pay for
# all of it.
array unset ::TBL
array unset ::TBL_EXP
set ::POSTS [list]
set big [list]
for { set i 1 } { $i <= 1500 } { incr i } { lappend big $i "{\"old\":$i}" }
old_buffer 1500 0 $big
tmm_new b1
connection b1 192.0.2.84 $UA $JA4
assert {[table lookup -subtable MIDEYE_SHIELD_TRAFFIC cursor] == 1000} "a flush takes at most 1000 of the old buffer's events"

# What the old buffer lost - empty slots and drops it counted - is reported.
array unset ::TBL
array unset ::TBL_EXP
set ::POSTS [list]
old_buffer 3 0 {1 {{"old":1}} 3 {{"old":3}}}
table set -subtable MIDEYE_SHIELD_TRAFFIC dropped 2 indefinite indefinite
tmm_new d1
connection d1 192.0.2.88 $UA $JA4
assert {[lsearch -glob [d1 eval { set ::LOGS }] {*earlier version lost 3 event(s)*}] >= 0} \
    "the drain reports the slots it found empty and the drops the old buffer counted"
assert {[table lookup -subtable MIDEYE_SHIELD_TRAFFIC dropped] eq ""} "and removes the old drop count"

# --- the drain never flushes, and keeps what the TMM's buffer does not take -----
# A drain that flushed inline would POST from CLIENT_CLOSED a second time and,
# when the API refuses, lose the batch it had just moved. It stores each event
# with _BUFFER_EVENT instead, and stops where the buffer says it is full or due.
set ::AFTER ""
rename table _table_plain
proc table {op args} {
    set r [uplevel 1 [linsert $args 0 _table_plain $op]]
    # A script run once just after the named table command: another TMM's drain
    # that runs while this one is suspended in it.
    if { $::AFTER ne "" && $op eq [lindex $::AFTER 0] && [lindex $args end] eq [lindex $::AFTER 1] } {
        set hook [lindex $::AFTER 2]
        set ::AFTER ""
        uplevel #0 $hook
    }
    return $r
}
proc clear_old {} {
    array unset ::TBL
    array unset ::TBL_EXP
    set ::POSTS [list]
}
proc old_events {n} {
    set l [list]
    for { set i 1 } { $i <= $n } { incr i } { lappend l $i "{\"old\":$i}" }
    return $l
}
# How many of the old events from lo to hi the old buffer still holds.
proc old_left {lo hi} {
    set n 0
    for { set i $lo } { $i <= $hi } { incr i } {
        if { [table lookup -subtable MIDEYE_SHIELD_TRAFFIC evt_$i] ne "" } { incr n }
    }
    return $n
}
proc tmm_olds {tmm} {
    $tmm eval {
        set n 0
        foreach k [array names static::MIDEYE_SHIELD_tmm_evt] {
            if { [string match {*"old":*} $static::MIDEYE_SHIELD_tmm_evt($k)] } { incr n }
        }
        set n
    }
}
proc old_key {k} { return [table lookup -subtable MIDEYE_SHIELD_TRAFFIC $k] }
proc tmm_logged {tmm pattern} { return [expr { [lsearch -glob [$tmm eval { set ::LOGS }] $pattern] >= 0 }] }

# 8 TMMs: a TMM's cap is 625 and its backstop 250. The API refuses the POST.
clear_old
old_buffer 1000 0 [old_events 1000]
tmm_new x8 8
set ::POST_RESULT 503
x8 eval _DRAIN_SHARED_BUFFER
assert {[llength $::POSTS] == 0} "a drain makes no POST of its own"
assert {[tmm_olds x8] == 250 && [old_key cursor] == 250} "it stops at the buffer's backstop, with the cursor at the last event it moved"
assert {[old_left 1 250] == 0 && [old_left 251 1000] == 750} "it deletes only what it moved"
assert {[old_key seq] == 1000} "and does not delete the old buffer while events remain"
assert {[old_key flush_lock] eq ""} "it releases the old buffer's lock"

# A TMM's buffer that live events filled during a backoff drops the next event
# it is given: the drain stops there, and keeps that slot.
clear_old
old_buffer 1000 0 [old_events 1000]
tmm_new x9 8
x9 eval {
    _BACK_OFF MIDEYE_SHIELD_TRAFFIC
    for { set i 0 } { $i < 625 } { incr i } { _BUFFER_EVENT MIDEYE_SHIELD_TRAFFIC {{"live":1}} 1000 10 5000 }
    unset static::MIDEYE_SHIELD_tmm_buf(MIDEYE_SHIELD_TRAFFIC,backoff)
}
x9 eval _DRAIN_SHARED_BUFFER
set kept [expr { [tmm_olds x9] + [old_left 1 1000] }]
assert {$kept == 1000} "every old event is in the TMM's buffer or still in the old one"
assert {[llength $::POSTS] == 0 && [tmm_olds x9] == 0 && [old_key cursor] == 0} \
    "the drain stops at the first event the buffer drops, and keeps that slot"
assert {[old_left 1 1000] == 1000 && [old_key seq] == 1000} "and everything behind it"
assert {[x9 eval { set static::MIDEYE_SHIELD_tmm_buf(MIDEYE_SHIELD_TRAFFIC,dropped) }] == 0} \
    "an event it keeps is not counted as dropped"
set ::POST_RESULT 201

# The drain deletes the old buffer only when the cursor it reached is its seq,
# not when the buffer dropped the last event.
clear_old
old_buffer 3 0 [old_events 3]
tmm_new x10 1
x10 eval {
    set static::MIDEYE_SHIELD_traffic_batch_size 1000 ; set static::MIDEYE_SHIELD_traffic_max_buffer 2
    _BACK_OFF MIDEYE_SHIELD_TRAFFIC
    for { set i 0 } { $i < 2 } { incr i } { _BUFFER_EVENT MIDEYE_SHIELD_TRAFFIC {{"live":1}} 1000 10 2 }
    unset static::MIDEYE_SHIELD_tmm_buf(MIDEYE_SHIELD_TRAFFIC,backoff)
}
x10 eval _DRAIN_SHARED_BUFFER
assert {[old_key seq] == 3 && [old_key cursor] == 0 && [old_key evt_1] ne ""} \
    "an event the buffer dropped keeps the old buffer, with the cursor behind it"
assert {![tmm_logged x10 {*earlier version lost*}]} "and is not reported lost"

# Empty slots count as lost only below the cursor: one past the last event
# moved may still be an event. Here a backoff starts while the drain reads an
# empty slot, and it stops there.
clear_old
old_buffer 7 0 [list 1 {{"old":1}} 2 {{"old":2}} 4 {{"old":4}} 5 {{"old":5}} 7 {{"old":7}}]
tmm_new x11 1
set ::AFTER { lookup evt_6 { x11 eval { _BACK_OFF MIDEYE_SHIELD_TRAFFIC } } }
x11 eval _DRAIN_SHARED_BUFFER
assert {[old_key cursor] == 5 && [old_key evt_7] ne ""} "the drain stops at a backoff with the cursor at the last one moved"
assert {[tmm_logged x11 {*earlier version lost 1 event(s)*}]} "it reports the empty slot below the cursor and not the one beyond it"

# While another holder has the old buffer's lock, the drain moves nothing.
clear_old
old_buffer 2 0 [old_events 2]
table set -subtable MIDEYE_SHIELD_TRAFFIC flush_lock 7 10 10
tmm_new x15 2
x15 eval _DRAIN_SHARED_BUFFER
assert {[tmm_olds x15] == 0 && [old_key flush_lock] == 7} "a drain that does not get the old buffer's lock moves nothing and leaves the lock"

# Slots found empty at the end of the old buffer are below the cursor it reaches.
clear_old
old_buffer 4 0 [list 1 {{"old":1}} 2 {{"old":2}}]
tmm_new x12 1
x12 eval _DRAIN_SHARED_BUFFER
assert {[old_key seq] eq "" && [tmm_logged x12 {*earlier version lost 2 event(s)*}]} \
    "empty slots at the end of the old buffer are reported, and the old buffer goes"

# A drain takes at most 1000 events, also where the backstop is further off.
clear_old
old_buffer 1500 0 [old_events 1500]
tmm_new x13 2
x13 eval { set static::MIDEYE_SHIELD_traffic_batch_size 5000 ; set static::MIDEYE_SHIELD_traffic_max_buffer 20000 }
x13 eval _DRAIN_SHARED_BUFFER
assert {[old_key cursor] == 1000 && [tmm_olds x13] == 1000 && [old_left 1001 1500] == 500} "a drain stops at 1000 events"

# The old buffer can be gone by the time the drain settles it.
clear_old
old_buffer 1500 0 [old_events 1500]
tmm_new x14 2
set ::AFTER { lookup dropped { table delete -subtable MIDEYE_SHIELD_TRAFFIC seq ; table delete -subtable MIDEYE_SHIELD_TRAFFIC cursor } }
x14 eval _DRAIN_SHARED_BUFFER
assert {![info exists ::TBL(MIDEYE_SHIELD_TRAFFIC/cursor)]} "a drain does not bring back the cursor of an old buffer that is gone"

# Two drains overlap when the first outlives its lock: the second moves the
# events and deletes the old buffer. The first then finds slots it had moved
# empty; that is not a loss, and it must not bring the old cursor back.
clear_old
old_buffer 6 0 [old_events 6]
tmm_new y1
tmm_new y2
y1 eval { set ::LOGS [list] }
set ::AFTER { lookup evt_3 { advance 8 ; y2 eval _DRAIN_SHARED_BUFFER } }
y1 eval _DRAIN_SHARED_BUFFER
assert {![tmm_logged y1 {*earlier version lost*}] && ![tmm_logged y2 {*earlier version lost*}]} \
    "two drains that overlap report no loss for events that were moved"
assert {[old_key seq] eq "" && ![info exists ::TBL(MIDEYE_SHIELD_TRAFFIC/cursor)]} "and leave no cursor behind for a buffer that is gone"
assert {[tmm_olds y2] == 6} "the second drain moved the whole old buffer"

# A drain whose lock another holder took does not release that lock.
clear_old
old_buffer 1500 0 [old_events 1500]
tmm_new y3
set ::AFTER { delete evt_1000 { advance 8 ; table set -subtable MIDEYE_SHIELD_TRAFFIC flush_lock 99999 7 7 } }
y3 eval _DRAIN_SHARED_BUFFER
assert {[old_key flush_lock] == 99999} "a drain releases only the lock it holds"

# A drain whose lock lapsed while it ran, with no other drain meanwhile, still
# saves what it moved: the next drain does not move the same events again.
clear_old
old_buffer 1500 0 [old_events 1500]
tmm_new z1 1
tmm_new z2 1
set ::AFTER { lookup evt_100 { advance 8 } }
z1 eval _DRAIN_SHARED_BUFFER
assert {[tmm_olds z1] == 1000 && [old_key cursor] == 1000} "a drain whose lock lapsed with no rival still saves its cursor"
z2 eval _DRAIN_SHARED_BUFFER
assert {[tmm_olds z2] == 500 && [old_key seq] eq ""} "so the next drain does not move the same events again"
assert {[old_key flush_lock] eq ""} "and no lock is left behind"

# The lock lapses just after the drain's check and another drain moves the
# same events and saves a higher cursor: the first drain's lower cursor does
# not replace it, and the next drain reports no loss.
clear_old
old_buffer 1500 0 [old_events 1500]
tmm_new z3 8
tmm_new z4 1
tmm_new z5 1
foreach t {z3 z4 z5} { $t eval { set ::LOGS [list] } }
set ::AFTER { lookup dropped { advance 8 ; z4 eval _DRAIN_SHARED_BUFFER } }
z3 eval _DRAIN_SHARED_BUFFER
assert {[tmm_olds z4] == 1000 && [old_key cursor] == 1000} "the cursor never moves backwards"
z5 eval _DRAIN_SHARED_BUFFER
assert {![tmm_logged z3 {*earlier version lost*}] && ![tmm_logged z4 {*earlier version lost*}] && ![tmm_logged z5 {*earlier version lost*}]} \
    "no loss is reported for events that another drain moved"
assert {[tmm_olds z5] == 500} "the drain after them moves only what is left"

# The lock lapses and another ticket takes it while the drain runs: a drain on
# another TMM, or a TRAFFIC of iApp 1.0.5 flushing the same subtable. The first
# drain leaves the old buffer and that ticket as they are.
clear_old
old_buffer 1500 0 [old_events 1500]
table set -subtable MIDEYE_SHIELD_TRAFFIC dropped 2 indefinite indefinite
tmm_new z8 8
set ::AFTER { lookup evt_100 { advance 8 ; table set -subtable MIDEYE_SHIELD_TRAFFIC flush_lock 99999 7 7 } }
z8 eval _DRAIN_SHARED_BUFFER
assert {[old_key flush_lock] == 99999} "a drain whose lock another ticket took leaves that ticket on the lock"
assert {[old_key seq] == 1500 && [old_key cursor] == 0 && [old_key dropped] == 2 && [old_left 1 1500] == 1500}     "and leaves the old buffer as it was: its events, seq, cursor and dropped"
assert {![tmm_logged z8 {*earlier version lost*}]} "and reports no loss"

# Another drain takes the lock between the lapse and the first drain's new
# ticket: the first leaves the old buffer, and the lock, to it.
clear_old
old_buffer 1500 0 [old_events 1500]
tmm_new z7 8
set ::AFTER { lookup evt_100 { advance 8 ; set ::AFTER { incr ticket { table set -subtable MIDEYE_SHIELD_TRAFFIC flush_lock 99999 7 7 } } } }
z7 eval _DRAIN_SHARED_BUFFER
assert {[old_key flush_lock] == 99999 && [old_key cursor] == 0 && [old_key evt_1] ne ""}     "a drain that does not get the lock again settles nothing and leaves the lock"

# A drain whose lock lapsed, and whose cursor another drain has since moved,
# leaves the old buffer to that drain.
clear_old
old_buffer 1500 0 [old_events 1500]
tmm_new z6 8
set ::AFTER { lookup evt_100 { advance 8 ; table set -subtable MIDEYE_SHIELD_TRAFFIC cursor 600 indefinite indefinite } }
z6 eval _DRAIN_SHARED_BUFFER
assert {[old_key cursor] == 600 && [old_key evt_1] ne "" && [old_key flush_lock] eq ""}     "a drain whose lock lapsed and whose cursor was moved on settles nothing, and frees the lock it took"

# A backoff keeps the drain off the buffer: filling it to its cap would drop
# every live event for the rest of the backoff, where the old events can wait.
clear_old
old_buffer 1000 0 [old_events 1000]
tmm_new bk1 8
set ::AFTER { lookup evt_10 { bk1 eval { _BACK_OFF MIDEYE_SHIELD_TRAFFIC } } }
bk1 eval _DRAIN_SHARED_BUFFER
bk1 eval { for { set i 0 } { $i < 300 } { incr i } { _BUFFER_EVENT MIDEYE_SHIELD_TRAFFIC {{"live":1}} 1000 10 5000 } }
assert {[bk1 eval { set static::MIDEYE_SHIELD_tmm_buf(MIDEYE_SHIELD_TRAFFIC,dropped) }] == 0} \
    "a drain stops while the TMM backs off, so live events are not dropped"
assert {[tmm_olds bk1] == 10 && [old_key cursor] == 10 && [old_left 11 1000] == 990} "and keeps the slot it stopped at"

clear_old
old_buffer 1000 0 [old_events 1000]
tmm_new bk2 8
bk2 eval { _BACK_OFF MIDEYE_SHIELD_TRAFFIC }
bk2 eval _DRAIN_SHARED_BUFFER
assert {[tmm_olds bk2] == 0 && [old_key cursor] == 0 && [old_key ticket] eq "" && [old_key flush_lock] eq ""} \
    "a drain that starts during a backoff takes no lock and moves nothing"

# An older COMMON has no _HELD: the drain reads that as held and leaves the events.
clear_old
old_buffer 10 0 [old_events 10]
table set -subtable MIDEYE_SHIELD_TRAFFIC dropped 4 indefinite indefinite
tmm_new bk3 1
bk3 eval { rename _HELD "" }
bk3 eval _DRAIN_SHARED_BUFFER
assert {[tmm_olds bk3] == 0 && [old_key seq] == 10} "a COMMON without _HELD keeps the events in the old buffer"
assert {[old_key flush_lock] eq "" && [old_key cursor] == 0 && [old_key ticket] eq ""}     "and the drain takes no lock and writes no cursor"
assert {[old_key dropped] == 4} "and keeps the old buffer's dropped count"

# A COMMON whose _BUFFER_EVENT returns something else: the drain stops and keeps the slot.
clear_old
old_buffer 10 0 [old_events 10]
tmm_new bk4 1
bk4 eval { proc _BUFFER_EVENT {args} { return "" } }
bk4 eval _DRAIN_SHARED_BUFFER
assert {[old_key cursor] == 0 && [old_key evt_1] ne "" && [old_key seq] == 10} "a drain stops and keeps the slot when _BUFFER_EVENT's result is not two numbers"

# --- two flush results at once -------------------------------------------------
# Setting the box mark can suspend the close, and another flush's result on
# the TMM can be handled meanwhile. Each mark is handled once, by whichever
# gets to it first.
tmm_new w1
w1 eval {
    foreach k {w1a w1b} n {1 2} {
        set static::MIDEYE_SHIELD_tmm_seen($k) [expr { [clock seconds] + 100 }]
        set static::MIDEYE_SHIELD_tmm_mark($n) [list [expr { [clock seconds] + 100 }] $k]
    }
}
set ::DURING_TABLE_SET { w1 eval { _FLUSHED "1 1 2" } }
assert {![catch { w1 eval { _FLUSHED "1 1 2" } }]} "two flush results handled at once on a TMM do not throw"
assert {[table lookup -subtable MIDEYE_SHIELD_TRAFFIC_SEEN w1a] ne "" && [table lookup -subtable MIDEYE_SHIELD_TRAFFIC_SEEN w1b] ne ""} \
    "and every mark they cover is set once"

# A later result handled while the first one sets its marks must not treat the
# first's marks as lost: result "1 1 2" accepted events 1 and 2, and "1 3 3"
# only covers the third.
set ::AFTER ""
tmm_new w2
w2 eval {
    foreach k {w2a w2b w2c} n {1 2 3} {
        set static::MIDEYE_SHIELD_tmm_seen($k) [expr { [clock seconds] + 100 }]
        set static::MIDEYE_SHIELD_tmm_mark($n) [list [expr { [clock seconds] + 100 }] $k]
    }
}
set ::DURING_TABLE_SET { w2 eval { _FLUSHED "1 3 3" } }
w2 eval { _FLUSHED "1 1 2" }
assert {[table lookup -subtable MIDEYE_SHIELD_TRAFFIC_SEEN w2a] ne "" && [table lookup -subtable MIDEYE_SHIELD_TRAFFIC_SEEN w2b] ne ""} \
    "a result that overlaps another still sets the box marks of the events it covers"
assert {[table lookup -subtable MIDEYE_SHIELD_TRAFFIC_SEEN w2c] ne "" && [w2 eval { info exists static::MIDEYE_SHIELD_tmm_seen(w2b) }]} \
    "and the other result neither loses them nor their marks on the TMM"

# --- beside a COMMON that buffers in the session table -------------------------
# A COMMON before 0.9.26 shares one buffer between TMMs, and its
# _ENQUEUE_EVENT_DEFERRED returns nothing. The mark is then set as the event is
# queued, as it was.
tmm_new o1
# Every TMM shares that buffer, so the box mark names an end for the other TMMs to read.
set OLD_STUB { proc _ENQUEUE_EVENT_DEFERRED {args} { lappend ::QUEUED [lindex $args 1] ; return "" } }
o1 eval $OLD_STUB
connection o1 198.51.100.99 $UA $JA4
set MARK [table lookup -subtable MIDEYE_SHIELD_TRAFFIC_SEEN "198.51.100.99 $JA4 [zlib crc32 $UA]"]
assert {$MARK ne ""} \
    "beside an earlier COMMON, the box mark is set as the full event is queued"
assert {[string is integer -strict $MARK] && $MARK - $::NOW > 0 && $MARK - $::NOW <= 300} \
    "and its value is the second it ends, within five minutes"
tmm_new o2
o2 eval $OLD_STUB
connection o2 198.51.100.99 $UA $JA4
assert {[full_event [lindex [o1 eval { set ::QUEUED }] end]] && ![full_event [lindex [o2 eval { set ::QUEUED }] end]]} \
    "so another TMM sends that client's next event slim"
advance 301
assert {[table lookup -subtable MIDEYE_SHIELD_TRAFFIC_SEEN "198.51.100.99 $JA4 [zlib crc32 $UA]"] eq ""} \
    "and the box mark ends after five minutes"

# A TRAFFIC before 0.2.4 sets 1 as the full event is queued; with per-TMM
# buffers it may not have reached the API, so 1 names no client.
tmm_new p1
set ::POSTS [list]
table set -subtable MIDEYE_SHIELD_TRAFFIC_SEEN "198.51.100.98 $JA4 [zlib crc32 $UA]" 1 300 300
connection p1 198.51.100.98 $UA $JA4
assert {[client_events 198.51.100.98] eq {1}} "a box mark of 1 from an earlier TRAFFIC does not stand in for a full event"
table set -subtable MIDEYE_SHIELD_TRAFFIC_SEEN "198.51.100.97 $JA4 [zlib crc32 $UA]" [expr { $::NOW + 3600 }] 300 300
table set -subtable MIDEYE_SHIELD_TRAFFIC_SEEN "198.51.100.96 $JA4 [zlib crc32 $UA]" [expr { $::NOW - 5 }] 300 300
advance 10
connection p1 198.51.100.97 $UA $JA4
advance 10
connection p1 198.51.100.96 $UA $JA4
assert {[client_events 198.51.100.97] eq {1} && [client_events 198.51.100.96] eq {1}} \
    "nor does a box mark that ends in the past or more than five minutes ahead"

finish
