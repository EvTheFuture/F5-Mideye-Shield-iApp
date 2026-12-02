# A client's JA4-only events queued behind its full event are dropped when the
# API refuses the batch with that full event. Otherwise the API counts
# them against whatever client it holds with that JA4. These drive the real
# TRAFFIC and COMMON over the TMM harness.
source [file join [file dirname [info script]] tmm_harness.tcl]

set UA "Mozilla/5.0 Chrome/140"
set JA4 "t13d1517h2_8daaf6152771_a87ad97598a9"
set SUB MIDEYE_SHIELD_TRAFFIC

proc client_events {ip} {
    set out [list]
    foreach e [accepted_events] {
        if { [string match "*\"ipAddress\":\"$ip\"*" $e] } { lappend out [full_event $e] }
    }
    return $out
}
proc dropped_count {tmm} {
    return [$tmm eval {
        expr { [info exists static::MIDEYE_SHIELD_tmm_n(stat_traffic_orphans_dropped)]
            ? $static::MIDEYE_SHIELD_tmm_n(stat_traffic_orphans_dropped) : 0 }
    }]
}
proc buffered {tmm n} { return [$tmm eval [list set static::MIDEYE_SHIELD_tmm_evt(MIDEYE_SHIELD_TRAFFIC,$n)]] }
proc hold_flush {tmm} {
    $tmm eval { set static::MIDEYE_SHIELD_tmm_buf(MIDEYE_SHIELD_TRAFFIC,lock) [expr { [clock seconds] + 5 }] }
}
proc release_flush {tmm} {
    $tmm eval { unset -nocomplain static::MIDEYE_SHIELD_tmm_buf(MIDEYE_SHIELD_TRAFFIC,lock) }
}
proc orph_keys {tmm ip} { return [$tmm eval [list array names static::MIDEYE_SHIELD_tmm_orph "$ip *"]] }

# Queue, in one TMM and under its flush lock: 1 A full, 2 A JA4-only, 3 A
# JA4-only, 4 B full, 5 B JA4-only. The next close flushes only events 1 and 2.
proc queue_two_clients {tmm a b} {
    hold_flush $tmm
    connection $tmm $a $::UA $::JA4
    connection $tmm $a $::UA $::JA4
    connection $tmm $a $::UA $::JA4
    connection $tmm $b $::UA $::JA4
    connection $tmm $b $::UA $::JA4
    set two [expr { [string length [buffered $tmm 1]] + [string length [buffered $tmm 2]] + 2 }]
    $tmm eval [list set static::MIDEYE_SHIELD_max_batch_bytes $two]
    release_flush $tmm
}

# --- a refused POST drops the client's JA4-only events behind it ---------------
set ::POSTS [list]
tmm_new o1
queue_two_clients o1 203.0.113.10 203.0.113.11
assert {[llength [orph_keys o1 203.0.113.10]] == 1} "the JA4-only events of a client whose full event is queued are recorded against it"
set ::POST_RESULT 400
connection o1 203.0.113.12 $UA $JA4
set ::POST_RESULT 201
assert {[dropped_count o1] == 1} "the refused batch holds events 1 and 2, so only event 3 is dropped and counted"
assert {[llength [orph_keys o1 203.0.113.10]] == 0} "and the records of the refused client are gone"
o1 eval { set static::MIDEYE_SHIELD_max_batch_bytes 921600 }
advance 61
connection o1 203.0.113.13 $UA $JA4
assert {[client_events 203.0.113.10] eq {}} "none of the refused client's events reaches the API: the refused batch, and the one dropped behind it"
assert {[client_events 203.0.113.11] eq {1 0}} "another client's full and JA4-only events in the same buffer go"
assert {[o1 eval { array names static::MIDEYE_SHIELD_tmm_seen {203.0.113.10 *} }] eq ""} "the refused client's mark is clear, so its next connection sends its full fingerprint"
set last_post [lindex $::POSTS end]
assert {![string match "*,,*" [lindex $last_post 2]] && ![string match "*\[,*" [lindex $last_post 2]] && ![string match "*,\]*" [lindex $last_post 2]]} \
    "the batch that skips the dropped event has no empty slot in its body"
assert {[o1 eval { set static::MIDEYE_SHIELD_tmm_buf(MIDEYE_SHIELD_TRAFFIC,seq) }] == [o1 eval { set static::MIDEYE_SHIELD_tmm_buf(MIDEYE_SHIELD_TRAFFIC,cursor) }]} \
    "the buffer's numbering and cursor stay level: nothing is left buffered"

# --- an accepted full event: its JA4-only events go ----------------------------
set ::POSTS [list]
tmm_new a1
queue_two_clients a1 203.0.113.20 203.0.113.21
connection a1 203.0.113.22 $UA $JA4
a1 eval { set static::MIDEYE_SHIELD_max_batch_bytes 921600 }
advance 11
connection a1 203.0.113.23 $UA $JA4
assert {[client_events 203.0.113.20] eq {1 0 0}} "an accepted full event leaves its client's JA4-only events to go"
assert {[dropped_count a1] == 0} "and nothing is counted as dropped"
assert {[llength [orph_keys a1 203.0.113.20]] == 0} "and the client's records are gone once the result covers them"

# --- a JA4-only event that relies on the box mark is not recorded --------------
set ::POSTS [list]
tmm_new b1
table set -subtable MIDEYE_SHIELD_TRAFFIC_SEEN "203.0.113.30 $JA4 [zlib crc32 $UA]" [expr { $::NOW + 200 }] 300 300
connection b1 203.0.113.30 $UA $JA4
assert {[llength [orph_keys b1 203.0.113.30]] == 0} "a client the API holds is not recorded"
advance 11
connection b1 203.0.113.31 $UA $JA4
assert {[client_events 203.0.113.30] eq {0}} "and its JA4-only event goes"

# --- an older COMMON without the proc ------------------------------------------
set ::POSTS [list]
tmm_new c1
catch { c1 eval { rename _DROP_BUFFERED "" } }
queue_two_clients c1 203.0.113.40 203.0.113.41
set ::POST_RESULT 400
assert {![catch { connection c1 203.0.113.42 $UA $JA4 }]} "a COMMON without _DROP_BUFFERED does not throw at the flush result"
set ::POST_RESULT 201
c1 eval { set static::MIDEYE_SHIELD_max_batch_bytes 921600 }
advance 61
connection c1 203.0.113.43 $UA $JA4
assert {[client_events 203.0.113.40] eq {0}} "and the JA4-only event goes, as before"
assert {[dropped_count c1] == 0} "with nothing counted"

# --- two TMMs: no JA4-only event reaches the API before an accepted full event -
set ::POSTS [list]
tmm_new t1
tmm_new t2
hold_flush t1
connection t1 203.0.113.50 $UA $JA4
connection t2 203.0.113.50 $UA $JA4
assert {[llength [orph_keys t1 203.0.113.50]] == 1} "the TMM that holds the full event records the client"
assert {[client_events 203.0.113.50] eq {1}} "another TMM that finds no box mark sends its own full event first"
advance 11
connection t2 203.0.113.50 $UA $JA4
assert {[client_events 203.0.113.50] eq {1 0}} "and its JA4-only event goes once the API has accepted that"

# --- the records are emptied at 10,000 inserts ---------------------------------
tmm_new k1
hold_flush k1
k1 eval { for { set i 0 } { $i < 10000 } { incr i } { _OPEN_JA4_LIST "k$i" } }
connection k1 203.0.113.60 $UA $JA4
assert {[k1 eval { array size static::MIDEYE_SHIELD_tmm_orph }] == 1} "a TMM's records are emptied at 10,000"
assert {[k1 eval { set static::MIDEYE_SHIELD_tmm_orph_n }] == 1} "and counted again from one"
k1 eval { set static::MIDEYE_SHIELD_tmm_orph_n 10000 }
k1 eval { _ADD_TO_JA4_LIST "known" 7 }
assert {![k1 eval { info exists static::MIDEYE_SHIELD_tmm_orph(known) }]} "a record emptied away leaves nothing pending, so its event goes"
k1 eval { _ADD_TO_JA4_LIST "unnumbered" "" ; _ADD_TO_JA4_LIST "unnumbered" 0 }
assert {![k1 eval { info exists static::MIDEYE_SHIELD_tmm_orph(unnumbered) }]} "an event with no number opens no record"

# --- the list of one client ------------------------------------------------------------
tmm_new z1
z1 eval { _OPEN_JA4_LIST other ; _ADD_TO_JA4_LIST nolist 3 }
assert {![z1 eval { info exists static::MIDEYE_SHIELD_tmm_orph(nolist) }]} "an event of a client with no open list is not recorded"
z1 eval { _OPEN_JA4_LIST zk ; _ADD_TO_JA4_LIST zk 0 ; _ADD_TO_JA4_LIST zk 5 ; _ADD_TO_JA4_LIST zk 6 }
assert {[z1 eval { set static::MIDEYE_SHIELD_tmm_orph(zk) }] eq {5 6}} "an event the buffer dropped, number 0, is not recorded; the others are, in order"
z1 eval { _OPEN_JA4_LIST zk }
assert {[z1 eval { set static::MIDEYE_SHIELD_tmm_orph(zk) }] eq {5 6}} "opening the list again keeps its numbers"

# --- _DROP_BUFFERED -------------------------------------------------------------
tmm_new d1
d1 eval {
    set static::MIDEYE_SHIELD_tmm_buf(MIDEYE_SHIELD_TRAFFIC,seq) 5
    set static::MIDEYE_SHIELD_tmm_buf(MIDEYE_SHIELD_TRAFFIC,cursor) 2
    set static::MIDEYE_SHIELD_tmm_buf(MIDEYE_SHIELD_TRAFFIC,dropped) 0
    foreach n {1 2 3 4 5} { set static::MIDEYE_SHIELD_tmm_evt(MIDEYE_SHIELD_TRAFFIC,$n) "\{\"n\":$n\}" }
}
assert {[d1 eval { _DROP_BUFFERED MIDEYE_SHIELD_TRAFFIC 4 }] == 1} "a buffered event is dropped"
assert {[d1 eval { _DROP_BUFFERED MIDEYE_SHIELD_TRAFFIC 4 }] == 0} "once"
assert {[d1 eval { _DROP_BUFFERED MIDEYE_SHIELD_TRAFFIC 2 }] == 0} "an event the cursor has passed is not dropped"
assert {[d1 eval { _DROP_BUFFERED MIDEYE_SHIELD_TRAFFIC 9 }] == 0} "nor one that was never queued"
assert {[dropped_count d1] == 1} "only the one is counted"
assert {[d1 eval { _IS_DUE MIDEYE_SHIELD_TRAFFIC 3 10 5000 }] == 1} "a dropped event still counts towards the batch, as its number does"
set ::POSTS [list]
d1 eval { set static::MIDEYE_SHIELD_tmm_buf(MIDEYE_SHIELD_TRAFFIC,last) 0 }
set res [d1 eval { _FLUSH_EVENTS MIDEYE_SHIELD_TRAFFIC }]
assert {$res eq "1 3 5"} "a flush takes the numbers up to the last, dropped one included"
assert {[lindex [lindex $::POSTS end] 2] eq {{"events":[{"n":3},{"n":5}]}}} "and sends the others, in order"
assert {[lsort [d1 eval { array names static::MIDEYE_SHIELD_tmm_evt }]] eq "MIDEYE_SHIELD_TRAFFIC,1 MIDEYE_SHIELD_TRAFFIC,2"} "leaving nothing above the cursor"
d1 eval { set static::MIDEYE_SHIELD_tmm_evt(MIDEYE_SHIELD_TRAFFIC,6) "" ; set static::MIDEYE_SHIELD_tmm_buf(MIDEYE_SHIELD_TRAFFIC,seq) 6 }
set ::POSTS [list]
assert {[d1 eval { _FLUSH_EVENTS MIDEYE_SHIELD_TRAFFIC }] eq "" && [llength $::POSTS] == 0} "a buffer holding only dropped events sends nothing"
assert {[d1 eval { _IS_DUE MIDEYE_SHIELD_TRAFFIC 1 10 5000 }] == 0} "and is not due afterwards"

# --- the records a result covers -----------------------------------------------
# One numbered up to last was in the result's batch: _FLUSHED does not ask for
# it to be dropped, even where the buffer still holds it. Only above last.
tmm_new x1
x1 eval {
    set static::MIDEYE_SHIELD_tmm_buf(MIDEYE_SHIELD_TRAFFIC,seq) 5
    set static::MIDEYE_SHIELD_tmm_buf(MIDEYE_SHIELD_TRAFFIC,cursor) 0
    foreach n {1 2 3 4 5} { set static::MIDEYE_SHIELD_tmm_evt(MIDEYE_SHIELD_TRAFFIC,$n) "\{\"n\":$n\}" }
    set END [expr { [clock seconds] + 100 }]
    set static::MIDEYE_SHIELD_tmm_seen(xk) $END
    set static::MIDEYE_SHIELD_tmm_mark(1) [list $END xk]
    _OPEN_JA4_LIST xk
    _ADD_TO_JA4_LIST xk 3
    _ADD_TO_JA4_LIST xk 4
    _FLUSHED "0 1 3"
}
assert {[x1 eval { set static::MIDEYE_SHIELD_tmm_evt(MIDEYE_SHIELD_TRAFFIC,3) }] ne ""} "an event numbered last is left alone"
assert {[x1 eval { set static::MIDEYE_SHIELD_tmm_evt(MIDEYE_SHIELD_TRAFFIC,4) }] eq "" && [dropped_count x1] == 1} "and the one above it is dropped"

# --- a result handled while another sets its box marks -------------------------
# Setting a box mark can suspend the close; the other result runs meanwhile.
tmm_new w1
w1 eval {
    set static::MIDEYE_SHIELD_tmm_buf(MIDEYE_SHIELD_TRAFFIC,seq) 5
    set static::MIDEYE_SHIELD_tmm_buf(MIDEYE_SHIELD_TRAFFIC,cursor) 3
    foreach n {4 5} { set static::MIDEYE_SHIELD_tmm_evt(MIDEYE_SHIELD_TRAFFIC,$n) "\{\"n\":$n\}" }
    set END [expr { [clock seconds] + 100 }]
    foreach k {wx wy} n {1 3} {
        set static::MIDEYE_SHIELD_tmm_seen($k) $END
        set static::MIDEYE_SHIELD_tmm_mark($n) [list $END $k]
        _OPEN_JA4_LIST $k
    }
    _ADD_TO_JA4_LIST wy 4
    _ADD_TO_JA4_LIST wy 5
    _ADD_TO_JA4_LIST wx 6
}
set ::DURING_TABLE_SET { w1 eval { _FLUSHED "0 3 3" } }
w1 eval { _FLUSHED "1 1 1" }
assert {[dropped_count w1] == 2} "a lost result handled meanwhile drops each record once"
assert {[w1 eval { set static::MIDEYE_SHIELD_tmm_evt(MIDEYE_SHIELD_TRAFFIC,4) }] eq "" && [w1 eval { set static::MIDEYE_SHIELD_tmm_evt(MIDEYE_SHIELD_TRAFFIC,5) }] eq ""}     "both events are the dropped marker"
assert {[w1 eval { array size static::MIDEYE_SHIELD_tmm_orph }] == 0} "and no record is left"
assert {[table lookup -subtable MIDEYE_SHIELD_TRAFFIC_SEEN wx] ne ""} "while the accepted client's box mark is set"

finish
