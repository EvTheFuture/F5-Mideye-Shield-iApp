# Each TMM fingerprints at most traffic_max_rate connections a second. Past
# it, a connection is shed at CLIENT_ACCEPTED: no collect, so no parse, and the
# request, response and close events return at their first test. These drive
# TMMs over one session table, one clock and one API.
source [file join [file dirname [info script]] tmm_harness.tcl]

set UA "Mozilla/5.0 Chrome/140"
set JA4 "t13d1517h2_8daaf6152771_a87ad97598a9"

# A TMM with a budget, and counters around what a shed connection must not reach.
proc budget_tmm {name max} {
    tmm_new $name
    $name eval {
        set ::COLLECTS 0 ; set ::ENQ 0 ; set ::FID 0 ; set ::VP 0
        namespace eval TCP { proc collect {args} { incr ::COLLECTS } }
        rename ENQUEUE_TRAFFIC _ENQ_real
        proc ENQUEUE_TRAFFIC {e} { incr ::ENQ ; return [_ENQ_real $e] }
        rename _FLUSH_IF_DUE _FID_real
        proc _FLUSH_IF_DUE {args} { incr ::FID ; return [eval [linsert $args 0 _FID_real]] }
        proc REFRESH_RULE_SET {} { incr ::VP }
    }
    $name eval [list set static::MIDEYE_SHIELD_traffic_max_rate $max]
}

# CLIENT_ACCEPTED from an address; 1 when it collected, so the handshake is parsed.
proc accept {tmm ip} {
    $tmm eval [list set ::CLIENT_IP $ip]
    $tmm eval { set ::COLLECTS 0 ; new_connection ; uplevel #0 $::EVENT_BODY(CLIENT_ACCEPTED) ; set ::COLLECTS }
}
proc shed? {tmm} { return [$tmm eval { info exists ms_traffic_shed }] }

# A handled connection has its fingerprint when the requests come, as CLIENT_DATA leaves it.
proc fingerprint {tmm} {
    $tmm eval [list set ::UA $::UA]
    $tmm eval [list set ::JA4 $::JA4]
    $tmm eval {
        set ms_traffic_ch_pending 0
        set ms_traffic_ja3 "cd08e31494f9531f560d64c695473da9"
        set ms_traffic_tls_version "TLSv1.3"
        set ms_traffic_alpn "h2"
        set ms_traffic_ja4 $::JA4
    }
}
proc request {tmm} {
    $tmm eval {
        uplevel #0 $::EVENT_BODY(HTTP_REQUEST)
        uplevel #0 $::EVENT_BODY(HTTP_RESPONSE)
    }
}
proc finish_conn {tmm} { $tmm eval { uplevel #0 $::EVENT_BODY(CLIENT_CLOSED) } }

# One whole connection with n requests; returns whether it was handled.
proc conn {tmm ip {n 1}} {
    set handled [accept $tmm $ip]
    if { $handled } { fingerprint $tmm }
    for { set i 0 } { $i < $n } { incr i } { request $tmm }
    finish_conn $tmm
    return $handled
}
proc enq {tmm}   { return [$tmm eval { set ::ENQ }] }
proc ti {tmm f}  { return [$tmm eval [list set static::MIDEYE_SHIELD_tmm_ti($f)]] }
proc stat {tmm k} {
    array set s [$tmm eval { GET_STATS }]
    return $s($k)
}
proc warned {tmm} {
    set n 0
    foreach l [$tmm eval { set ::LOGS }] { if { [string match "*traffic-intel: shed*" $l] } { incr n } }
    return $n
}

# --- under the budget, every connection is parsed and every request reported ---
budget_tmm a 30
set handled 0
for { set i 1 } { $i <= 10 } { incr i } { incr handled [conn a 203.0.113.$i 2] }
assert {$handled == 10}                       "under the budget every connection is handled in full"
assert {[enq a] == 20}                        "and every request is reported"
assert {[ti a shed_conns] == 0 && [ti a shed_reqs] == 0} "and nothing is counted as shed"

# --- over it, a new address is handled before a known one ----------------------
budget_tmm b 4
foreach ip {198.51.100.1 198.51.100.2 198.51.100.3} { conn b $ip }
advance 1
assert {[conn b 198.51.100.1]} "with max 4, the first known address is handled: under half"
assert {[conn b 198.51.100.2]} "and the second, the half used up"
assert {![conn b 198.51.100.3]} "a third known address is shed"
assert {[shed? b]}              "and its connection is marked shed"
assert {[conn b 192.0.2.1]}     "a new address is handled, under the whole budget"
assert {[conn b 192.0.2.2]}     "and a second new one"
assert {![conn b 192.0.2.3]}    "past the whole budget a new address is shed too"

# --- the counts match what was shed ---------------------------------------------
assert {[ti b conns] == 4 && [ti b shed_conns] == 2} "the TMM counts four handled and two shed"
assert {[stat b stat_traffic_shed_conns] == 0}       "the session table waits for the next second"
advance 1
accept b 192.0.2.50
assert {[stat b stat_traffic_shed_conns] == 2}       "the next second adds the shed connections to GET_STATS"
assert {[stat b stat_traffic_shed_requests] == 0}    "and no shed requests"
assert {![b eval { info exists static::MIDEYE_SHIELD_tmm_second }]} \
    "on a TMM that never ran the score check"
b eval { RESET_STATS }
assert {[stat b stat_traffic_shed_conns] == 0}       "RESET_STATS zeroes the count"

# --- a first request is never shed by the request count, a later one is ---------
budget_tmm c 4
advance 1
accept c 203.0.113.20
fingerprint c
for { set i 0 } { $i < 7 } { incr i } { request c }
assert {[enq c] == 5}                          "a connection's first request and four more are reported"
assert {[ti c shed_reqs] == 2}                 "the fifth and later ones are counted as shed"
finish_conn c
accept c 203.0.113.21
fingerprint c
request c
assert {[enq c] == 6}                          "another connection's first request is reported past the count"
request c
assert {[enq c] == 6 && [ti c shed_reqs] == 3} "but its next one is shed"
advance 1
accept c 203.0.113.22
assert {[stat c stat_traffic_shed_requests] == 3} "the shed requests reach GET_STATS in the next second"
assert {[ti c conns] == 1 && [ti c reqs] == 0 && [ti c shed_conns] == 0 && [ti c shed_reqs] == 0} \
    "a new second starts the counts afresh"

# --- a stepped-back clock starts a new second ------------------------------------
budget_tmm d 4
foreach ip {198.51.100.1 198.51.100.2 198.51.100.3 198.51.100.4 198.51.100.5} { conn d $ip }
assert {[ti d shed_conns] == 1} "one connection past the budget is shed"
advance -5
accept d 192.0.2.9
assert {[ti d sec] == $::NOW && [ti d conns] == 1 && [ti d shed_conns] == 0} \
    "a clock stepped back starts a new second"
assert {[stat d stat_traffic_shed_conns] == 1}  "and the shed second is still counted"
assert {[llength [d eval { array names static::MIDEYE_SHIELD_tmm_ti_ip }]] == 1} \
    "and the addresses recorded under the later clock are forgotten"

# --- the window for a known address is 300 seconds -------------------------------
budget_tmm i 4
conn i 203.0.113.99
advance 299
conn i 192.0.2.61
conn i 192.0.2.62
assert {![conn i 203.0.113.99]} "an address handled 299 seconds ago is known"
advance 1
conn i 192.0.2.63
conn i 192.0.2.64
assert {[conn i 203.0.113.99]} "one handled 300 seconds ago is new again"

# --- no limit: 0, a missing setting; an invalid one is 30 ------------------------
budget_tmm e 0
set handled 0
for { set i 1 } { $i <= 100 } { incr i } { incr handled [conn e 10.0.0.$i] }
assert {$handled == 100 && [enq e] == 100} "a budget of 0 is no limit"
assert {![e eval { array exists static::MIDEYE_SHIELD_tmm_ti_ip }]} "and records no address"

e eval { unset static::MIDEYE_SHIELD_traffic_max_rate }
advance 1
set handled 0
for { set i 1 } { $i <= 50 } { incr i } { incr handled [conn e 10.0.1.$i] }
assert {$handled == 50 && [ti e max] == 0} "a missing setting, from an earlier COMMON, is no limit"

set block 2
foreach bad {abc -5 "" 2.5} {
    incr block
    e eval [list set static::MIDEYE_SHIELD_traffic_max_rate $bad]
    advance 1
    set handled 0
    for { set i 1 } { $i <= 40 } { incr i } { incr handled [conn e 10.0.$block.$i] }
    assert {$handled == 30 && [ti e max] == 30} "an invalid setting ('$bad') is 30"
}

# --- the warning is throttled ------------------------------------------------------
advance 20
budget_tmm f 1
conn f 203.0.113.1
conn f 203.0.113.2
advance 1
conn f 203.0.113.3
assert {[warned f] == 1}  "a second that shed is warned about at the next"
assert {[string match "*1 connection*0 request*budget of 1*" [lindex [f eval { set ::LOGS }] end]]} \
    "naming what was shed and the budget"
conn f 203.0.113.4
advance 1
conn f 203.0.113.5
conn f 203.0.113.55
assert {[warned f] == 1}  "two seconds that shed log one warning within 10 seconds"
advance 10
conn f 203.0.113.6
assert {[warned f] == 2}  "and the next after the window"

# --- a shed connection does no work ------------------------------------------------
budget_tmm g 1
conn g 203.0.113.1
set fid [g eval { set ::FID }]
assert {$fid == 1}        "a handled connection's close checks for a flush"
set enq [enq g]
assert {![accept g 203.0.113.2]} "the second connection is shed"
request g
request g
finish_conn g
assert {[enq g] == $enq}                       "it builds no event"
assert {![g eval { info exists ms_traffic_pend_ep }]} "and holds none"
assert {[g eval { set ::FID }] == $fid}        "its close does no flush check"
assert {[g eval { set ::VP }] == 2}            "but still runs the virtual patching check"
assert {![g eval { info exists ms_traffic_ja4 }]} "and it parsed no handshake"
g eval {
    set ms_traffic_pend_ep [list "\"ipAddress\":\"203.0.113.2\""]
    set ms_traffic_pend_dp [list] ; set ms_traffic_pend_src "" ; set ms_traffic_pend_seen ""
    uplevel #0 $::EVENT_BODY(HTTP_RESPONSE)
}
assert {[enq g] == $enq} "its response reports nothing that was held"
advance 1
assert {[accept g 203.0.113.3] && ![shed? g]} "the next connection does not inherit the shed mark"

# --- the address array is emptied after 10,000 inserts, counted per second ---------------
budget_tmm h 100000
foreach ip {192.0.2.1 192.0.2.2 192.0.2.3 192.0.2.4} { accept h $ip }
h eval { set static::MIDEYE_SHIELD_tmm_ti_ip_n 9996 }
advance 1
accept h 192.0.2.5
assert {[h eval { array size static::MIDEYE_SHIELD_tmm_ti_ip }] == 5 && [h eval { set static::MIDEYE_SHIELD_tmm_ti_ip_n }] == 10000} \
    "10,000 inserts are kept"
accept h 192.0.2.6
advance 1
accept h 192.0.2.7
assert {[h eval { array size static::MIDEYE_SHIELD_tmm_ti_ip }] == 1 && [h eval { set static::MIDEYE_SHIELD_tmm_ti_ip_n }] == 0} \
    "the second after the 10,001st insert empties the array"

# --- HTTP/2: each stream counts, as a later request does ------------------------------
budget_tmm k 4
k eval {
    set ::FULLS 0
    rename ENQUEUE_TRAFFIC _ENQ_real2
    proc ENQUEUE_TRAFFIC {e} { if { [string match {*"userAgent":*} $e] } { incr ::FULLS } ; return [_ENQ_real2 $e] }
}
advance 1
accept k 203.0.113.30
fingerprint k
http2_begin k
for { set i 0 } { $i < 20 } { incr i } { http2_request k }
http2_end k
assert {[k eval { set ::FULLS }] == 1}  "20 streams on one connection: one full event"
assert {[enq k] == 5}                   "and four JA4-only events within the count"
assert {[ti k reqs] == 19 && [ti k shed_reqs] == 15} "the other 15 streams are counted as shed"

# --- the request count restarts in a new second on a connection already open -----------
budget_tmm m 4
advance 1
accept m 203.0.113.31
fingerprint m
for { set i 0 } { $i < 7 } { incr i } { request m }
assert {[enq m] == 5}                   "a keep-alive connection is cut off at the count"
advance 1
request m
assert {[enq m] == 6 && [ti m reqs] == 1} "and reported again in the next second, with no new connection"

# --- a budget written with leading zeros is decimal ------------------------------------
budget_tmm n "030"
accept n 203.0.113.32
assert {[ti n max] == 30} "030 is a budget of 30, not 24"

# --- a partly missing tmm_ti array does not make every connection throw ------------------
budget_tmm p 4
p eval {
    set static::MIDEYE_SHIELD_tmm_ti(sec) [expr { [clock seconds] - 1 }]
    unset -nocomplain static::MIDEYE_SHIELD_tmm_ti(shed_conns) static::MIDEYE_SHIELD_tmm_ti(conns)
}
for { set i 0 } { $i < 3 } { incr i } {
    set rc [catch { accept p 203.0.113.4$i } res]
    assert {$rc == 0 && $res == 1} "with fields missing, connection $i is still handled"
}
assert {[ti p conns] == 3} "and the counts are whole again"

# --- the shed decision at the budget's edge, against the rule as it was ----------------
proc old_decision {c m recent} { return [expr { 2 * $c < $m || ($c < $m && !$recent) }] }
foreach m {5 6} {
    foreach c [list [expr { $m - 1 }] $m [expr { $m + 1 }]] {
        foreach recent {0 1} {
            catch { interp delete q }
            budget_tmm q $m
            q eval {
                set ::IPCALLS 0
                namespace eval IP { proc client_addr {} { incr ::IPCALLS ; return $::CLIENT_IP } }
                set static::MIDEYE_SHIELD_tmm_ti(sec) [clock seconds]
                set static::MIDEYE_SHIELD_tmm_ti(shed_conns) 0
            }
            q eval [list set static::MIDEYE_SHIELD_tmm_ti(max) $m]
            q eval [list set static::MIDEYE_SHIELD_tmm_ti(conns) $c]
            q eval [list set static::MIDEYE_SHIELD_tmm_ti(shed_conns) 0]
            if { $recent } { q eval { set static::MIDEYE_SHIELD_tmm_ti_ip(192.0.2.77) [expr { [clock seconds] - 10 }] } }
            set h [accept q 192.0.2.77]
            set label "max $m, conns $c, [expr { $recent ? {recent} : {new} }] address"
            assert {$h == [old_decision $c $m $recent]} "$label: handled or shed as before"
            assert {[ti q shed_conns] == !$h && [shed? q] == !$h} "$label: shed_conns and the mark match"
            if { $c >= $m } {
                assert {[q eval { set ::IPCALLS }] == 0} "$label: the address is not read once the budget is used"
            }
        }
    }
}

# --- a shed connection leaves none of the per-connection variables -----------------------
budget_tmm r 1
conn r 192.0.2.1
assert {![accept r 192.0.2.2]} "a second connection past a budget of 1 is shed"
set left [list]
foreach v [r eval { set ::CONN_VARS }] { if { [r eval [list info exists $v]] } { lappend left $v } }
assert {$left eq {ms_traffic_shed}} "and sets only the shed mark, not the other 13 names: $left"
assert {![r eval { info exists ms_t_ti_now }] && ![r eval { info exists ms_t_ti_ip }]}     "nor the budget's temporaries"

# A name another event set stays: the rule no longer unsets the 14 at CLIENT_ACCEPTED.
r eval { set ms_traffic_ja3 "sentinel" ; uplevel #0 $::EVENT_BODY(CLIENT_ACCEPTED) }
assert {[r eval { info exists ms_traffic_ja3 }]} "CLIENT_ACCEPTED does not run the 14-name unset"

finish
