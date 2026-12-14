# The connection check's state on each TMM: counts added once a second, the
# score cache, the blacklist skipped while empty, which connection sends due
# block reports, and the repeat-allow shortcut. A BIG-IP keeps one copy
# per TMM; this file models one.
source [file join [file dirname [info script]] common_harness.tcl]

set ::LOGS [list]
proc LOG_WARNING {args} { lappend ::LOGS "WARNING [lindex $args 0]" }
proc LOG_INFO    {args} { lappend ::LOGS "INFO [lindex $args 0]" }
proc LOG_ERROR   {args} { lappend ::LOGS "ERROR [lindex $args 0]" }
proc LOG_DEBUG   {args} { lappend ::LOGS "DEBUG [lindex $args 0]" }
proc logged {pattern} {
    set n 0
    foreach l $::LOGS { if { [string match $pattern $l] } { incr n } }
    return $n
}

# A waiter's poll, without the real sleep.
proc after {ms} {}

# The blacklist holds the addresses in ::BL, the whitelist those in ::WL.
proc class {op args} {
    lappend ::CLASS_CALLS "$op [lindex $args end]"
    if { $op eq "size" } {
        if { $::BL_MISSING } { error "no such data group MIDEYE_SHIELD_BLACKLIST" }
        return [llength $::BL]
    }
    set ip [lindex $args 0]
    set dg [lindex $args end]
    if { [string match "*BLACKLIST" $dg] } { return [expr { [lsearch -exact $::BL $ip] >= 0 }] }
    if { [string match "*WHITELIST" $dg] } { return [expr { [lsearch -exact $::WL $ip] >= 0 }] }
    return 0
}
proc matched {list} {
    set n 0
    foreach c $::CLASS_CALLS { if { [string match "match *$list" $c] } { incr n } }
    return $n
}

# The API answers ::API_SCORE; the sideband itself has its own tests.
proc _SCORE_FROM_API {ip} { incr ::API_CALLS; return $::API_SCORE }

# Count the session-table reads of scores, the cost the TMM cache removes.
rename table _table_model
proc table {op args} {
    incr ::TABLE_CALLS
    if { $op eq "lookup" && [string match "score_*" [lindex $args end]] } { incr ::SCORE_READS }
    if { $op eq "add" && $::ADD_THROWS > 0 } { incr ::ADD_THROWS -1; error "table add failed" }
    if { $op eq "incr" && $::INCR_THROWS > 0 } { incr ::INCR_THROWS -1; error "table incr failed" }
    return [uplevel 1 [list _table_model $op {*}$args]]
}
proc tbl {key} { return [_table_model lookup -subtable "MIDEYE_SHIELD" $key] }
proc score_in_table {ip score age} {
    _table_model set -subtable "MIDEYE_SHIELD" "score_[string map {: _} $ip]" \
        "$score [expr { $::NOW - $age }]" 3600 3600
}
proc blocks_due {} {
    set static::MIDEYE_SHIELD_tmm_buf(MIDEYE_SHIELD_BLOCKS,seq)     3
    set static::MIDEYE_SHIELD_tmm_buf(MIDEYE_SHIELD_BLOCKS,cursor)  2
    set static::MIDEYE_SHIELD_tmm_buf(MIDEYE_SHIELD_BLOCKS,dropped) 0
    set static::MIDEYE_SHIELD_tmm_evt(MIDEYE_SHIELD_BLOCKS,3)       {{"a":1}}
}

proc reset {} {
    array unset ::TBL
    array unset ::TBL_EXP
    reset_tmm
    set ::LOGS        [list]
    set ::CLASS_CALLS [list]
    set ::BL          [list]
    set ::WL          [list]
    set ::BL_MISSING  0
    set ::SCORE_READS 0
    set ::TABLE_CALLS 0
    set ::ADD_THROWS  0
    set ::INCR_THROWS 0
    set ::API_CALLS   0
    set ::API_SCORE   20
    set static::MIDEYE_SHIELD_disabled               0
    set static::MIDEYE_SHIELD_dry_run                0
    set static::MIDEYE_SHIELD_log_debug              0
    set static::MIDEYE_SHIELD_score_hard_deny        70
    set static::MIDEYE_SHIELD_score_warn             40
    set static::MIDEYE_SHIELD_score_cache_time       300
    set static::MIDEYE_SHIELD_login_score_cache_time 10
    set static::MIDEYE_SHIELD_score_deny_cache_time  3600
    set static::MIDEYE_SHIELD_pending_max            10
    set static::MIDEYE_SHIELD_api_timeout            2500
    set static::MIDEYE_SHIELD_block_enabled          0
    set static::MIDEYE_SHIELD_block_batch_size       200
    set static::MIDEYE_SHIELD_block_flush_interval   10
    set static::MIDEYE_SHIELD_block_max_buffer       1000
}

reset
assert {[_VALIDATE 1.2.3.4 300] == 1} "a low score is allowed"

# --- counts: on the TMM, added to the shared counters once a second ---------
reset
_VALIDATE 1.2.3.4 300
_VALIDATE 1.2.3.4 300
assert {[tbl stat_requests] eq ""} "a count waits on its TMM until the next second's housekeeping"
assert {$static::MIDEYE_SHIELD_tmm_n(stat_requests) == 2} "both checks are counted on the TMM"
advance 1
_VALIDATE 1.2.3.4 300
assert {[tbl stat_requests] == 2} "the next second's first check adds this TMM's counts"
assert {$static::MIDEYE_SHIELD_tmm_n(stat_requests) == 1} "and counts itself afresh"
assert {[tbl stat_blocked] eq ""} "a counter that did not move is not written"

reset
_table_model set -subtable "MIDEYE_SHIELD" "stat_requests" 40 indefinite indefinite
_VALIDATE 1.2.3.4 300
advance 1
_VALIDATE 1.2.3.4 300
assert {[tbl stat_requests] == 41} "a TMM adds to what other TMMs counted, never overwrites it"
foreach ::TABLE_ADD_RETURNS_EXISTING {1 0} {
    reset
    _table_model set -subtable "MIDEYE_SHIELD" "stat_requests" 40 indefinite indefinite
    _VALIDATE 1.2.3.4 300
    advance 1
    _VALIDATE 1.2.3.4 300
    assert {[tbl stat_requests] == 41} "a declined add leaves the counter and the count is added (add returns $::TABLE_ADD_RETURNS_EXISTING)"
}
set ::TABLE_ADD_RETURNS_EXISTING 1

# A table command that throws in housekeeping loses that second's counts and
# never adds them twice; the check goes on, and it counts.
reset
_VALIDATE 1.2.3.4 300
_VALIDATE 1.2.3.4 300
advance 1
set ::ADD_THROWS 1
set failed [catch { _VALIDATE 1.2.3.4 300 } r]
assert {!$failed && $r == 1} "a check whose housekeeping cannot write a counter gives its verdict: $r"
advance 1
_VALIDATE 1.2.3.4 300
_VALIDATE 1.2.3.4 300
advance 1
_VALIDATE 1.2.3.4 300
assert {[tbl stat_requests] == 3} "a failed housekeeping loses its counts and does not add them again: [tbl stat_requests]"
assert {$static::MIDEYE_SHIELD_tmm_n(stat_requests) == 1} "and the checks after it are still counted"
set ::ADD_THROWS 0

reset
_VALIDATE 1.2.3.4 300
array set S [GET_STATS]
assert {$S(stat_requests) == 0} "GET_STATS reads the shared counters, a second behind"
advance 1
_VALIDATE 1.2.3.4 300
array set S [GET_STATS]
assert {$S(stat_requests) == 1 && [llength [GET_STATS]] == 54} "and has the count once it is added, under every key"

reset
_VALIDATE 1.2.3.4 300
advance -5
_VALIDATE 1.2.3.4 300
assert {[tbl stat_requests] == 1} "a clock that steps back still starts a new second's housekeeping"

# TMM's Tcl 8.4 incr does not create a variable: a count before the first
# housekeeping would throw on a BIG-IP, and pass on this 8.6. Runs script in
# the caller with that incr, and returns its error, or "".
proc with_tcl84_incr {script} {
    rename ::incr ::_incr86
    proc ::incr {name {n 1}} {
        upvar 1 $name v
        if { ![info exists v] } { error "Tcl 8.4: can't read \"$name\": no such variable" }
        return [_incr86 v $n]
    }
    set failed [catch { uplevel 1 $script } err]
    rename ::incr ""
    rename ::_incr86 ::incr
    if { $failed } { return $err }
    return ""
}
reset
set err [with_tcl84_incr { _VALIDATE 1.2.3.4 300; advance 1; _VALIDATE 9.9.9.9 300 }]
assert {$err eq ""} "every count follows the housekeeping that creates it: $err"

# Each verdict path counts under its own keys: one check under 8.4's incr, then
# the next second's housekeeping, and GET_STATS moves by that check alone.
foreach {path setup counts} {
    "a blacklisted address"     { set ::BL [list 1.2.3.4] }
        {stat_requests 1 stat_blacklisted 1}
    "a whitelisted address"     { set ::WL [list 1.2.3.4] }
        {stat_requests 1 stat_whitelisted 1}
    "a score from the TMM copy" { set static::MIDEYE_SHIELD_tmm_score(1.2.3.4) "20 $::NOW $::NOW" }
        {stat_requests 1 stat_cache_hits 1 stat_allowed_score 1}
    "a score from the table"    { score_in_table 1.2.3.4 20 30 }
        {stat_requests 1 stat_cache_hits 1 stat_allowed_score 1}
    "a miss the API answers"    {}
        {stat_requests 1 stat_cache_misses 1 stat_api_success 1 stat_allowed_score 1}
    "a miss with the API down"  { _table_model set -subtable "MIDEYE_SHIELD" "api_down" 1 5 5 }
        {stat_requests 1 stat_cache_misses 1 stat_api_fail 1 stat_allowed_apifail 1}
    "a miss with a full queue"  { _table_model set -subtable "MIDEYE_SHIELD" "pending_1.2.3.4" 10 6 6 }
        {stat_requests 1 stat_cache_misses 1 stat_allowed_queue_full 1}
    "a hard deny"               { score_in_table 1.2.3.4 90 0 }
        {stat_requests 1 stat_cache_hits 1 stat_blocked 1}
    "a disabled check"          { set static::MIDEYE_SHIELD_disabled 1 }
        {stat_requests 1}
} {
    reset
    eval $setup
    set err [with_tcl84_incr { _VALIDATE 1.2.3.4 300 }]
    advance 1
    _HOUSEKEEP $::NOW
    set moved {}
    foreach {k v} [GET_STATS] { if { $v != 0 } { lappend moved $k $v } }
    assert {$err eq "" && $moved eq $counts} "$path moves exactly its counters: $moved $err"
}

# --- the blacklist is skipped while it is empty ------------------------------
reset
_VALIDATE 1.2.3.4 300
assert {[matched BLACKLIST] == 0} "an empty blacklist is not matched"
assert {[matched WHITELIST] == 1} "the whitelist is matched on every connection"
reset
set ::BL [list 1.2.3.4]
assert {[_VALIDATE 1.2.3.4 300] == 0} "a blacklist with entries is matched, and denies"
reset
_VALIDATE 5.6.7.8 300
set ::BL [list 1.2.3.4]
assert {[_VALIDATE 1.2.3.4 300] == 1} "an entry added to an empty blacklist waits for the next housekeeping"
advance 1
assert {[_VALIDATE 1.2.3.4 300] == 0} "and applies within a second"
reset
set ::BL_MISSING 1
set ::BL [list 1.2.3.4]
_VALIDATE 1.2.3.4 300
assert {[matched BLACKLIST] == 1} "a blacklist whose size cannot be read is matched, as today"

# CONNECTION and APM allow when the check throws, so a counter write that
# throws must not end the check before the blacklist test.
foreach check {VALIDATE_CONNECTION VALIDATE_LOGIN} {
    foreach op {add incr} {
        reset
        set static::MIDEYE_SHIELD_tmm_n(stat_requests) 5
        set ::BL [list 1.2.3.4]
        set ::[string toupper $op]_THROWS 1
        set result ""
        set failed [catch { set result [$check 1.2.3.4] } err]
        assert {!$failed && $result eq "0"} "$check: a blacklisted address is denied when housekeeping's table $op throws: $err"
        assert {[set ::[string toupper $op]_THROWS] == 0} "$check: housekeeping's table $op did throw"
    }
}
set result 999
set failed2 [catch { set result [_VALIDATE 1.2.3.4 300] } err2]
assert {$failed2 == 0} "the second check in the same second does not throw"
assert {$result == 0} "the blacklist is matched: the emptiness static was set before the table work"

# --- the score cache on each TMM --------------------------------------------
reset
score_in_table 1.2.3.4 20 30
_FETCH_IP_SCORE 1.2.3.4 300
set ::SCORE_READS 0
assert {[_FETCH_IP_SCORE 1.2.3.4 300] == 20 && $::SCORE_READS == 0} \
    "a returning address is served from its TMM, without a table lookup"
assert {[lindex $static::MIDEYE_SHIELD_tmm_score(1.2.3.4) 1] == $::NOW - 30} "the copy keeps the time the score was fetched"

reset
score_in_table 1.2.3.4 20 9
_FETCH_IP_SCORE 1.2.3.4 10
set ::SCORE_READS 0
assert {[_FETCH_IP_SCORE 1.2.3.4 10] == 20 && $::SCORE_READS == 0} "a copy within max_age is used"
advance 2
_FETCH_IP_SCORE 1.2.3.4 10
assert {$::API_CALLS == 1} "a copy older than max_age is not: the score is fetched again"

reset
score_in_table 1.2.3.4 20 0
_FETCH_IP_SCORE 1.2.3.4 300
score_in_table 1.2.3.4 85 0
advance 9
assert {[_FETCH_IP_SCORE 1.2.3.4 300] == 20} "a copy below hard deny is used for login_score_cache_time after it was copied"
advance 1
assert {[_FETCH_IP_SCORE 1.2.3.4 300] == 85} "then the table is read again, so a login's fresher score reaches the check"

# A hard deny copy is read again after login_score_cache_time too, so a lowered
# hard deny reaches it; past max_age it is used while its table entry lives.
reset
score_in_table 1.2.3.4 90 600
_FETCH_IP_SCORE 1.2.3.4 300
advance 9
set ::SCORE_READS 0
assert {[_FETCH_IP_SCORE 1.2.3.4 300] == 90 && $::SCORE_READS == 0} \
    "a hard deny copy past max_age is used for login_score_cache_time after it was copied"
advance 1
_FETCH_IP_SCORE 1.2.3.4 300
assert {$::SCORE_READS == 1} "a hard deny copy is read again from the table after login_score_cache_time"

reset
score_in_table 1.2.3.4 90 0
_VALIDATE 1.2.3.4 300
advance 3599
set ::SCORE_READS 0
assert {[_VALIDATE 1.2.3.4 300] == 0 && $::SCORE_READS == 1} \
    "a hard deny address is denied while its table entry lives, its copy read again from the table"
advance 1
_VALIDATE 1.2.3.4 300
assert {$::API_CALLS == 1} "and not a second longer: once the entry expires its score is fetched again"

reset
score_in_table 1.2.3.4 90 0
_VALIDATE 1.2.3.4 300
set ::WL [list 1.2.3.4]
assert {[_VALIDATE 1.2.3.4 300] == 1} "the whitelist is checked before the TMM's cache: adding an address unblocks it at once"

reset
score_in_table 2001:db8::7 20 0
assert {[_VALIDATE 2001:db8::7%3 300] == 1} "an IPv6 address with a route domain is checked"
set ::SCORE_READS 0
_VALIDATE 2001:db8::7%3 300
assert {$::SCORE_READS == 0 && [info exists static::MIDEYE_SHIELD_tmm_score(2001:db8::7)]} \
    "an IPv6 address with a route domain is cached by the address without it"

reset
_VALIDATE 1.2.3.4 300
for { set i 0 } { $i < 10000 } { incr i } {
    set static::MIDEYE_SHIELD_tmm_score(10.0.[expr { $i / 256 }].[expr { $i % 256 }]) "20 $::NOW $::NOW"
}
advance 1
_VALIDATE 1.2.3.4 300
assert {![info exists static::MIDEYE_SHIELD_tmm_score(10.0.0.1)]} "at 10000 entries housekeeping empties the TMM's cache"
assert {[info exists static::MIDEYE_SHIELD_tmm_score(1.2.3.4)]} "and it refills from the table"

reset
_VALIDATE 1.2.3.4 300
for { set i 0 } { $i < 9999 } { incr i } {
    set static::MIDEYE_SHIELD_tmm_score(10.0.[expr { $i / 256 }].[expr { $i % 256 }]) "20 $::NOW $::NOW"
}
advance 1
_VALIDATE 1.2.3.4 300
assert {[info exists static::MIDEYE_SHIELD_tmm_score(10.0.0.1)]} "below 10000 entries the TMM's cache survives housekeeping"

# A clock stepped back (an NTP correction) must not keep a copy in use past
# its window, so housekeeping empties the cache when the second goes backwards.
reset
score_in_table 1.2.3.4 20 0
_VALIDATE 1.2.3.4 300
assert {[info exists static::MIDEYE_SHIELD_tmm_score(1.2.3.4)]} "the address is copied on this TMM"
advance -30
_VALIDATE 5.6.7.8 300
assert {![info exists static::MIDEYE_SHIELD_tmm_score(1.2.3.4)]} "a clock stepped back empties the TMM's score copies"

# --- a reconfigure: statics survive a rule reload ------------------------------
# RULE_INIT resets only what it sets, so it clears the copies and the second
# itself; the counts stay for a check suspended across the reload.
reset
score_in_table 1.2.3.4 20 0
_VALIDATE 1.2.3.4 300
uplevel #0 $::EVENT_BODY(RULE_INIT)
assert {![info exists static::MIDEYE_SHIELD_tmm_score(1.2.3.4)]} "a reconfigure empties the TMM's score copies"
assert {![info exists static::MIDEYE_SHIELD_tmm_second]} "and forgets the second of the last housekeeping"
assert {[info exists static::MIDEYE_SHIELD_tmm_n(stat_api_success)]} \
    "and keeps every count, which a check suspended across it still adds to"
assert {[_VALIDATE 1.2.3.4 300] == 1 && [tbl stat_requests] == 1 && $static::MIDEYE_SHIELD_tmm_second == $::NOW} \
    "the next check works, and runs housekeeping within the same second"

# Each command runs on every connection, so a returning address reads the
# clock once, in the check.
reset
score_in_table 1.2.3.4 20 0
_VALIDATE 1.2.3.4 300
rename clock _clock
set ::CLOCK_READS 0
proc clock {sub args} {
    if { $sub eq "seconds" } { incr ::CLOCK_READS }
    return [_clock $sub {*}$args]
}
_VALIDATE 1.2.3.4 300
rename clock ""
rename _clock clock
assert {$::CLOCK_READS == 1} "a returning address reads the clock once"

reset
score_in_table 1.2.3.4 20 0
_FETCH_IP_SCORE 1.2.3.4 300
_FETCH_IP_SCORE 1.2.3.4 300
assert {[logged "DEBUG*"] == 0} "with debug logging off, the cached path builds no debug message"
set static::MIDEYE_SHIELD_log_debug 1
_FETCH_IP_SCORE 1.2.3.4 300
assert {[logged "DEBUG Cached score*"] == 1} "with it on, the cached path says so"

# --- due block reports are noted once a second --------------------------------
reset
blocks_due
set before [array get static::MIDEYE_SHIELD_tmm_buf]
assert {[_IS_DUE "MIDEYE_SHIELD_BLOCKS" 200 10 1000] == 1 && [array get static::MIDEYE_SHIELD_tmm_buf] eq $before}     "_IS_DUE answers without changing the buffer"
reset
_VALIDATE 1.2.3.4 300
assert {$static::MIDEYE_SHIELD_tmm_close_due == 0} "with no reports due, housekeeping notes none"
reset
blocks_due
_VALIDATE 1.2.3.4 300
assert {$static::MIDEYE_SHIELD_tmm_close_due == 1} "with reports due, housekeeping notes them for the next close"
set static::MIDEYE_SHIELD_tmm_close_due 0
_VALIDATE 1.2.3.4 300
assert {$static::MIDEYE_SHIELD_tmm_close_due == 0} "a check in the same second does not note them again"
advance 1
_VALIDATE 1.2.3.4 300
assert {$static::MIDEYE_SHIELD_tmm_close_due == 1} "while reports stay due, the next second notes them again"
# Not yet due: the interval housekeeping passes is block_flush_interval. A
# value that _IS_DUE rejects falls back to 10 s, which this buffer has passed.
reset
set static::MIDEYE_SHIELD_block_flush_interval 60
blocks_due
set static::MIDEYE_SHIELD_tmm_buf(MIDEYE_SHIELD_BLOCKS,first) [expr { $::NOW - 20 }]
set static::MIDEYE_SHIELD_tmm_buf(MIDEYE_SHIELD_BLOCKS,last)  [expr { $::NOW - 20 }]
_VALIDATE 1.2.3.4 300
assert {$static::MIDEYE_SHIELD_tmm_close_due == 0} "housekeeping passes the flush interval to _IS_DUE"
reset
assert {[VALIDATE_CONNECTION 5.6.7.8] eq "1" && [VALIDATE_LOGIN 5.6.7.8] eq "1"}     "VALIDATE_CONNECTION and VALIDATE_LOGIN still return 1 or 0"
reset
score_in_table 6.6.6.6 90 0
assert {[VALIDATE_CONNECTION 6.6.6.6] eq "0" && [VALIDATE_LOGIN 6.6.6.6] eq "0"} "and a denied address gets 0 from both"

# --- the repeat-allow shortcut: an allow without the full check ----------
# One full check that allows ip on its score, from a table entry age seconds old.
proc allowed_once {ip {age 0}} {
    score_in_table $ip 20 $age
    VALIDATE_CONNECTION $ip
    set ::CLASS_CALLS [list]
    set ::TABLE_CALLS 0
}
# The full check matches the whitelist on every path the repeat-allow
# shortcut could take.
proc full_check_ran {ip} {
    set ::CLASS_CALLS [list]
    VALIDATE_CONNECTION $ip
    return [matched WHITELIST]
}
proc full_checks {} { return $static::MIDEYE_SHIELD_tmm_n(stat_requests) }

reset
allowed_once 1.2.3.4
assert {![full_check_ran 1.2.3.4]} "a returning address skips the full check"
assert {[full_check_ran 5.6.7.8]} "a new address takes it"

reset
allowed_once 1.2.3.4
rename clock _clock
set ::CLOCK_READS 0
proc clock {sub args} {
    if { $sub eq "seconds" } { incr ::CLOCK_READS }
    return [_clock $sub {*}$args]
}
set v [VALIDATE_CONNECTION 1.2.3.4]
rename clock ""
rename _clock clock
assert {$v eq "1" && $::CLOCK_READS == 1 && $::TABLE_CALLS == 0 && [llength $::CLASS_CALLS] == 0} \
    "a repeat-allow shortcut allow reads the clock once, with no table command or list match"

reset
allowed_once 1.2.3.4
advance 1
assert {[full_check_ran 1.2.3.4] && $static::MIDEYE_SHIELD_tmm_second == $::NOW} \
    "the first check of a second takes the full check, which runs housekeeping"
assert {![full_check_ran 1.2.3.4]} "the next check in that second skips it again"

reset
allowed_once 1.2.3.4
set static::MIDEYE_SHIELD_tmm_allow_until(1.2.3.4) [expr { $::NOW - 1 }]
assert {[full_check_ran 1.2.3.4]} "an allow that has ended takes the full check"

reset
allowed_once 1.2.3.4
set ::BL [list 9.9.9.9]
advance 1
VALIDATE_CONNECTION 1.2.3.4
assert {[full_check_ran 1.2.3.4]} "while the blacklist has entries, every check takes the full check"

reset
allowed_once 1.2.3.4
set static::MIDEYE_SHIELD_log_debug 1
assert {[full_check_ran 1.2.3.4] && [logged "DEBUG Cached score*"] == 1} \
    "with debug logging on, every check takes the full check and logs it"

# How long an allow lasts: until the score copy would be read again, as
# _FETCH_IP_SCORE judges it, or until the score is older than score_cache_time.
reset
allowed_once 1.2.3.4
assert {$static::MIDEYE_SHIELD_tmm_allow_until(1.2.3.4) == $::NOW + 9} \
    "an allow lasts until login_score_cache_time after the score was copied"
reset
allowed_once 1.2.3.4 295
assert {$static::MIDEYE_SHIELD_tmm_allow_until(1.2.3.4) == $::NOW + 5} \
    "or until the score is older than score_cache_time, if that is sooner"

reset
allowed_once 1.2.3.4
score_in_table 1.2.3.4 85 0
advance 9
assert {[VALIDATE_CONNECTION 1.2.3.4] == 1 && [VALIDATE_CONNECTION 1.2.3.4] == 1} \
    "an allow stands while the copy would be used"
advance 1
assert {[VALIDATE_CONNECTION 1.2.3.4] == 0 && [VALIDATE_CONNECTION 1.2.3.4] == 0} \
    "then a fresher score in the table reaches every check"

# A login on this TMM can copy a fresher score while the address has an allow.
# The next second's full check sees it and ends the allow.
foreach {score verdict what} {85 0 "a deny" 50 1 "a warning"} {
    reset
    allowed_once 1.2.3.4 15
    score_in_table 1.2.3.4 $score 0
    VALIDATE_LOGIN 1.2.3.4
    advance 1
    VALIDATE_CONNECTION 1.2.3.4
    set ::LOGS [list]
    assert {[VALIDATE_CONNECTION 1.2.3.4] == $verdict && [full_checks] == 2} \
        "a fresher score a login copied ends the allow at the next second: $what on every check"
}

# Only an allow on a score below the warn band is repeated.
foreach {path setup} {
    "a score in the warn band" { score_in_table 1.2.3.4 50 0 }
    "a whitelisted address"    { set ::WL [list 1.2.3.4]; score_in_table 1.2.3.4 20 0 }
    "a hard deny"              { score_in_table 1.2.3.4 90 0 }
    "a hard deny in dry run"   { score_in_table 1.2.3.4 90 0; set static::MIDEYE_SHIELD_dry_run 1 }
    "a miss with the API down" { _table_model set -subtable "MIDEYE_SHIELD" "api_down" 1 5 5 }
    "a miss with a full queue" { _table_model set -subtable "MIDEYE_SHIELD" "pending_1.2.3.4" 10 6 6 }
    "a disabled check"         { set static::MIDEYE_SHIELD_disabled 1; score_in_table 1.2.3.4 20 0 }
} {
    reset
    eval $setup
    VALIDATE_CONNECTION 1.2.3.4
    VALIDATE_CONNECTION 1.2.3.4
    assert {![array exists static::MIDEYE_SHIELD_tmm_allow_until] && [full_checks] == 2} \
        "$path takes the full check every time"
}
reset
score_in_table 1.2.3.4 20 0
VALIDATE_LOGIN 1.2.3.4
assert {![array exists static::MIDEYE_SHIELD_tmm_allow_until]} "a login check is never repeated"

reset
assert {[VALIDATE_CONNECTION 1.2.3.4] == 1 && ![array exists static::MIDEYE_SHIELD_tmm_allow_until]} \
    "a score the API just answered is not repeated before it is copied"
assert {[full_check_ran 1.2.3.4]} "the next check copies it"
assert {![full_check_ran 1.2.3.4]} "and the one after skips the full check"

reset
score_in_table 2001:db8::7 20 0
VALIDATE_CONNECTION 2001:db8::7%3
assert {[info exists static::MIDEYE_SHIELD_tmm_allow_until(2001:db8::7%3)]} \
    "an address with a route domain is kept as the connection gives it"
assert {![full_check_ran 2001:db8::7%3]} "so its next connection skips the full check"

# A repeat-allow shortcut allow counts as the full check would have: a request, a cache hit
# and an allow on its score, added with this TMM's other counts.
reset
allowed_once 1.2.3.4
VALIDATE_CONNECTION 1.2.3.4
VALIDATE_CONNECTION 1.2.3.4
advance 1
_HOUSEKEEP $::NOW
set moved {}
foreach {k v} [GET_STATS] { if { $v != 0 } { lappend moved $k $v } }
assert {$moved eq {stat_requests 3 stat_cache_hits 3 stat_allowed_score 3} && [llength [GET_STATS]] == 54} \
    "repeat-allow shortcut allows count as requests, cache hits and allows on their score, under the same keys: $moved"
advance 1
_HOUSEKEEP $::NOW
assert {[tbl stat_requests] == 3} "and are added once"

reset
score_in_table 1.2.3.4 20 0
set err [with_tcl84_incr { VALIDATE_CONNECTION 1.2.3.4; VALIDATE_CONNECTION 1.2.3.4; advance 1; VALIDATE_CONNECTION 1.2.3.4 }]
assert {$err eq ""} "a repeat-allow shortcut allow's count follows the housekeeping that creates it: $err"

reset
VALIDATE_CONNECTION 5.6.7.8
for { set i 0 } { $i < 10000 } { incr i } {
    set static::MIDEYE_SHIELD_tmm_allow_until(10.0.[expr { $i / 256 }].[expr { $i % 256 }]) $::NOW
}
advance 1
VALIDATE_CONNECTION 5.6.7.8
assert {![info exists static::MIDEYE_SHIELD_tmm_allow_until(10.0.0.1)]} "at 10000 allows housekeeping empties them"
reset
VALIDATE_CONNECTION 5.6.7.8
for { set i 0 } { $i < 9999 } { incr i } {
    set static::MIDEYE_SHIELD_tmm_allow_until(10.0.[expr { $i / 256 }].[expr { $i % 256 }]) $::NOW
}
advance 1
VALIDATE_CONNECTION 5.6.7.8
assert {[info exists static::MIDEYE_SHIELD_tmm_allow_until(10.0.0.1)]} "below 10000 allows survive housekeeping"

reset
allowed_once 1.2.3.4
advance -30
VALIDATE_CONNECTION 5.6.7.8
assert {![info exists static::MIDEYE_SHIELD_tmm_allow_until(1.2.3.4)]} "a clock stepped back empties the allows"

reset
allowed_once 1.2.3.4
VALIDATE_CONNECTION 1.2.3.4
uplevel #0 $::EVENT_BODY(RULE_INIT)
assert {![info exists static::MIDEYE_SHIELD_tmm_allow_until(1.2.3.4)]} "a reconfigure empties the allows"
assert {$static::MIDEYE_SHIELD_tmm_fast_allows == 1} "and keeps their count"
VALIDATE_CONNECTION 1.2.3.4
assert {[tbl stat_requests] == 2} "which the next housekeeping adds"

finish
