# A connection's verdict line (a deny, a dry-run deny, a warn-band score) is
# logged at most 10 times a second per TMM. Without a cap, a client that
# reconnects fast, or a blacklisted range that rotates addresses, writes one
# line per connection. The verdicts and the counts do not change.
source [file join [file dirname [info script]] common_harness.tcl]

set ::LOGS [list]
proc LOG_WARNING {args} { lappend ::LOGS "WARNING [join $args]" }
proc LOG_INFO    {args} { lappend ::LOGS "INFO [join $args]" }
proc LOG_ERROR   {args} { lappend ::LOGS "ERROR [join $args]" }
proc LOG_DEBUG   {args} {}
proc class {op args} {
    set dg [lindex $args end]
    if { $op eq "size" } { return $::BLACKLIST }
    if { [string match "*BLACKLIST" $dg] } { return $::BLACKLIST }
    return 0
}
proc _FETCH_IP_SCORE {client_ip cache_time {now ""}} { return $::SCORE }
set ::REPORTED 0
proc _REPORT_BLOCK {client_ip reason} { incr ::REPORTED }

set static::MIDEYE_SHIELD_disabled         0
set static::MIDEYE_SHIELD_score_hard_deny  80
set static::MIDEYE_SHIELD_score_warn       50

proc reset {} {
    array unset ::TBL
    array unset ::TBL_EXP
    reset_tmm
    set static::MIDEYE_SHIELD_log_debug 0
    set ::LOGS      [list]
    set ::BLACKLIST 0
    set ::SCORE     0
    set ::REPORTED  0
    set static::MIDEYE_SHIELD_dry_run 0
}
proc count {pattern} {
    set n 0
    foreach line $::LOGS {
        if { [string match $pattern $line] } {
            incr n
        }
    }
    return $n
}
# n checks in this second; verdicts holds what each returned.
proc connections {n {ip ""}} {
    set ::VERDICTS [list]
    for {set i 0} {$i < $n} {incr i} {
        set address $ip
        if { $address eq "" } {
            set address 198.51.100.$i
        }
        lappend ::VERDICTS [_VALIDATE $address 300]
    }
}
proc all_are {verdict} {
    foreach v $::VERDICTS {
        if { $v != $verdict } {
            return 0
        }
    }
    return 1
}

# --- one address that reconnects fast --------------------------------------------
reset
set ::BLACKLIST 1
connections 30 192.0.2.1
assert {[count "*DENIED due to blacklist*"] == 10} "blacklist: 30 checks of one address in a second log 10 deny lines"
assert {[all_are 0]} "blacklist: every check is still denied"
assert {[count "INFO*DENIED due to blacklist*"] == 10} "blacklist: the deny line stays at level info"
assert {$::REPORTED == 30} "blacklist: every deny is still reported"
_HOUSEKEEP [clock seconds]
assert {[table lookup -subtable "MIDEYE_SHIELD" "stat_blacklisted"] == 30} "blacklist: every check is still counted"

# --- the next second --------------------------------------------------------------
reset
set ::BLACKLIST 1
connections 30
assert {[count "*DENIED due to blacklist*"] == 10} "many addresses: 30 in a second log 10 deny lines"
advance 1
connections 1
assert {[count "*20 log lines*held back*"] == 1} "next second: one line says 20 were held back"
assert {[count "*DENIED due to blacklist*"] == 11} "next second: a deny is logged again"
connections 1
assert {[count "*held back*"] == 1} "next second: the held-back count is logged once"
advance 1
connections 1
assert {[count "*held back*"] == 1} "a second with none held back logs no held-back line"

# --- normal rates are unchanged ---------------------------------------------------
reset
set ::BLACKLIST 1
connections 10
advance 1
connections 10
assert {[count "*DENIED due to blacklist*"] == 20} "10 denies a second: every one is logged"
assert {[count "*held back*"] == 0} "10 denies a second: nothing is held back"

# --- every verdict line has the cap ------------------------------------------------
reset
set ::SCORE 90
connections 30
assert {[count "*too high score*"] == 10} "hard deny: 30 in a second log 10 lines"
assert {[all_are 0]} "hard deny: every check is still denied"

reset
set ::SCORE 60
connections 30
assert {[count "*inside the warn band*"] == 10} "warn band: 30 in a second log 10 lines"
assert {[all_are 1]} "warn band: every check is still allowed"
assert {[count "WARNING*inside the warn band*"] == 10} "warn band: the line stays at level warning"

reset
set static::MIDEYE_SHIELD_dry_run 1
set ::BLACKLIST 1
connections 30
assert {[count "*DRY RUN*blacklist*"] == 10} "dry run, blacklist: 30 in a second log 10 lines"
assert {[all_are 1]} "dry run, blacklist: every check is still allowed"

reset
set static::MIDEYE_SHIELD_dry_run 1
set ::SCORE 90
connections 30
assert {[count "*DRY RUN*high score*"] == 10} "dry run, score: 30 in a second log 10 lines"

# --- one cap for all verdicts ------------------------------------------------------
reset
set ::BLACKLIST 1
connections 6
set ::BLACKLIST 0
set ::SCORE 60
connections 6
assert {[count "*DENIED due to blacklist*"] + [count "*inside the warn band*"] == 10} "6 denies and 6 warnings in a second log 10 lines"

# --- other lines are not capped -----------------------------------------------------
reset
set ::BLACKLIST 1
connections 30
_LOG_THROTTLED test_key warning "an unrelated warning"
assert {[count "*an unrelated warning*"] == 1} "a line that is not a verdict line is logged past the cap"

# --- a TMM that has not counted yet --------------------------------------------------
reset
_LOG_VERDICT info "a verdict line before any count"
assert {[count "*a verdict line before any count*"] == 1} "with no counts yet, a verdict line is logged"

finish
