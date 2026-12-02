# MIDEYE_SHIELD_CONNECTION and MIDEYE_SHIELD_APM: only an explicit deny
# refuses, and an error in the check allows.
source [file join [file dirname [info script]] common_harness.tcl]

set ::LOGS [list]
proc LOG_ERROR {args} { lappend ::LOGS "ERROR [lindex $args 0]" }
proc LOG_WARNING {args} { lappend ::LOGS "WARNING [lindex $args 0]" }
proc LOG_DEBUG {args} {}

namespace eval IP { proc client_addr {} { return "1.2.3.4" } }
proc reject {} { set ::REJECTED 1 }

set ::FLUSHES [list]
proc _FLUSH_IF_DUE {sub args} { lappend ::FLUSHES $sub }

# What the check does this time: a verdict, or "throw".
proc VALIDATE_CONNECTION {ip} { return [verdict] }
proc VALIDATE_LOGIN {ip}      { return [verdict] }
proc verdict {} {
    if { $::VERDICT eq "throw" } { error "no such class MIDEYE_SHIELD_BLACKLIST" }
    return $::VERDICT
}

proc reset {v} {
    array unset ::TBL
    reset_tmm
    set ::VERDICT  $v
    set ::REJECTED 0
    set ::LOGS     [list]
    set ::FLUSHES  [list]
}

source [file join [file dirname [info script]] .. iRules MIDEYE_SHIELD_CONNECTION.tcl]
proc accept {} { uplevel #0 $::EVENT_BODY(CLIENT_ACCEPTED) }

foreach {v rejected label} {
    0     1 "a deny rejects"
    1     0 "an allow does not"
    ""    0 "an empty answer does not"
    throw 0 "an error in the check does not"
} {
    reset $v
    accept
    assert {$::REJECTED == $rejected} "CONNECTION: $label"
}

reset throw
accept
assert {[llength $::LOGS] == 1 && [string match "ERROR VALIDATE_CONNECTION failed*no such class*" [lindex $::LOGS 0]]} \
    "the error is logged with its cause"
accept
assert {[llength $::LOGS] == 1} "and not again on the next connection"

reset 1
uplevel #0 $::EVENT_BODY(CLIENT_CLOSED)
assert {$::FLUSHES eq "MIDEYE_SHIELD_BLOCKS"} "CONNECTION: a close before any housekeeping sends due reports, as before"
# Beside a COMMON without housekeeping nothing ever sets the note, so a close
# must not create it: every later close would then skip the buffer.
assert {![info exists static::MIDEYE_SHIELD_tmm_close_due]} "CONNECTION: a close leaves no note where housekeeping left none"
uplevel #0 $::EVENT_BODY(CLIENT_CLOSED)
assert {[llength $::FLUSHES] == 2} "CONNECTION: so the next close sends due reports too"
set ::FLUSHES {}
set static::MIDEYE_SHIELD_tmm_close_due 0
uplevel #0 $::EVENT_BODY(CLIENT_CLOSED)
assert {[llength $::FLUSHES] == 0} "CONNECTION: a close with no reports due reads no block buffer"
set static::MIDEYE_SHIELD_tmm_close_due 1
uplevel #0 $::EVENT_BODY(CLIENT_CLOSED)
assert {$::FLUSHES eq "MIDEYE_SHIELD_BLOCKS"} "CONNECTION: the close after housekeeping found reports due sends them"
uplevel #0 $::EVENT_BODY(CLIENT_CLOSED)
assert {[llength $::FLUSHES] == 1} "CONNECTION: and only that close"

# --- APM --------------------------------------------------------------------
namespace eval ACCESS {
    proc policy {op} { return $::AGENT_ID }
    proc session {op dir key {value ""}} {
        if { $dir eq "set" } { set ::SESSION($key) $value }
        return ""
    }
}
source [file join [file dirname [info script]] .. iRules MIDEYE_SHIELD_APM.tcl]
set ::AGENT_ID "mideye_shield-validate_ip"

# The event body runs at global scope and sets its own "allow", so the
# expected value needs another name.
foreach {v want label} {
    0     0 "a deny sets allow 0"
    1     1 "an allow sets allow 1"
    ""    1 "an empty answer sets allow 1"
    throw 1 "an error in the check sets allow 1"
} {
    reset $v
    array unset ::SESSION
    uplevel #0 $::EVENT_BODY(ACCESS_POLICY_AGENT_EVENT)
    assert {$::SESSION(session.custom.shield.allow) eq $want} "APM: $label"
}

# An error in an event resets the connection.
rename ACCESS::session real_session
proc ACCESS::session {args} { error "no access session" }
foreach v {0 1} {
    reset $v
    array unset ::SESSION
    set threw [catch { uplevel #0 $::EVENT_BODY(ACCESS_POLICY_AGENT_EVENT) }]
    assert {!$threw} "APM: a session write that fails does not throw, verdict $v"
    assert {![info exists ::SESSION(session.custom.shield.allow)]} "APM: the variable stays unset, so the login proceeds, verdict $v"
}
rename ACCESS::session {}
rename real_session ACCESS::session

# A sign-in report that fails is logged, once in 10 seconds. It sets nothing
# and never throws.
set ::REPORTED 0
proc REPORT_AUTH_RESULT {args} {
    incr ::REPORTED
    if { $::REPORT_THROWS } { error "sideband unavailable" }
}
set ::AGENT_ID "MIDEYE_SHIELD-REPORT_AUTH_RESULT"
foreach {label session_throws report_throws want_logs} {
    "a report that is sent"              0 0 0
    "a session read that fails"          1 0 1
    "a report that throws"               0 1 1
} {
    reset 1
    set ::REPORT_THROWS $report_throws
    set ::REPORTED 0
    if { $session_throws } {
        rename ACCESS::session real_session
        proc ACCESS::session {args} { error "no access session" }
    }
    set threw [catch { uplevel #0 $::EVENT_BODY(ACCESS_POLICY_AGENT_EVENT) }]
    if { $session_throws } {
        rename ACCESS::session {}
        rename real_session ACCESS::session
    }
    assert {!$threw} "APM report: $label does not throw"
    assert {[llength $::LOGS] == $want_logs} "APM report: $label logs $want_logs lines, got [llength $::LOGS]"
    if { $want_logs } {
        assert {[string match "WARNING Sign-in result not reported -> *" [lindex $::LOGS 0]]} "APM report: $label names the report and its cause"
    }
}
reset 1
set ::REPORT_THROWS 1
uplevel #0 $::EVENT_BODY(ACCESS_POLICY_AGENT_EVENT)
uplevel #0 $::EVENT_BODY(ACCESS_POLICY_AGENT_EVENT)
assert {[llength $::LOGS] == 1} "APM report: the same failure is logged once in 10 seconds, not for every sign-in"
set ::AGENT_ID "mideye_shield-validate_ip"

reset 1
uplevel #0 $::EVENT_BODY(CLIENT_CLOSED)
assert {$::FLUSHES eq "MIDEYE_SHIELD_BLOCKS"} "APM: a close sends blocked-connection reports that are due"

finish
