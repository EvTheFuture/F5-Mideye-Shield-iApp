# A sign-in report is one synchronous POST that the access policy waits for. In
# an API outage that wait is lost, so a report is skipped for api_down_cache_time seconds on a TMM after a report got
# no answer (no token, or status 555, which is what HSSR returns for a timeout or a
# send or receive failure). An answered POST, whatever its
# status, sets no pause, and a report never sets the scoring down mark.
source [file join [file dirname [info script]] common_harness.tcl]

proc LOG_WARNING {args} { lappend ::LOGS "WARNING [lindex $args 0]" }
proc LOG_ERROR   {args} { lappend ::LOGS "ERROR [lindex $args 0]" }
proc LOG_INFO    {args} { lappend ::LOGS "INFO [lindex $args 0]" }
proc LOG_DEBUG   {args} { lappend ::LOGS "DEBUG [lindex $args 0]" }
proc logged {pattern} {
    set n 0
    foreach l $::LOGS { if { [string match $pattern $l] } { incr n } }
    return $n
}

# The token step: "" is no token, THROW raises.
proc _GET_VALID_TOKEN {} {
    incr ::TOKEN_CALLS
    if { $::TOKEN eq "THROW" } { error "token lock failed" }
    return $::TOKEN
}
proc _BUILD_HSSR_ARGS {varname method uri {token ""} {extra {}}} {
    upvar 1 $varname a
    set a [list -method $method -uri $uri]
}
# Each POST takes the next scripted status. HSSR returns 555 for a timeout or a
# send or receive failure; "throw" is what it raises for bad arguments.
proc http_req {reqargs} {
    array set o $reqargs
    lappend ::BODIES $o(-body)
    set status [lindex $::STATUSES 0]
    if { [llength $::STATUSES] > 1 } { set ::STATUSES [lrange $::STATUSES 1 end] }
    if { $status eq "throw" } { error "sideband unavailable" }
    if { $status eq "sts" } { error "can't read \"sts\": no such variable" }
    return $status
}
namespace eval ACCESS {
    proc session {op args} {
        if { $op eq "sid" } { return "0c7f2a9d5e3b4816a1f0d9c8b7e6a5d4" }
        return $::SESSION([lindex $args 1])
    }
}
proc sha256 {s} { return [binary format H* [lindex [exec openssl dgst -sha256 -r << $s] 0]] }
proc sha512 {s} { return [binary format H* [lindex [exec openssl dgst -sha512 -r << $s] 0]] }
set ::SESSION(session.custom.shield.reason) "invalid_password"
set ::SESSION(session.custom.shield.method) ""
set ::SESSION(session.logon.last.username)  "alice"
set ::SESSION(session.user.agent)           "Mozilla/5.0 (test)"
set static::MIDEYE_SHIELD_api_base_url "https://shield.example.com/api"
set static::MIDEYE_SHIELD_username_salt "pepper"
set static::MIDEYE_SHIELD_hssr_helper_vs "/Common/HSSR-helper-vs"

proc reset {} {
    array unset ::TBL
    array unset ::TBL_EXP
    reset_tmm
    set ::LOGS        [list]
    set ::BODIES      [list]
    set ::STATUSES    [list 201]
    set ::TOKEN       "tok-123"
    set ::TOKEN_CALLS 0
    set static::MIDEYE_SHIELD_api_down_cache_time 5
}
proc stat_skipped {} {
    if { [info exists static::MIDEYE_SHIELD_tmm_n(stat_signin_reports_skipped)] } {
        return $static::MIDEYE_SHIELD_tmm_n(stat_signin_reports_skipped)
    }
    return 0
}
set TLS [list "t13d201100_2b729b4bf6f3_36bf25f296df" "" "TLSv1.3" "h2"]

# --- the scoring down mark is set: the reports go ----------------------------------------------
# A failed score lookup does not mean the event intake fails: only a report that got no answer pauses.
reset
_MARK_API_DOWN
REPORT_AUTH_RESULT 1.2.3.4 "" $TLS
REPORT_AUTH_RESULT 1.2.3.5 "" $TLS
assert {$::TOKEN_CALLS == 2 && [llength $::BODIES] == 2} "down mark: both reports are sent"
assert {[stat_skipped] == 0 && [logged "WARNING Sign-in results are not reported*"] == 0} "down mark: nothing is counted or logged as skipped"
assert {[_IS_API_DOWN] == 1} "and a report leaves the mark as it was"

# --- a 555 on the POST pauses this TMM --------------------------------------------------------
reset
set ::STATUSES [list 555 201]
REPORT_AUTH_RESULT 1.2.3.4 "" $TLS
assert {[llength $::BODIES] == 1 && [logged "WARNING The 'invalid_password' result for '1.2.3.4' was not accepted, status '555'"] == 1} "a 555 is logged as before"
assert {[stat_skipped] == 0} "the failed report itself is not counted as skipped"
REPORT_AUTH_RESULT 1.2.3.4 "" $TLS
REPORT_AUTH_RESULT 1.2.3.5 "" $TLS
assert {[llength $::BODIES] == 1 && $::TOKEN_CALLS == 1} "pause held: no token request and no POST"
assert {[stat_skipped] == 2}                              "pause held: both sign-ins are counted"
assert {[logged "WARNING Sign-in results are not reported*"] == 1} "pause held: one log line for two sign-ins"
advance 4
REPORT_AUTH_RESULT 1.2.3.4 "" $TLS
assert {[llength $::BODIES] == 1} "after 4 of 5 seconds the pause still holds"
advance 1
REPORT_AUTH_RESULT 1.2.3.4 "" $TLS
assert {[llength $::BODIES] == 2 && $::TOKEN_CALLS == 2} "after api_down_cache_time seconds the report goes"
REPORT_AUTH_RESULT 1.2.3.4 "" $TLS
assert {[llength $::BODIES] == 3} "and the pause is over"

# --- the pause is as long as api_down_cache_time ----------------------------------------------
reset
set static::MIDEYE_SHIELD_api_down_cache_time 20
set ::STATUSES [list 555 201]
REPORT_AUTH_RESULT 1.2.3.4 "" $TLS
advance 19
REPORT_AUTH_RESULT 1.2.3.4 "" $TLS
assert {[llength $::BODIES] == 1} "a 20 second setting: still paused after 19 seconds"
advance 1
REPORT_AUTH_RESULT 1.2.3.4 "" $TLS
assert {[llength $::BODIES] == 2} "and over after 20"

# --- no token, or a token step that raises --------------------------------------------------
foreach {tok label} {"" "no token"} {
    reset
    set ::TOKEN $tok
    REPORT_AUTH_RESULT 1.2.3.4 "" $TLS
    assert {$::TOKEN_CALLS == 1 && [llength $::BODIES] == 0} "$label: nothing is sent"
    REPORT_AUTH_RESULT 1.2.3.4 "" $TLS
    assert {$::TOKEN_CALLS == 1 && [stat_skipped] == 1} "$label: the next report asks for no token and is counted"
    advance 4
    REPORT_AUTH_RESULT 1.2.3.4 "" $TLS
    assert {$::TOKEN_CALLS == 1} "$label: still paused after 4 of 5 seconds"
    advance 1
    set ::TOKEN "tok-123"
    REPORT_AUTH_RESULT 1.2.3.4 "" $TLS
    assert {[llength $::BODIES] == 1} "$label: after the pause the report goes"
}

# --- a status that is not an integer is no answer either ---------------------------------------
foreach status {"" abc} {
    reset
    set ::STATUSES [list $status 201]
    REPORT_AUTH_RESULT 1.2.3.4 "" $TLS
    REPORT_AUTH_RESULT 1.2.3.4 "" $TLS
    assert {[llength $::BODIES] == 1 && [stat_skipped] == 1} "status '$status': the next report is skipped"
}

# --- a token step or POST that raises (bad arguments only) sets no pause -----------------------
reset
set ::TOKEN THROW
REPORT_AUTH_RESULT 1.2.3.4 "" $TLS
set ::TOKEN "tok-123"
REPORT_AUTH_RESULT 1.2.3.4 "" $TLS
assert {[logged "WARNING Unable to report*token lock failed*"] == 1 && [llength $::BODIES] == 1 && [stat_skipped] == 0} "a token step that raises is logged and sets no pause"
reset
set ::STATUSES [list throw 201]
REPORT_AUTH_RESULT 1.2.3.4 "" $TLS
REPORT_AUTH_RESULT 1.2.3.4 "" $TLS
assert {[logged "WARNING Unable to report*sideband unavailable*"] == 1 && [llength $::BODIES] == 2 && [stat_skipped] == 0} "a POST that raises is logged and sets no pause"

# --- an answered POST sets no pause, whatever the status (a quick 502 costs no wait) -----------
foreach status {500 502 503 400 401 403 201 202} {
    reset
    set ::STATUSES [list $status]
    REPORT_AUTH_RESULT 1.2.3.4 "" $TLS
    REPORT_AUTH_RESULT 1.2.3.4 "" $TLS
    assert {[llength $::BODIES] == 2 && [stat_skipped] == 0} "status $status: the next report goes"
}

# --- a 422 with context: the resend works as before -----------------------------------------------
reset
set ::STATUSES [list 422 201]
REPORT_AUTH_RESULT 1.2.3.4 "" $TLS
assert {[llength $::BODIES] == 2 && [string first tlsContext [lindex $::BODIES 1]] < 0} "a 422: the event goes once more without context"
assert {[table lookup "MIDEYE_SHIELD_SIGNIN_CONTEXT_REJECTED"] == 1} "and the hour without context is set"
REPORT_AUTH_RESULT 1.2.3.4 "" $TLS
assert {[llength $::BODIES] == 3 && [stat_skipped] == 0} "no pause after a 422 that was answered"
reset
set ::STATUSES [list 422 555]
REPORT_AUTH_RESULT 1.2.3.4 "" $TLS
REPORT_AUTH_RESULT 1.2.3.4 "" $TLS
assert {[llength $::BODIES] == 2 && [stat_skipped] == 1} "a 555 on the resend pauses too"
reset
set ::STATUSES [list 422 201 555]
REPORT_AUTH_RESULT 1.2.3.4 "" $TLS
REPORT_AUTH_RESULT 1.2.3.4 "" $TLS
assert {[llength $::BODIES] == 3 && [stat_skipped] == 0} "a 422 answered by the resend pauses nothing"
reset
set ::STATUSES [list 422 500]
REPORT_AUTH_RESULT 1.2.3.4 "" $TLS
REPORT_AUTH_RESULT 1.2.3.4 "" $TLS
assert {[llength $::BODIES] == 3 && [stat_skipped] == 0} "a 500 on the resend is an answer: no pause"

# --- a report never sets the scoring down mark ------------------------------------------------------
foreach {tok st label} {"" 201 "no token" THROW 201 "a raising token step" tok-123 555 "a 555" tok-123 500 "a 500"} {
    reset
    set ::TOKEN $tok
    set ::STATUSES [list $st]
    REPORT_AUTH_RESULT 1.2.3.4 "" $TLS
    REPORT_AUTH_RESULT 1.2.3.4 "" $TLS
    assert {[_IS_API_DOWN] == 0 && [table lookup -subtable "MIDEYE_SHIELD" "api_down"] eq ""} "$label: the scoring down mark stays unset"
}

# --- a pause on this TMM does not stop scoring --------------------------------------------------------
reset
set ::STATUSES [list 555]
REPORT_AUTH_RESULT 1.2.3.4 "" $TLS
assert {[_IS_API_DOWN] == 0} "after a pause the API is not down for scoring"

# --- a clock that steps back does not hold the pause longer -------------------------------------------
reset
set ::STATUSES [list 555 201]
REPORT_AUTH_RESULT 1.2.3.4 "" $TLS
advance -3600
REPORT_AUTH_RESULT 1.2.3.4 "" $TLS
assert {[llength $::BODIES] == 2} "a pause set before the clock stepped back counts as over"

# --- only a missing answer pauses: errors outside the token step and the POSTs do not -----------------
reset
set ::SESSION(session.logon.last.username) "alice"
rename sha512 sha512_real
proc sha512 {s} { error "no sha512" }
REPORT_AUTH_RESULT 1.2.3.4 "" $TLS
rename sha512 ""
rename sha512_real sha512
REPORT_AUTH_RESULT 1.2.3.4 "" $TLS
assert {[llength $::BODIES] == 1 && [stat_skipped] == 0} "an error before the token step sets no pause"
reset
rename LOG_DEBUG LOG_DEBUG_real
proc LOG_DEBUG {args} { error "log failed" }
set static::MIDEYE_SHIELD_log_debug 1
REPORT_AUTH_RESULT 1.2.3.4 "" $TLS
rename LOG_DEBUG ""
rename LOG_DEBUG_real LOG_DEBUG
REPORT_AUTH_RESULT 1.2.3.4 "" $TLS
assert {[llength $::BODIES] == 2 && [stat_skipped] == 0} "an error after the POST was answered sets no pause"

# --- compatibility: an APM from before the client context passes fewer arguments ----------------------
reset
REPORT_AUTH_RESULT 1.2.3.4
REPORT_AUTH_RESULT 1.2.3.4 "vs.example.com"
assert {[llength $::BODIES] == 2 && [stat_skipped] == 0} "one and two arguments work, and no pause is held without a failure"
reset
set ::STATUSES [list 555]
REPORT_AUTH_RESULT 1.2.3.4 "vs.example.com"
REPORT_AUTH_RESULT 1.2.3.4 "vs.example.com"
assert {[llength $::BODIES] == 1 && [stat_skipped] == 1} "an APM from before the client context is paused too"
assert {[lsearch -exact [_STAT_KEYS] stat_signin_reports_skipped] >= 0} "the counter is one of the stat keys"
set ::SESSION(session.custom.shield.reason) ""
reset
set ::STATUSES [list 555]
REPORT_AUTH_RESULT 1.2.3.4
set ::SESSION(session.custom.shield.reason) "invalid_password"
assert {[llength $::BODIES] == 0} "no reason: nothing is sent, nothing is paused"
REPORT_AUTH_RESULT 1.2.3.4
assert {[llength $::BODIES] == 1} "so the next report with a reason goes"

reset
set ::STATUSES [list sts]
REPORT_AUTH_RESULT 1.2.3.4 "" $TLS
assert {[logged "WARNING Unable to report the result for '1.2.3.4' -> 'the connect to HSSR helper Virtual Server /Common/HSSR-helper-vs failed: check that it exists (HSSR iRule __hssr_irule__)'"] == 1} \
    "a sign-in report names the helper"

finish
