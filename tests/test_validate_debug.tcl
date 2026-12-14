# The validation path logs why a connection was allowed when debug is on, and
# builds no text when it is off.
source [file join [file dirname [info script]] common_harness.tcl]

set ::LOGS [list]
set ::WHITELIST 0
proc LOG_WARNING {args} { lappend ::LOGS "WARNING [lindex $args 0]" }
proc LOG_ERROR   {args} { lappend ::LOGS "ERROR [lindex $args 0]" }
proc LOG_INFO    {args} { lappend ::LOGS "INFO [lindex $args 0]" }
proc LOG_DEBUG   {args} { lappend ::LOGS "DEBUG [lindex $args 0]" }
proc _LOG_VERDICT {level msg} { lappend ::LOGS "VERDICT $msg" }
proc logged {pattern} {
    set n 0
    foreach l $::LOGS { if { [string match $pattern $l] } { incr n } }
    return $n
}
proc class {op args} {
    if { [string match "*WHITELIST" [lindex $args end]] } { return $::WHITELIST }
    return 0
}
proc b64decode {s} { return [binary decode base64 $s] }
proc sha512 {s} { return [binary format H* [lindex [exec openssl dgst -sha512 -r << $s] 0]] }
namespace eval TCP {
    proc collect {} {}
    proc release {} {}
}
proc after {ms} {}
proc jwt {exp} {
    set p [string map {+ - / _ = ""} [binary encode base64 "{\"exp\":$exp}"]]
    return "eyJhbGciOiJub25lIn0.$p.sig"
}
proc http_req {reqargs} {
    array set o $reqargs
    if { [string match "*token*" $o(-uri)] } { set kind token } else { set kind score }
    foreach {status body} $::REPLY($kind) break
    if { [info exists o(-rbody)] } {
        upvar 1 $o(-rbody) rbody
        set rbody $body
    }
    return $status
}

proc reset {debug score} {
    array unset ::TBL
    array unset ::TBL_EXP
    reset_tmm
    set ::LOGS [list]
    set ::WHITELIST 0
    set ::REPLY(token) [list 200 "{\"access_token\":\"[jwt [expr { $::NOW + 3600 }]]\"}"]
    set ::REPLY(score) [list 200 "{\"ipAddress\":\"1.2.3.4\",\"riskScore\":{\"overall\":$score}}"]
    set static::MIDEYE_SHIELD_log_debug              $debug
    set static::MIDEYE_SHIELD_disabled               0
    set static::MIDEYE_SHIELD_dry_run                0
    set static::MIDEYE_SHIELD_api_timeout            2500
    set static::MIDEYE_SHIELD_api_token_safeguard    30
    set static::MIDEYE_SHIELD_api_down_cache_time    5
    set static::MIDEYE_SHIELD_score_hard_deny        70
    set static::MIDEYE_SHIELD_score_warn             40
    set static::MIDEYE_SHIELD_score_cache_time       300
    set static::MIDEYE_SHIELD_login_score_cache_time 10
    set static::MIDEYE_SHIELD_score_deny_cache_time  86400
    set static::MIDEYE_SHIELD_pending_max            10
    set static::MIDEYE_SHIELD_pending_poll_interval  100
    set static::MIDEYE_SHIELD_api_base_url           "https://shield.example.com/api/v2"
    set static::MIDEYE_SHIELD_api_token_url          "https://login.example.com/oauth2/token"
    set static::MIDEYE_SHIELD_api_client_id          "client"
    set static::MIDEYE_SHIELD_api_client_secret      "secret"
    set static::MIDEYE_SHIELD_api_scope              "api://shield/.default"
    set static::MIDEYE_SHIELD_block_enabled          0
}

# --- a cache miss logs the miss, the API answer and the allow ----------------
reset 1 12
assert {[_VALIDATE 1.2.3.4 300] == 1} "a low score is allowed"
assert {[logged "DEBUG No cached score for '1.2.3.4', asking the API"] == 1} "the miss is logged with the address"
assert {[logged "DEBUG The API scored '1.2.3.4' at '12'"] == 1} "the API answer is logged with the score"
assert {[logged "DEBUG Allowing '1.2.3.4' with score '12'"] == 1} "the allow is logged with the score"

# --- a score in the warn band is also logged as an allow ----------------------
reset 1 50
assert {[_VALIDATE 1.2.3.4 300] == 1} "a warn-band score is allowed"
assert {[logged "DEBUG Allowing '1.2.3.4' with score '50'"] == 1} "the warn-band allow is logged"

# --- the whitelist and the disabled switch log one line each ------------------
reset 1 12
set ::WHITELIST 1
assert {[_VALIDATE 1.2.3.4 300] == 1} "a whitelisted address is allowed"
assert {[llength $::LOGS] == 1 && [logged "DEBUG Allowing '1.2.3.4': it is on the whitelist"] == 1} "the whitelist allow is one line"

reset 1 12
set static::MIDEYE_SHIELD_disabled 1
assert {[_VALIDATE 1.2.3.4 300] == 1} "a disabled check allows"
assert {[llength $::LOGS] == 1 && [logged "DEBUG Allowing '1.2.3.4': the check is disabled"] == 1} "the disabled allow is one line"

# --- debug off: none of the new lines calls LOG_DEBUG -------------------------------------
foreach mode {miss whitelist disabled warn} {
    reset 0 12
    if { $mode eq "whitelist" } { set ::WHITELIST 1 }
    if { $mode eq "disabled" } { set static::MIDEYE_SHIELD_disabled 1 }
    if { $mode eq "warn" } { reset 0 50 }
    assert {[_VALIDATE 1.2.3.4 300] == 1} "$mode allows with debug off"
    assert {[logged "DEBUG No cached score*"] + [logged "DEBUG The API scored*"] + [logged "DEBUG Allowing*"] == 0} "$mode builds no debug text with debug off"
}

# --- a deny logs through _LOG_VERDICT as before -------------------------------
reset 1 90
assert {[_VALIDATE 1.2.3.4 300] == 0} "a high score is denied"
assert {[logged "VERDICT DENY '1.2.3.4' due to too high score '90'"] == 1} "the deny is logged as a verdict"
assert {[logged "DEBUG Allowing*"] == 0} "a deny logs no allow"

# --- an empty debug answer is not an error and logs nothing ------------------
reset 1 12
set static::MIDEYE_SHIELD_log_debug ""
assert {[_VALIDATE 1.2.3.4 300] == 1} "an empty debug answer still allows"
assert {[logged "DEBUG No cached score*"] + [logged "DEBUG The API scored*"] + [logged "DEBUG Allowing*"] == 0} "an empty debug answer records none of the new texts"

finish
