# COMMON's API calls read at most 16 KiB of response body. HSSR's default is
# 1 MiB per call, and a score call runs for each new address. On dev over 30
# days (measured, headers included) a token response was at most 2,883 bytes,
# a score at most 301 and an event answer at most 285.
source [file join [file dirname [info script]] common_harness.tcl]

set ::LOGS [list]
proc LOG_WARNING {args} { lappend ::LOGS "WARNING [lindex $args 0]" }
proc LOG_ERROR   {args} { lappend ::LOGS "ERROR [lindex $args 0]" }
proc LOG_INFO    {args} {}
proc LOG_DEBUG   {args} {}
proc b64decode {s} { return [binary decode base64 $s] }

# HSSR as it reads its options: in order, so the last -maxbody given is the
# limit. A body over the limit is not read, and the call answers 555.
proc http_req {reqargs} {
    set limit 1048576
    set rbody ""
    foreach {name value} $reqargs {
        if { $name eq "-maxbody" } { set limit $value }
        if { $name eq "-rbody" } { set rbody $value }
        if { $name eq "-uri" } { set uri $value }
    }
    if { [string match "*token*" $uri] } { set kind token } else { set kind score }
    foreach {status body} $::REPLY($kind) break
    if { [string length $body] > $limit } {
        set status 555
        set body ""
    }
    if { $rbody ne "" } {
        upvar 1 $rbody out
        set out $body
    }
    return $status
}
proc reset {} {
    array unset ::TBL
    array unset ::TBL_EXP
    reset_tmm
    set static::MIDEYE_SHIELD_log_debug 0
    set ::LOGS [list]
}
proc token_reply {length} {
    set token [string repeat t $length]
    return [list 200 "{\"token_type\":\"Bearer\",\"expires_in\":3599,\"access_token\":\"$token\"}"]
}
proc score_reply {length} {
    set body "{\"ipAddress\":\"192.0.2.1\",\"countryCode\":\"SE\",\"riskScore\":{\"overall\":42,\"x\":\""
    append body [string repeat p [expr { $length - [string length $body] - 3 }]] "\"}}"
    return [list 200 $body]
}

# --- any call built by _BUILD_HSSR_ARGS -----------------------------------------
set ::REPLY(score) [list 200 [string repeat a 16384]]
set ARGS [list]
_BUILD_HSSR_ARGS ARGS GET https://api.test/x
lappend ARGS -rbody BODY
assert {[http_req $ARGS] == 200 && [string length $BODY] == 16384} "a body of 16 KiB is read"
set ::REPLY(score) [list 200 [string repeat a 16385]]
assert {[http_req $ARGS] == 555} "a body over 16 KiB is refused"

# --- the token -------------------------------------------------------------------
reset
set ::REPLY(token) [token_reply 2800]
assert {[string length [_FETCH_TOKEN]] == 2800} "token: a response of the measured size gives a token"
assert {[string length [_TBL_GET token]] == 2800} "token: it is cached"

reset
set ::REPLY(token) [token_reply 20000]
assert {[_FETCH_TOKEN] eq ""} "token: a response over 16 KiB gives no token"
assert {[_TBL_GET token] eq ""} "token: nothing is cached"

# --- the score ---------------------------------------------------------------------
reset
_TBL_SET token tok 300 300
set ::REPLY(score) [score_reply 300]
assert {[_SCORE_FROM_API 192.0.2.1] == 42} "score: a response of the measured size gives a score"

reset
_TBL_SET token tok 300 300
set ::REPLY(score) [score_reply 20000]
assert {[_SCORE_FROM_API 192.0.2.1] eq ""} "score: a response over 16 KiB gives no score"

finish
