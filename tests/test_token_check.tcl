# The token goes raw into the Authorization header of every API call. HSSR
# writes header values as given, and the helper reads the last copy of a
# repeated header, so a token with CR or LF could add an X-HSSR-Helper header
# that sends later calls elsewhere. COMMON accepts only a bearer token's
# characters (RFC 6750 b64token), up to 8 KiB.
source [file join [file dirname [info script]] common_harness.tcl]

set ::LOGS [list]
proc LOG_WARNING {args} { lappend ::LOGS "WARNING [lindex $args 0]" }
proc LOG_ERROR   {args} { lappend ::LOGS "ERROR [lindex $args 0]" }
proc LOG_INFO    {args} {}
proc LOG_DEBUG   {args} {}
proc b64decode {s} { return [binary decode base64 $s] }
proc after {ms} {}

set ::REQUESTS [list]
proc http_req {reqargs} {
    set rbody ""
    foreach {name value} $reqargs {
        if { $name eq "-rbody" } { set rbody $value }
        if { $name eq "-uri" } { set uri $value }
    }
    if { [string match "*token*" $uri] } { set kind token } else { set kind score }
    lappend ::REQUESTS $kind
    foreach {status body} $::REPLY($kind) break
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
    set ::LOGS [list]
    set ::REQUESTS [list]
}
proc answer_with {token} {
    set ::REPLY(token) [list 200 "{\"token_type\":\"Bearer\",\"expires_in\":3599,\"access_token\":\"$token\"}"]
}
proc accepted {token} {
    reset
    answer_with $token
    return [expr { [_FETCH_TOKEN] eq $token && [_TBL_GET token] eq $token }]
}
proc refused {token} {
    reset
    answer_with $token
    return [expr { [_FETCH_TOKEN] eq "" && [_TBL_GET token] eq "" }]
}
proc logged {pattern} {
    foreach line $::LOGS {
        if { [string match $pattern $line] } {
            return 1
        }
    }
    return 0
}

# A JWT of the measured size: about 2.4 KB on dev.
set JWT "eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9.[string repeat eyJhdWQiOi 230].Sig_n-a+t/u~r.e"
assert {[accepted $JWT]} "a JWT of the measured size is accepted"
assert {[accepted abc==]} "base64 padding at the end is accepted"
assert {[accepted [string repeat a 8192]]} "a token of 8 KiB is accepted"

# --- refused -----------------------------------------------------------------------
set INJECTED "abc\r\nX-HSSR-Helper: http://198.51.100.9"
assert {[refused $INJECTED]} "a token with CR and LF is refused"
assert {[logged "WARNING*access_token*"]} "a refused token is logged"
assert {![logged "*X-HSSR-Helper*"] && ![logged "*198.51.100.9*"]} "the refused token's text is not logged"
assert {[refused "abc\ndef"]} "a token with LF alone is refused"
assert {[refused "abc def"]} "a token with a space is refused"
assert {[refused {abc\r\ndef}]} "a token with a backslash is refused"
assert {[refused a=b]} "a = that is not padding at the end is refused"
assert {[refused ==]} "padding alone is refused"
assert {[refused [string repeat a 8193]]} "a token over 8 KiB is refused"

# --- what follows a refused token ---------------------------------------------------
reset
answer_with $INJECTED
set ::REPLY(score) [list 200 {{"riskScore":{"overall":42}}}]
assert {[_SCORE_FROM_API 192.0.2.1] eq ""} "with a refused token the address gets no score"
assert {[lsearch -exact $::REQUESTS score] < 0} "with a refused token no score call is sent"

finish
