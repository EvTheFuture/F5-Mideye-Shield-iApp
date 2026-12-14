# A helper connect that raises with no status makes HSSR fail reading $sts.
# The logs name the helper instead, and any other error is logged as it is.
source [file join [file dirname [info script]] common_harness.tcl]

set SUB "MIDEYE_SHIELD_TRAFFIC"

set ::LOGS  [list]
set ::RAISE ""
proc _GET_VALID_TOKEN {} { return "tok-123" }
proc _BUILD_HSSR_ARGS {varname method uri {token ""} {extra {}}} {
    upvar 1 $varname a
    set a [list -method $method -uri $uri]
}
proc http_req {reqargs} { error $::RAISE }
proc LOG_WARNING {args} { lappend ::LOGS [join $args] }
proc LOG_DEBUG   {args} {}
proc logged {pattern} {
    foreach line $::LOGS {
        if { [string match $pattern $line] } {
            return 1
        }
    }
    return 0
}

set static::MIDEYE_SHIELD_hssr_helper_vs  "/Common/HSSR-helper-vs"
set static::MIDEYE_SHIELD_api_timeout     2500
set static::MIDEYE_SHIELD_api_base_url    "https://shield.example.com/api"
set static::MIDEYE_SHIELD_api_retry_after 30
set static::MIDEYE_SHIELD_max_batch_bytes 921600

set STS {can't read "sts": no such variable}
set EXPECT {the connect to HSSR helper Virtual Server /Common/HSSR-helper-vs failed: check that it exists (HSSR iRule __hssr_irule__)}

assert {[_HSSR_FAILURE_TEXT $STS] eq $EXPECT} "a connect that raises with no status names the helper"
assert {[_HSSR_FAILURE_TEXT "bad option -x"] eq "bad option -x"} "any other error is returned as it is"
set ::RAISE $STS
_FETCH_TOKEN
assert {[logged "Token request failed -> '$EXPECT'"]} "the token request logs the helper"
_SCORE_FROM_API 192.0.2.1
assert {[logged "Score request for '192.0.2.1' failed -> '$EXPECT'"]} "so does the score request"
for { set i 1 } { $i <= 5 } { incr i } {
    _ENQUEUE_EVENT_DEFERRED $SUB "{\"e\":$i}" 1000 10 5000
}
_FLUSH_IF_DUE $SUB 1000 10 5000
assert {[logged "MIDEYE_SHIELD_TRAFFIC: dropped 5 event(s) -> $EXPECT; backing off *"]} "so does the event flush"
set ::RAISE "bad option -x"
_FETCH_TOKEN
assert {[logged "Token request failed -> 'bad option -x'"]} "another error is logged unchanged"
finish
