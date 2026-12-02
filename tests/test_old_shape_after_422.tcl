# A 422 on a flush of the traffic buffer whose body names an unknown field
# ("type":"extra_forbidden") means the API rejects the event shape. The flush
# then records, for 24 hours, that the old shape is to be sent. A 422 with no
# readable body keeps the one-hour flag; any other 422 sets none. The batch is
# not resent, and no other failure or buffer changes the shape.
source [file join [file dirname [info script]] common_harness.tcl]

set KEY "MIDEYE_SHIELD_TRAFFIC_OLD_SHAPE"

set ::POSTS       [list]
set ::LOGS        [list]
set ::POST_RESULT "422"
set ::POST_BODY   ""
proc _GET_VALID_TOKEN {} { return "tok-123" }
proc _BUILD_HSSR_ARGS {varname method uri {token ""} {extra {}}} {
    upvar 1 $varname a
    set a [list -method $method -uri $uri]
}
# Throws before it returns a status, as a failed sideband call does.
proc http_req {reqargs} {
    lappend ::POSTS $reqargs
    set i [lsearch -exact $reqargs "-rbody"]
    if { $i >= 0 } { upvar 1 [lindex $reqargs [expr { $i + 1 }]] rb; set rb $::POST_BODY }
    if { $::POST_RESULT eq "throw" } { error "sideband unavailable" }
    return $::POST_RESULT
}
proc LOG_WARNING {args} { lappend ::LOGS "WARNING [join $args]" }
proc LOG_DEBUG   {args} {}
proc LOG_INFO    {args} {}

set static::MIDEYE_SHIELD_api_timeout     5000
set static::MIDEYE_SHIELD_api_base_url    "https://shield.example.com/api"
set static::MIDEYE_SHIELD_api_retry_after 30
set static::MIDEYE_SHIELD_max_batch_bytes 921600

proc logged {pattern} {
    foreach l $::LOGS { if { [string match $pattern $l] } { return 1 } }
    return 0
}
proc shape {} { return [table lookup -notouch $::KEY] }
# One TMM's buffer state, by the names its session table keys had.
proc tmm {sub key} {
    set v ::static::MIDEYE_SHIELD_tmm_buf($sub,[string map {flush_lock lock} $key])
    if { [info exists $v] } { return [set $v] }
    return ""
}

# One flush of a buffer holding a single event.
proc flush_one {sub status {body ""}} {
    set ::POST_BODY $body
    array unset ::TBL
    array unset ::TBL_EXP
    reset_tmm
    set ::POSTS       [list]
    set ::LOGS        [list]
    set ::POST_RESULT $status
    _ENQUEUE_EVENT_DEFERRED $sub {{"e":1}} 1000 10 5000
    _FLUSH_EVENTS $sub
}

# --- the table model the checks below rest on ---------------------------------
array unset ::TBL
array unset ::TBL_EXP
table set -excl "model_key" 1 indefinite 3600
table set -excl "model_key" 2 indefinite 3600
assert {[table lookup "model_key"] == 1} "-excl does not replace an existing entry"
table set -mustexist "model_absent" 1
assert {[table lookup "model_absent"] eq ""} "-mustexist does not create an entry"
advance 3601
assert {[table lookup "model_key"] eq ""} "a lifetime ends the entry whatever the idle timeout"

set EF_HTTP {{"detail":[{"type":"extra_forbidden","loc":["body","events",0,"httpContext","bogus"],"msg":"Extra inputs are not permitted"}]}}
set EF_TCP  {{"detail":[{"type":"extra_forbidden","loc":["body","events",0,"tcpContext","rttMs"],"msg":"Extra inputs are not permitted"}]}}
set TOO_LONG {{"type":"string_too_long","loc":["body","events",0,"httpContext","host"],"msg":"String should have at most 255 characters"}}
proc lifetime {} {
    if { ![info exists ::TBL_EXP(/$::KEY)] } { return -1 }
    return [expr { $::TBL_EXP(/$::KEY) - $::NOW }]
}

# --- a 422 on the traffic buffer ----------------------------------------------
flush_one "MIDEYE_SHIELD_TRAFFIC" "422" $EF_HTTP
assert {[shape] == 1}                      "a 422 naming an unknown field selects the old shape"
assert {[llength $::POSTS] == 1}           "the batch is not resent"
assert {[tmm "MIDEYE_SHIELD_TRAFFIC" "backoff"] ne ""} "the back-off still happens"
assert {[logged "*dropped 1 event(s)*status '422'*backing off 30s*"]} "the drop is still warned about"
assert {[logged "*API named an unknown field*old event shape for 24 hours from the first 422*buffered*fail too*"]} \
    "the warning says the API named an unknown field, the old shape lasts 24 hours from the first 422 and a buffered event can fail too"

# --- the 24 hours --------------------------------------------------------------
advance 86399
assert {[shape] == 1} "the entry is still there at 86399 s"
advance 2
assert {[shape] eq ""} "the entry is gone after 86401 s"

# A second 422 does not extend the lifetime.
flush_one "MIDEYE_SHIELD_TRAFFIC" "422" $EF_HTTP
advance 43200
unset -nocomplain ::static::MIDEYE_SHIELD_tmm_buf(MIDEYE_SHIELD_TRAFFIC,backoff)
set ::POST_RESULT "422"
_ENQUEUE_EVENT_DEFERRED "MIDEYE_SHIELD_TRAFFIC" {{"e":2}} 1000 10 5000
_FLUSH_EVENTS "MIDEYE_SHIELD_TRAFFIC"
assert {[llength $::POSTS] == 2} "the second 422 flush happened"
advance 43201
assert {[shape] eq ""} "a second 422 within the lifetime keeps the first expiry"

# --- which 422 sets the flag, and for how long ---------------------------------
flush_one "MIDEYE_SHIELD_TRAFFIC" "422" $EF_HTTP
assert {[lifetime] == 86400} "extra_forbidden under httpContext: 24 hours"
assert {[llength $::POSTS] == 1} "and the batch is not resent"
assert {[tmm "MIDEYE_SHIELD_TRAFFIC" "backoff"] ne ""} "and the back-off runs"
flush_one "MIDEYE_SHIELD_TRAFFIC" "422" $EF_TCP
assert {[shape] == 1 && [lifetime] == 86400} "extra_forbidden under tcpContext.rttMs: 24 hours"
flush_one "MIDEYE_SHIELD_TRAFFIC" "422" "{\"detail\":\[$TOO_LONG,[string range $EF_HTTP 11 end]"
assert {[shape] == 1 && [lifetime] == 86400} "a string_too_long entry first, then extra_forbidden: 24 hours"
flush_one "MIDEYE_SHIELD_TRAFFIC" "422" "{\"detail\":\[$TOO_LONG\]}"
assert {[shape] eq ""}                      "string_too_long only: no old shape"
assert {[llength $::POSTS] == 1}            "and the batch is dropped, not resent"
assert {[tmm "MIDEYE_SHIELD_TRAFFIC" "backoff"] ne ""} "and the back-off runs"
assert {[logged "*WARNING*string_too_long*"]} "and the warning shows the start of the body"
assert {![logged "*old event shape*"]}      "and promises no old shape"
flush_one "MIDEYE_SHIELD_TRAFFIC" "422" {{"detail":[{"type":"value_error","loc":["body","events",0],"msg":"Value error, Provide event data (httpContext, tcpContext)"}]}}
assert {[shape] eq ""} "value_error whose msg holds httpContext: no old shape"
flush_one "MIDEYE_SHIELD_TRAFFIC" "422" {{"detail":[{"type":"value_error","loc":["body","events",0,"httpContext","headers"],"msg":"Value error, header \"type\":\"extra_forbidden\" is forbidden"}]}}
assert {[shape] eq ""} "a msg that echoes an escaped type extra_forbidden token: no old shape"
flush_one "MIDEYE_SHIELD_TRAFFIC" "422" ""
assert {[shape] == 1 && [lifetime] == 3600} "an empty body is not known: the one-hour flag"
flush_one "MIDEYE_SHIELD_TRAFFIC" "422" {{ "detail" : [ { "type" : "extra_forbidden" } ] }}
assert {[lifetime] == 86400} "whitespace around the colon is tolerated"
flush_one "MIDEYE_SHIELD_TRAFFIC" "422" $EF_HTTP
set ::POST_BODY ""
unset -nocomplain ::static::MIDEYE_SHIELD_tmm_buf(MIDEYE_SHIELD_TRAFFIC,backoff)
_ENQUEUE_EVENT_DEFERRED "MIDEYE_SHIELD_TRAFFIC" {{"e":2}} 1000 10 5000
_FLUSH_EVENTS "MIDEYE_SHIELD_TRAFFIC"
assert {[lifetime] == 86400} "-excl: a later 422 with no body does not shorten the flag"

# --- a 2xx -----------------------------------------------------------------------
flush_one "MIDEYE_SHIELD_TRAFFIC" "201" $EF_HTTP
assert {[shape] eq ""}               "a 201 with a body that names an unknown field sets nothing"
assert {[llength $::POSTS] == 1}     "and the batch went once"
assert {![logged "*WARNING*"]}       "and nothing is logged"

# --- what leaves the shape alone ------------------------------------------------
foreach status {201 401 500} {
    flush_one "MIDEYE_SHIELD_TRAFFIC" $status
    assert {[shape] eq ""} "a $status does not select the old shape"
}
# HSSR answers 555, with no body, when the answer is over the 16 KiB cap (test_response_body_limits.tcl): not a 422.
flush_one "MIDEYE_SHIELD_TRAFFIC" "555" $EF_HTTP
assert {[shape] eq ""} "an answer over the body cap (555) selects no old shape, whatever body is left"
assert {[logged "*dropped 1 event(s)*status '555'*"]} "and the drop is warned about"
flush_one "MIDEYE_SHIELD_TRAFFIC" "throw"
assert {[llength $::POSTS] == 1}                 "the thrown error happened before any status"
assert {[shape] eq ""}                           "a thrown error does not select the old shape"
assert {[logged "*dropped 1 event(s)*sideband unavailable*"]} "and the drop is still warned about"
assert {[tmm "MIDEYE_SHIELD_TRAFFIC" "flush_lock"] eq ""} \
    "and the flush lock is released"

flush_one "MIDEYE_SHIELD_BLOCKS" "422"
assert {[llength $::POSTS] == 1}      "the blocks buffer flushed"
assert {[shape] eq ""}                "a 422 on the blocks buffer does not select the old shape"
assert {![logged "*old event shape*"]} "and its warning does not promise one"

finish
