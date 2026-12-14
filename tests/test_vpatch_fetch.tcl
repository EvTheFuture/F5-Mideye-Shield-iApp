# The rule-set request, its single-flight guard and what each answer does.
source [file join [file dirname [info script]] vpatch_harness.tcl]
source [file join [file dirname [info script]] table_model.tcl]
source [file join [file dirname [info script]] .. iRules MIDEYE_SHIELD_SETTINGS.tcl]
source [file join [file dirname [info script]] .. iRules MIDEYE_SHIELD_COMMON.tcl]
source [file join [file dirname [info script]] .. iRules MIDEYE_SHIELD_EVENT_BUFFER.tcl]

proc LOG_INFO    {args} { lappend ::LOGS "INFO [join $args]" }
proc LOG_WARNING {args} { lappend ::LOGS "WARNING [join $args]" }
proc LOG_ERROR   {args} { lappend ::LOGS "ERROR [join $args]" }
proc LOG_DEBUG   {args} { lappend ::LOGS "DEBUG [join $args]" }

# One scripted reply per request: {status headers body}, or "throw". The last
# one repeats.
set ::REPLIES [list]
set ::ON_REQUEST ""
proc http_req {reqargs} {
    array set o $reqargs
    upvar 1 $o(-rbody) body $o(-rheaders) headers
    lappend ::REQUESTS $reqargs
    if { $::ON_REQUEST ne "" } { eval $::ON_REQUEST }
    set reply [lindex $::REPLIES 0]
    if { [llength $::REPLIES] > 1 } { set ::REPLIES [lrange $::REPLIES 1 end] }
    if { $reply eq "throw" } { error "sideband failed" }
    if { $reply eq "sts" } { error {can't read "sts": no such variable} }
    set headers [lindex $reply 1]
    set body    [lindex $reply 2]
    return [lindex $reply 0]
}

set rule3 {{"id":"vp-0009","mode":"block","action":"reject","expiresAt":"2027-01-10T00:00:00Z","requires":[],"conditions":[{"type":"method","in":["PUT"]}]}}
proc good {args} { return [make_set -rules "\[$::rule3\]" {*}$args] }
proc ok_reply {etag_name etag args} { return [list 200 [list $etag_name $etag] [make_answer [good {*}$args] $::FULL_DIRECTIVES]] }
proc snapshot {} {
    set out [list]
    foreach v [lsort [info vars ::static::MIDEYE_SHIELD_vp_*]] {
        if { [string match *last_failure* $v] || [string match *next_due $v] } { continue }
        lappend out $v [set $v]
    }
    return $out
}
proc held {name} { return [set ::static::MIDEYE_SHIELD_vp_$name] }
proc count {stat} {
    set n 0
    if { [info exists ::static::MIDEYE_SHIELD_tmm_n($stat)] } { incr n $::static::MIDEYE_SHIELD_tmm_n($stat) }
    set moved [table lookup -subtable MIDEYE_SHIELD $stat]
    if { $moved ne "" } { incr n $moved }
    return $n
}
proc built_uri {} {
    set a [list]
    _BUILD_FETCH_ARGS a tok
    array set o $a
    return $o(-uri)
}
proc req_array {i} { array set o [lindex $::REQUESTS $i]; return [array get o] }
proc req_header {i name} {
    array set o [lindex $::REQUESTS $i]
    return [_FIND_HEADER $o(-headers) $name]
}
proc req_headers_names {i} {
    array set o [lindex $::REQUESTS $i]
    set names [list]
    foreach {k v} $o(-headers) { lappend names $k }
    return $names
}
proc fresh {} {
    reset_vp
    array unset ::TBL
    array unset ::TBL_EXP
    set ::REPLIES [list]
    set ::ON_REQUEST ""
    set ::static::MIDEYE_SHIELD_vpatch_capabilities [list]
    set ::static::MIDEYE_SHIELD_api_base_url "https://shield.example.com/api/v2"
    set ::static::MIDEYE_SHIELD_traffic_sensor_id "bigip-lab-1"
    table set -subtable MIDEYE_SHIELD token tok-1 indefinite
}

# --- the request ------------------------------------------------------------------
fresh
set ::REPLIES [list [list 304 {} ""]]
REFRESH_RULE_SET
assert {[llength $::REQUESTS] == 1} "one request"
array set r [req_array 0]
assert {$r(-method) eq "GET"} "a GET"
assert {$r(-uri) eq "https://shield.example.com/api/v2/virtual-patching/rule-set?sourceId=bigip-lab-1&capabilities="} "the URI with the default empty capabilities"
assert {[req_header 0 Authorization] eq "Bearer tok-1"} "bearer token present"
assert {[req_header 0 Connection] eq "close"} "Connection close"
assert {[req_header 0 User-Agent] ne ""} "User-Agent present"
assert {[llength [lsearch -all -exact [lindex $::REQUESTS 0] -headers]] == 1} "exactly one -headers"
assert {[req_headers_names 0] eq {User-Agent Authorization Connection}} "extra headers follow Authorization, in one list"
assert {$r(-rbody) eq "RESP_BODY" && $r(-rheaders) eq "RESP_HEADERS"} "the response variables are named"

fresh
set ::static::MIDEYE_SHIELD_vpatch_capabilities {method rate}
set ::REPLIES [list [list 304 {} ""]]
REFRESH_RULE_SET
array unset r
array set r [req_array 0]
assert {[string match "*&capabilities=method,rate" $r(-uri)]} "capabilities joined by an unencoded comma"
set ::static::MIDEYE_SHIELD_vpatch_capabilities {a/b c}
assert {[lindex [split [built_uri] =] end] eq "a%2Fb,c"} "each capability is encoded"
set ::static::MIDEYE_SHIELD_vpatch_capabilities [list "caf[format %c 233]" "x y"]
assert {[lindex [split [built_uri] =] end] eq "caf%C3%A9,x%20y"} "a capability name goes out as UTF-8 bytes, the comma stays raw"
set a [list]
_BUILD_FETCH_ARGS a tok
# HSSR reads its options in order, so the last -maxbody is the limit, as here.
array set fetch_options $a
assert {[info exists fetch_options(-maxbody)] && $fetch_options(-maxbody) eq "655360"} "the answer is bounded with -maxbody 655360, the last one given"
assert {[lindex $a end-3] eq "-rbody" && [lindex $a end-2] eq "RESP_BODY" && [lindex $a end] eq "RESP_HEADERS"} "-rbody and -rheaders stay last"

# --- If-None-Match ----------------------------------------------------------------
fresh
set ::REPLIES [list [ok_reply ETag {"abc"}]]
REFRESH_RULE_SET
assert {[req_header 0 If-None-Match] eq "" && [lsearch -exact [req_headers_names 0] If-None-Match] < 0} "no If-None-Match on the first fetch"
assert {[held etag] eq {"abc"}} "the ETag is held"
REFRESH_RULE_SET
assert {[req_header 1 If-None-Match] eq {"abc"}} "the held ETag is sent, quotes intact"
set ::NOW [expr { $::NOW + 604800 + 10 }]
set ::REPLIES [list [list 304 {} ""]]
REFRESH_RULE_SET
assert {[lsearch -exact [req_headers_names 2] If-None-Match] < 0} "no If-None-Match once the held set has expired"
assert {![info exists ::static::MIDEYE_SHIELD_vp_etag]} "the expired set's ETag is gone"

foreach name {etag ETag ETAG} {
    fresh
    set ::REPLIES [list [ok_reply $name {"q1"}]]
    REFRESH_RULE_SET
    assert {[held etag] eq {"q1"}} "ETag read from the $name header"
}
fresh
set ::REPLIES [list [list 200 {Content-Type x} [make_answer [good] $::FULL_DIRECTIVES]]]
REFRESH_RULE_SET
assert {![info exists ::static::MIDEYE_SHIELD_vp_etag] && [info exists ::static::MIDEYE_SHIELD_vp_version]} "a 200 without an ETag holds the set and no ETag"
REFRESH_RULE_SET
assert {[lsearch -exact [req_headers_names 1] If-None-Match] < 0} "so none is sent"

# --- sourceId ---------------------------------------------------------------------
proc sent_uri {} {
    set ::REQUESTS [list]
    set ::REPLIES [list [list 304 {} ""]]
    REFRESH_RULE_SET
    array set o [lindex $::REQUESTS 0]
    return $o(-uri)
}
fresh
set ::static::MIDEYE_SHIELD_traffic_sensor_id "bigip lab/1 [format %c 233]"
assert {[string match "*?sourceId=bigip%20lab%2F1%20%C3%A9&capabilities=" [sent_uri]]} "a character from U+0080 to U+00FF is its UTF-8 bytes"
set ::static::MIDEYE_SHIELD_traffic_sensor_id "[format %c 233]"
assert {[string match "*?sourceId=%C3%A9&*" [sent_uri]]} "e acute is %C3%A9"
set ::static::MIDEYE_SHIELD_traffic_sensor_id "Brandv[format %c 228]gg G[format %c 246]teborg"
assert {[string match "*?sourceId=Brandv%C3%A4gg%20G%C3%B6teborg&*" [sent_uri]]} "a sensor name with umlauts matches the UTF-8 of source.id"
set ::static::MIDEYE_SHIELD_traffic_sensor_id "a[format %c 8364]b"
assert {[string match "*?sourceId=a%E2%82%ACb&*" [sent_uri]]} "a character above 0xFF goes through UTF-8"
set ::static::MIDEYE_SHIELD_traffic_sensor_id "a/b"
assert {[string match "*?sourceId=a%2Fb&*" [sent_uri]]} "a slash is encoded"
set ::static::MIDEYE_SHIELD_traffic_sensor_id "A-z_0.9~"
assert {[string match "*?sourceId=A-z_0.9~&*" [sent_uri]]} "unreserved characters stay"
set ::static::MIDEYE_SHIELD_traffic_sensor_id [string repeat x 300]
assert {[string match "*?sourceId=[string repeat x 256]&capabilities=" [sent_uri]]} "a long id is cut to 256 characters"
set ::static::MIDEYE_SHIELD_traffic_sensor_id ""
set ::static::MIDEYE_SHIELD_traffic_device_hostname ""
rename _SENSOR_ID real_sensor_id
proc _SENSOR_ID {} { return "" }
assert {[string match "*rule-set?capabilities=" [sent_uri]] && [string first sourceId= [sent_uri]] < 0} "an empty id leaves sourceId out"
rename _SENSOR_ID ""
rename real_sensor_id _SENSOR_ID

# --- single-flight ----------------------------------------------------------------
fresh
set ::SEEN [list]
set ::ON_REQUEST {
    lappend ::SEEN [expr { [info exists ::static::MIDEYE_SHIELD_vp_next_due] ? $::static::MIDEYE_SHIELD_vp_next_due : "unset" }]
}
set ::REPLIES [list [list 304 {} ""]]
rename _PICK_JITTER real_pick_jitter
proc _PICK_JITTER {} { return 17 }
REFRESH_RULE_SET
assert {$::SEEN eq [list [expr { $::NOW + 317 }]]} "vp_next_due is set when the request runs"
set ::SEEN [list]
set ::ON_REQUEST {
    lappend ::SEEN [expr { [info exists ::static::MIDEYE_SHIELD_vp_next_due] ? $::static::MIDEYE_SHIELD_vp_next_due : "unset" }]
    if { [llength $::REQUESTS] == 1 } { REFRESH_RULE_SET }
}
set ::REQUESTS [list]
REFRESH_RULE_SET
assert {[llength $::REQUESTS] == 2 && [lsearch -exact $::SEEN unset] < 0} "a refresh started from inside the request still sees it set"
foreach {j want} {0 300 60 360} {
    proc _PICK_JITTER {} "return $j"
    unset -nocomplain ::static::MIDEYE_SHIELD_vp_next_due
    set ::ON_REQUEST ""
    REFRESH_RULE_SET
    assert {$::static::MIDEYE_SHIELD_vp_next_due - $::NOW == $want} "jitter $j gives $want seconds"
}
rename _PICK_JITTER ""
rename real_pick_jitter _PICK_JITTER
set draws [list]
for { set i 0 } { $i < 500 } { incr i } { lappend draws [_PICK_JITTER] }
assert {[lindex [lsort -integer $draws] 0] >= 0 && [lindex [lsort -integer $draws] end] <= 60} "the jitter is 0 to 60"
assert {[llength [lsort -unique $draws]] > 10} "and varies"

# The log in _DROP_EXPIRED_SET can suspend the event, so the due time is set first.
fresh
set ::REPLIES [list [ok_reply ETag {"x"} -issued [expr { $::NOW - 3600 }] -expires [expr { $::NOW + 5 }]]]
REFRESH_RULE_SET
incr ::NOW 6
unset ::static::MIDEYE_SHIELD_vp_next_due
set ::DUE_AT_FIRST_TABLE ""
rename table real_table
proc table {op args} {
    if { $::DUE_AT_FIRST_TABLE eq "" } {
        set ::DUE_AT_FIRST_TABLE [info exists ::static::MIDEYE_SHIELD_vp_next_due]
    }
    uplevel 1 [linsert $args 0 real_table $op]
}
set ::REPLIES [list [list 304 {} ""]]
REFRESH_RULE_SET
rename table ""
rename real_table table
assert {$::DUE_AT_FIRST_TABLE == 1} "vp_next_due is set before the first table command"

# --- answers through the real path -----------------------------------------------
proc failure_cases {label setup} {
    foreach {name reply status_stat want_held} {
        401   {401 {} ""}   stat_vp_fetch_failed 1
        404   {404 {} ""}   stat_vp_fetch_failed 1
        555   {555 {} ""} stat_vp_fetch_failed 1
        500   {500 {} ""}   stat_vp_fetch_failed 1
        throw throw         stat_vp_fetch_failed 1
    } {
        fresh
        uplevel #0 $setup
        set before [snapshot]
        set before_failed [count stat_vp_fetch_failed]
        set due_before 0
        if { [info exists ::static::MIDEYE_SHIELD_vp_next_due] } { set due_before $::static::MIDEYE_SHIELD_vp_next_due }
        set ::REPLIES [list $reply]
        set threw [catch { REFRESH_RULE_SET }]
        assert {$threw == 0} "$label, $name: nothing escapes"
        assert {[snapshot] eq $before} "$label, $name: held state unchanged"
        assert {[count stat_vp_fetch_failed] == $before_failed + 1} "$label, $name: counted as a failed fetch"
        assert {[logged "WARNING*Rule set not held*"] == 1} "$label, $name: logged"
        assert {[info exists ::static::MIDEYE_SHIELD_vp_last_failure]} "$label, $name: recorded"
        set due_after $::static::MIDEYE_SHIELD_vp_next_due
        assert {$due_after != $due_before && $due_after >= $::NOW + 300 && $due_after <= $::NOW + 360} "$label, $name: due time moved to now + 300..360"
    }
}
failure_cases "a set held" {
    set ::REPLIES [list [ok_reply ETag {"h"}]]
    REFRESH_RULE_SET
    set ::LOGS [list]
    set ::REQUESTS [list]
    set ::NOW [expr { $::NOW + 301 }]
}
failure_cases "nothing held" {}

fresh
set ::REPLIES [list [ok_reply ETag {"a"}]]
REFRESH_RULE_SET
assert {[count stat_vp_fetch_200] == 1 && [_HAS_LIVE_SET] == 1} "200 good: held"
set held_before [snapshot]
set ::REPLIES [list [list 304 {} ""]]
set ::NOW [expr { $::NOW + 301 }]
REFRESH_RULE_SET
assert {[snapshot] eq $held_before && [count stat_vp_fetch_304] == 1} "304: held unchanged"
assert {$::static::MIDEYE_SHIELD_vp_next_due > $::NOW} "304: due moved"
assert {[table lookup -subtable MIDEYE_SHIELD token] eq "tok-1"} "304 keeps the token"
set ::REPLIES [list [list 401 {} ""]]
REFRESH_RULE_SET
assert {[table lookup -subtable MIDEYE_SHIELD token] eq ""} "401: the token key is dropped"

# The counts reach the session table with no request scored.
fresh
set ::REPLIES [list [ok_reply ETag {"a"}]]
REFRESH_RULE_SET
assert {[table lookup -subtable MIDEYE_SHIELD stat_vp_fetch_200] == 1} "the 200 is in the session table after one refresh"
assert {$::static::MIDEYE_SHIELD_tmm_n(stat_vp_fetch_200) == 0 && $::static::MIDEYE_SHIELD_tmm_n(stat_vp_fetch_failed) == 0} "and the per-TMM counts are back to 0"
set ::REPLIES [list [list 404 {} ""]]
REFRESH_RULE_SET
assert {[table lookup -subtable MIDEYE_SHIELD stat_vp_fetch_failed] == 1 && [table lookup -subtable MIDEYE_SHIELD stat_vp_fetch_200] == 1} "a failed fetch is added, not overwritten"
rename _HOUSEKEEP real_housekeep
proc _HOUSEKEEP {args} { error unavailable }
set ::REPLIES [list [list 304 {} ""]]
assert {[catch { REFRESH_RULE_SET }] == 0} "a throwing housekeeping call does not escape"
rename _HOUSEKEEP ""
rename real_housekeep _HOUSEKEEP

# 404: an API without the route yet.
fresh
set ::REPLIES [list [list 404 {} "{\"detail\":\"Not Found\"}"]]
REFRESH_RULE_SET
assert {[count stat_vp_fetch_failed] == 1 && [llength [snapshot]] == 0 && [_HAS_LIVE_SET] == 0} "404 with nothing held: a failed fetch, nothing held"
assert {[held last_failure] eq "the API answered 404"} "and the reason says so"

# A 200 or a 304 clears the last failure; a refused answer keeps the newest one.
fresh
CHECK_AND_HOLD_ANSWER 404 {} ""
assert {[info exists ::static::MIDEYE_SHIELD_vp_last_failure] && [info exists ::static::MIDEYE_SHIELD_vp_last_failure_time]} "a refused answer records the failure and its time"
CHECK_AND_HOLD_ANSWER 304 {} ""
assert {![info exists ::static::MIDEYE_SHIELD_vp_last_failure] && ![info exists ::static::MIDEYE_SHIELD_vp_last_failure_time]} "a 304 clears the failure"
CHECK_AND_HOLD_ANSWER 404 {} ""
set answer [lindex [ok_reply ETag {"a"}] 2]
assert {[CHECK_AND_HOLD_ANSWER 200 [list ETag {"a"}] $answer] eq "" && ![info exists ::static::MIDEYE_SHIELD_vp_last_failure] && ![info exists ::static::MIDEYE_SHIELD_vp_last_failure_time]} "an accepted 200 clears the failure"
CHECK_AND_HOLD_ANSWER 404 {} ""
incr ::NOW 5
CHECK_AND_HOLD_ANSWER 200 {} "not json"
assert {[held last_failure] eq "the answer is not JSON" && [held last_failure_time] == $::NOW} "a refused 200 keeps the newest failure"

# The WARNING is throttled.
fresh
set ::REPLIES [list throw]
REFRESH_RULE_SET
incr ::NOW 5
REFRESH_RULE_SET
assert {[logged "WARNING*Rule set not held*"] == 1 && [count stat_vp_fetch_failed] == 2} "a second failure within 10 s counts twice and logs once"
assert {[held last_failure] eq "the API did not answer: sideband failed"} "a throwing sideband call reads as no answer"
incr ::NOW 20
REFRESH_RULE_SET
assert {[logged "WARNING*Rule set not held*"] == 2} "and logs again after the window"

set ::static::MIDEYE_SHIELD_hssr_helper_vs /Common/HSSR-helper-vs
fresh
set ::REPLIES [list sts]
REFRESH_RULE_SET
assert {[held last_failure] eq "the API did not answer: the connect to HSSR helper Virtual Server /Common/HSSR-helper-vs failed: check that it exists (HSSR iRule __hssr_irule__)"} \
    "a helper connect that raises with no status names the helper"
# An older COMMON has no _HSSR_FAILURE_TEXT during an upgrade or a rollback.
rename _HSSR_FAILURE_TEXT real_hssr_failure_text
fresh
set ::REPLIES [list sts]
assert {[catch { REFRESH_RULE_SET }] == 0} "with an older COMMON no error escapes"
assert {[held last_failure] eq {the API did not answer: can't read "sts": no such variable}} "and the error is kept as it is"
rename real_hssr_failure_text _HSSR_FAILURE_TEXT

# No token: no HSSR call.
foreach held_first {1 0} {
    fresh
    if { $held_first } {
        set ::REPLIES [list [ok_reply ETag {"a"}]]
        REFRESH_RULE_SET
    }
    set before [snapshot]
    set ::REQUESTS [list]
    set ::LOGS [list]
    table delete -subtable MIDEYE_SHIELD token
    rename _GET_VALID_TOKEN real_get_valid_token
    proc _GET_VALID_TOKEN {} { return "" }
    set failed_before [count stat_vp_fetch_failed]
    set threw [catch { REFRESH_RULE_SET }]
    rename _GET_VALID_TOKEN ""
    rename real_get_valid_token _GET_VALID_TOKEN
    assert {$threw == 0 && [llength $::REQUESTS] == 0} "no token (held $held_first): no HSSR call"
    assert {[count stat_vp_fetch_failed] == $failed_before + 1 && [snapshot] eq $before} "no token (held $held_first): counted, held kept"
    assert {[logged "WARNING*no API token*"] == 1} "no token (held $held_first): logged"
}

# A throwing token fetch is also no token.
fresh
rename _GET_VALID_TOKEN real_get_valid_token
proc _GET_VALID_TOKEN {} { error unavailable }
assert {[catch { REFRESH_RULE_SET }] == 0 && [llength $::REQUESTS] == 0 && [count stat_vp_fetch_failed] == 1} "a throwing token fetch"
rename _GET_VALID_TOKEN ""
rename real_get_valid_token _GET_VALID_TOKEN

# --- _BUILD_HSSR_ARGS without extra headers is what it was -----------------------
set ::static::MIDEYE_SHIELD_api_timeout 2500
set ::static::MIDEYE_SHIELD_hssr_helper_vs "/Common/helper"
set ::static::MIDEYE_SHIELD_dns ""
set args_list [list]
_BUILD_HSSR_ARGS args_list GET "https://shield.example.com/x" tok
assert {$args_list eq [list -method GET -uri "https://shield.example.com/x" -timeout 2500 -wait 3 \
    -virt "/Common/helper" -headers [list User-Agent [_USER_AGENT] Authorization "Bearer tok"] -maxbody 16384]} "the argument list for one caller, pinned"
set args_list [list]
_BUILD_HSSR_ARGS args_list POST "https://shield.example.com/x"
assert {$args_list eq [list -method POST -uri "https://shield.example.com/x" -timeout 2500 -wait 3 \
    -virt "/Common/helper" -headers [list User-Agent [_USER_AGENT]] -maxbody 16384]} "and with no token"
set args_list [list]
_BUILD_HSSR_ARGS args_list GET "u" tok {X-A 1 X-B 2}
array set o $args_list
assert {$o(-headers) eq [list User-Agent [_USER_AGENT] Authorization "Bearer tok" X-A 1 X-B 2]} "extra headers follow Authorization"

# --- a throwing stub for each command the new code calls -------------------------
proc fault_case {label cmd} {
    fresh
    set ::REPLIES [list [ok_reply ETag {"a"}]]
    REFRESH_RULE_SET
    set before [snapshot]
    set ::NOW [expr { $::NOW + 301 }]
    set ::REQUESTS [list]
    set ::REPLIES [list [ok_reply ETag {"b"} -issued [expr { $::NOW - 100 }]]]
    rename $cmd real_$cmd
    proc $cmd {args} "error unavailable"
    set threw [catch { REFRESH_RULE_SET }]
    rename $cmd ""
    rename real_$cmd $cmd
    assert {$threw == 0} "$label throws: no error escapes"
    assert {[snapshot] eq $before} "$label throws: held statics unchanged"
}
fault_case b64decode b64decode
fault_case clock clock
fault_case "table (the token lookup)" table
fault_case http_req http_req
fresh
rename http_req real_http_req
proc http_req {args} { error unavailable }
assert {[catch { REFRESH_RULE_SET }] == 0 && [count stat_vp_fetch_failed] == 1} "a throwing HSSR call is a failed fetch"
rename http_req ""
rename real_http_req http_req

# The throttled log after a drop is the only table use that can fail here
# without losing the token first.
fresh
set ::REPLIES [list [ok_reply ETag {"a"}]]
REFRESH_RULE_SET
set ::NOW [expr { $::NOW + 604800 + 10 }]
set ::REQUESTS [list]
set ::REPLIES [list [list 304 {} ""]]
rename table real_table
proc table {op args} {
    if { $op ne "lookup" } { error unavailable }
    uplevel 1 [linsert $args 0 real_table $op]
}
set threw [catch { REFRESH_RULE_SET }]
rename table ""
rename real_table table
assert {$threw == 0 && [llength $::REQUESTS] == 1} "a throwing throttled log after the drop does not stop the fetch"
assert {![info exists ::static::MIDEYE_SHIELD_vp_rules] && ![info exists ::static::MIDEYE_SHIELD_vp_last_failure] && ![info exists ::static::MIDEYE_SHIELD_vp_last_failure_time]} "and the expired set is still dropped, and the 304 clears the drop record"

# --- the reason carries what HSSR said ---------------------------------------------
fresh
set ::REPLIES [list throw]
REFRESH_RULE_SET
assert {[held last_failure] eq "the API did not answer: sideband failed"} "a throwing call gives its message"
set ::REPLIES [list [list 555 {} ""]]
REFRESH_RULE_SET
assert {[held last_failure] eq "the API did not answer"} "HSSR empties the body on 555: no colon"
assert {[CHECK_AND_HOLD_ANSWER "" {} ""] eq "the API did not answer"} "no status and no body: no colon"
assert {[CHECK_AND_HOLD_ANSWER 555 {} [string repeat z 250]] eq "the API did not answer: [string repeat z 200]"} "a long text is cut to 200 characters"
set cr [format %c 13]
set lf [format %c 10]
set junk "bad${cr}${lf}line[format %c 1][format %c 127]end"
assert {[CHECK_AND_HOLD_ANSWER "" {} $junk] eq "the API did not answer: bad  line  end"} "control characters become spaces"
set ::REPLIES [list throw]
set ::ON_REQUEST ""
rename http_req real_http_req
proc http_req {reqargs} { error "line one[format %c 13][format %c 10]line two" }
REFRESH_RULE_SET
rename http_req ""
rename real_http_req http_req
assert {[held last_failure] eq "the API did not answer: line one  line two"} "a throw with a line feed and a carriage return reads as spaces"
assert {[count stat_vp_fetch_failed] == 6} "each of the six counted once"

finish
