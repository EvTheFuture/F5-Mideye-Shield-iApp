# The scoring path: cache, fetcher and waiters, token handling, and the rule
# that every path without a verdict allows.
source [file join [file dirname [info script]] common_harness.tcl]

set ::LOGS [list]
proc LOG_WARNING {args} { lappend ::LOGS "WARNING [lindex $args 0]" }
proc LOG_ERROR   {args} { lappend ::LOGS "ERROR [lindex $args 0]" }
proc LOG_INFO    {args} { lappend ::LOGS "INFO [lindex $args 0]" }
proc LOG_DEBUG   {args} { lappend ::LOGS "DEBUG [lindex $args 0]" }
proc logged {pattern} {
    set n 0
    foreach l $::LOGS { if { [string match $pattern $l] } { incr n } }
    return $n
}

proc class {op args} { return 0 }
proc b64decode {s} { return [binary decode base64 $s] }
proc sha512 {s} { return [binary format H* [lindex [exec openssl dgst -sha512 -r << $s] 0]] }

namespace eval TCP {
    proc collect {} { incr ::COLLECTS }
    proc release {} { incr ::RELEASES }
}

# A poll hook runs a script at the Nth "after", which is where a waiter
# yields and the fetcher's work lands on a real box.
proc after {ms} {
    incr ::POLLS
    lappend ::WAITS $ms
    if { [info exists ::ON_POLL($::POLLS)] } { uplevel #0 $::ON_POLL($::POLLS) }
}

proc jwt {exp} {
    set p [string map {+ - / _ = ""} [binary encode base64 "{\"exp\":$exp}"]]
    return "eyJhbGciOiJub25lIn0.$p.sig"
}

# The sideband. Replies are scripted per kind of request.
proc http_req {reqargs} {
    array set o $reqargs
    lappend ::REQUESTS $reqargs
    if { [info exists ::ON_REQUEST] } { uplevel #0 $::ON_REQUEST }
    if { [string match "*token*" $o(-uri)] } { set kind token } \
        elseif { [string match "*/ips/events" $o(-uri)] } { set kind events } \
        else { set kind score }
    lappend ::KINDS $kind
    foreach {status body} $::REPLY($kind) break
    if { $status eq "throw" } { error "sideband unavailable" }
    if { [info exists o(-rbody)] } {
        upvar 1 $o(-rbody) rbody
        set rbody $body
    }
    return $status
}
proc count_kind {kind} { return [llength [lsearch -all $::KINDS $kind]] }

proc reset {} {
    array unset ::TBL
    array unset ::TBL_EXP
    reset_tmm
    set static::MIDEYE_SHIELD_log_debug 0
    array unset ::ON_POLL
    unset -nocomplain ::ON_REQUEST
    set ::LOGS     [list]
    set ::REQUESTS [list]
    set ::KINDS    [list]
    set ::POLLS    0
    set ::WAITS    [list]
    set ::COLLECTS 0
    set ::RELEASES 0
    set ::REPLY(token)  [list 200 "{\"access_token\":\"[jwt [expr { $::NOW + 3600 }]]\"}"]
    set ::REPLY(score)  [list 200 {{"ipAddress":"1.2.3.4","riskScore":{"overall":20}}}]
    set ::REPLY(events) [list 201 ""]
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
proc tbl {key} { return [table lookup -subtable "MIDEYE_SHIELD" $key] }
proc cache {ip score age} {
    table set -subtable "MIDEYE_SHIELD" "score_$ip" "$score [expr { $::NOW - $age }]" 86400 86400
}

# --- settings fall back to their defaults -------------------------------------
# The harness ran the settings rule's RULE_INIT with every placeholder unsubstituted.
assert {$static::MIDEYE_SHIELD_api_timeout == 2500 && $static::MIDEYE_SHIELD_pending_poll_interval == 100} \
    "RULE_INIT replaces a non-numeric answer with the form default"
eval [string map {__pending__poll_interval__ 0 __api__timeout__ 4000 __score__hard_deny__ 0} $::EVENT_BODY(MIDEYE_SHIELD_SETTINGS,RULE_INIT)]
assert {$static::MIDEYE_SHIELD_pending_poll_interval == 100} "a poll interval of 0 falls back, so no wait can divide by zero"
assert {$static::MIDEYE_SHIELD_api_timeout == 4000} "a valid answer is kept"
assert {$static::MIDEYE_SHIELD_score_hard_deny == 0} "a threshold of 0 is valid"

# RULE_INIT runs again when TMM starts, so an upgrade is seen without a reconfigure.
set ::tcl_platform(osVersion) "21.1.0"
eval $::EVENT_BODY(RULE_INIT)
assert {$static::MIDEYE_SHIELD_platform_running eq "21.1.0"} \
    "RULE_INIT takes the running TMOS version from TMM's osVersion"
unset ::tcl_platform(osVersion)
assert {![catch { eval $::EVENT_BODY(RULE_INIT) }] && $static::MIDEYE_SHIELD_platform_running eq ""} \
    "with no osVersion, RULE_INIT completes and the running version is not known"
set ::tcl_platform(osVersion) "21.1.0"

# Each unit reads its own hostname when the rule loads, so an HA peer that got
# the rule text by config sync reports under its own name.
set machine_before $::tcl_platform(machine)
set ::tcl_platform(machine) "bigip-unit-2.example.net"
eval $::EVENT_BODY(RULE_INIT)
assert {$static::MIDEYE_SHIELD_traffic_device_hostname eq "bigip-unit-2.example.net"} \
    "RULE_INIT takes this unit's hostname from TMM's machine"
unset ::tcl_platform(osVersion)
eval $::EVENT_BODY(RULE_INIT)
assert {$static::MIDEYE_SHIELD_traffic_device_hostname eq "bigip-unit-2.example.net"} \
    "with no osVersion, the hostname is still read"
set ::tcl_platform(osVersion) "21.1.0"
unset ::tcl_platform(machine)
assert {![catch { eval $::EVENT_BODY(RULE_INIT) }] && $static::MIDEYE_SHIELD_traffic_device_hostname eq ""} \
    "with no machine, RULE_INIT completes and the hostname is left to the runtime fallback"
set ::tcl_platform(machine) $machine_before

# --- a cold cache fetches once and caches the score with its time -------------
reset
assert {[_VALIDATE 1.2.3.4 300] == 1} "a low score from the API is allowed"
assert {[count_kind token] == 1 && [count_kind score] == 1} "one token and one score request"
assert {[tbl score_1.2.3.4] eq "20 $::NOW"} "the score is cached with the time it was fetched"
assert {[tbl pending_1.2.3.4] eq ""} "the fetcher releases its claim"
assert {[_VALIDATE 1.2.3.4 300] == 1 && [count_kind score] == 1} "the next connection is served from the cache"

array set o [lindex $::REQUESTS 1]
assert {$o(-wait) eq "3"} "api_timeout bounds the wait for the answer, in whole seconds rounded up"

# --- every call names the template version, the sensor and the platform -------
proc header {reqargs name} {
    array set o $reqargs
    if { ![info exists o(-headers)] } { return "" }
    set i [lsearch -exact $o(-headers) $name]
    return [expr { $i < 0 ? "" : [lindex $o(-headers) [expr { $i + 1 }]] }]
}
# The platform as the iApp read it when it was configured, and as TMM reports it now.
proc platform {version build modules running} {
    set static::MIDEYE_SHIELD_platform_version $version
    set static::MIDEYE_SHIELD_platform_build   $build
    set static::MIDEYE_SHIELD_platform_modules $modules
    set static::MIDEYE_SHIELD_platform_running $running
}
set static::MIDEYE_SHIELD_traffic_sensor_id  "bigip-1"
platform 17.1.1.3 0.0.5 {apm ltm} 17.1.1.3
set BIGIP "BIG-IP/17.1.1.3-0.0.5 (apm; ltm)"
reset
_VALIDATE 1.2.3.4 300
assert {[header [lindex $::REQUESTS 0] "User-Agent"] eq "MideyeShield-iApp/__iapp_version__ (bigip-1) $BIGIP"} \
    "the token request says which template version runs on which sensor and platform"
assert {[header [lindex $::REQUESTS 0] "Authorization"] eq ""} "the token request carries no bearer token"
assert {[header [lindex $::REQUESTS 1] "User-Agent"] eq "MideyeShield-iApp/__iapp_version__ (bigip-1) $BIGIP"} \
    "so does the score request"
assert {[string match "Bearer eyJ*" [header [lindex $::REQUESTS 1] "Authorization"]]} \
    "and the score request carries the bearer token in the same header list"

set static::MIDEYE_SHIELD_traffic_sensor_id       ""
set static::MIDEYE_SHIELD_traffic_device_hostname "bigip-lab.example.com"
reset
_VALIDATE 1.2.3.4 300
assert {[header [lindex $::REQUESTS 1] "User-Agent"] eq "MideyeShield-iApp/__iapp_version__ (bigip-lab.example.com) $BIGIP"} \
    "without a sensor id setting the unit's hostname names the sensor"

set static::MIDEYE_SHIELD_traffic_sensor_id "sensor \"one\" <x>;\y"
reset
_VALIDATE 1.2.3.4 300
assert {[header [lindex $::REQUESTS 1] "User-Agent"] eq "MideyeShield-iApp/__iapp_version__ (sensor one xy) $BIGIP"} \
    "a free-text sensor id is reduced to header-safe characters"

set static::MIDEYE_SHIELD_traffic_sensor_id "();"
assert {[_USER_AGENT] eq "MideyeShield-iApp/__iapp_version__ $BIGIP"} \
    "with no sensor id left, the platform follows the template version"
set static::MIDEYE_SHIELD_traffic_sensor_id       "bigip-1"
set static::MIDEYE_SHIELD_traffic_device_hostname ""

# --- the platform: configured, checked against what runs ----------------------
set UA "MideyeShield-iApp/__iapp_version__ (bigip-1)"
platform 17.1.1.3 0.0.5 {} 17.1.1.3
assert {[_USER_AGENT] eq "$UA BIG-IP/17.1.1.3-0.0.5"} \
    "with no module read, the modules' parenthesis is left out"
platform 17.1.1.3 0.0.5 {apm} 17.1.1
assert {[_USER_AGENT] eq "$UA BIG-IP/17.1.1.3-0.0.5 (apm)"} \
    "a running version without the point release agrees with the configured one"
platform 17.1.1.3 0.0.5 {apm} 17.5.1.2
assert {[_USER_AGENT] eq "$UA BIG-IP/17.5.1.2 (apm)"} \
    "after an upgrade the running version stands, and the configured build is not its build"
platform 17.1.10 0.0.5 {apm} 17.1.1
assert {[_USER_AGENT] eq "$UA BIG-IP/17.1.1 (apm)"} \
    "versions agree by whole components: 17.1.1 is not part of 17.1.10"
platform 17.1.1.3 0.0.5 {apm} ""
assert {[_USER_AGENT] eq "$UA BIG-IP/17.1.1.3-0.0.5 (apm)"} \
    "with no running version, the configured one stands"
platform 17.1.1.3 0.0.5 {apm} "3.10.0-1160.el7.x86_64"
assert {[_USER_AGENT] eq "$UA BIG-IP/17.1.1.3-0.0.5 (apm)"} \
    "a running value that is not a TMOS version is ignored"
platform 17.1.1.3 "" {apm} 17.1.1.3
assert {[_USER_AGENT] eq "$UA BIG-IP/17.1.1.3 (apm)"} \
    "with no build read, the version goes without its dash"
platform "" "" {apm} 21.1.0
assert {[_USER_AGENT] eq "$UA BIG-IP/21.1.0 (apm)"} \
    "with no configured version, the running one stands"
platform "" 0.0.5 {apm} ""
assert {[_USER_AGENT] eq "$UA BIG-IP (apm)"} \
    "with no version known, the token names the platform alone"

# Shield keeps the first 256 characters; a cut there would split a module name.
set static::MIDEYE_SHIELD_traffic_sensor_id [string repeat s 200]
set modules {afm apm asm avr dos fps gtm ilx ltm pem sslo swg urldb}
platform 17.1.1.3 0.0.5 $modules 17.1.1.3
set ua [_USER_AGENT]
assert {[string length $ua] == 256 && [string match "*(afm; apm; *; urldb)" $ua]} \
    "modules that bring the header to 256 characters are kept"
platform 17.1.1.3 0.0.55 $modules 17.1.1.3
set ua [_USER_AGENT]
assert {[string length $ua] < 256 && [string match "* BIG-IP/17.1.1.3-0.0.55" $ua]} \
    "one character more and the modules are left out whole"
set static::MIDEYE_SHIELD_traffic_sensor_id "bigip-1"

# --- each caller applies its own age limit ------------------------------------
reset
cache 1.2.3.4 20 11
_FETCH_IP_SCORE 1.2.3.4 10
assert {[count_kind score] == 1} "a login refetches a score older than login_score_cache_time"
reset
cache 1.2.3.4 20 5
_FETCH_IP_SCORE 1.2.3.4 10
assert {[count_kind score] == 0} "a login uses a score within login_score_cache_time"
reset
cache 1.2.3.4 20 200
_FETCH_IP_SCORE 1.2.3.4 300
assert {[count_kind score] == 0} "a connection uses a score within score_cache_time"
reset
cache 1.2.3.4 90 5000
assert {[_FETCH_IP_SCORE 1.2.3.4 10] == 90 && [count_kind score] == 0} \
    "a score that denies is used whatever its age"
reset
table set -subtable "MIDEYE_SHIELD" "score_1.2.3.4" 20 300 300
_FETCH_IP_SCORE 1.2.3.4 300
assert {[count_kind score] == 1} "a score cached by an older template is refetched"

reset
_FETCH_IP_SCORE 1.2.3.4 10
assert {$::TBL_EXP(MIDEYE_SHIELD/score_1.2.3.4) == $::NOW + 300} \
    "a score fetched for a login is kept as long as the connection check accepts it"
reset
set static::MIDEYE_SHIELD_login_score_cache_time 600
_FETCH_IP_SCORE 1.2.3.4 300
assert {$::TBL_EXP(MIDEYE_SHIELD/score_1.2.3.4) == $::NOW + 600} \
    "and as long as the login check accepts it, when that is longer"
reset
set ::REPLY(score) [list 200 {{"riskScore":{"overall":95}}}]
_FETCH_IP_SCORE 1.2.3.4 300
assert {$::TBL_EXP(MIDEYE_SHIELD/score_1.2.3.4) == $::NOW + 86400} "a denying score is kept for score_deny_cache_time"

# --- waiters wait for the fetcher's result --------------------------------------
reset
table set -subtable "MIDEYE_SHIELD" "pending_1.2.3.4" 1 6 6
set ::ON_POLL(3) {
    table set -subtable "MIDEYE_SHIELD" "score_1.2.3.4" "85 $::NOW" 300 300
    table delete -subtable "MIDEYE_SHIELD" "pending_1.2.3.4"
}
assert {[_VALIDATE 1.2.3.4 300] == 0} "a waiter gets the fetcher's verdict, not a pass"
assert {$::POLLS == 3 && [count_kind score] == 0} "the waiter polled until the score arrived, without a request of its own"
assert {$::COLLECTS == 0 && $::RELEASES == 0} \
    "the waiter leaves the client's data alone: a release would pass the ClientHello to SSL before TRAFFIC reads it"

reset
cache 1.2.3.4 20 60
table set -subtable "MIDEYE_SHIELD" "pending_1.2.3.4" 1 6 6
set ::ON_POLL(2) {
    advance 1
    table set -subtable "MIDEYE_SHIELD" "score_1.2.3.4" "30 $::NOW" 300 300
}
assert {[_FETCH_IP_SCORE 1.2.3.4 10] == 30} "a login waiter ignores the stale score and takes the fresh one"

reset
table set -subtable "MIDEYE_SHIELD" "pending_1.2.3.4" 1 6 6
set ::ON_POLL(2) { table delete -subtable "MIDEYE_SHIELD" "pending_1.2.3.4" }
assert {[_FETCH_IP_SCORE 1.2.3.4 300] == -2 && $::POLLS == 2} "a waiter stops as soon as the fetcher gives up"

reset
table set -subtable "MIDEYE_SHIELD" "pending_1.2.3.4" 1 6 6
assert {[_VALIDATE 1.2.3.4 300] == 1} "a waiter whose wait runs out is allowed"
assert {$::POLLS == 25 && $::COLLECTS == 0 && $::RELEASES == 0} "the wait lasts api_timeout, and a timed-out waiter leaves the data alone too"

reset
set ::ON_REQUEST {
    if { [info exists ::TBL_EXP(MIDEYE_SHIELD/pending_1.2.3.4)] } {
        set ::CLAIM_TTL [expr { $::TBL_EXP(MIDEYE_SHIELD/pending_1.2.3.4) - $::NOW }]
    }
}
_FETCH_IP_SCORE 1.2.3.4 300
assert {$::CLAIM_TTL == 6} "the fetcher's claim expires after a token and a score request's worth of api_timeout"
advance 7
assert {[tbl pending_1.2.3.4] eq ""} "so a fetcher that dies mid-request cannot hold later connections"

reset
set static::MIDEYE_SHIELD_pending_poll_interval 4000
table set -subtable "MIDEYE_SHIELD" "pending_1.2.3.4" 1 6 6
_VALIDATE 1.2.3.4 300
assert {$::WAITS eq {2500}} "no wait lasts longer than api_timeout, even with a longer poll interval"

reset
table set -subtable "MIDEYE_SHIELD" "pending_1.2.3.4" 9 6 6
_VALIDATE 1.2.3.4 300
assert {[llength $::WAITS] == 25 && [lsort -unique $::WAITS] eq {100}} \
    "up to pending_max, a waiter polls every pending_poll_interval"

# --- past pending_max a connection waits too, polling less often --------------------
# A burst from one address must not get through unscored while its score is
# being fetched.
reset
table set -subtable "MIDEYE_SHIELD" "pending_1.2.3.4" 10 6 6
set ::ON_POLL(2) {
    table set -subtable "MIDEYE_SHIELD" "score_1.2.3.4" "85 $::NOW" 300 300
    table delete -subtable "MIDEYE_SHIELD" "pending_1.2.3.4"
}
assert {[_VALIDATE 1.2.3.4 300] == 0} "a connection beyond pending_max gets the fetcher's verdict, not a pass"
assert {$::WAITS eq {100 200} && [count_kind score] == 0} \
    "it waits without a request of its own, each poll twice as long as the last"

reset
table set -subtable "MIDEYE_SHIELD" "pending_1.2.3.4" 10 6 6
assert {[_VALIDATE 1.2.3.4 300] == 1} "a connection beyond pending_max that gets no score is allowed"
assert {$::WAITS eq {100 200 400 800 1000} && [count_kind score] == 0} \
    "its wait lasts api_timeout in all, in five polls, and calls no API"
_HOUSEKEEP [clock seconds]
assert {[tbl stat_allowed_queue_full] == 1 && [tbl stat_allowed_apifail] eq "" && [tbl stat_blocked] eq ""} \
    "it is counted as allowed past pending_max, not blocked"
_VALIDATE 1.2.3.4 300
assert {[logged "WARNING More than pending_max*"] == 1} "the warning is logged once per window, not per connection"
advance 11
table set -subtable "MIDEYE_SHIELD" "pending_1.2.3.4" 10 6 6
_VALIDATE 1.2.3.4 300
assert {[logged "WARNING More than pending_max*"] == 2} "and again once the window has passed"

reset
table set -subtable "MIDEYE_SHIELD" "pending_1.2.3.4" 10 6 6
set ::ON_POLL(1) { table delete -subtable "MIDEYE_SHIELD" "pending_1.2.3.4" }
assert {[_FETCH_IP_SCORE 1.2.3.4 300] == -3 && $::POLLS == 1} \
    "a connection beyond pending_max stops as soon as the fetcher gives up"

# --- API failures allow and pause the API --------------------------------------------
foreach {reply label} {
    {500 "oops"}                  "an error status"
    {throw ""}                    "a sideband error"
    {200 {{"riskScore":{}}}}      "a body without a score"
} {
    reset
    set ::REPLY(score) $reply
    assert {[_VALIDATE 1.2.3.4 300] == 1} "$label allows"
    assert {[tbl api_down] eq "1" && [tbl pending_1.2.3.4] eq ""} "$label marks the API down and releases the claim"
}
reset
table set -subtable "MIDEYE_SHIELD" "api_down" 1 5 5
assert {[_VALIDATE 5.6.7.8 300] == 1 && [llength $::KINDS] == 0} "while the API is down nothing is requested"

reset
set ::REPLY(score) [list 500 [string repeat x 5000]]
_VALIDATE 1.2.3.4 300
assert {[string length [lindex $::LOGS [lsearch -glob $::LOGS "WARNING Score request*"]]] < 400} \
    "an error body is logged truncated"

# --- tokens ------------------------------------------------------------------------------
reset
set ::REPLY(score) [list 401 ""]
_VALIDATE 1.2.3.4 300
assert {[tbl token] eq ""} "a 401 drops the cached token"

reset
_GET_VALID_TOKEN
assert {$::TBL_EXP(MIDEYE_SHIELD/token) == $::NOW + 3600 - 30} "the token is cached until its exp less the safeguard"
reset
set ::REPLY(token) [list 200 "{\"access_token\":\"[jwt [expr { $::NOW + 10 }]]\"}"]
_GET_VALID_TOKEN
assert {$::TBL_EXP(MIDEYE_SHIELD/token) == $::NOW + 1} "a token living less than the safeguard is still cached, for 1 s"

reset
set static::MIDEYE_SHIELD_api_client_secret "a+b&c=d%e f/[format %c 0xe9][format %c 0x20ac]"
_GET_VALID_TOKEN
array set o [lindex $::REQUESTS 0]
assert {[string first "&client_secret=a%2Bb%26c%3Dd%25e%20f%2F%C3%A9%E2%82%AC&" $o(-body)] >= 0} \
    "the client secret is form-encoded"
assert {[string first "&scope=api%3A%2F%2Fshield%2F.default" $o(-body)] >= 0} "so is the scope"

reset
table set -subtable "MIDEYE_SHIELD" "token_fetching" 999 7 7
set ::ON_POLL(2) { table set -subtable "MIDEYE_SHIELD" "token" "tok-other" 60 60 }
assert {[_GET_VALID_TOKEN] eq "tok-other" && [count_kind token] == 0} \
    "while another context fetches, a caller waits for its token"
reset
table set -subtable "MIDEYE_SHIELD" "token_fetching" 999 7 7
set ::ON_POLL(1) { table delete -subtable "MIDEYE_SHIELD" "token_fetching" }
assert {[_GET_VALID_TOKEN] eq "" && $::POLLS == 1} "and gives up as soon as that fetch ends without one"
reset
table set -subtable "MIDEYE_SHIELD" "token_fetching" 999 7 7
set ::ON_POLL(1) {
    # The fetcher finishes between the waiter's two lookups.
    set ::TABLE_HOOK {
        table set -subtable "MIDEYE_SHIELD" "token" "tok-new" 3570 3570
        table delete -subtable "MIDEYE_SHIELD" "token_fetching"
    }
}
assert {[_GET_VALID_TOKEN] eq "tok-new" && $::POLLS == 1}     "a token stored between the waiter's two lookups is still returned"
foreach ::TABLE_ADD_RETURNS_EXISTING {1 0} {
    reset
    _GET_VALID_TOKEN
    assert {[count_kind token] == 1 && [tbl token_fetching] eq ""} \
        "the lock is taken and released whatever a declined add returns ($::TABLE_ADD_RETURNS_EXISTING)"
}
set ::TABLE_ADD_RETURNS_EXISTING 1

# An upstream 1.0.5 holder stores 1 as its flag; no ticket may equal it.
reset
table set -subtable "MIDEYE_SHIELD" "token_fetching" 1 7 7
set ::ON_POLL(2) { table set -subtable "MIDEYE_SHIELD" "token" "tok-105" 60 60 }
assert {[_GET_VALID_TOKEN] eq "tok-105" && [count_kind token] == 0 && [tbl token_fetching] eq "1"} \
    "a 1.0.5 holder's flag is waited for and left in place"
reset
assert {[tbl token_ticket] eq ""} "the ticket counter starts absent"
_GET_VALID_TOKEN
assert {[tbl token_ticket] == 1001} "the first ticket is 1001"
reset
table set -subtable "MIDEYE_SHIELD" "token_ticket" 41 indefinite indefinite
_GET_VALID_TOKEN
assert {[tbl token_ticket] == 42} "an existing ticket counter is left as it is"

# --- the authentication report ---------------------------------------------------------
namespace eval ACCESS {
    proc session {op dir key} { return $::SESSION($key) }
}
proc session_vars {reason method user} {
    set ::SESSION(session.custom.shield.reason) $reason
    set ::SESSION(session.custom.shield.method) $method
    set ::SESSION(session.logon.last.username)  $user
}
reset
set static::MIDEYE_SHIELD_log_debug 1
set static::MIDEYE_SHIELD_username_salt "pepper-123"
session_vars "success" "password_totp" "alice"
REPORT_AUTH_RESULT 1.2.3.4 "/Common/vs\"x"
array set o [lindex $::REQUESTS end]
assert {[string first {"usernameHash":"} $o(-body)] >= 0} "the username is reported hashed"
assert {[string first {"id":"/Common/vs\"x"} $o(-body)] >= 0} "values are JSON-escaped"
assert {[string first "alice" [join $::LOGS]] < 0 && [string first "pepper-123" [join $::LOGS]] < 0} \
    "neither the username nor the salt reaches the log, even at debug"
reset
session_vars "failed_second_factor" "" "bob"
set ::REPLY(events) [list 400 ""]
REPORT_AUTH_RESULT 1.2.3.4
assert {[logged "WARNING *was not accepted, status '400'"] == 1} "a rejected report is a warning"
reset
session_vars "success" "" "bob"
set ::REPLY(events) [list 401 ""]
REPORT_AUTH_RESULT 1.2.3.4
assert {[tbl token] eq ""} "a 401 on the report drops the token"
reset
session_vars "success" "" "bob"
set ::REPLY(events) [list throw ""]
REPORT_AUTH_RESULT 1.2.3.4
assert {[logged "WARNING Unable to report*sideband unavailable*"] == 1} "a sideband error is logged with its message"
reset
session_vars "" "" "carol"
REPORT_AUTH_RESULT 1.2.3.4
assert {[llength $::REQUESTS] == 0 && [string first "carol" [join $::LOGS]] < 0} \
    "no reason means no report, and the skip does not log the username"

# The API asks for the lowercased username, so John and john are one user.
rename sha512 sha512_real
proc sha512 {s} { set ::HASHED $s; return [sha512_real $s] }
set static::MIDEYE_SHIELD_username_salt "pepper-123"
reset
session_vars "invalid_password" "" "DOMAIN\\John.Smith"
REPORT_AUTH_RESULT 1.2.3.4
assert {$::HASHED eq "pepper-123domain\\john.smith"} "the username is lowercased before it is hashed"

# TMM can hand UTF-8 over as raw bytes. Lowercasing those would change the
# bytes, not the letter, so only ASCII letters are lowercased.
reset
session_vars "invalid_password" "" "Ã\u0085SA"
REPORT_AUTH_RESULT 1.2.3.4
assert {$::HASHED eq "pepper-123Ã\u0085sa"} "bytes outside ASCII are hashed as they came"

# A route domain suffix is not part of the address, as in the other reports.
reset
session_vars "invalid_password" "" "bob"
REPORT_AUTH_RESULT 10.0.0.1%2
array set o [lindex $::REQUESTS end]
assert {[string first {"ipAddress":"10.0.0.1"} $o(-body)] >= 0} "the route domain is stripped from the reported address"

finish
