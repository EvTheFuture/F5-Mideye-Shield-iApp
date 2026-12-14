# The sign-in event carries the client's context: TLS values from the traffic
# iRule's connection variables, the cipher, the TTL, a hash of the access
# session ID and the User-Agent. Each
# value is left out when it is not known, and with none the event is the minimal
# one. A 422 on an event with context sends the minimal event once and holds
# the context back for an hour; no other failure changes anything.
source [file join [file dirname [info script]] common_harness.tcl]

set ::LOGS [list]
proc LOG_WARNING {args} { lappend ::LOGS "WARNING [lindex $args 0]" }
proc LOG_INFO    {args} { lappend ::LOGS "INFO [lindex $args 0]" }
proc LOG_DEBUG   {args} { lappend ::LOGS "DEBUG [lindex $args 0]" }
proc logged {pattern} {
    set n 0
    foreach l $::LOGS { if { [string match $pattern $l] } { incr n } }
    return $n
}

proc _GET_VALID_TOKEN {} { return "tok-123" }
proc _BUILD_HSSR_ARGS {varname method uri {token ""} {extra {}}} {
    upvar 1 $varname a
    set a [list -method $method -uri $uri]
}
# Each POST takes the next scripted status; "throw" fails as a sideband call does.
proc http_req {reqargs} {
    array set o $reqargs
    lappend ::BODIES $o(-body)
    if { [info exists ::ON_POST] } { set hook $::ON_POST ; unset ::ON_POST ; uplevel #0 $hook }
    set status [lindex $::STATUSES 0]
    if { [llength $::STATUSES] > 1 } { set ::STATUSES [lrange $::STATUSES 1 end] }
    if { $status eq "throw" } { error "sideband unavailable" }
    return $status
}

set ::SESSION(session.custom.shield.reason) "success"
set ::SESSION(session.custom.shield.method) "password_totp"
set ::SESSION(session.logon.last.username)  ""
set ::SESSION(session.user.agent)           "Mozilla/5.0 (test)"
# The access session ID; THROW makes reading it throw.
set ::SID "0c7f2a9d5e3b4816a1f0d9c8b7e6a5d4"
namespace eval ACCESS {
    proc session {op args} {
        if { $op eq "sid" } {
            if { [llength $args] > 0 } { error "ACCESS::session sid $args" }
            if { $::SID eq "THROW" } { error "no access session" }
            return $::SID
        }
        return $::SESSION([lindex $args 1])
    }
}
proc sha256 {s} { return [binary format H* [lindex [exec openssl dgst -sha256 -r << $s] 0]] }
set ::TTL 64
namespace eval IP  { proc ttl {} { return $::TTL } }
set ::CIPHER "TLS_AES_128_GCM_SHA256"
namespace eval SSL { proc cipher {args} { if { $::CIPHER eq "THROW" } { error "no SSL" } ; return $::CIPHER } }

set static::MIDEYE_SHIELD_api_base_url "https://shield.example.com/api"
set static::MIDEYE_SHIELD_username_salt "pepper"

set FULL_TLS [list "t13d201100_2b729b4bf6f3_36bf25f296df" "ja3-hash" "TLSv1.3" "h2"]
set MINIMAL {{"events":[{"ipAddress":"1.2.3.4","observedAt":"2026-08-14T09:00:00+0200","authentication":{"outcome":"success","method":"password_totp"}}]}}
# The first 16 bytes of SHA-256 over SID, from openssl: the traffic test's hash of the same value as MRHSession.
set SID_HASH "ae7ed1ecb404136095b5f72bde833715"

proc reset {} {
    reset_tmm
    array unset ::TBL
    array unset ::TBL_EXP
    set ::LOGS    [list]
    set ::BODIES  [list]
    set ::STATUSES [list 201]
    unset -nocomplain ::ON_POST
    set ::SESSION(session.user.agent) "Mozilla/5.0 (test)"
    set ::TTL 64
    set ::CIPHER "TLS_AES_128_GCM_SHA256"
    set ::SID "0c7f2a9d5e3b4816a1f0d9c8b7e6a5d4"
    set ::VIRTUAL_NAME "/Common/vs_test"
}
proc nothing_known {} {
    set ::SESSION(session.user.agent) ""
    set ::TTL ""
    set ::CIPHER ""
    set ::SID ""
    set ::VIRTUAL_NAME THROW
}
# THROW makes reading the Virtual Server name throw.
proc virtual {args} {
    if { $::VIRTUAL_NAME eq "THROW" } { error "no virtual server" }
    return $::VIRTUAL_NAME
}
proc latched {} { return [table lookup -notouch "MIDEYE_SHIELD_SIGNIN_CONTEXT_REJECTED"] }

# --- full context -----------------------------------------------------------------
reset
REPORT_AUTH_RESULT 1.2.3.4 "" $FULL_TLS
set want {{"events":[{"ipAddress":"1.2.3.4","observedAt":"2026-08-14T09:00:00+0200","authentication":{"outcome":"success","method":"password_totp"},"tlsContext":{"ja4":"t13d201100_2b729b4bf6f3_36bf25f296df","version":"TLSv1.3","ja3":"ja3-hash","alpn":"h2","cipherSuite":"TLS_AES_128_GCM_SHA256"},"tcpContext":{"ttl":64},"sessionHash":"ae7ed1ecb404136095b5f72bde833715","httpContext":{"userAgent":"Mozilla/5.0 (test)"},"destination":{"application":{"id":"/Common/vs_test"}}}]}}
assert {[llength $::BODIES] == 1}       "one POST carries the sign-in with its context"
assert {[lindex $::BODIES 0] eq $want}  "the context is the traffic event's members, after the authentication block"

# ALPN is cut at 16 characters, as in the traffic event.
reset
REPORT_AUTH_RESULT 1.2.3.4 "" [list "" "" "" "abcdefghijklmnopqrstuvwxyz"]
assert {[string first {"alpn":"abcdefghijklmnop"} [lindex $::BODIES 0]] >= 0} "the ALPN is cut at 16 characters"

# --- the host the client asked for ------------------------------------------------
# The API takes 256 characters and answers 422 to more, with the context and without.
reset
REPORT_AUTH_RESULT 1.2.3.4 [string repeat a 300] $FULL_TLS
assert {[string first "\"enforcedBy\":\{\"id\":\"[string repeat a 256]\"\}" [lindex $::BODIES 0]] >= 0} "enforcedBy.id is cut at 256 characters"
reset
REPORT_AUTH_RESULT 1.2.3.4 "vpn.example.com" $FULL_TLS
assert {[string first {"enforcedBy":{"id":"vpn.example.com"}} [lindex $::BODIES 0]] >= 0} "a shorter enforcedBy.id is sent whole"

# --- the Virtual Server names the service ------------------------------------------
# Its full path, cut at 256 characters and escaped as in the traffic event, so one Virtual
# Server has one id in both. enforcedBy keeps the host the client asked for.
reset
REPORT_AUTH_RESULT 1.2.3.4 "vpn.example.com" $FULL_TLS
set b [lindex $::BODIES 0]
assert {[string match {*"httpContext":\{"userAgent":"Mozilla/5.0 (test)"\},"destination":\{"application":\{"id":"/Common/vs_test"\}\}\}\]\}} $b]} \
    "the sign-in names the Virtual Server, after the rest of the context"
assert {[string first {"enforcedBy":{"id":"vpn.example.com"}} $b] >= 0} "enforcedBy stays the host the client asked for"
reset
set ::VIRTUAL_NAME "/Common/[string repeat v 300]"
REPORT_AUTH_RESULT 1.2.3.4 "" $FULL_TLS
assert {[regexp {"application":\{"id":"(/Common/v+)"\}} [lindex $::BODIES 0] -> id] && [string length $id] == 256} \
    "a long Virtual Server name is cut at 256 characters"
reset
set ::VIRTUAL_NAME {/Common/a"b\c}
REPORT_AUTH_RESULT 1.2.3.4 "" $FULL_TLS
assert {[string first {"application":{"id":"/Common/a\"b\\c"}} [lindex $::BODIES 0]] >= 0} \
    "a quote and a backslash in the name are escaped"
foreach unreadable {THROW ""} {
    reset
    set ::VIRTUAL_NAME $unreadable
    REPORT_AUTH_RESULT 1.2.3.4 "" $FULL_TLS
    set b [lindex $::BODIES 0]
    assert {[llength $::BODIES] == 1 && [string first destination $b] < 0 && [string first {"ja4"} $b] >= 0 && [string first {"ttl":64} $b] >= 0 && [string first sessionHash $b] >= 0 && [string first userAgent $b] >= 0} \
        "a name that is '$unreadable' loses only the destination"
}
reset
nothing_known
set ::VIRTUAL_NAME "/Common/vs_test"
REPORT_AUTH_RESULT 1.2.3.4 "" [list "" "" "" ""]
assert {[lindex $::BODIES 0] eq {{"events":[{"ipAddress":"1.2.3.4","observedAt":"2026-08-14T09:00:00+0200","authentication":{"outcome":"success","method":"password_totp"},"destination":{"application":{"id":"/Common/vs_test"}}}]}}} \
    "with only the Virtual Server known, the event is the minimal one and the destination"

# --- nothing known: the minimal event, byte for byte --------------------------------
reset
nothing_known
REPORT_AUTH_RESULT 1.2.3.4 "" [list "" "" "" ""]
assert {[lindex $::BODIES 0] eq $MINIMAL} "with no context the event is the minimal event"
reset
nothing_known
REPORT_AUTH_RESULT 1.2.3.4
assert {[lindex $::BODIES 0] eq $MINIMAL} "a caller from before the context passes two arguments and gets it too"

# --- no traffic iRule variables ---------------------------------------------------------
reset
REPORT_AUTH_RESULT 1.2.3.4 "" [list "" "" "" ""]
set b [lindex $::BODIES 0]
assert {[string first {"ja4"} $b] < 0 && [string first {"ja3"} $b] < 0 && [string first {"alpn"} $b] < 0 && [string first {"version"} $b] < 0} \
    "no traffic variables: no TLS value is made up"
assert {[string first {"cipherSuite":"TLS_AES_128_GCM_SHA256"} $b] >= 0 && [string first {"ttl":64} $b] >= 0} \
    "the cipher and the TTL still go"

# --- an empty User-Agent (Edge Client) ------------------------------------------------------
reset
set ::SESSION(session.user.agent) ""
REPORT_AUTH_RESULT 1.2.3.4 "" $FULL_TLS
set b [lindex $::BODIES 0]
assert {[string first {httpContext} $b] < 0}  "an empty User-Agent leaves out httpContext"
assert {[string first {"ja4"} $b] >= 0}       "and the JA4 still goes"

# --- escaped and capped, as in the traffic event ----------------------------------------------
reset
set ::SESSION(session.user.agent) "a\"b\\c[string repeat x 5000]"
REPORT_AUTH_RESULT 1.2.3.4 "" $FULL_TLS
set b [lindex $::BODIES 0]
assert {[string first {"userAgent":"a\"b\\cxxx} $b] >= 0}            "the User-Agent is JSON-escaped"

# The caps are exact: 4096 characters go whole, a 4097th is cut. The 4096th and 4097th differ.
reset
set ::SESSION(session.user.agent) "[string repeat x 4095]y"
REPORT_AUTH_RESULT 1.2.3.4 "" $FULL_TLS
assert {[string first "\"userAgent\":\"[string repeat x 4095]y\"\}" [lindex $::BODIES 0]] >= 0} "a 4096-character User-Agent goes whole"
reset
set ::SESSION(session.user.agent) "[string repeat x 4095]yz"
REPORT_AUTH_RESULT 1.2.3.4 "" $FULL_TLS
assert {[string first "\"userAgent\":\"[string repeat x 4095]y\"\}" [lindex $::BODIES 0]] >= 0} "a 4097-character User-Agent goes as its first 4096"
reset
set ::CIPHER "[string repeat c 199]d"
REPORT_AUTH_RESULT 1.2.3.4 "" $FULL_TLS
assert {[string first "\"cipherSuite\":\"[string repeat c 199]d\"" [lindex $::BODIES 0]] >= 0} "a 200-character cipher goes whole"
reset
set ::CIPHER "[string repeat c 199]de"
REPORT_AUTH_RESULT 1.2.3.4 "" $FULL_TLS
assert {[string first "\"cipherSuite\":\"[string repeat c 199]d\"" [lindex $::BODIES 0]] >= 0} "a 201-character cipher goes as its first 200"

# --- the TTL as the traffic event sends it ---------------------------------------------------------
foreach {ttl present} {1 1 255 1 256 0 0 0 abc 0 "" 0 -1 0} {
    reset
    set ::TTL $ttl
    REPORT_AUTH_RESULT 1.2.3.4 "" $FULL_TLS
    assert {([string first {"ttl":} [lindex $::BODIES 0]] >= 0) == $present} "TTL '$ttl' goes: $present"
}
reset
rename IP::ttl IP::ttl_real
namespace eval IP { proc ttl {} { error "IPv6" } }
REPORT_AUTH_RESULT 1.2.3.4 "" $FULL_TLS
assert {[string first tcpContext [lindex $::BODIES 0]] < 0 && [string first {"ja4"} [lindex $::BODIES 0]] >= 0} \
    "an IP::ttl that throws loses only the TTL"
rename IP::ttl ""
rename IP::ttl_real IP::ttl

# --- an error in one part loses that part, never the sign-in ---------------------------------------
reset
unset ::SESSION(session.user.agent)
REPORT_AUTH_RESULT 1.2.3.4 "" $FULL_TLS
set b [lindex $::BODIES 0]
assert {[llength $::BODIES] == 1 && [string first httpContext $b] < 0 && [string first {"ja4"} $b] >= 0 && [string first {"ttl":64} $b] >= 0} \
    "a User-Agent read that throws loses only the User-Agent"
reset
set ::CIPHER THROW
REPORT_AUTH_RESULT 1.2.3.4 "" $FULL_TLS
set b [lindex $::BODIES 0]
assert {[llength $::BODIES] == 1 && [string first cipherSuite $b] < 0 && [string first {"ja4"} $b] >= 0 && [string first {"ttl":64} $b] >= 0 && [string first userAgent $b] >= 0} \
    "a cipher read that throws loses only the cipher"
reset
REPORT_AUTH_RESULT 1.2.3.4 "" "{unbalanced"
set b [lindex $::BODIES 0]
assert {[llength $::BODIES] == 1 && [string first tlsContext $b] < 0 && [string first {"ttl":64} $b] >= 0 && [string first userAgent $b] >= 0} \
    "TLS values that cannot be read lose only the TLS part"
reset
namespace eval IP { proc ttl {} { error "IPv6" } }
REPORT_AUTH_RESULT 1.2.3.4 "" $FULL_TLS
assert {[llength $::BODIES] == 1 && [string first {"ja4"} [lindex $::BODIES 0]] >= 0 && [string first userAgent [lindex $::BODIES 0]] >= 0} \
    "a TTL read that throws still posts the sign-in once, with the rest"
namespace eval IP { proc ttl {} { return $::TTL } }
reset
rename _SIGNIN_CONTEXT _SIGNIN_CONTEXT_real
proc _SIGNIN_CONTEXT {tls} { error "context broke" }
REPORT_AUTH_RESULT 1.2.3.4 "" $FULL_TLS
rename _SIGNIN_CONTEXT ""
rename _SIGNIN_CONTEXT_real _SIGNIN_CONTEXT
assert {[llength $::BODIES] == 1 && [lindex $::BODIES 0] eq $MINIMAL} "a context that cannot be built posts the minimal sign-in once"

# --- a 422: the minimal event once, then an hour without context ----------------------------------------
reset
set ::STATUSES [list 422 201]
REPORT_AUTH_RESULT 1.2.3.4 "" $FULL_TLS
assert {[llength $::BODIES] == 2}                       "a 422 sends the sign-in once more"
assert {[string first tlsContext [lindex $::BODIES 0]] >= 0} "the first event had the context"
assert {[lindex $::BODIES 1] eq $MINIMAL}               "the second is the minimal event"
assert {[latched] == 1}                                 "the context is held back"
assert {[logged "WARNING *rejected the client context*"] == 1} "and the rejection is warned about"
assert {[logged "WARNING *was not accepted*"] == 0}     "the resent result counts as accepted"
advance 3599
assert {[latched] == 1} "the hold lasts to 3599 s"
advance 2
assert {[latched] eq ""} "and ends after an hour"

# During the hold the minimal event goes first, and there is no resend.
reset
set ::STATUSES [list 422 201]
REPORT_AUTH_RESULT 1.2.3.4 "" $FULL_TLS
advance 1800
set ::BODIES [list]
set ::STATUSES [list 201]
REPORT_AUTH_RESULT 1.2.3.4 "" $FULL_TLS
assert {[llength $::BODIES] == 1 && [lindex $::BODIES 0] eq $MINIMAL} "during the hold the minimal event is sent first, once"
# A later 422 does not extend the hour.
advance 1801
assert {[latched] eq ""} "the hour runs from the first 422"
set ::BODIES [list]
set ::STATUSES [list 201]
REPORT_AUTH_RESULT 1.2.3.4 "" $FULL_TLS
assert {[string first tlsContext [lindex $::BODIES 0]] >= 0} "after the hour the context goes again"

# Another connection's 422 set the hold while this request was in flight: the first expiry stands.
reset
set ::STATUSES [list 422 201]
set ::ON_POST { table set -excl "MIDEYE_SHIELD_SIGNIN_CONTEXT_REJECTED" 1 indefinite 1800 }
REPORT_AUTH_RESULT 1.2.3.4 "" $FULL_TLS
advance 1801
assert {[latched] eq ""} "a second 422 does not extend the hold"

# A 422 that the minimal event gets too is not the context's doing.
reset
set ::STATUSES [list 422 422]
REPORT_AUTH_RESULT 1.2.3.4 "" $FULL_TLS
assert {[llength $::BODIES] == 2 && [latched] eq ""} "a 422 on the resend too: one resend, no hold"
assert {[logged "WARNING *was not accepted, status '422'"] == 1} "and it is warned about as a rejected result"

# A 422 with nothing to leave out has nothing to resend.
reset
nothing_known
set ::STATUSES [list 422]
REPORT_AUTH_RESULT 1.2.3.4 "" [list "" "" "" ""]
assert {[llength $::BODIES] == 1 && [latched] eq ""} "a 422 on the minimal event is not resent"

# --- other failures behave as before ---------------------------------------------------------------------
foreach status {400 401 500} {
    reset
    set ::STATUSES [list $status]
    REPORT_AUTH_RESULT 1.2.3.4 "" $FULL_TLS
    assert {[llength $::BODIES] == 1 && [latched] eq ""} "a $status is not resent and holds nothing back"
    assert {[logged "WARNING *was not accepted, status '$status'"] == 1} "a $status is warned about"
}
reset
set ::STATUSES [list throw]
REPORT_AUTH_RESULT 1.2.3.4 "" $FULL_TLS
assert {[llength $::BODIES] == 1 && [latched] eq ""} "a sideband error is not resent"
assert {[logged "WARNING Unable to report*sideband unavailable*"] == 1} "and is logged"

# A lookup that fails means the context goes.
reset
rename table table_real
proc table {args} { error "table unavailable" }
REPORT_AUTH_RESULT 1.2.3.4 "" $FULL_TLS
rename table ""
rename table_real table
assert {[string first tlsContext [lindex $::BODIES 0]] >= 0} "a failed lookup of the hold sends the context"

# --- the session key: a hash of the access session ID, never the ID ------------------------------------------
reset
REPORT_AUTH_RESULT 1.2.3.4 "" $FULL_TLS
set b [lindex $::BODIES 0]
assert {[llength $::BODIES] == 1 && [string first ",\"sessionHash\":\"$SID_HASH\"," $b] >= 0} \
    "the sign-in posts once with the session key: the first 16 bytes of SHA-256 over the session ID"
assert {[regexp {,"sessionHash":"[0-9a-f]{32}",} $b]} "the key is 32 lowercase hex characters"
assert {[string first $::SID $b] < 0 && [string first $::SID [join $::LOGS]] < 0} \
    "the session ID itself is neither sent nor logged"

reset
nothing_known
set ::SID "0c7f2a9d5e3b4816a1f0d9c8b7e6a5d4"
REPORT_AUTH_RESULT 1.2.3.4 "" [list "" "" "" ""]
assert {[llength $::BODIES] == 1 && [lindex $::BODIES 0] eq {{"events":[{"ipAddress":"1.2.3.4","observedAt":"2026-08-14T09:00:00+0200","authentication":{"outcome":"success","method":"password_totp"},"sessionHash":"ae7ed1ecb404136095b5f72bde833715"}]}}} \
    "with only the session ID known, the event is the minimal one and the key"

foreach {sid label} {"" "an empty session ID" THROW "a session ID that cannot be read" deleted "a placeholder session ID" 0c7f2a9d5e3b4816a1f0d9c8b7e6a5dg "a session ID with one character that is not hex"} {
    reset
    set ::SID $sid
    REPORT_AUTH_RESULT 1.2.3.4 "" $FULL_TLS
    set b [lindex $::BODIES 0]
    assert {[llength $::BODIES] == 1 && [string first sessionHash $b] < 0 && [string first {"ja4"} $b] >= 0 && [string first {"ttl":64} $b] >= 0 && [string first userAgent $b] >= 0} \
        "$label: no session key, and the sign-in posts once with the rest"
    reset
    nothing_known
    set ::SID $sid
    REPORT_AUTH_RESULT 1.2.3.4 "" [list "" "" "" ""]
    assert {[llength $::BODIES] == 1 && [lindex $::BODIES 0] eq $MINIMAL} "$label and nothing else known: the minimal event, once"
}

# The key is context: a 422 resends the event without it, and the hold keeps it back.
reset
set ::STATUSES [list 422 201]
REPORT_AUTH_RESULT 1.2.3.4 "" $FULL_TLS
assert {[llength $::BODIES] == 2 && [string first sessionHash [lindex $::BODIES 0]] >= 0 && [string first sessionHash [lindex $::BODIES 1]] < 0} \
    "a 422: the first event has the key, the resend has none"
reset
nothing_known
set ::SID "0c7f2a9d5e3b4816a1f0d9c8b7e6a5d4"
set ::STATUSES [list 422 201]
REPORT_AUTH_RESULT 1.2.3.4 "" [list "" "" "" ""]
assert {[llength $::BODIES] == 2 && [lindex $::BODIES 1] eq $MINIMAL && [latched] == 1} \
    "a 422 on an event whose only context is the key resends the minimal event and holds the key back"
set ::BODIES [list]
set ::STATUSES [list 201]
REPORT_AUTH_RESULT 1.2.3.4 "" [list "" "" "" ""]
assert {[llength $::BODIES] == 1 && [lindex $::BODIES 0] eq $MINIMAL} "during the hold the sign-in goes once, without the key"

# --- MIDEYE_SHIELD_APM hands the traffic iRule's variables over -------------------------------------------
namespace eval ACCESS {
    proc policy {op} { return "MIDEYE_SHIELD-REPORT_AUTH_RESULT" }
    proc session {op dir key args} { return "x" }
}
source [file join [file dirname [info script]] .. iRules MIDEYE_SHIELD_APM.tcl]
rename REPORT_AUTH_RESULT REPORT_AUTH_RESULT_real
set ::CALLS [list]
proc REPORT_AUTH_RESULT {ip by {tls {}}} { lappend ::CALLS [list $ip $by $tls] }
assert {[info exists static::MIDEYE_SHIELD_signin_context]} "COMMON declares that it takes the client context"

set ms_traffic_ja4 "ja4-x"
set ms_traffic_tls_version "TLSv1.3"
uplevel #0 $::EVENT_BODY(ACCESS_POLICY_AGENT_EVENT)
assert {$::CALLS eq [list [list x x [list "ja4-x" "" "TLSv1.3" ""]]]}     "APM: the variables that exist go over in order, a missing one as empty"
assert {![info exists ms_apm_client_tls] && ![info exists ms_apm_var]} "APM: and leaves no variable behind"

# All four set, then one alone: the list keeps the order ja4, ja3, tls_version, alpn. Values that
# look like numbers or are empty go over as they are.
set ms_traffic_ja4 "ja4-x"
set ms_traffic_ja3 "0123456789abcdef0123456789abcdef"
set ms_traffic_tls_version "TLSv1.3"
set ms_traffic_alpn "h2"
set ::CALLS [list]
uplevel #0 $::EVENT_BODY(ACCESS_POLICY_AGENT_EVENT)
assert {$::CALLS eq [list [list x x [list "ja4-x" "0123456789abcdef0123456789abcdef" "TLSv1.3" "h2"]]]} "APM: all four set go over in the order ja4, ja3, tls_version, alpn"
assert {![info exists ms_apm_client_tls] && ![info exists ms_apm_var]} "APM: and leaves no variable behind with all four set"

unset ms_traffic_ja4 ms_traffic_ja3 ms_traffic_tls_version
set ms_traffic_alpn "0010"
set ::CALLS [list]
uplevel #0 $::EVENT_BODY(ACCESS_POLICY_AGENT_EVENT)
assert {$::CALLS eq [list [list x x [list "" "" "" "0010"]]]} "APM: alpn alone is last, and a numeric-looking value keeps its text"

unset ms_traffic_alpn
set ms_traffic_ja3 "ja3-x"
set ms_traffic_alpn "http/1.1"
set ::CALLS [list]
uplevel #0 $::EVENT_BODY(ACCESS_POLICY_AGENT_EVENT)
assert {$::CALLS eq [list [list x x [list "" "ja3-x" "" "http/1.1"]]]} "APM: ja3 and alpn without ja4 and tls_version keep their places"
unset ms_traffic_ja3 ms_traffic_alpn

set ms_traffic_ja4 "ja4-x"
set ms_traffic_tls_version "TLSv1.3"
unset ms_traffic_ja4 ms_traffic_tls_version
set ::CALLS [list]
uplevel #0 $::EVENT_BODY(ACCESS_POLICY_AGENT_EVENT)
assert {$::CALLS eq [list [list x x [list "" "" "" ""]]]} "APM: with no traffic iRule every value is empty"

# A COMMON from before the context takes two arguments and sets no static: one call, with two.
rename REPORT_AUTH_RESULT ""
unset static::MIDEYE_SHIELD_signin_context
set ::CALLS [list]
proc REPORT_AUTH_RESULT {ip by} { lappend ::CALLS [list $ip $by] }
uplevel #0 $::EVENT_BODY(ACCESS_POLICY_AGENT_EVENT)
assert {$::CALLS eq [list [list x x]]} "APM: an older COMMON is called once, with two arguments"

# A COMMON that takes the context is called once, even when the call raises after its work.
rename REPORT_AUTH_RESULT ""
set static::MIDEYE_SHIELD_signin_context 1
set ::CALLS [list]
proc REPORT_AUTH_RESULT {ip by {tls {}}} { lappend ::CALLS [list $ip $by $tls] ; error "late failure" }
set ms_traffic_ja4 "ja4-x"
uplevel #0 $::EVENT_BODY(ACCESS_POLICY_AGENT_EVENT)
assert {$::CALLS eq [list [list x x [list "ja4-x" "" "" ""]]]} "APM: a call that fails after posting is not repeated"

finish
