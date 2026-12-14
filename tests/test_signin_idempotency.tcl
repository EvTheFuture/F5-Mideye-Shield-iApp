# Each sign-in report sends an Idempotency-Key: the API drops a report whose
# content it has seen, and two failed sign-ins of one user from one address in
# one second have the same content. The key is made once per call and goes on
# the resend after a 422 too; it never contains the access session ID.
source [file join [file dirname [info script]] common_harness.tcl]

proc LOG_WARNING {args} { lappend ::LOGS "WARNING [lindex $args 0]" }
proc LOG_INFO    {args} { lappend ::LOGS "INFO [lindex $args 0]" }
proc LOG_DEBUG   {args} { lappend ::LOGS "DEBUG [lindex $args 0]" }
proc _GET_VALID_TOKEN {} { return "tok-123" }
proc _BUILD_HSSR_ARGS {varname method uri {token ""} {extra {}}} {
    upvar 1 $varname a
    set a [list -method $method -uri $uri -headers $extra]
}
proc http_req {reqargs} {
    array set o $reqargs
    lappend ::BODIES $o(-body)
    lappend ::HEADERS $o(-headers)
    set status [lindex $::STATUSES 0]
    if { [llength $::STATUSES] > 1 } { set ::STATUSES [lrange $::STATUSES 1 end] }
    return $status
}

set ::SESSION(session.custom.shield.reason) "invalid_password"
set ::SESSION(session.custom.shield.method) ""
set ::SESSION(session.logon.last.username)  "alice"
set ::SESSION(session.user.agent)           "Mozilla/5.0 (test)"
set ::SID "0c7f2a9d5e3b4816a1f0d9c8b7e6a5d4"
namespace eval ACCESS {
    proc session {op args} {
        if { $op eq "sid" } {
            if { $::SID eq "THROW" } { error "no access session" }
            return $::SID
        }
        return $::SESSION([lindex $args 1])
    }
}
# What the key is made from, as the iRule passed it.
proc sha256 {s} {
    lappend ::HASHED $s
    if { $::SHA_THROW } { error "no sha256" }
    return [binary format H* [lindex [exec openssl dgst -sha256 -r << $s] 0]]
}
proc sha512 {s} { return [binary format H* [lindex [exec openssl dgst -sha512 -r << $s] 0]] }
set static::MIDEYE_SHIELD_api_base_url "https://shield.example.com/api"
set static::MIDEYE_SHIELD_username_salt "pepper"

proc reset {} {
    array unset ::TBL
    array unset ::TBL_EXP
    set ::LOGS    [list]
    set ::BODIES  [list]
    set ::HEADERS [list]
    set ::HASHED  [list]
    set ::STATUSES [list 201]
    set ::SHA_THROW 0
    set ::SID "0c7f2a9d5e3b4816a1f0d9c8b7e6a5d4"
}
proc key_of {headers} {
    array set h $headers
    if { [info exists h(Idempotency-Key)] } { return $h(Idempotency-Key) }
    return "NONE"
}
set TLS [list "t13d201100_2b729b4bf6f3_36bf25f296df" "" "TLSv1.3" "h2"]

# --- the header: signin- and 32 lowercase hex characters --------------------------
reset
REPORT_AUTH_RESULT 1.2.3.4 "" $TLS
assert {[llength $::HEADERS] == 1}                              "one POST"
assert {[regexp {^signin-[0-9a-f]{32}$} [key_of [lindex $::HEADERS 0]]]} "the key is signin- and 32 lowercase hex characters"
assert {[llength [lindex $::HEADERS 0]] == 2}                   "and it is the only extra header"

# --- two reports with the same content in the same second get two keys -------------
reset
REPORT_AUTH_RESULT 1.2.3.4 "" $TLS
REPORT_AUTH_RESULT 1.2.3.4 "" $TLS
assert {[lindex $::BODIES 0] eq [lindex $::BODIES 1]} "the two bodies are byte for byte equal"
assert {[key_of [lindex $::HEADERS 0]] ne [key_of [lindex $::HEADERS 1]]} "and their keys differ"

# --- a 422: the resend carries the key of the first POST -----------------------------
reset
set ::STATUSES [list 422 201]
REPORT_AUTH_RESULT 1.2.3.4 "" $TLS
assert {[llength $::HEADERS] == 2 && [string first tlsContext [lindex $::BODIES 0]] >= 0 && [string first tlsContext [lindex $::BODIES 1]] < 0} \
    "a 422 sends the minimal event once more"
assert {[regexp {^signin-} [key_of [lindex $::HEADERS 0]]] && [key_of [lindex $::HEADERS 0]] eq [key_of [lindex $::HEADERS 1]]} \
    "with the same key"
set first [key_of [lindex $::HEADERS 1]]
set ::STATUSES [list 201]
REPORT_AUTH_RESULT 1.2.3.4 "" $TLS
assert {[key_of [lindex $::HEADERS 2]] ne $first} "the next call makes a new key"

# --- the session ID is hashed, never sent or logged -----------------------------------
reset
set ::STATUSES [list 422 201]
REPORT_AUTH_RESULT 1.2.3.4 "" $TLS
assert {[string first $::SID [join $::HEADERS]] < 0 && [string first $::SID [join $::LOGS]] < 0} "the key and the logs do not contain the session ID"
# The key's hash is the last one: the session hash of the body comes first.
set KEYIN [lindex $::HASHED end]
assert {[string first $::SID $KEYIN] == 0 && [string first "1.2.3.4 invalid_password" $KEYIN] > 0}     "the session ID, the clock, a random number, the address and the reason go into the hash"
assert {[regexp {^[0-9a-f]{32} [0-9]* [0-9]+ 1\.2\.3\.4 invalid_password$} [string map [list $::SID [string repeat 0 32]] $KEYIN]]}     "in that order"

# --- no usable session ID: the key is still made from the other parts -------------------
foreach {sid label} {"" "an empty session ID" THROW "a session ID that cannot be read" deleted "a placeholder session ID" 0c7f2a9d5e3b4816a1f0d9c8b7e6a5dg "a session ID that is not hex"} {
    reset
    set ::SID $sid
    REPORT_AUTH_RESULT 1.2.3.4 "" $TLS
    assert {[llength $::BODIES] == 1 && [regexp {^signin-[0-9a-f]{32}$} [key_of [lindex $::HEADERS 0]]]} "$label: the report goes with a key"
    assert {[string first $sid [lindex $::HASHED end]] != 0 || $sid eq ""} "$label: it is not hashed in"
}

# --- the hash step throws: the report still goes, with no key ------------------------------
reset
set ::SHA_THROW 1
REPORT_AUTH_RESULT 1.2.3.4 "" $TLS
assert {[llength $::BODIES] == 1 && [key_of [lindex $::HEADERS 0]] eq "NONE"} "a hash that throws sends the report with no key"

# --- the body is what it was ------------------------------------------------------------------
reset
set ::SESSION(session.user.agent) ""
set ::SESSION(session.logon.last.username) ""
set ::SID ""
set ::VIRTUAL_NAME ""
REPORT_AUTH_RESULT 1.2.3.4 "" [list "" "" "" ""]
assert {[lindex $::BODIES 0] eq {{"events":[{"ipAddress":"1.2.3.4","observedAt":"2026-08-14T09:00:00+0200","authentication":{"outcome":"invalid_password"}}]}}}     "the key is a header only: the body is the minimal event"

finish
