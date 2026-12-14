# MIDEYE_SHIELD_CERT_CHECK: the helper refuses a server whose certificate
# does not name the host the sideband asked for.
source [file join [file dirname [info script]] common_harness.tcl]

set ::LOGS [list]
proc log {facility msg} { lappend ::LOGS $msg }

namespace eval HTTP { proc host {} { return $::HOST } }
namespace eval SSL  { proc cert {i} { return "leaf" } }
namespace eval X509 {
    proc extensions {cert} { return $::EXTENSIONS }
    proc subject {cert}    { return $::SUBJECT }
}
proc reject {} { set ::REJECTED 1 }

source [file join [file dirname [info script]] .. iRules MIDEYE_SHIELD_CERT_CHECK_LIB.tcl]
source [file join [file dirname [info script]] .. iRules MIDEYE_SHIELD_CERT_CHECK.tcl]

# The text X509::extensions gives for a certificate with a SAN.
proc san {args} {
    set dns [list]
    foreach n $args { lappend dns "DNS:$n" }
    return "X509v3 Key Usage: critical Digital Signature X509v3 Subject Alternative Name: [join $dns {, }] X509v3 Basic Constraints: CA:FALSE"
}

proc handshake {host extensions {subject "CN=unused"}} {
    set ::HOST       $host
    set ::EXTENSIONS $extensions
    set ::SUBJECT    $subject
    set ::REJECTED   0
    uplevel #0 $::EVENT_BODY(HTTP_REQUEST)
    uplevel #0 $::EVENT_BODY(SERVERSSL_HANDSHAKE)
    return [expr { !$::REJECTED }]
}

assert {[handshake shield.prod.mideye.com [san *.prod.mideye.com]]} "a wildcard covers one label"
assert {[handshake login.prod.mideye.com:443 [san *.prod.mideye.com]]} "the port in Host is ignored"
assert {[handshake Shield.Prod.Mideye.com [san *.PROD.mideye.com]]} "names compare case-insensitively"
assert {[handshake api.example.com [san other.example.com api.example.com]]} "any SAN entry may match"
assert {![handshake evil.example.net [san *.prod.mideye.com]]} "a certificate for another name is refused"
assert {![handshake a.b.prod.mideye.com [san *.prod.mideye.com]]} "a wildcard does not cover two labels"
assert {![handshake prod.mideye.com [san *.prod.mideye.com]]} "a wildcard does not cover the bare domain"
assert {![handshake shield.prod.mideye.com.evil.net [san *.prod.mideye.com]]} "a suffix of the host is not a match"
assert {[handshake api.example.com "X509v3 Key Usage: critical" "C=SE, CN=api.example.com"]} \
    "the CN counts when there is no SAN"
assert {![handshake api.example.com [san other.example.com] "CN=api.example.com"]} \
    "the CN does not count when there is a SAN"
assert {[llength $::LOGS] > 0 && [string match "*does not name 'api.example.com'*" [lindex $::LOGS end]]} \
    "a refusal is logged with the host"

# A handshake can come before any request: the variable the log line reads does not exist yet.
unset -nocomplain ::ms_cert_host
set ::LOGS     [list]
set ::REJECTED 0
set ::EXTENSIONS [san api.example.com]
set ::SUBJECT    "CN=unused"
assert {[catch { uplevel #0 $::EVENT_BODY(SERVERSSL_HANDSHAKE) } err] == 0} "a handshake with no request before it raises no error"
assert {$::REJECTED == 1 && [string match "*does not name ''*" [lindex $::LOGS end]]}     "and is refused with a log line"
set ::HOST api.example.com
uplevel #0 $::EVENT_BODY(HTTP_REQUEST)
set ::REJECTED 0
uplevel #0 $::EVENT_BODY(SERVERSSL_HANDSHAKE)
uplevel #0 $::EVENT_BODY(SERVERSSL_HANDSHAKE)
assert {!$::REJECTED} "a later handshake on the connection is checked against the last host"

rename X509::extensions ""
proc X509::extensions {cert} { error "no certificate" }
assert {![handshake shield.prod.mideye.com ""]} "a certificate that cannot be read is refused"

finish
