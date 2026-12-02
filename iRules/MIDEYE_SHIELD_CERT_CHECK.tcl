# =============================================================================
# iRule   : MIDEYE_SHIELD_CERT_CHECK
# Version : 0.1.2
# Author  : Mideye
# Date    : 2026-11-26
#
# Purpose
# -------
# Checks that the Shield API's TLS certificate names the host the sideband
# asked for. It belongs on the HSSR helper Virtual Server, after the helper
# iRule, with a Server SSL profile that verifies the chain (peer-cert-mode
# require against a CA bundle). When the iApp installs the helper it sets up
# both; for a helper of your own, attach it yourself.
#
# A verified chain alone accepts any publicly trusted certificate, whatever
# name it is for. On a mismatch the connection is reset before the request
# goes out, so no credential leaves the box, and Shield fails open.
#
# Names are matched as RFC 6125 describes: the certificate's DNS
# subjectAltNames, or its subject CN when it has none, case-insensitively;
# a leading "*." matches exactly one label.
#
# It calls nothing in MIDEYE_SHIELD_COMMON, not even to log: the BIG-IP
# checks every command a proc could run against the event that reaches it,
# and COMMON's logging touches APM commands a server-side SSL event may not.
# =============================================================================

# ---------------------------------------------------------------------------
# proc: _NAME_MATCHES
#
# 1 if host is covered by the certificate name pattern, else 0.
# ---------------------------------------------------------------------------
proc _NAME_MATCHES { host pattern } {
    set host    [string tolower $host]
    set pattern [string tolower $pattern]

    if { [string range $pattern 0 1] ne "*." } {
        return [expr { $host eq $pattern }]
    }

    # *.example.com covers a.example.com, not example.com or a.b.example.com.
    set dot [string first "." $host]
    if { $dot < 1 } {
        return 0
    }
    return [expr { [string range $host [expr { $dot + 1 }] end] eq [string range $pattern 2 end] }]
}

# ---------------------------------------------------------------------------
# proc: _CERT_NAMES
#
# The DNS names a certificate is for: its subjectAltName DNS entries, or its
# subject CN when it has none.
# ---------------------------------------------------------------------------
proc _CERT_NAMES { cert } {
    set names [list]
    foreach {match name} [regexp -all -inline {DNS:([^,\s]+)} [X509::extensions $cert]] {
        lappend names $name
    }
    if { [llength $names] == 0 && [regexp {CN\s*=\s*([^,/]+)} [X509::subject $cert] -> cn] } {
        lappend names [string trim $cn]
    }
    return $names
}

when HTTP_REQUEST {
    # The host the request is for, which the helper also sends as SNI.
    set ms_cert_host [lindex [split [HTTP::host] ":"] 0]
}

when SERVERSSL_HANDSHAKE {
    # A handshake can come before any request; the log line reads this.
    if { ![info exists ms_cert_host] } {
        set ms_cert_host ""
    }
    set ms_cert_ok 0
    catch {
        foreach ms_cert_name [call /__partition__/MIDEYE_SHIELD_CERT_CHECK::_CERT_NAMES [SSL::cert 0]] {
            if { [call /__partition__/MIDEYE_SHIELD_CERT_CHECK::_NAME_MATCHES $ms_cert_host $ms_cert_name] } {
                set ms_cert_ok 1
                break
            }
        }
    }

    if { !$ms_cert_ok } {
        log local0.error "MIDEYE_SHIELD: the Shield API's certificate does not name '$ms_cert_host'; refusing the connection"
        reject
    }
}
