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
# a leading "*." matches exactly one label. The procs that do this are in
# MIDEYE_SHIELD_CERT_CHECK_LIB.
#
# It calls nothing in MIDEYE_SHIELD_COMMON, not even to log: the BIG-IP
# checks every command a proc could run against the event that reaches it,
# and COMMON's logging touches APM commands a server-side SSL event may not.
# =============================================================================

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
        foreach ms_cert_name [call /__partition__/MIDEYE_SHIELD_CERT_CHECK_LIB::_CERT_NAMES [SSL::cert 0]] {
            if { [call /__partition__/MIDEYE_SHIELD_CERT_CHECK_LIB::_NAME_MATCHES $ms_cert_host $ms_cert_name] } {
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
