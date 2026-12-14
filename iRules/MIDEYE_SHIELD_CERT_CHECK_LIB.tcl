# =============================================================================
# iRule   : MIDEYE_SHIELD_CERT_CHECK_LIB
# Version : 0.1.0
# Author  : Mideye
# Date    : 2026-12-10
#
# Purpose
# -------
# Library rule for MIDEYE_SHIELD_CERT_CHECK: the procs that match a
# certificate's names against a host. It holds procs only and is attached to
# no Virtual Server.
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
