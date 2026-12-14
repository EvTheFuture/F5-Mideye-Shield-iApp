# =============================================================================
# iRule   : MIDEYE_SHIELD_TRAFFIC_LIB
# Version : 0.1.1
# Author  : Mideye
# Date    : 2026-12-10
#
# Purpose
# -------
# Library rule for MIDEYE_SHIELD_TRAFFIC: the procs that parse a ClientHello,
# build the fingerprints and queue and drain the events. It holds procs only and
# is attached to no Virtual Server. Its procs read statics that
# MIDEYE_SHIELD_TRAFFIC sets in its RULE_INIT: traffic_max_iter, traffic_max_record
# and traffic_forbidden_headers.
#
#
# Provenance
# ----------
# The ClientHello parsing is adapted from f5devcentral/f5-ja4 and redistributed
# under the BSD 3-Clause terms below, which that license requires source
# redistributions to retain. JA3 is reimplemented from Salesforce's published
# method rather than copied. The JA4+ variants (JA4H, JA4S, JA4L, ...) are
# under the separate FoxIO License 1.1 and are not implemented here.
#
#   Copyright (c) 2024, FoxIO
#   All rights reserved.
#   Software: JA4 (TLS client fingerprinting)
#
#   Redistribution and use in source and binary forms, with or without
#   modification, are permitted provided that the following conditions are
#   met:
#
#   * Redistributions of source code must retain the above copyright notice,
#     this list of conditions and the following disclaimer.
#
#   * Redistributions in binary form must reproduce the above copyright
#     notice, this list of conditions and the following disclaimer in the
#     documentation and/or other materials provided with the distribution.
#
#   * Neither the name of FoxIO nor the names of its contributors may be used
#     to endorse or promote products derived from this software without
#     specific prior written permission.
#
#   THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
#   "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
#   LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A
#   PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
#   HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
#   SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED
#   TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
#   PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
#   LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
#   NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
#   SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
# =============================================================================

# ===========================================================================
# P R O C E D U R E S
#
# ENQUEUE_TRAFFIC and REPORT_EVENT may be called from another rule; the names
# that start with an underscore are this rule's own.
# ===========================================================================

# ---------------------------------------------------------------------------
# Keep each query part's name and drop what follows its first "=". A part with
# no "=", or with only "=" after its name (base64 padding), is sent empty.
# Path parameters (";name=value") follow the same rules.
# ---------------------------------------------------------------------------
proc _BLANK_QUERY_VALUES { uri } {
    set q [string first "?" $uri]
    if { $q < 0 } {
        set path $uri
        set query ""
    } else {
        set path [string range $uri 0 [expr { $q - 1 }]]
        set query [string range $uri [expr { $q + 1 }] end]
    }
    if { [string first ";" $path] >= 0 } {
        set segs [list]
        foreach seg [split $path "/"] {
            set s [string first ";" $seg]
            if { $s >= 0 } {
                set params [list]
                foreach part [split [string range $seg [expr { $s + 1 }] end] ";"] {
                    set e [string first "=" $part]
                    if { $e < 0 || [string trim [string range $part [expr { $e + 1 }] end] "="] eq "" } {
                        set part ""
                    } else {
                        set part [string range $part 0 $e]
                    }
                    lappend params $part
                }
                set seg "[string range $seg 0 $s][join $params ";"]"
            }
            lappend segs $seg
        }
        set path [join $segs "/"]
    }
    if { $q < 0 } {
        return $path
    }
    set parts [list]
    foreach part [split $query "&"] {
        set e [string first "=" $part]
        if { $e < 0 || [string trim [string range $part [expr { $e + 1 }] end] "="] eq "" } {
            set part ""
        } else {
            set part [string range $part 0 $e]
        }
        lappend parts $part
    }
    return "$path?[join $parts &]"
}

# ---------------------------------------------------------------------------
# proc: _HEADER_VALUE_CAP
#
# How much of a header's value may be reported, as the last index to keep
# (255 keeps 256 characters), or "" to report the name only. The caller asks
# before fetching the value, so for "" the value is never read at all.
# ---------------------------------------------------------------------------
proc _HEADER_VALUE_CAP { name } {
    switch -- [string tolower $name] {
        "host"            { return 255 }
        "accept-language" { return 255 }
        "sec-ch-ua"          { return 255 }
        "sec-ch-ua-mobile"   { return 255 }
        "sec-ch-ua-platform" { return 255 }
        "signature-agent"    { return 511 }
        "signature-input"    { return 511 }
        "signature"          { return 511 }
        default           { return "" }
    }
}

# ---------------------------------------------------------------------------
# proc: _MAP_HTTP_VERSION
#
# Map an [HTTP::version] value to the Shield API httpVersion enum, or "" when
# it is not one of the accepted values (the field is optional - omit it).
# ---------------------------------------------------------------------------
proc _MAP_HTTP_VERSION { v } {
    switch -- $v {
        "1.0"   { return "HTTP/1.0" }
        "1.1"   { return "HTTP/1.1" }
        "2.0"   { return "HTTP/2" }
        "2"     { return "HTTP/2" }
        "3.0"   { return "HTTP/3" }
        "3"     { return "HTTP/3" }
        default { return "" }
    }
}

# ---------------------------------------------------------------------------
# proc: _MAP_TLS_VERSION
#
# Map a JA4 2-char version code to the Shield API tlsVersion enum, or "" when
# unknown (the field is optional - omit it).
# ---------------------------------------------------------------------------
proc _MAP_TLS_VERSION { v2 } {
    switch -- $v2 {
        "13"    { return "TLSv1.3" }
        "12"    { return "TLSv1.2" }
        "11"    { return "TLSv1.1" }
        "10"    { return "TLSv1.0" }
        default { return "" }
    }
}

# ---------------------------------------------------------------------------
# proc: _ALPN_2CHAR
#
# The JA4 ALPN field: first and last character of the offered protocol, or the
# first and last nibble of its hex encoding when either is outside [0-9A-Za-z].
# "00" when nothing was offered. The range test is explicit because
# `string is alnum` is Unicode-aware and would accept high bytes.
# ---------------------------------------------------------------------------
proc _ALPN_2CHAR { proto } {
    if { [string length $proto] < 1 } { return "00" }

    set first [string index $proto 0]
    set last  [string index $proto end]
    set fb [scan $first %c]
    set lb [scan $last %c]
    set first_ok [expr { ($fb >= 0x30 && $fb <= 0x39) || ($fb >= 0x41 && $fb <= 0x5A) || ($fb >= 0x61 && $fb <= 0x7A) }]
    set last_ok  [expr { ($lb >= 0x30 && $lb <= 0x39) || ($lb >= 0x41 && $lb <= 0x5A) || ($lb >= 0x61 && $lb <= 0x7A) }]
    if { $first_ok && $last_ok } {
        return "${first}${last}"
    }

    binary scan $proto H* hex
    return "[string index $hex 0][string index $hex end]"
}

# ---------------------------------------------------------------------------
# proc: _PARSE_CLIENTHELLO
#
# Parse a fully collected TLS ClientHello record into a name/value list of the
# fields JA3 and JA4 need, with GREASE (RFC 8701) stripped. Returns "" if the
# payload is not a ClientHello or is malformed.
#
# Each list is read whole - one binary scan for its bytes, one scan to split
# them into 4-hex entries, one string map to drop GREASE - because TMM charges
# per command, and an entry-by-entry loop cost about seven an entry (counted in
# tclsh). A list field may keep a space where GREASE was; every reader takes it
# as a list. No regular expressions: one cost about as much as a hundred other
# commands (measured in tclsh).
#
# Adapted from f5devcentral/f5-ja4, extended with the decimal lists JA3 needs.
# ---------------------------------------------------------------------------
proc _PARSE_CLIENTHELLO { payload total_needed } {
    set max $static::MIDEYE_SHIELD_traffic_max_iter
    set map $static::MIDEYE_SHIELD_traffic_grease_map

    # The handshake must fit inside this record. A ClientHello fragmented across
    # records would otherwise fingerprint from its first part - stable, but wrong.
    # The legacy client_version at offset 9 is what JA3 keys on; JA4 takes the
    # supported_versions extension when present.
    binary scan $payload @5cH6H4 handshake_type hs_len_hex ver_hex
    if { ($handshake_type & 0xff) != 0x01 || [scan $hs_len_hex %x] != ($total_needed - 9) } {
        return ""
    }

    # 32-byte random follows the 2-byte version; session id starts at 43.
    if { $total_needed <= 43 } { return "" }
    binary scan $payload @43c sessid_len
    set off [expr { 44 + ($sessid_len & 0xff) }]
    if { $off + 2 > $total_needed } { return "" }

    # A binary scan past the payload sets nothing and does not throw, so every
    # length is checked before the read it covers. A list over max entries,
    # GREASE included, rejects the hello rather than being cut short.
    binary scan $payload @${off}S cs_length
    set cs_length [expr { $cs_length & 0xffff }]
    incr off 2
    if { ($cs_length % 2) != 0 || $off + $cs_length > $total_needed || $cs_length > 2 * $max } {
        return ""
    }
    binary scan $payload @${off}H[expr { 2 * $cs_length }] cs_hex
    set ciphers_hex [string map $map [scan $cs_hex [string repeat %4s [expr { $cs_length / 2 }]]]]
    incr off $cs_length

    if { $off + 1 > $total_needed } { return "" }
    binary scan $payload @${off}c comp_len
    set off [expr { $off + 1 + ($comp_len & 0xff) }]

    set has_sni       0
    set alpn_2char    "00"
    set alpn_proto    ""
    set ver_2char_src $ver_hex
    set exts_all      [list]
    set curves_dec    [list]
    set pointfmts_dec [list]
    set sigalgs_hex   [list]

    # Extensions are optional, but a block that does not end with the record,
    # an extension or vector that runs past its block, or bytes no extension
    # claims, all mean the hello contradicts its own length fields. Reject the
    # whole parse: a partial list still hashes to a confident, stable, wrong
    # fingerprint.
    if { $off + 2 <= $total_needed } {
        binary scan $payload @${off}S ext_total_len
        incr off 2
        set ext_end [expr { $off + ($ext_total_len & 0xffff) }]
        if { $ext_end != $total_needed } { return "" }

        # Only an extension's own length says where the next one starts, so the
        # walk takes one step each. It notes where the extensions the
        # fingerprints read lie, and reads them once the block is known whole.
        set n 0
        while { $off + 4 <= $ext_end && [incr n] <= $max } {
            binary scan $payload @${off}H4S et et_len
            set ds  [expr { $off + 4 }]
            set off [expr { $ds + ($et_len & 0xffff) }]
            lappend exts_all $et
            switch -- $et {
                "0000" { set has_sni 1 }
                "000a" { set span_groups   [list $ds $off] }
                "000b" { set span_formats  [list $ds $off] }
                "000d" { set span_sigalgs  [list $ds $off] }
                "0010" { set span_alpn     [list $ds $off] }
                "002b" { set span_versions [list $ds $off] }
            }
        }
        # Past the bound, or an extension that ran past the block.
        if { $off != $ext_end } { return "" }

        # RFC 8446: an extension type may appear at most once. A hello that
        # repeats one would have its vectors counted twice and fingerprint as
        # something no client sends.
        if { [llength [lsort -unique $exts_all]] != [llength $exts_all] } { return "" }

        if { [info exists span_groups] } {
            foreach { s e } $span_groups break
            if { $s + 2 > $e } { return "" }
            binary scan $payload @${s}S vl
            set vl [expr { $vl & 0xffff }]
            if { ($vl % 2) != 0 || $s + 2 + $vl > $e || $vl > 2 * $max } { return "" }
            binary scan $payload @[expr { $s + 2 }]H[expr { 2 * $vl }] vh
            set groups [string map $map [scan $vh [string repeat %4s [expr { $vl / 2 }]]]]
            set curves_dec [scan [join $groups ""] [string repeat %4x [llength $groups]]]
        }
        # Single bytes, which cannot be GREASE.
        if { [info exists span_formats] } {
            foreach { s e } $span_formats break
            if { $s + 1 > $e } { return "" }
            binary scan $payload @${s}c vl
            set vl [expr { $vl & 0xff }]
            if { $s + 1 + $vl > $e || $vl > $max } { return "" }
            binary scan $payload @[expr { $s + 1 }]H[expr { 2 * $vl }] vh
            set pointfmts_dec [scan $vh [string repeat %2x $vl]]
        }
        if { [info exists span_sigalgs] } {
            foreach { s e } $span_sigalgs break
            if { $s + 2 > $e } { return "" }
            binary scan $payload @${s}S vl
            set vl [expr { $vl & 0xffff }]
            if { ($vl % 2) != 0 || $s + 2 + $vl > $e || $vl > 2 * $max } { return "" }
            binary scan $payload @[expr { $s + 2 }]H[expr { 2 * $vl }] vh
            set sigalgs_hex [string map $map [scan $vh [string repeat %4s [expr { $vl / 2 }]]]]
        }
        if { [info exists span_alpn] } {
            foreach { s e } $span_alpn break
            if { $e - $s >= 4 } {
                binary scan $payload @[expr { $s + 2 }]c alpn_str_len
                set alpn_str_len [expr { $alpn_str_len & 0xff }]
                if { $alpn_str_len > 0 && $alpn_str_len + 3 <= $e - $s } {
                    binary scan $payload @[expr { $s + 3 }]a${alpn_str_len} alpn_proto
                    set alpn_2char [call /__partition__/MIDEYE_SHIELD_TRAFFIC_LIB::_ALPN_2CHAR $alpn_proto]
                }
            }
        }
        # Highest offered version wins; lsort on 4-char hex is numeric order here.
        if { [info exists span_versions] } {
            foreach { s e } $span_versions break
            if { $s + 1 > $e } { return "" }
            binary scan $payload @${s}c vl
            set vl [expr { $vl & 0xff }]
            if { ($vl % 2) != 0 || $s + 1 + $vl > $e || $vl > 2 * $max } { return "" }
            binary scan $payload @[expr { $s + 1 }]H[expr { 2 * $vl }] vh
            set offered [string map $map [scan $vh [string repeat %4s [expr { $vl / 2 }]]]]
            if { [llength $offered] > 0 } {
                set ver_2char_src [lindex [lsort $offered] end]
            }
        }
    } elseif { $off != $total_needed } {
        return ""
    }

    switch $ver_2char_src {
        "0304"  { set ver_2char "13" }
        "0303"  { set ver_2char "12" }
        "0302"  { set ver_2char "11" }
        "0301"  { set ver_2char "10" }
        "0300"  { set ver_2char "s3" }
        default { set ver_2char "00" }
    }

    # TMM has no `dict`, so the fields come back as a flat name/value list the
    # caller reloads with `array set`. The transport is always TCP ("t"): this
    # iRule fingerprints from TCP::collect, so QUIC ("q") cannot occur here.
    return [list ver_hex $ver_hex ver_2char $ver_2char tprt "t" has_sni $has_sni \
        alpn_2char $alpn_2char alpn_proto $alpn_proto ciphers_hex $ciphers_hex \
        exts_hex [string map $map $exts_all] curves_dec $curves_dec \
        pointfmts_dec $pointfmts_dec sigalgs_hex $sigalgs_hex]
}

# ---------------------------------------------------------------------------
# proc: _FINGERPRINT_HELLO
#
# What CLIENT_DATA keeps of a parsed hello, from one load of its list:
# {ja3 ja4 ver_2char alpn_proto}.
#
# JA3 = MD5( SSLVersion,Ciphers,Extensions,EllipticCurves,ECPointFormats )
# Each list is decimal, '-'-joined, GREASE already removed, original order
# preserved (JA3 does not sort). The five fields are ','-joined. One scan turns
# a whole hex list into decimals.
#
# JA4 = JA4_a _ JA4_b _ JA4_c, per the FoxIO JA4 spec (BSD-3 core method).
#   a: transport + TLS version + SNI(d/i) + cipher count + ext count + ALPN 2-char
#   b: sha256(comma-joined hex ciphers, sorted) truncated to 12
#   c: sha256(sorted hex exts excluding 0000/0010 _ original-order sig algs)[:12]
# ---------------------------------------------------------------------------
proc _FINGERPRINT_HELLO { hello_list } {
    array set hello $hello_list
    set cl $hello(ciphers_hex)
    set el $hello(exts_hex)
    set ciphers [join [scan [join $cl ""] [string repeat %4x [llength $cl]]] "-"]
    set exts    [join [scan [join $el ""] [string repeat %4x [llength $el]]] "-"]

    set ja3_str "[scan $hello(ver_hex) %x],${ciphers},${exts},[join $hello(curves_dec) "-"],[join $hello(pointfmts_dec) "-"]"
    binary scan [md5 $ja3_str] H* ja3

    set cc [llength $cl]
    if { $cc > 99 } { set cc 99 }
    set ec [llength $el]
    if { $ec > 99 } { set ec 99 }
    if { $hello(has_sni) } { set sni "d" } else { set sni "i" }

    set ja4_a "$hello(tprt)$hello(ver_2char)${sni}[format %02d%02d $cc $ec]$hello(alpn_2char)"

    if { $cc == 0 } {
        set ja4_b "000000000000"
    } else {
        binary scan [sha256 [join [lsort $cl] ","]] H12 ja4_b
    }

    # Each entry is 4 hex characters between spaces, so string map can only
    # match a whole one.
    set ext_str  [join [lsort [string map {0000 {} 0010 {}} $el]] ","]
    set siga_str [join $hello(sigalgs_hex) ","]
    if { $ext_str eq "" && $siga_str eq "" } {
        set ja4_c "000000000000"
    } else {
        if { $siga_str ne "" } {
            set hash_input "${ext_str}_${siga_str}"
        } else {
            set hash_input $ext_str
        }
        binary scan [sha256 $hash_input] H12 ja4_c
    }

    return [list $ja3 "${ja4_a}_${ja4_b}_${ja4_c}" $hello(ver_2char) $hello(alpn_proto)]
}

# ---------------------------------------------------------------------------
# proc: ENQUEUE_TRAFFIC
#
# Hand one event to this TMM's buffer in MIDEYE_SHIELD_EVENT_BUFFER, named
# MIDEYE_SHIELD_TRAFFIC and sized by the traffic_* settings. Returns what
# _ENQUEUE_EVENT_DEFERRED returns. The POST is left to CLIENT_CLOSED below.
# ---------------------------------------------------------------------------
proc ENQUEUE_TRAFFIC { event_json } {
    call /__partition__/MIDEYE_SHIELD_EVENT_BUFFER::_ENQUEUE_EVENT_DEFERRED "MIDEYE_SHIELD_TRAFFIC" $event_json \
        $static::MIDEYE_SHIELD_traffic_batch_size \
        $static::MIDEYE_SHIELD_traffic_flush_interval \
        $static::MIDEYE_SHIELD_traffic_max_buffer
}

# ---------------------------------------------------------------------------
# proc: REPORT_EVENT
#
# Assemble one event from the list pend HTTP_REQUEST built - {ep hp dp src
# seen}: the top-level members, the httpContext members, the destination
# members, the source member, the SEEN key - add the response
# status, and enqueue it. One list, unpacked here, so no caller can pass the
# two member lists in the wrong order.
#
# The status goes inside httpContext, else inside destination.
# The API refuses a context that names nothing, so a status alone never
# creates one. An event over traffic_max_event bytes is dropped, not trimmed.
#
# seen is the client's seen key when this event carries its full fingerprint,
# else empty. It is marked only once the event is queued: the API joins the
# client's JA4-only events to the entry this one creates, so none of them may
# reach it first. See _NOTE_FULL_QUEUED. jkey is the key of a JA4-only event, else empty
# (also when the list is the five-member one of an earlier version): once
# queued, it is recorded against the key. See _ADD_TO_JA4_LIST.
# ---------------------------------------------------------------------------
proc REPORT_EVENT { pend status } {
    foreach { ep hp dp src seen jkey } $pend break
    if { $status ne "" } {
        if { [llength $hp] > 0 } {
            lappend hp "\"statusCode\":$status"
        } elseif { [llength $dp] > 0 } {
            lappend dp "\"statusCode\":$status"
        }
    }
    if { [llength $hp] > 0 } {
        lappend ep "\"httpContext\":\{[join $hp ,]\}"
    }
    if { [llength $dp] > 0 } {
        lappend ep "\"destination\":\{[join $dp ,]\}"
    }
    if { $src ne "" } { lappend ep $src }
    set event "\{[join $ep ,]\}"

    if { [string length $event] <= $static::MIDEYE_SHIELD_traffic_max_event } {
        set r [call /__partition__/MIDEYE_SHIELD_TRAFFIC_LIB::ENQUEUE_TRAFFIC $event]
        if { $seen ne "" } {
            call /__partition__/MIDEYE_SHIELD_TRAFFIC_LIB::_NOTE_FULL_QUEUED $seen [lindex $r 0]
        } elseif { $jkey ne "" } {
            call /__partition__/MIDEYE_SHIELD_TRAFFIC_LIB::_ADD_TO_JA4_LIST $jkey [lindex $r 0]
        }
        if { [lindex $r 1] ne "" } {
            call /__partition__/MIDEYE_SHIELD_TRAFFIC_LIB::_FLUSHED [lindex $r 1]
        }
    } else {
        call /__partition__/MIDEYE_SHIELD_COMMON::LOG_DEBUG "traffic-intel: oversized event dropped ([string length $event] bytes)"
    }
}

# ---------------------------------------------------------------------------
# proc: _FULL_SENT_RECENTLY
#
# Whether the client "key" may go by its JA4 alone: it sent its full
# fingerprint less than five minutes ago, and either this TMM queued it, so
# what follows queues behind it, or the API has it. This TMM's mark comes
# first; failing that, the box mark in MIDEYE_SHIELD_TRAFFIC_SEEN, of which
# this TMM then keeps a copy, so it looks a client up once. A mark is the
# second it ends: one more than five minutes ahead was set before the clock
# stepped back.
# ---------------------------------------------------------------------------
proc _FULL_SENT_RECENTLY { key } {
    set NOW [clock seconds]
    if { [info exists static::MIDEYE_SHIELD_tmm_seen($key)] } {
        set LEFT [expr { $static::MIDEYE_SHIELD_tmm_seen($key) - $NOW }]
        if { $LEFT > 0 && $LEFT <= 300 } { return 1 }
    }
    # A lookup that throws means no mark, so the caller sends the full event.
    set END ""
    catch { set END [table lookup -notouch -subtable "MIDEYE_SHIELD_TRAFFIC_SEEN" $key] }

    # 1 from a TRAFFIC before 0.2.4 marks an event that may not have reached
    # the API yet. One further ahead was set before the clock stepped back.
    if { ![string is integer -strict $END] || $END - $NOW <= 0 || $END - $NOW > 300 } { return 0 }
    call /__partition__/MIDEYE_SHIELD_TRAFFIC_LIB::_SET_TMM_MARK $key $END
    return 1
}

# ---------------------------------------------------------------------------
# proc: _SET_TMM_MARK
#
# Set this TMM's mark for "key", ending at the second "end". The marks are
# emptied after 10,000 inserts, as the score copies are: a lost mark costs a
# box lookup, or a full event sent again. Counted, as sizing the array walks it.
# ---------------------------------------------------------------------------
proc _SET_TMM_MARK { key end } {
    if { ![info exists static::MIDEYE_SHIELD_tmm_seen_n] || [incr static::MIDEYE_SHIELD_tmm_seen_n] > 10000 } {
        catch { unset static::MIDEYE_SHIELD_tmm_seen }
        set static::MIDEYE_SHIELD_tmm_seen_n 1
    }
    set static::MIDEYE_SHIELD_tmm_seen($key) $end
}

# ---------------------------------------------------------------------------
# proc: _NOTE_FULL_QUEUED
#
# This TMM queued the full event of the client "key" as its event number
# "seq", 0 when the buffer dropped it. Marked here, so the client's later
# events on this TMM queue behind it. The box mark waits until the API
# accepts the batch: see _FLUSHED. A COMMON before 0.9.26 shares one buffer
# between every TMM and returns no number, so the box mark is set now, as it
# was then, with the end every TMM can read.
# ---------------------------------------------------------------------------
proc _NOTE_FULL_QUEUED { key seq } {
    if { ![string is integer -strict $seq] } {
        table set -subtable "MIDEYE_SHIELD_TRAFFIC_SEEN" $key [expr { [clock seconds] + 300 }] 300 300
    } elseif { $seq > 0 } {
        set END [expr { [clock seconds] + 300 }]
        call /__partition__/MIDEYE_SHIELD_TRAFFIC_LIB::_SET_TMM_MARK $key $END
        set static::MIDEYE_SHIELD_tmm_mark($seq) [list $END $key]
        call /__partition__/MIDEYE_SHIELD_TRAFFIC_LIB::_OPEN_JA4_LIST $key
    }
}

# ---------------------------------------------------------------------------
# proc: _OPEN_JA4_LIST
#
# A full event of the client "key" is queued and not yet accepted, so its
# JA4-only events rely on it: open the list that records their numbers. The
# lists are emptied after 10,000 inserts, as the marks are, and a list emptied
# away is a client with nothing pending, so its events go as they did before.
# Counted, as sizing the array walks it.
# ---------------------------------------------------------------------------
proc _OPEN_JA4_LIST { key } {
    if { ![info exists static::MIDEYE_SHIELD_tmm_orph_n] || [incr static::MIDEYE_SHIELD_tmm_orph_n] > 10000 } {
        catch { unset static::MIDEYE_SHIELD_tmm_orph }
        set static::MIDEYE_SHIELD_tmm_orph_n 1
    }
    if { ![info exists static::MIDEYE_SHIELD_tmm_orph($key)] } { set static::MIDEYE_SHIELD_tmm_orph($key) [list] }
}

# ---------------------------------------------------------------------------
# proc: _ADD_TO_JA4_LIST
#
# This TMM queued a JA4-only event of the client "key" as number "seq": add it
# to the client's list, if that is open. A lost full event drops the events on
# it: see _FLUSHED. Counted and emptied as _OPEN_JA4_LIST does; the add that
# finds the lists emptied away is not recorded.
# ---------------------------------------------------------------------------
proc _ADD_TO_JA4_LIST { key seq } {
    if { ![string is integer -strict $seq] || $seq < 1 || ![info exists static::MIDEYE_SHIELD_tmm_orph($key)] } { return }
    if { ![info exists static::MIDEYE_SHIELD_tmm_orph_n] || [incr static::MIDEYE_SHIELD_tmm_orph_n] > 10000 } {
        catch { unset static::MIDEYE_SHIELD_tmm_orph }
        set static::MIDEYE_SHIELD_tmm_orph_n 1
        return
    }
    lappend static::MIDEYE_SHIELD_tmm_orph($key) $seq
}

# ---------------------------------------------------------------------------
# proc: _FLUSHED
#
# Act on what a flush of this TMM's buffer returned,
# "<accepted> <first> <last>", for each full event numbered up to last.
# Accepted: set the box mark, ending when the mark did. Lost: clear this
# TMM's mark, so the client's next connection sends its full fingerprint
# again. One numbered below first was taken by a flush whose result was
# lost, and counts as lost.
# A lost full event also drops the client's JA4-only events recorded by
# _ADD_TO_JA4_LIST and numbered above last, through COMMON's _DROP_BUFFERED; the API
# would count them against another client. Those numbered up to last were in
# this result's batch. An accepted one just clears its records, so its
# client's JA4-only events go. A COMMON before 0.9.34 has no _DROP_BUFFERED:
# the call throws inside its catch and they go, as they did.
# Anything else, as from a COMMON before 0.9.26, changes nothing.
# ---------------------------------------------------------------------------
proc _FLUSHED { res } {
    if { [scan $res "%d %d %d" OK FIRST LAST] != 3 } { return }
    set NOW [clock seconds]
    # Setting a box mark can suspend this event, and another result may run
    # meanwhile: phase 1 takes this result's marks and records, and the drops
    # follow, with nothing to suspend it. Only the table sets below can.
    set SET [list]
    set DONE [list]
    foreach N [array names static::MIDEYE_SHIELD_tmm_mark] {
        set KEY [lindex $static::MIDEYE_SHIELD_tmm_mark($N) 1]
        if { $N > $LAST } { set STILL($KEY) 1 ; continue }
        set END [lindex $static::MIDEYE_SHIELD_tmm_mark($N) 0]
        unset static::MIDEYE_SHIELD_tmm_mark($N)
        lappend DONE $KEY
        if { !$OK || $N < $FIRST } {
            set LOST($KEY) 1
            if { [info exists static::MIDEYE_SHIELD_tmm_seen($KEY)] } { unset static::MIDEYE_SHIELD_tmm_seen($KEY) }
        } elseif { $END - $NOW > 0 && $END - $NOW <= 300 } {
            lappend SET $KEY $END
        }
    }

    # A client with a full event queued further on keeps its pending records.
    set GONE [list]
    foreach KEY $DONE {
        if { ![info exists static::MIDEYE_SHIELD_tmm_orph($KEY)] } { continue }
        set KEEP [list]
        foreach S $static::MIDEYE_SHIELD_tmm_orph($KEY) {
            if { $S <= $LAST } { continue }
            if { [info exists LOST($KEY)] } { lappend GONE $S } else { lappend KEEP $S }
        }
        if { [info exists STILL($KEY)] } {
            set static::MIDEYE_SHIELD_tmm_orph($KEY) $KEEP
        } else {
            unset static::MIDEYE_SHIELD_tmm_orph($KEY)
        }
    }
    foreach S $GONE {
        catch { call /__partition__/MIDEYE_SHIELD_EVENT_BUFFER::_DROP_BUFFERED "MIDEYE_SHIELD_TRAFFIC" $S }
    }
    foreach { KEY END } $SET {
        table set -subtable "MIDEYE_SHIELD_TRAFFIC_SEEN" $KEY $END [expr { $END - $NOW }] [expr { $END - $NOW }]
    }
}

# ---------------------------------------------------------------------------
# proc: _START_BUDGET_SECOND
#
# Start this TMM's budget for the second "now", run by the first event of a
# second. The ending second's shed counts are added to the session table and
# warned about, at most one warning every 10 seconds for the box. A missing
# traffic_max_rate (a COMMON before 0.9.26) is no limit; an invalid one is 30.
# The state is reset before any table command, which can suspend the event: a
# connection that runs meanwhile counts into the new second, not the old.
# The ending second's fields are read one by one: a missing one reads as 0.
# ---------------------------------------------------------------------------
proc _START_BUDGET_SECOND { now } {
    foreach F { sec max conns shed_conns shed_reqs hello_refused } {
        set O($F) 0
        catch { set O($F) $static::MIDEYE_SHIELD_tmm_ti($F) }
    }
    set SC     $O(shed_conns)
    set SR     $O(shed_reqs)
    set RF     $O(hello_refused)
    set OLDMAX $O(max)

    if { ![info exists static::MIDEYE_SHIELD_tmm_ti_ip_n] } { set static::MIDEYE_SHIELD_tmm_ti_ip_n 0 }
    # Marks set under a later clock would read as recent for as long as it was ahead.
    if { $now < $O(sec) } {
        catch { unset static::MIDEYE_SHIELD_tmm_ti_ip }
        set static::MIDEYE_SHIELD_tmm_ti_ip_n 0
    } elseif { [incr static::MIDEYE_SHIELD_tmm_ti_ip_n $O(conns)] > 10000 } {
        catch { unset static::MIDEYE_SHIELD_tmm_ti_ip }
        set static::MIDEYE_SHIELD_tmm_ti_ip_n 0
    }

    set MAX 0
    if { [info exists static::MIDEYE_SHIELD_traffic_max_rate] } {
        set MAX 30
        set V $static::MIDEYE_SHIELD_traffic_max_rate
        if { [string is integer -strict $V] && [scan $V %d N] == 1 && $N >= 0 } { set MAX $N }
    }

    set static::MIDEYE_SHIELD_tmm_ti(sec)        $now
    set static::MIDEYE_SHIELD_tmm_ti(max)        $MAX
    set static::MIDEYE_SHIELD_tmm_ti(conns)      0
    set static::MIDEYE_SHIELD_tmm_ti(reqs)       0
    set static::MIDEYE_SHIELD_tmm_ti(shed_conns) 0
    set static::MIDEYE_SHIELD_tmm_ti(shed_reqs)  0
    set static::MIDEYE_SHIELD_tmm_ti(hello_refused) 0

    # Not allowed to throw: this runs inside CLIENT_ACCEPTED.
    if { $RF > 0 } {
        catch {
            table add -subtable "MIDEYE_SHIELD" "stat_traffic_hello_refused" 0 indefinite indefinite
            table incr -subtable "MIDEYE_SHIELD" "stat_traffic_hello_refused" $RF
        }
    }

    if { $SC > 0 || $SR > 0 } {
        # Not allowed to throw: this runs inside CLIENT_ACCEPTED.
        catch {
            foreach { KEY N } [list stat_traffic_shed_conns $SC stat_traffic_shed_requests $SR] {
                if { $N > 0 } {
                    table add -subtable "MIDEYE_SHIELD" $KEY 0 indefinite indefinite
                    table incr -subtable "MIDEYE_SHIELD" $KEY $N
                }
            }
            call /__partition__/MIDEYE_SHIELD_COMMON::_LOG_THROTTLED "traffic_shed" "warning" \
                "traffic-intel: shed $SC connection(s) and $SR request(s) in one second on one TMM, over its budget of $OLDMAX a second"
        }
    }
}

# ---------------------------------------------------------------------------
# proc: _TAKE_REQUEST_BUDGET
#
# Take one request from this TMM's budget for the second "now", starting that
# second first if no event has. Returns 1 when the request is past the budget:
# it is counted as shed, and the caller builds no event for it.
# ---------------------------------------------------------------------------
proc _TAKE_REQUEST_BUDGET { now } {
    if { $static::MIDEYE_SHIELD_tmm_ti(sec) != $now } {
        call /__partition__/MIDEYE_SHIELD_TRAFFIC_LIB::_START_BUDGET_SECOND $now
    }
    if { [incr static::MIDEYE_SHIELD_tmm_ti(reqs)] > $static::MIDEYE_SHIELD_tmm_ti(max) } {
        incr static::MIDEYE_SHIELD_tmm_ti(shed_reqs)
        return 1
    }
    return 0
}

# ---------------------------------------------------------------------------
# proc: _WARN_THROTTLED
#
# Log msg as a warning through COMMON's _LOG_THROTTLED, at most once in 10
# seconds per key: a fault that stands fails every request. A COMMON without
# _LOG_THROTTLED, as upstream 1.0.5's, logs each one. Never throws: the
# callers are event handlers.
# ---------------------------------------------------------------------------
proc _WARN_THROTTLED { key msg } {
    if { [catch { call /__partition__/MIDEYE_SHIELD_COMMON::_LOG_THROTTLED $key warning $msg }] } {
        catch { call /__partition__/MIDEYE_SHIELD_COMMON::LOG_WARNING $msg }
    }
}

# ---------------------------------------------------------------------------
# proc: _DRAIN_SHARED_BUFFER
#
# A COMMON before 0.9.26 kept one traffic buffer for every TMM, in the
# session table. After an upgrade, what it still holds joins this TMM's
# buffer, 1000 events at a time, under that buffer's own lock: a rule on a
# connection open since the upgrade may flush it too. Called after a flush
# the API accepted. Emptied, it costs that flush one lookup.
#
# It never flushes. It stops after the event that makes the TMM's buffer due,
# at the first one the buffer drops, and while the TMM backs off. The event it
# stops at stays in the old buffer with the rest; the next flush's drain takes
# up from the cursor.
# ---------------------------------------------------------------------------
proc _DRAIN_SHARED_BUFFER {} {
    set SUB "MIDEYE_SHIELD_TRAFFIC"
    set OLD [table lookup -subtable $SUB "seq"]
    if { $OLD eq "" } { return }

    # While the TMM backs off after a refused POST nothing is due, so the drain
    # would fill the buffer to its cap and crowd out live events: the old
    # events wait. An error, such as an EVENT_BUFFER without _HELD, counts as held.
    if { [catch { call /__partition__/MIDEYE_SHIELD_EVENT_BUFFER::_HELD $SUB "backoff" 60 } H] || $H } { return }

    set TTL [expr { int($static::MIDEYE_SHIELD_api_timeout / 1000) + 5 }]
    set K   [table incr -subtable $SUB "ticket"]
    table add -subtable $SUB "flush_lock" $K $TTL $TTL
    if { [table lookup -subtable $SUB "flush_lock"] ne $K } { return }

    set START [table lookup -subtable $SUB "cursor"]
    if { $START eq "" } { set START 0 }
    set TOP $OLD
    if { $TOP - $START > 1000 } { set TOP [expr { $START + 1000 }] }

    # MOVED is the last old event stored. Empty slots count as lost only once
    # an event behind them is moved: one past the last may still be an event.
    set MOVED $START
    set I     $START
    set EMPTY 0
    set LOST  0
    set STOP  0
    while { $I < $TOP && !$STOP } {
        if { [catch { call /__partition__/MIDEYE_SHIELD_EVENT_BUFFER::_HELD $SUB "backoff" 60 } H] || $H } {
            set STOP 1
            continue
        }
        set E [table lookup -subtable $SUB "evt_[incr I]"]
        if { $E eq "" } {
            incr EMPTY
            continue
        }
        set R [call /__partition__/MIDEYE_SHIELD_EVENT_BUFFER::_BUFFER_EVENT $SUB $E \
            $static::MIDEYE_SHIELD_traffic_batch_size \
            $static::MIDEYE_SHIELD_traffic_flush_interval \
            $static::MIDEYE_SHIELD_traffic_max_buffer]
        if { [scan $R "%d %d" S D] != 2 } {
            set STOP 1
        } elseif { $S == 0 } {
            # Not dropped, only left in the old buffer for the next drain.
            incr static::MIDEYE_SHIELD_tmm_buf($SUB,dropped) -1
            set STOP 1
        } else {
            set MOVED $I
            incr LOST $EMPTY
            set EMPTY 0
            if { $D } { set STOP 1 }
        }
    }
    if { !$STOP } {
        set MOVED $TOP
        incr LOST $EMPTY
    }

    # The lock lapsed while this drain was suspended. If no drain took it, take
    # it again and settle, provided the old buffer is still there and its cursor
    # where this drain began. Another drain's ticket on it, or a cursor or an
    # emptied buffer it left, leaves the settling to it.
    set L [table lookup -subtable $SUB "flush_lock"]
    if { $L eq "" } {
        set K [table incr -subtable $SUB "ticket"]
        table add -subtable $SUB "flush_lock" $K $TTL $TTL
        if { [table lookup -subtable $SUB "flush_lock"] ne $K } { return }
        set C [table lookup -subtable $SUB "cursor"]
        if { $C eq "" } { set C 0 }
        if { [table lookup -subtable $SUB "seq"] eq "" || $C != $START } {
            table delete -subtable $SUB "flush_lock"
            return
        }
    } elseif { $L ne $K } {
        return
    }

    # What the old buffer dropped at its cap, and the slots found empty.
    set DROPPED [table lookup -subtable $SUB "dropped"]
    if { [string is integer -strict $DROPPED] } { incr LOST $DROPPED }
    table delete -subtable $SUB "dropped"
    if { $LOST > 0 } {
        call /__partition__/MIDEYE_SHIELD_COMMON::LOG_WARNING "traffic-intel: the shared buffer of an earlier version lost $LOST event(s)"
    }

    # Emptied, the buffer is deleted, so the next flush finds no "seq".
    set SEQ [table lookup -subtable $SUB "seq"]
    if { $MOVED == $SEQ } {
        table delete -subtable $SUB "seq"
        table delete -subtable $SUB "cursor"
    } elseif { $SEQ ne "" } {
        # Forward only: the lock may have lapsed and another drain gone further.
        set C [table lookup -subtable $SUB "cursor"]
        if { $C eq "" || $MOVED > $C } {
            table set -subtable $SUB "cursor" $MOVED indefinite indefinite
        }
    }

    # After the cursor: a drain that starts meanwhile finds each event or is past it.
    for { set I [expr { $START + 1 }] } { $I <= $MOVED } { incr I } {
        table delete -subtable $SUB "evt_$I"
    }
    if { [table lookup -subtable $SUB "flush_lock"] eq $K } {
        table delete -subtable $SUB "flush_lock"
    }
}
