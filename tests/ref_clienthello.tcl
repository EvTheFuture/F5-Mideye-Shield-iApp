# =============================================================================
# ref_clienthello.tcl - today's ClientHello parser, frozen as the reference.
#
# MIDEYE_SHIELD_TRAFFIC's parser before the bulk parse. It defines what
# "unchanged" means: the parser in the iRule must give the same verdict,
# fields, JA3 and JA4 on every input. Never edit it. The procs are renamed
# REF_*, and their calls go to the REF_* copies.
#
# The parsing is adapted from f5devcentral/f5-ja4, under these terms:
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

proc REF_ALPN_2CHAR { proto } {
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

proc REF_U16_VECTOR { payload off limit len_bytes } {
    if { $off + $len_bytes > $limit } { return "REJECT" }
    if { $len_bytes == 1 } {
        binary scan $payload @${off}c vec_len
        set vec_len [expr { $vec_len & 0xff }]
    } else {
        binary scan $payload @${off}S vec_len
        set vec_len [expr { $vec_len & 0xffff }]
    }

    set pos [expr { $off + $len_bytes }]
    set end [expr { $pos + $vec_len }]
    if { ($vec_len % 2) != 0 || $end > $limit } { return "REJECT" }

    set out  [list]
    set iter 0
    while { $pos + 2 <= $end } {
        if { [incr iter] > $static::MIDEYE_SHIELD_traffic_max_iter } { return "REJECT" }
        binary scan $payload @${pos}H4 entry_hex
        set entry [scan $entry_hex %x]
        incr pos 2
        if { ($entry & 0x0f0f) == 0x0a0a && (($entry >> 8) & 0xff) == ($entry & 0xff) } { continue }
        lappend out $entry_hex
    }
    return $out
}

proc REF_U8_VECTOR { payload off limit } {
    if { $off + 1 > $limit } { return "REJECT" }
    binary scan $payload @${off}c vec_len
    set vec_len [expr { $vec_len & 0xff }]

    set pos [expr { $off + 1 }]
    set end [expr { $pos + $vec_len }]
    if { $end > $limit } { return "REJECT" }

    set out     [list]
    set u8_iter 0
    while { $pos < $end } {
        # Defensive only: a 1-byte length prefix caps this at 255 entries, so the
        # bound is not reachable unless max_iter drops below that.
        if { [incr u8_iter] > $static::MIDEYE_SHIELD_traffic_max_iter } { return "REJECT" }
        binary scan $payload @${pos}c entry
        lappend out [expr { $entry & 0xff }]
        incr pos
    }
    return $out
}

proc REF_PARSE_CLIENTHELLO { payload total_needed } {
    binary scan $payload @5c handshake_type
    set handshake_type [expr { $handshake_type & 0xff }]
    if { $handshake_type != 0x01 } {
        return ""
    }

    # The handshake must fit inside this record. A ClientHello fragmented across
    # records would otherwise fingerprint from its first part - stable, but wrong.
    binary scan $payload @6H6 hs_len_hex
    if { [scan $hs_len_hex %x] != ($total_needed - 9) } {
        return ""
    }

    # Legacy client_version at offset 9 (JA3 keys on this; JA4 overrides it
    # from the supported_versions extension when present).
    binary scan $payload @9H4 ver_hex

    # 32-byte random follows the 2-byte version; session id starts at 43.
    set off 43
    if { $off >= $total_needed } { return "" }
    binary scan $payload @${off}c sessid_len
    set sessid_len [expr { $sessid_len & 0xff }]
    set off [expr { $off + 1 + $sessid_len }]
    if { $off + 2 > $total_needed } { return "" }

    binary scan $payload @${off}S cs_length
    set cs_length [expr { $cs_length & 0xffff }]
    incr off 2
    if { ($cs_length % 2) != 0 || $off + $cs_length > $total_needed } {
        return ""
    }
    set cs_end [expr { $off + $cs_length }]
    set ciphers_hex [list]
    set cs_iter 0
    while { $off < $cs_end } {
        if { [incr cs_iter] > $static::MIDEYE_SHIELD_traffic_max_iter } { return "" }
        binary scan $payload @${off}H4 cs_hex
        set cs_int [scan $cs_hex %x]
        incr off 2
        if { ($cs_int & 0x0f0f) == 0x0a0a && (($cs_int >> 8) & 0xff) == ($cs_int & 0xff) } {
            continue
        }
        lappend ciphers_hex $cs_hex
    }
    set off $cs_end

    if { $off + 1 > $total_needed } { return "" }
    binary scan $payload @${off}c comp_len
    set comp_len [expr { $comp_len & 0xff }]
    set off [expr { $off + 1 + $comp_len }]

    set has_sni       0
    set alpn_2char    "00"
    set alpn_proto    ""
    # Always TCP: this iRule fingerprints from TCP::collect, so QUIC ("q")
    # cannot occur here.
    set ja4_tprt      "t"
    set ver_2char_src $ver_hex
    set exts_hex      [list]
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
        set ext_total_len [expr { $ext_total_len & 0xffff }]
        incr off 2
        if { $off + $ext_total_len == $total_needed } {
            set ext_end [expr { $off + $ext_total_len }]
            set ext_iter 0
            while { $off + 4 <= $ext_end } {
                if { [incr ext_iter] > $static::MIDEYE_SHIELD_traffic_max_iter } { return "" }
                binary scan $payload @${off}H4 et_hex
                set et_int [scan $et_hex %x]
                incr off 2
                binary scan $payload @${off}S et_len
                set et_len [expr { $et_len & 0xffff }]
                incr off 2
                set data_start $off
                if { $data_start + $et_len > $ext_end } { return "" }

                # RFC 8446: an extension type may appear at most once. A hello
                # that repeats one would have its vectors counted twice and
                # fingerprint as something no client sends.
                if { [info exists ext_seen($et_hex)] } { return "" }
                set ext_seen($et_hex) 1

                if { ($et_int & 0x0f0f) == 0x0a0a && (($et_int >> 8) & 0xff) == ($et_int & 0xff) } {
                    set off [expr { $data_start + $et_len }]
                    continue
                }
                lappend exts_hex $et_hex
                switch $et_hex {
                    "0000" {
                        set has_sni 1
                    }
                    "000a" {
                        set vec [REF_U16_VECTOR \
                            $payload $data_start [expr { $data_start + $et_len }] 2]
                        if { $vec eq "REJECT" } { return "" }
                        foreach curve $vec { lappend curves_dec [scan $curve %x] }
                    }
                    "000b" {
                        set vec [REF_U8_VECTOR \
                            $payload $data_start [expr { $data_start + $et_len }]]
                        if { $vec eq "REJECT" } { return "" }
                        foreach fmt $vec { lappend pointfmts_dec $fmt }
                    }
                    "000d" {
                        set vec [REF_U16_VECTOR \
                            $payload $data_start [expr { $data_start + $et_len }] 2]
                        if { $vec eq "REJECT" } { return "" }
                        foreach sigalg $vec { lappend sigalgs_hex $sigalg }
                    }
                    "0010" {
                        if { $et_len >= 4 } {
                            binary scan $payload @[expr {$data_start + 2}]c alpn_str_len
                            set alpn_str_len [expr { $alpn_str_len & 0xff }]
                            if { $alpn_str_len > 0 && $alpn_str_len + 3 <= $et_len } {
                                binary scan $payload @[expr {$data_start + 3}]a${alpn_str_len} alpn_proto
                                set alpn_2char [REF_ALPN_2CHAR $alpn_proto]
                            }
                        }
                    }
                    "002b" {
                        # Highest offered version wins; lsort on 4-char hex is
                        # numeric order here.
                        set vec [REF_U16_VECTOR \
                            $payload $data_start [expr { $data_start + $et_len }] 1]
                        if { $vec eq "REJECT" } { return "" }
                        set offered [lsort $vec]
                        if { [llength $offered] > 0 } {
                            set ver_2char_src [lindex $offered end]
                        }
                    }
                }
                set off [expr { $data_start + $et_len }]
            }
            if { $off != $ext_end } { return "" }
        } else {
            return ""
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
    # caller reloads with `array set`. List-valued fields round-trip intact.
    set out(ver_hex)       $ver_hex
    set out(ver_2char)     $ver_2char
    set out(tprt)          $ja4_tprt
    set out(has_sni)       $has_sni
    set out(alpn_2char)    $alpn_2char
    set out(alpn_proto)    $alpn_proto
    set out(ciphers_hex)   $ciphers_hex
    set out(exts_hex)      $exts_hex
    set out(curves_dec)    $curves_dec
    set out(pointfmts_dec) $pointfmts_dec
    set out(sigalgs_hex)   $sigalgs_hex
    return [array get out]
}

proc REF_COMPUTE_JA3 { hello_list } {
    array set hello $hello_list
    set parts [list]
    foreach h $hello(ciphers_hex) { lappend parts [scan $h %x] }
    set ciphers [join $parts "-"]

    set parts [list]
    foreach h $hello(exts_hex) { lappend parts [scan $h %x] }
    set exts [join $parts "-"]

    set curves [join $hello(curves_dec) "-"]
    set fmts   [join $hello(pointfmts_dec) "-"]
    set ver    [scan $hello(ver_hex) %x]

    set ja3_str "${ver},${ciphers},${exts},${curves},${fmts}"
    binary scan [md5 $ja3_str] H* out
    return $out
}

proc REF_COMPUTE_JA4 { hello_list } {
    array set hello $hello_list
    set cl $hello(ciphers_hex)
    set el $hello(exts_hex)
    set sal $hello(sigalgs_hex)

    set cc [llength $cl]
    if { $cc > 99 } { set cc 99 }
    set ec [llength $el]
    if { $ec > 99 } { set ec 99 }
    if { $hello(has_sni) } { set sni "d" } else { set sni "i" }

    set ja4_a "$hello(tprt)$hello(ver_2char)${sni}[format %02d $cc][format %02d $ec]$hello(alpn_2char)"

    set cipher_str [join [lsort $cl] ","]
    if { $cipher_str eq "" } {
        set ja4_b "000000000000"
    } else {
        binary scan [sha256 $cipher_str] H* ch
        set ja4_b [string range $ch 0 11]
    }

    set ext_for_hash [list]
    foreach e $el {
        if { $e ne "0000" && $e ne "0010" } { lappend ext_for_hash $e }
    }
    set ext_str  [join [lsort $ext_for_hash] ","]
    set siga_str [join $sal ","]
    if { $siga_str ne "" } {
        set hash_input "${ext_str}_${siga_str}"
    } else {
        set hash_input $ext_str
    }
    if { $ext_str eq "" && $siga_str eq "" } {
        set ja4_c "000000000000"
    } else {
        binary scan [sha256 $hash_input] H* eh
        set ja4_c [string range $eh 0 11]
    }

    return "${ja4_a}_${ja4_b}_${ja4_c}"
}
