# JA4 against FoxIO's published vector, JA3 against its own recorded output,
# and the ClientHello parser against the shapes that only turn up in hostile
# traffic.
source [file join [file dirname [info script]] fp_harness.tcl]

# md5 stub sanity against a known vector
binary scan [md5 "abc"] H* md5abc
assert {$md5abc eq "900150983cd24fb0d6963f7d28e17f72"} "md5 stub known vector"
binary scan [sha256 "abc"] H* sha256abc
assert {[string range $sha256abc 0 11] eq "ba7816bf8f01"} "sha256 stub known vector"

set hello [corpus_base]
set hello_list [_PARSE_CLIENTHELLO $hello [string length $hello]]
assert {$hello_list ne ""} "base hello parses"
array set h $hello_list

assert {[llength $h(ciphers_hex)] == 4}  "GREASE cipher stripped (4 of 5 kept)"
assert {$h(has_sni) == 1}                "SNI detected"
assert {$h(ver_2char) eq "13"}           "supported_versions max wins (TLS 1.3)"
assert {$h(alpn_2char) eq "h2"}          "ALPN 2char = first+last char of first proto"
assert {$h(alpn_proto) eq "h2"}          "ALPN first protocol captured"
assert {[llength $h(exts_hex)] == 8}     "8 extensions, none GREASE in base"
assert {[llength $h(curves_dec)] == 3}   "3 curves"
assert {[llength $h(sigalgs_hex)] == 2}  "2 sigalgs"

set ja3 [lindex [_FINGERPRINT_HELLO $hello_list] 0]
assert {[string length $ja3] == 32 && [string is xdigit $ja3]} "JA3 is 32 hex chars"

set ja4 [lindex [_FINGERPRINT_HELLO $hello_list] 1]
assert {[string range $ja4 0 9] eq "t13d0408h2"} "ja4_a: tls1.3, sni, 4 ciphers, 8 exts, alpn h2"
assert {[string length $ja4] == 36} "JA4 length a(10)+_+b(12)+_+c(12)"

# determinism of the full pipeline
set hello2 [corpus_base]
set hl2 [_PARSE_CLIENTHELLO $hello2 [string length $hello2]]
assert {[lindex [_FINGERPRINT_HELLO $hl2] 1] eq $ja4} "JA4 deterministic"

# --- the reference hello ----------------------------------------------------
# corpus_reference rebuilds the hello behind FoxIO's canonical JA4 example, so
# the JA4 below is an external value rather than our own output: it catches a
# change that still hashes plausibly, like SNI reaching the JA4_c digest.
#   t13d1516h2_8daaf6152771_e5627efa2ab1
#   github.com/FoxIO-LLC/ja4, README.md and technical_details/JA4.md
set ref [corpus_reference]
set ref_list [_PARSE_CLIENTHELLO $ref [string length $ref]]
assert {$ref_list ne ""} "reference hello parses"

assert {[lindex [_FINGERPRINT_HELLO $ref_list] 1] eq "t13d1516h2_8daaf6152771_e5627efa2ab1"} \
    "JA4 matches FoxIO's published vector"

# No published JA3 exists for that hello, so this is our own output, recorded.
# It cannot show the JA3 method was read right, only that it has not moved.
assert {[lindex [_FINGERPRINT_HELLO $ref_list] 0] eq "cd08e31494f9531f560d64c695473da9"} \
    "JA3 for the reference hello is unchanged"

# JA3 keys on the legacy client_version, JA4 on supported_versions, so a TLS
# 1.0 legacy version must move the JA3 and leave the JA4 alone. What is being
# pinned is that the two differ, not the JA3 digest itself.
set old [corpus_reference 0x0301]
set old_list [_PARSE_CLIENTHELLO $old [string length $old]]
assert {[lindex [_FINGERPRINT_HELLO $old_list] 0] eq "4aac30c66668d803543f7ccadf41deb7"} \
    "JA3 follows the legacy client_version"
assert {[lindex [_FINGERPRINT_HELLO $old_list] 1] eq "t13d1516h2_8daaf6152771_e5627efa2ab1"} \
    "JA4 ignores the legacy client_version"

# --- vectors inside extensions ----------------------------------------------
proc parse_exts {extlist} {
    set hello [build_hello [base_ciphers] $extlist]
    return [_PARSE_CLIENTHELLO $hello [string length $hello]]
}

# GREASE appears inside supported_groups, sig-algs and supported_versions too,
# not only in the cipher and extension lists.
array set g [parse_exts [list [ext_sni] \
    [mkext 0x000a "[be16 8][be16 0x0a0a][be16 0x001d][be16 0x1a1a][be16 0x0017]"] \
    [mkext 0x000d "[be16 6][be16 0x0a0a][be16 0x0403][be16 0x0804]"] \
    [mkext 0x002b "[be8 6][be16 0x0a0a][be16 0x0304][be16 0x0303]"]]]
assert {[join $g(curves_dec)] eq "29 23"}      "GREASE stripped from supported_groups"
assert {[join $g(sigalgs_hex)] eq "0403 0804"} "GREASE stripped from signature algorithms"
assert {$g(ver_2char) eq "13"}          "GREASE ignored when picking the highest version"

# A vector whose length prefix runs past its own extension contradicts it.
# Read as absent, it would hash a JA3 with no curves or a JA4_c with no
# signature algorithms: stable, confident, wrong. The hello is rejected.
assert {[parse_exts [list [ext_sni] [mkext 0x000a "[be16 100][be16 0x001d]"] [ext_sv]]] eq ""} \
    "a supported_groups vector running past its extension rejects the hello"
assert {[parse_exts [list [ext_sni] [mkext 0x000b "[be8 100][be8 0]"] [ext_sv]]] eq ""} \
    "a point-formats vector running past its extension rejects the hello"
assert {[parse_exts [list [ext_sni] [mkext 0x000d "[be16 100][be16 0x0403]"] [ext_sv]]] eq ""} \
    "a signature_algorithms vector running past its extension rejects the hello"

# A separate bound from the one above: the length prefix is read before any
# entry, so it needs its own check or the read runs into the next extension.
assert {[parse_exts [list [ext_sni] [mkext 0x000a [be8 5]] [ext_sv]]] eq ""} \
    "a supported_groups extension too short for its length prefix rejects the hello"
assert {[parse_exts [list [ext_sni] [mkext 0x000b ""] [ext_sv]]] eq ""} \
    "an empty point-formats extension rejects the hello"

# Bytes the loop cannot read as an extension, inside the block or after it,
# mean the hello contradicts its own length fields.
assert {[parse_exts [list [ext_sni] [ext_sv] "\x00\x00"]] eq ""} \
    "trailing bytes inside the extension block reject the hello"
set trailing [build_hello [base_ciphers] [list [ext_sni] [ext_sv]] A "" 0x0303 "\x00\x00"]
assert {[_PARSE_CLIENTHELLO $trailing [string length $trailing]] eq ""} \
    "bytes after the extension block reject the hello"

# The same shape as the last extension: the prefix runs past the record, the
# read itself fails leaving the length unset, and nothing downstream can catch
# it. The bounds test has to happen first.
set tail [build_hello [base_ciphers] [list [ext_sni] [ext_sv] [mkext 0x000a [be8 5]]]]
set tail_list ""
set threw [catch { set tail_list [_PARSE_CLIENTHELLO $tail [string length $tail]] }]
assert {$threw == 0} "a length prefix running past the record does not throw"
assert {$tail_list eq ""} "a length prefix running past the record rejects the hello"
foreach { label last } [list \
        "point formats"        [mkext 0x000b ""] \
        "signature_algorithms" [mkext 0x000d [be8 5]] \
        "supported_versions"   [mkext 0x002b ""]] {
    set tail [build_hello [base_ciphers] [list [ext_sni] $last]]
    set tail_list "x"
    set threw [catch { set tail_list [_PARSE_CLIENTHELLO $tail [string length $tail]] }]
    assert {$threw == 0 && $tail_list eq ""} \
        "a $label length prefix running past the record rejects the hello"
}

# A GREASE extension TYPE is stripped just like a GREASE cipher. The published
# reference hello happens to carry none, so nothing else pins this.
array set ge [parse_exts [list [mkext 0x2a2a ""] [ext_sni] [ext_curves] [ext_sv]]]
assert {[llength $ge(exts_hex)] == 3}                 "GREASE extension type is stripped"
assert {[lsearch -exact $ge(exts_hex) "2a2a"] < 0}    "GREASE extension type never reaches the list"

# --- JA4 ALPN field ---------------------------------------------------------
# First and last character when both are alphanumeric, otherwise the first and
# last nibble of the hex. ALPN is attacker-controlled, so the fallback matters.
proc alpn_2char {proto} {
    set entry "[be8 [string length $proto]]$proto"
    set hello [build_hello [base_ciphers] [list [ext_sni] [ext_curves] \
        [mkext 0x0010 "[be16 [string length $entry]]$entry"] [ext_sv]]]
    array set h [_PARSE_CLIENTHELLO $hello [string length $hello]]
    return $h(alpn_2char)
}
assert {[alpn_2char "h2"] eq "h2"}       "ALPN h2 uses its own characters"
assert {[alpn_2char "a"] eq "aa"}        "single-character ALPN doubles"
assert {[alpn_2char "-x-"] eq "2d"}      "non-alphanumeric ALPN falls back to hex"
assert {[alpn_2char "\xff\x01"] eq "f1"} "high-byte ALPN falls back to hex"
assert {[alpn_2char ""] eq "00"}         "absent ALPN is 00"

# --- malformed input is rejected, not fingerprinted -------------------------
# A hello whose handshake does not fit its record (fragmented across records,
# or a lying length) must return "" rather than a confident wrong answer.
set truncated [string range $ref 0 [expr { [string length $ref] - 40 }]]
assert {[_PARSE_CLIENTHELLO $truncated [string length $truncated]] eq ""} \
    "truncated ClientHello is rejected"

# A cipher-suite length that runs past the record, inside a handshake whose own
# length is right. The list is read in one binary scan, which past the payload
# sets nothing: the length has to be checked first. 255 entries, so the
# iteration bound does not reject it first.
set base [corpus_base]
set cs_liar [string replace $base 44 45 [be16 0x01fe]]
set cs_liar_list "x"
set threw [catch { set cs_liar_list [_PARSE_CLIENTHELLO $cs_liar [string length $cs_liar]] }]
assert {$threw == 0 && $cs_liar_list eq ""} "a cipher list running past the record rejects the hello"

# A record carrying only the first part of its handshake: the length at offsets
# 6-8 promises more than the record delivers, while everything inside it still
# parses cleanly. Without the length check this is a stable, wrong answer.
binary scan $ref @6H6 hs_hex
set split_rec [string replace $ref 6 8 \
    [binary format H6 [format %06x [expr { [scan $hs_hex %x] + 100 }]]]]
assert {[_PARSE_CLIENTHELLO $split_rec [string length $split_rec]] eq ""} \
    "ClientHello split across records is rejected"

# An extension whose length runs past the extensions block contradicts those
# same length fields. Rejecting the whole parse is what matters here: the
# extensions read before it are a complete-looking list, and stopping there
# yields a stable, confident, wrong JA4.
set bad_ext "[be16 0x000a][be16 200][be16 0x001d]"
set overrun [build_hello [base_ciphers] [list [ext_sni] $bad_ext [ext_sv]]]
assert {[_PARSE_CLIENTHELLO $overrun [string length $overrun]] eq ""} \
    "an extension running past the block rejects the whole hello"

# The vector readers trust the bound they are given, so the block check has
# to hold it inside the record: with the extension and its vector both lying,
# an unchecked read runs off the end of the payload.
set liar [build_hello [base_ciphers] [list [ext_sni] "[be16 0x000a][be16 200][be16 100]"]]
set liar_list "x"
set threw [catch { set liar_list [_PARSE_CLIENTHELLO $liar [string length $liar]] }]
assert {$threw == 0 && $liar_list eq ""} \
    "an extension running past the block is rejected before its vector is read"

# RFC 8446 allows each extension type once. A repeat would have its vector read
# twice and its type counted twice, fingerprinting as something no client sends.
set dup [build_hello [base_ciphers] [list [ext_sni] [ext_curves] [ext_curves] [ext_sv]]]
assert {[_PARSE_CLIENTHELLO $dup [string length $dup]] eq ""} \
    "a repeated extension type rejects the whole hello"

# --- more entries than the iteration bound ------------------------------------
# Every other malformed shape is rejected because a confident wrong fingerprint
# is worse than none. Scale used to be the exception: the list was truncated at
# the bound and hashed anyway, which no other JA4 implementation would agree
# with. These pin that it is rejected instead. many_ciphers and many_u16_ext
# are in fp_harness.tcl.
set big [build_hello [many_ciphers 300] [list [ext_sni] [ext_sv]]]
assert {[_PARSE_CLIENTHELLO $big [string length $big]] eq ""} \
    "more ciphers than the iteration bound rejects the hello"

set ok256 [build_hello [many_ciphers 256] [list [ext_sni] [ext_sv]]]
assert {[_PARSE_CLIENTHELLO $ok256 [string length $ok256]] ne ""} \
    "exactly the iteration bound still parses"

set biggroups [build_hello [base_ciphers] [list [ext_sni] [many_u16_ext 0x000a 300] [ext_sv]]]
assert {[_PARSE_CLIENTHELLO $biggroups [string length $biggroups]] eq ""} \
    "an over-long supported_groups vector rejects the hello"

proc many_u8_ext {type n} {
    set body ""
    for { set i 0 } { $i < $n } { incr i } { append body [be8 [expr { $i % 256 }]] }
    return [mkext $type "[be8 [string length $body]]$body"]
}

# 000b carries single bytes, so its length prefix caps the vector at 255 - the
# bound is reachable only through a prefix that lies about its own content.
set bigfmts [build_hello [base_ciphers] [list [ext_sni] [many_u8_ext 0x000b 255] [ext_sv]]]
assert {[_PARSE_CLIENTHELLO $bigfmts [string length $bigfmts]] ne ""} \
    "a full-length point-formats vector still parses"

set bigsigs [build_hello [base_ciphers] [list [ext_sni] [many_u16_ext 0x000d 300] [ext_sv]]]
assert {[_PARSE_CLIENTHELLO $bigsigs [string length $bigsigs]] eq ""} \
    "an over-long signature_algorithms vector rejects the hello"

# A u8 prefix cannot reach the default bound (255 against 256), so these lower
# it. A vector of one entry over it is rejected; one at it still parses.
proc many_u8_vec_ext {type n} {
    set body ""
    for { set i 0 } { $i < $n } { incr i } { append body [be8 $i] }
    return [mkext $type "[be8 [string length $body]]$body"]
}
proc many_versions_ext {n} {
    set body ""
    for { set i 0 } { $i < $n } { incr i } { append body [be16 [expr { 0x0300 + $i }]] }
    return [mkext 0x002b "[be8 [string length $body]]$body"]
}
set saved_max $static::MIDEYE_SHIELD_traffic_max_iter
set static::MIDEYE_SHIELD_traffic_max_iter 8
assert {[parse_exts [list [ext_sni] [many_u8_vec_ext 0x000b 8] [ext_sv]]] ne ""} \
    "a point-formats vector at the iteration bound parses"
assert {[parse_exts [list [ext_sni] [many_u8_vec_ext 0x000b 9] [ext_sv]]] eq ""} \
    "an over-long point-formats vector rejects the hello"
assert {[parse_exts [list [ext_sni] [many_versions_ext 8]]] ne ""} \
    "a supported_versions vector at the iteration bound parses"
assert {[parse_exts [list [ext_sni] [many_versions_ext 9]]] eq ""} \
    "an over-long supported_versions vector rejects the hello"
set static::MIDEYE_SHIELD_traffic_max_iter $saved_max

# A prefix that lies about its vector, past the extension that holds it.
assert {[parse_exts [list [ext_sni] [mkext 0x002b "[be8 100][be16 0x0304]"]]] eq ""} \
    "a supported_versions vector running past its extension rejects the hello"

# --- every GREASE value, in every list that can carry one ---------------------
# RFC 8701 reserves 16 values, and a client may send any of them in any of
# these lists. Each list below holds one GREASE value beside one real entry, so
# a value that is not dropped shows up next to it.
proc fields {hello} {
    return [_PARSE_CLIENTHELLO $hello [string length $hello]]
}
set leaks(ciphers) ""
set leaks(exts) ""
set leaks(groups) ""
set leaks(versions) ""
set leaks(sigalgs) ""
foreach n {0 1 2 3 4 5 6 7 8 9 a b c d e f} {
    set v "${n}a${n}a"
    set gb [binary format H4 $v]
    array unset f
    array set f [fields [build_hello "$gb[be16 0x1301]" [list [ext_sni] [ext_sv]]]]
    if { [join $f(ciphers_hex)] ne "1301" } { lappend leaks(ciphers) $v }
    array unset f
    array set f [fields [build_hello [base_ciphers] [list [mkext 0x$v ""] [ext_sni] [ext_sv]]]]
    if { [join $f(exts_hex)] ne "0000 002b" } { lappend leaks(exts) $v }
    array unset f
    array set f [fields [build_hello [base_ciphers] [list [ext_sni] [mkext 0x000a "[be16 4]$gb[be16 0x001d]"] [ext_sv]]]]
    if { [join $f(curves_dec)] ne "29" } { lappend leaks(groups) $v }
    # Every GREASE value sorts above 0304, so one left in would be taken as the
    # highest version offered.
    array unset f
    array set f [fields [build_hello [base_ciphers] [list [ext_sni] [mkext 0x002b "[be8 4]$gb[be16 0x0304]"]]]]
    if { $f(ver_2char) ne "13" } { lappend leaks(versions) $v }
    array unset f
    array set f [fields [build_hello [base_ciphers] [list [ext_sni] [mkext 0x000d "[be16 4]$gb[be16 0x0403]"] [ext_sv]]]]
    if { [join $f(sigalgs_hex)] ne "0403" } { lappend leaks(sigalgs) $v }
}
foreach l {ciphers exts groups versions sigalgs} {
    assert {$leaks($l) eq ""} "every GREASE value is dropped from the $l (left in: [expr { $leaks($l) eq "" ? "none" : $leaks($l) }])"
}

# Values that look like GREASE but are not: the two bytes differ, or the low
# nibble is not a.
array unset f
array set f [fields [build_hello "[be16 0x0a1a][be16 0x1a0a][be16 0x0b0b]" [list [ext_sni] \
    [mkext 0x000d "[be16 6][be16 0x0a1a][be16 0x1a0a][be16 0x0b0b]"] [ext_sv]]]]
assert {[join $f(ciphers_hex)] eq "0a1a 1a0a 0b0b"} "ciphers that only look like GREASE stay"
assert {[join $f(sigalgs_hex)] eq "0a1a 1a0a 0b0b"} "signature algorithms that only look like GREASE stay"

# The duplicate check covers GREASE types too: one sent twice is still a
# repeated extension.
assert {[parse_exts [list [mkext 0x0a0a ""] [ext_sni] [mkext 0x0a0a [be8 0]] [ext_sv]]] eq ""} \
    "a repeated GREASE extension type rejects the hello"

# Point formats are single bytes: 0x80 and above are 128-255, not negative.
array unset f
array set f [parse_exts [list [ext_sni] [mkext 0x000b "[be8 3][be8 0][be8 0x80][be8 0xff]"] [ext_sv]]]
assert {[join $f(pointfmts_dec)] eq "0 128 255"} "point formats of 0x80 and above read as 128-255"

# TLS 1.2 allows a hello with no extension block at all.
array unset f
array set f [fields [build_hello_noext [base_ciphers]]]
assert {[join $f(ciphers_hex)] eq "1301 1302 1303 c02f"} "a hello with no extension block parses"
assert {$f(exts_hex) eq "" && $f(curves_dec) eq "" && $f(sigalgs_hex) eq ""} \
    "and it has no extensions, groups or signature algorithms"
assert {$f(ver_2char) eq "12"} "and its version is the legacy one"

# --- recorded browser hellos ------------------------------------------------------
# Each is pinned to the JA4 that tls.browserleaks.com reported for the same
# browser when it was recorded: an external value, like FoxIO's vector above.
set chrome [recorded_hello chrome]
set chrome_list [_PARSE_CLIENTHELLO $chrome [string length $chrome]]
assert {$chrome_list ne ""} "the recorded Chrome hello parses"
assert {[lindex [_FINGERPRINT_HELLO $chrome_list] 1] eq "t13d1517h2_8daaf6152771_cb7bf5808d99"} \
    "and its JA4 is the one browserleaks reported"
array unset f
array set f $chrome_list
assert {[lsearch -exact [join $f(curves_dec)] 4588] >= 0} \
    "and it offers the post-quantum group X25519MLKEM768 (4588)"

finish
