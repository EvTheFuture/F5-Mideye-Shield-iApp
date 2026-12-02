# The iRule's ClientHello parser against today's, frozen in ref_clienthello.tcl.
# On every input both must give the same verdict, and for a hello both accept
# the same fields, JA3 and JA4: a fingerprint that moves makes a known client
# look new in Shield.
source [file join [file dirname [info script]] fp_harness.tcl]
source [file join [file dirname [info script]] ref_clienthello.tcl]

# Compared by their elements: the parser may leave a space where it dropped
# GREASE. The other fields are strings, ALPN bytes included.
set ::LIST_FIELDS {ciphers_hex exts_hex curves_dec pointfmts_dec sigalgs_hex}

# 1 when both parsers agree on the hello; otherwise 0, with the reason in ::WHY.
# A tail stands for the bytes TCP::payload can hold after the record.
proc same_parse {hello {tail ""}} {
    set n [string length $hello]
    set r [REF_PARSE_CLIENTHELLO $hello$tail $n]
    set b [_PARSE_CLIENTHELLO $hello$tail $n]
    if { $r eq "" || $b eq "" } {
        set ::WHY "reference [expr { $r eq "" ? "rejects" : "accepts" }], iRule [expr { $b eq "" ? "rejects" : "accepts" }]"
        return [expr { $r eq $b }]
    }
    array set rf $r
    array set bf $b
    if { [lsort [array names rf]] ne [lsort [array names bf]] } {
        set ::WHY "field names [lsort [array names rf]] against [lsort [array names bf]]"
        return 0
    }
    foreach f [array names rf] {
        if { [lsearch -exact $::LIST_FIELDS $f] >= 0 } {
            set same [expr { [join $rf($f)] eq [join $bf($f)] }]
        } else {
            set same [expr { $rf($f) eq $bf($f) }]
        }
        if { !$same } {
            set ::WHY "$f: {$rf($f)} against {$bf($f)}"
            return 0
        }
    }
    set fp [_FINGERPRINT_HELLO $b]
    foreach h {JA3 JA4} i {0 1} {
        set want [REF_COMPUTE_$h $r]
        set got  [lindex $fp $i]
        if { $want ne $got } {
            set ::WHY "$h: $want against $got"
            return 0
        }
    }
    return 1
}

proc check {hello label {tail ""}} {
    set ::WHY ""
    set ok [same_parse $hello $tail]
    assert {$ok} "$label[expr { $ok ? "" : " - $::WHY" }]"
}

# --- the corpus, with the real hashes -----------------------------------------
check [corpus_base]                   "the base hello"
check [corpus_reference]              "FoxIO's reference hello"
check [corpus_reference 0x0301]       "the reference hello with a TLS 1.0 legacy version"
check [corpus_chrome]                 "the Chrome-shaped hello"
check [build_hello_noext [base_ciphers]] "a hello with no extension block"
check [recorded_hello chrome]         "the recorded Chrome hello"

# --- the bounds -----------------------------------------------------------------
foreach n {255 256 257} {
    check [build_hello [many_ciphers $n] [list [ext_sni] [ext_sv]]] "$n ciphers"
    check [build_hello [base_ciphers] [list [ext_sni] [many_u16_ext 0x000a $n] [ext_sv]]] \
        "$n supported_groups entries"
    check [build_hello [base_ciphers] [list [ext_sni] [many_u16_ext 0x000d $n] [ext_sv]]] \
        "$n signature_algorithms entries"
    check [build_hello [base_ciphers] [many_exts $n]] "$n extensions"
}

check [build_hello "[be16 0x1301]\x13" [list [ext_sni] [ext_sv]]] "an odd cipher length"
check [build_hello [base_ciphers] [list [ext_sni] [mkext 0x000a "[be16 3][be16 0x001d]\x00"] [ext_sv]]] \
    "an odd supported_groups length"
check [build_hello [base_ciphers] [list [ext_sni] [mkext 0x000d "[be16 3][be16 0x0403]\x08"] [ext_sv]]] \
    "an odd signature_algorithms length"
check [build_hello [base_ciphers] [list [ext_sni] [mkext 0x002b "[be8 3][be16 0x0304]\x03"]]] \
    "an odd supported_versions length"

check [build_hello [be16 0x0a0a] [list [ext_sni] [ext_sv]]] "a cipher list that holds only GREASE"
check [build_hello [base_ciphers] [list [ext_sni] [mkext 0x000a "[be16 2][be16 0x2a2a]"] [ext_sv]]] \
    "a supported_groups list that holds only GREASE"
check [build_hello "" [list [ext_sni] [ext_sv]]] "an empty cipher list"
check [build_hello [base_ciphers] [list [ext_sni] [mkext 0x000a [be16 0]] [ext_sv]]] \
    "an empty supported_groups vector"
foreach { label last } [list "supported_groups" [mkext 0x000a [be8 5]] \
        "point formats" [mkext 0x000b ""] "signature_algorithms" [mkext 0x000d [be8 5]] \
        "supported_versions" [mkext 0x002b ""]] {
    check [build_hello [base_ciphers] [list [ext_sni] $last]] \
        "a $label length prefix running past the record"
}

# --- a payload longer than the record ------------------------------------------
# The start of the next record follows the hello.
set next "\x16\x03\x03\x00\x10[string repeat \x00 16]"
check [corpus_reference] "FoxIO's reference hello, with the next record after it" $next
check [recorded_hello chrome] "the recorded Chrome hello, with the next record after it" $next
check [build_hello [base_ciphers] [list [ext_sni] [ext_sv] [mkext 0x000a [be8 5]]]] \
    "a length prefix running past the record into the next one" $next

# --- damaged hellos ----------------------------------------------------------------
# One to three byte flips, insertions, deletions or truncations per case. Both
# sides get the same stand-in hashes, which equal inputs keep equal: the openssl
# shims start a process per hash and would make this part slow.
rename md5 md5_openssl
rename sha256 sha256_openssl
proc md5 {s}    { return [binary format H* [string repeat [format %08x [zlib crc32 $s]] 4]] }
proc sha256 {s} { return [binary format H* [string repeat [format %08x [zlib crc32 "sha$s"]] 8]] }

expr { srand(589) }
set seeds [list [corpus_base] [corpus_reference] [corpus_reference 0x0301] [corpus_chrome] \
    [recorded_hello chrome]]
set cases 0
set accepted 0
set rejected 0
set first_bad ""
for { set i 0 } { $i < 40000 } { incr i } {
    set h [lindex $seeds [expr { $i % [llength $seeds] }]]
    set k [expr { 1 + int(rand() * 3) }]
    for { set j 0 } { $j < $k } { incr j } {
        set p [expr { int(rand() * [string length $h]) }]
        set byte [binary format c [expr { int(rand() * 256) }]]
        switch [expr { int(rand() * 4) }] {
            0 { set h [string replace $h $p $p $byte] }
            1 { set h [string range $h 0 $p] }
            2 { set h [string replace $h $p $p] }
            3 { set h "[string range $h 0 $p]$byte[string range $h [expr { $p + 1 }] end]" }
        }
    }
    # CLIENT_DATA never hands the parser a record shorter than this.
    if { [string length $h] < 44 } { continue }
    incr cases
    # Every fifth case runs on past the record, with up to 20 bytes.
    set tail ""
    if { $i % 5 == 4 } {
        for { set j [expr { int(rand() * 20) }] } { $j >= 0 } { incr j -1 } {
            append tail [binary format c [expr { int(rand() * 256) }]]
        }
    }
    set ::WHY ""
    if { [catch { set ok [same_parse $h $tail] } err] } {
        set ok 0
        set ::WHY "threw: $err"
    }
    if { !$ok } {
        if { $first_bad eq "" } { binary scan $h H* first_bad; set first_bad "$::WHY; hello $first_bad" }
        continue
    }
    if { [REF_PARSE_CLIENTHELLO $h$tail [string length $h]] eq "" } { incr rejected } else { incr accepted }
}
assert {$first_bad eq "" && $accepted > 0} \
    "damaged hellos: $cases cases, $accepted accepted by both, $rejected rejected by both[expr { $first_bad eq "" ? "" : "; first disagreement: $first_bad" }]"

rename md5 ""
rename sha256 ""
rename md5_openssl md5
rename sha256_openssl sha256

finish
