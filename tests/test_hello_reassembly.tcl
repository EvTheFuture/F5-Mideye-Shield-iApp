# A ClientHello split across TLS records is a known way to hide from a
# fingerprint. CLIENT_DATA puts the records back together and parses the one
# hello; a hello it will not fingerprint is counted, so an operator sees the rate.
# These drive the real event body on a TMM, feeding the bytes as TCP delivers them.
source [file join [file dirname [info script]] tmm_harness.tcl]

tmm_new t
t eval {
    namespace eval TCP {}
    namespace eval IP {}
    set ::RELEASED 0
    set ::COLLECTS [list]
    set ::PAYLOAD  ""
    proc ::TCP::release {}     { incr ::RELEASED }
    proc ::TCP::collect {args} { lappend ::COLLECTS [lindex $args 0] }
    proc ::TCP::payload {args} {
        if { [lindex $args 0] eq "length" } { return [string length $::PAYLOAD] }
        return $::PAYLOAD
    }
    proc ::IP::client_addr {} { return "192.0.2.7" }
    set ::CORPUS [corpus_base]

    # TCP delivers the segments one by one; TCP::collect makes the payload
    # accumulate, so each event sees everything so far. Stops at the release.
    proc deliver {segments} {
        set ::PAYLOAD ""
        set ::RELEASED 0
        set ::COLLECTS [list]
        set ::ms_traffic_ch_pending 1
        foreach v {ms_traffic_ja3 ms_traffic_ja4 ms_traffic_alpn ms_traffic_tls_version} {
            uplevel #0 [list unset -nocomplain $v]
        }
        foreach seg $segments {
            append ::PAYLOAD $seg
            # The body's "return" ends the caller too, so it is caught; an error is not.
            if { [catch { uplevel #0 $::EVENT_BODY(CLIENT_DATA) } err] == 1 } { error $err }
            if { $::RELEASED } { break }
        }
    }

    # The handshake message of a record, cut into records of the given sizes
    # (the last takes what is left).
    proc split_records {rec sizes {type 0x16}} {
        set ver  [string range $rec 1 2]
        set body [string range $rec 5 end]
        set out [list]
        foreach n $sizes {
            lappend out "[be8 $type]$ver[be16 $n][string range $body 0 [expr { $n - 1 }]]"
            set body [string range $body $n end]
        }
        if { $body ne "" } { lappend out "[be8 $type]$ver[be16 [string length $body]]$body" }
        return $out
    }
    proc refused {} {
        if { ![info exists static::MIDEYE_SHIELD_tmm_ti(hello_refused)] } { return -1000 }
        return $static::MIDEYE_SHIELD_tmm_ti(hello_refused)
    }
}
proc d {segments} { t eval [list deliver $segments] }
proc rd {name} {
    if { ![has $name] } { return "<unset>" }
    return [t eval [list set $name]]
}
proc has {name} { return [t eval [list info exists $name]] }
proc refused {} { return [t eval { refused }] }
proc recs {sizes {type 0x16}} { return [t eval [list split_records [t eval { set ::CORPUS }] $sizes $type]] }
set HELLO [t eval { set ::CORPUS }]

# --- one record: the reference ------------------------------------------------
d [list $HELLO]
assert {[rd ::RELEASED] == 1 && [has ::ms_traffic_ja4]} "a one-record hello is fingerprinted and released"
set JA3 [rd ::ms_traffic_ja3]
set JA4 [rd ::ms_traffic_ja4]
set ALPN [rd ::ms_traffic_alpn]
set TLSV [rd ::ms_traffic_tls_version]
assert {[refused] == 0} "and it is not counted as a refusal"

proc same_fingerprint {label} {
    assert {[rd ::RELEASED] == 1}                                           "$label: released"
    assert {[has ::ms_traffic_ja4] && [rd ::ms_traffic_ja4] eq $::JA4}      "$label: the JA4 of the one-record hello"
    assert {[has ::ms_traffic_ja3] && [rd ::ms_traffic_ja3] eq $::JA3}      "$label: the JA3 of the one-record hello"
    assert {[rd ::ms_traffic_alpn] eq $::ALPN && [rd ::ms_traffic_tls_version] eq $::TLSV} "$label: the same ALPN and version"
    assert {[refused] == 0}                                                 "$label: not counted as a refusal"
}

# --- split across records -----------------------------------------------------
d [recs {60}]
same_fingerprint "two records"

d [recs {10 90}]
same_fingerprint "three records"

d [recs {2 3}]
same_fingerprint "a header split in the handshake (2 bytes, then 3)"

# Each record in its own segment, and each cut through a record header.
set joined [join [recs {60}] ""]
d [list [string range $joined 0 2] [string range $joined 3 40] [string range $joined 41 end]]
same_fingerprint "a record header cut by the segments"
d [list [string range $joined 0 4] [string range $joined 5 64] [string range $joined 65 66] [string range $joined 67 end]]
same_fingerprint "the second record's header cut by the segments"

# One byte at a time: the collect must never release early.
set bytes [list]
for { set i 0 } { $i < [string length $joined] } { incr i } { lappend bytes [string index $joined $i] }
d $bytes
same_fingerprint "one byte a segment"

d [list [string range $HELLO 0 2]]
assert {[rd ::RELEASED] == 0 && [rd ::COLLECTS] eq "5"} "a part of the first header asks for the 5 bytes of a header"

# While a record is short the event asks for exactly what it needs and holds.
set recs2 [recs {60}]
d [list [lindex $recs2 0]]
assert {[rd ::RELEASED] == 0}               "the first fragment alone is held"
assert {[rd ::COLLECTS] eq "[expr { [string length [lindex $recs2 0]] + 5 }]"} \
    "it asks for the next record's header"
assert {[rd ::ms_traffic_ch_pending] == 1}  "and the collect stays outstanding"
d [list [lindex $recs2 0] [string range [lindex $recs2 1] 0 20]]
assert {[rd ::RELEASED] == 0}               "a second record still arriving is held"
assert {[rd ::COLLECTS] eq "[string length [join $recs2 ""]]" || [lindex [rd ::COLLECTS] end] == [string length [join $recs2 ""]]} \
    "it asks for the whole second record"

# --- the bounds ---------------------------------------------------------------
# Eight records are the most.
set before [refused]
d [recs {10 10 10 10 10 10 10}]
same_fingerprint "eight records"
d [recs {10 10 10 10 10 10 10 10}]
assert {[rd ::RELEASED] == 1}           "nine records: released"
assert {![has ::ms_traffic_ja4]}        "nine records: no fingerprint"
assert {[refused] == $before + 1}       "nine records: counted as a refusal"

# A split hello over traffic_max_record.
set before [refused]
set big [t eval { build_hello [base_ciphers] [list [ext_sni] [ext_padding 17500]] }]
d [t eval [list split_records $big {9000}]]
assert {[rd ::RELEASED] == 1 && ![has ::ms_traffic_ja4]} "a split hello over the record bound: released, no fingerprint"
assert {[refused] == $before + 1}                         "and counted"

# A hello that fits in two records just under the bound still parses.
set okbig [t eval { build_hello [base_ciphers] [list [ext_sni] [ext_padding 17000]] }]
d [t eval [list split_records $okbig {9000}]]
assert {[rd ::RELEASED] == 1 && [has ::ms_traffic_ja4]} "a split hello inside the bound is fingerprinted"

# Another content type after the first fragment.
set before [refused]
set r [recs {60}]
d [list [lindex $r 0] "\x17[string range $HELLO 1 2]\x00\x04abcd"]
assert {[rd ::RELEASED] == 1 && ![has ::ms_traffic_ja4]} "application data after the first fragment: released, no fingerprint"
assert {[refused] == $before + 1}                         "and counted"

# A handshake type other than ClientHello.
set before [refused]
d [list "\x16[string range $HELLO 1 2]\x00\x06\x02\x00\x00\x02ab"]
assert {[rd ::RELEASED] == 1 && ![has ::ms_traffic_ja4]} "a handshake that is not a ClientHello: released, no fingerprint"
assert {[refused] == $before + 1}                         "and counted"

# --- parses that refuse -------------------------------------------------------
foreach {label hello} [list \
    "257 cipher suites"      [t eval { build_hello [many_ciphers 257] [list [ext_sni]] }] \
    "a byte after the extensions" [t eval { build_hello [base_ciphers] [list [ext_sni]] A "" 0x0303 "\x00" }] \
    "a duplicate extension"  [t eval { build_hello [base_ciphers] [list [ext_sni] [ext_sni]] }]] {
    set before [refused]
    d [list $hello]
    assert {[rd ::RELEASED] == 1 && ![has ::ms_traffic_ja4]} "$label: released, no fingerprint"
    assert {[refused] == $before + 1}                         "$label: counted"
}

# --- not a ClientHello --------------------------------------------------------
set before [refused]
d [list "GET / HTTP/1.1\r\nHost: x\r\n\r\n"]
assert {[rd ::RELEASED] == 1}     "plain HTTP is released"
assert {[refused] == $before}     "and not counted"

# --- a throwing parse is a refusal --------------------------------------------
set before [refused]
t eval {
    rename _PARSE_CLIENTHELLO _PARSE_real
    proc _PARSE_CLIENTHELLO {p n} { error "synthetic failure" }
}
d [list $HELLO]
t eval { rename _PARSE_CLIENTHELLO "" ; rename _PARSE_real _PARSE_CLIENTHELLO }
assert {[rd ::RELEASED] == 1}   "a throwing parse still releases"
assert {[refused] == $before + 1} "and counts as a refusal"

# --- the count reaches GET_STATS ----------------------------------------------
proc stat_of {k} {
    array set s [t eval { GET_STATS }]
    if { ![info exists s($k)] } { return -1000 }
    return $s($k)
}
set n [refused]
assert {$n > 0}                                       "the TMM holds the refusals"
assert {[stat_of stat_traffic_hello_refused] == 0}    "the session table waits for the next second"
advance 1
t eval { set ::CLIENT_IP 203.0.113.9 ; set static::MIDEYE_SHIELD_traffic_max_rate 30 }
t eval { uplevel #0 $::EVENT_BODY(CLIENT_ACCEPTED) }
assert {[stat_of stat_traffic_hello_refused] == $n}   "the next second adds them to GET_STATS"
assert {[refused] == 0}                               "and the TMM starts the second at 0"
assert {[stat_of stat_traffic_shed_conns] == 0}       "without touching the shed counters"
t eval { RESET_STATS }
assert {[stat_of stat_traffic_hello_refused] == 0}    "RESET_STATS zeroes it"

finish
