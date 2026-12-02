# What a ClientHello costs to parse, counted in Tcl commands. TMM spends about
# 1k cycles on each command (measured on a lab BIG-IP), and the parse runs on
# every TLS connection, so the count is how a parser change is judged before
# the box can measure it.
source [file join [file dirname [info script]] fp_harness.tcl]
source [file join [file dirname [info script]] ref_clienthello.tcl]

# The commands one hello costs, as CLIENT_DATA spends them: the parse, JA3, JA4
# (the reference has them as two procs, each loading the hello; ours is one).
proc cost {prefix hello} {
    set n [string length $hello]
    set c0 [info cmdcount]
    set h [${prefix}PARSE_CLIENTHELLO $hello $n]
    if { $prefix eq "_" } {
        _FINGERPRINT_HELLO $h
    } else {
        ${prefix}COMPUTE_JA3 $h
        ${prefix}COMPUTE_JA4 $h
    }
    return [expr { [info cmdcount] - $c0 }]
}

# Today's parser ran about 1,030 commands on the reference hello and 1,100 on
# the Chrome-shaped one.
set ref [cost _ [corpus_reference]]
assert {$ref <= 500} "FoxIO's reference hello costs at most 500 commands (tclsh count, not cycles): $ref"
set chrome [cost _ [corpus_chrome]]
assert {$chrome <= 520} "the Chrome-shaped hello costs at most 520 commands (tclsh count, not cycles): $chrome"

# The limits bound what a hostile hello can cost. At every one of them at once,
# the parser must cost no more than today's did.
set hostile [build_hello [many_ciphers 256] [concat [many_exts 255] [list [many_u16_ext 0x000d 256]]]]
assert {[_PARSE_CLIENTHELLO $hostile [string length $hostile]] ne ""} \
    "a hello at every bound still parses"
set now [cost _ $hostile]
set was [cost REF_ $hostile]
assert {$now <= $was} "and costs no more commands than today's parser: $now against $was"

# A regular expression is one command but costs as much as about a hundred
# (measured in tclsh), so the count above cannot see one. None may be used.
foreach p {_PARSE_CLIENTHELLO _FINGERPRINT_HELLO} {
    assert {![regexp {regexp|regsub} [info body $p]]} "$p uses no regular expression"
}

finish
