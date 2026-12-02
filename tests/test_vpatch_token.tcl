# A claim token is its prefix, a space and a random number, so two TMMs that give the same
# prefix still hold different tokens, and a caller can read the prefix back.
source [file join [file dirname [info script]] vpatch_harness.tcl]

set tokens [list]
for { set i 0 } { $i < 20 } { incr i } { lappend tokens [_NEW_TOKEN 1786003600] }
assert {[llength [lsort -unique $tokens]] > 1} "the same prefix: the tokens differ"

foreach token $tokens {
    assert {[llength $token] == 2 && [lindex $token 0] == 1786003600 && [regexp {^[0-9]{1,9}$} [lindex $token 1]]} "a token is the prefix, a space and a number below 10^9"
}

assert {[lindex [_NEW_TOKEN "m 77"] 0] eq "m" && [lindex [_NEW_TOKEN "m 77"] 1] == 77} "a prefix of two words is kept whole"

finish
