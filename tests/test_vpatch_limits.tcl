# The device leaves out a rule past the rule-contract limits (section 8), so
# nothing it compiles or holds grows with what the API sends.
source [file join [file dirname [info script]] vpatch_harness.tcl]

proc rule {id conditions} { return [list $id block reject 0 {} $conditions] }
proc path {match value} { return [list type path match $match value $value] }
proc applied_ids {rules} {
    set ids [list]
    foreach rule [lindex [_SELECT_APPLIED_RULES $rules {}] 0] { lappend ids [lindex $rule 0] }
    return $ids
}
proc left_out {rules} { return [lindex [_SELECT_APPLIED_RULES $rules {}] 1] }

# --- one rule --------------------------------------------------------------------
set p256 /[string repeat a 255]
assert {[left_out [list [rule a [list [path prefix $p256]]]]] == 0} "a 256-byte path value applies"
assert {[left_out [list [rule a [list [path prefix ${p256}a]]]]] == 1} "a 257-byte path value is left out"
assert {[left_out [list [rule a [list [path exact ${p256}a]]]]] == 1} "the path limit holds for every match"

set t128 [string repeat h 128]
foreach key {name value} {
    set ok [list type header.value match exact name x value x]
    set over $ok
    lset ok [expr { [lsearch -exact $ok $key] + 1 }] $t128
    lset over [expr { [lsearch -exact $over $key] + 1 }] ${t128}h
    assert {[left_out [list [rule a [list [path exact /a] $ok]]]] == 0} "a 128-byte $key applies"
    assert {[left_out [list [rule a [list [path exact /a] $over]]]] == 1} "a 129-byte $key is left out"
}

set eight [list [path exact /a]]
for { set i 1 } { $i < 8 } { incr i } { lappend eight [list type query.name name q$i] }
assert {[left_out [list [rule a $eight]]] == 0} "8 conditions apply"
assert {[left_out [list [rule a [linsert $eight end [list type query.name name q8]]]]] == 1} "9 conditions are left out"

assert {[left_out [list [rule a [list [path exact /a] {type method in {GET PUT POST HEAD}}]]]] == 0} "4 methods apply"
assert {[left_out [list [rule a [list [path exact /a] {type method in {GET PUT POST HEAD DELETE}}]]]] == 1} "5 methods are left out"

# --- the whole set ---------------------------------------------------------------
set many [list]
for { set i 1 } { $i <= 101 } { incr i } { lappend many [rule r$i [list [path exact /p$i]]] }
assert {[llength [applied_ids $many]] == 100 && [lindex [applied_ids $many] end] eq "r100"} "the first 100 rules apply"
assert {[left_out $many] == 1} "the 101st rule is left out"

set mixed [list]
for { set i 1 } { $i <= 26 } { incr i } { lappend mixed [rule c$i [list [path contains /c$i]]] }
lappend mixed [rule after [list [path prefix /x]]]
assert {[lsearch -exact [applied_ids $mixed] c25] >= 0 && [lsearch -exact [applied_ids $mixed] c26] < 0} "the 26th contains rule is left out"
assert {[lsearch -exact [applied_ids $mixed] after] >= 0} "a later rule of another match still applies"

set unmet [list [list u block reject 0 {not.declared} [list [path exact /u]]]]
for { set i 1 } { $i <= 100 } { incr i } { lappend unmet [rule r$i [list [path exact /p$i]]] }
assert {[llength [applied_ids $unmet]] == 100} "a rule left out for its capabilities does not count"

finish
