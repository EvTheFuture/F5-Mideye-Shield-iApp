# The virtual-patching lookups compare strings. No regexp pattern is built from
# a rule value: on TMOS 21.1 such a pattern of about 130 values crashed TMM
# while it compiled, and catch does not stop that.
source [file join [file dirname [info script]] filter_event_harness.tcl]

# Every pattern given to regexp or regsub, recorded before the real command runs.
set ::PATTERNS [list]
proc record_pattern {args} {
    set i 0
    while { $i < [llength $args] && [string match -* [lindex $args $i]] } {
        set option [lindex $args $i]
        incr i
        if { $option eq "--" } {
            break
        }
        if { $option eq "-start" } {
            incr i
        }
    }
    lappend ::PATTERNS [lindex $args $i]
}
rename ::regexp ::regexp_unwrapped
proc ::regexp {args} {
    record_pattern {*}$args
    return [uplevel 1 [linsert $args 0 ::regexp_unwrapped]]
}
rename ::regsub ::regsub_unwrapped
proc ::regsub {args} {
    record_pattern {*}$args
    return [uplevel 1 [linsert $args 0 ::regsub_unwrapped]]
}
proc patterns_with_a_value {} {
    set out [list]
    foreach pattern $::PATTERNS {
        if { [string first zq7 $pattern] >= 0 } {
            lappend out $pattern
        }
    }
    return $out
}

# Values full of characters that mean something in a regexp.
set PRE {/zq7p.(a)+*|^$}
set SUF {/zq7s.[b]{2}}
set CON {/zq7c(+)}
proc hold_three {} {
    fresh_tmm
    hold_json_rules [list \
        [json_rule vp-0001 block [list [c_path prefix $::PRE]]] \
        [json_rule vp-0002 block [list [c_path suffix $::SUF]]] \
        [json_rule vp-0003 block [list [c_path contains $::CON]]]]
}

# --- the lookup -----------------------------------------------------------------
hold_three
foreach {label resolved waypoints wanted} [list \
    "a prefix value" [list "${PRE}/x"] {} {0} \
    "a prefix value as a waypoint" [list /other] [list $PRE] {0} \
    "suffix and contains values in a waypoint" [list /other] [list "/w${CON}${SUF}"] {} \
    "a suffix value" [list "/x${SUF}"] {} {1} \
    "a contains value" [list "/x${CON}/y"] {} {2} \
    "all three" [list "${PRE}${CON}${SUF}"] {} {0 1 2} \
    "a value as a regexp would read it" [list /zq7p.aaa] {} {} \
    "no value" [list /zq7/other] {} {}] {
    set ::PATTERNS [list]
    assert {[_FIND_CANDIDATE_RULES $resolved $waypoints] eq $wanted} "lookup, $label: the candidates are $wanted"
    assert {[patterns_with_a_value] eq {}} "lookup, $label: no regexp pattern holds a rule value"
}

# An empty value is accepted, and holds for every path, as _HAS_TEXT_MATCH has it.
foreach {type wanted} {prefix 0 suffix 0 contains 0} {
    fresh_tmm
    hold_json_rules [list [json_rule vp-0001 block [list [c_path $type ""]]]]
    assert {[_FIND_CANDIDATE_RULES [list /zq7/any] {}] eq $wanted} "lookup: an empty $type value holds for any path"
}

# --- a request through TRAFFIC --------------------------------------------------
foreach {label target refused} [list \
    "a prefix value" "${PRE}/x" 1 \
    "a suffix value" "/x${SUF}" 1 \
    "a contains value" "/x${CON}/y" 1 \
    "a prefix value on the slow path" "${PRE}/%78" 1 \
    "no value" /zq7/other 0] {
    hold_three
    set ::PATTERNS [list]
    send_request GET $target {}
    assert {($::RESPONDED ne {}) == $refused} "request, $label: refused is $refused"
    assert {[patterns_with_a_value] eq {}} "request, $label: no regexp pattern holds a rule value"
}

# --- an older FILTER after a rollback --------------------------------------------
# Statics survive a rule reload, so an older FILTER can read an index this
# VPATCH held. It runs each pattern first and compares values only on a match.
hold_three
foreach type {prefix suffix contains} {
    assert {[set ::static::MIDEYE_SHIELD_vp_idx_re_$type] eq "^"} "rollback: the $type pattern passes every path to the value comparison"
}
fresh_tmm
hold_json_rules [list [json_rule vp-0001 block [list [c_path exact /zq7e]]]]
foreach type {prefix suffix contains} {
    assert {[set ::static::MIDEYE_SHIELD_vp_idx_re_$type] eq ""} "rollback: without a $type value its pattern is empty"
}

finish
