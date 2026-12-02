# The per-TMM index of the applied rules: effective mode, patterns, expiry and
# the strict reading of the directives.
source [file join [file dirname [info script]] filter_harness.tcl]

set ::T0 1786000000

source [file join [file dirname [info script]] utc_text.tcl]

# A parsed rule record with one path condition.
proc rec {id mode expires match value} {
    return [list $id $mode reject $expires {} [list [list type path match $match value $value]]]
}

set ::D0 {off 0 monitor 0 skip {} monitorRules {}}
# The names, in the order of the index values, as RULE_INIT sets them: the build, the hold and the clearing sites are tied to this list.
set ::INDEX_NAMES $::static::MIDEYE_SHIELD_vpatch_index_names
assert {[llength $::INDEX_NAMES] == 10 && [lindex $::INDEX_NAMES 0] eq "until" && [lindex $::INDEX_NAMES end] eq "blocks"} "RULE_INIT lists ten index statics, until first and blocks last"

# VPATCH RULE_INIT has just run, so this is what a device declares.
assert {[llength $::static::MIDEYE_SHIELD_vpatch_capabilities] == 24 && [llength $::ALL_CAPABILITIES] == 24} "a device declares 24 capabilities"
assert {[lsort $::static::MIDEYE_SHIELD_vpatch_capabilities] eq [lsort $::ALL_CAPABILITIES]} "a device declares every name a rule can require"

proc build {applied {directives {off 0 monitor 0 skip {} monitorRules {}}} {set_expires 0} {monitor_only 0} {demotions {}}} {
    if { $set_expires == 0 } { set set_expires [expr { $::T0 + 10000 }] }
    return [_BUILD_FILTER_INDEX $applied $directives $set_expires $::T0 [list off 0 monitor_only $monitor_only] $demotions]
}
proc field {index name} { return [lindex $index [lsearch -exact $::INDEX_NAMES $name]] }
proc rule_ids {index} {
    set out [list]
    foreach r [field $index rules] { lappend out [lindex $r 0] }
    return $out
}

proc fresh {} {
    foreach v [info vars ::static::MIDEYE_SHIELD_vp_*] { unset $v }
    array unset ::static::MIDEYE_SHIELD_tmm_n
    set ::LOGS [list]
    set ::NOW $::T0
    set ::static::MIDEYE_SHIELD_vpatch_capabilities $::ALL_CAPABILITIES
    set ::static::MIDEYE_SHIELD_vpatch_monitor_only 0
    set ::static::MIDEYE_SHIELD_vpatch_off 0
}
proc idx_statics {} { return [lsort [info vars ::static::MIDEYE_SHIELD_vp_idx_*]] }
proc idx_state {} {
    set out [list]
    foreach n $::INDEX_NAMES {
        set v ::static::MIDEYE_SHIELD_vp_idx_$n
        if { [array exists $v] } {
            lappend out $n [lsort [array get $v]]
        } elseif { [info exists $v] } {
            lappend out $n [set $v]
        } else {
            lappend out $n absent
        }
    }
    return $out
}
proc full_state {} {
    set out [idx_state]
    foreach n {version rules directives expires applied} {
        set v ::static::MIDEYE_SHIELD_vp_$n
        lappend out $n [expr { [info exists $v] ? [set $v] : "absent" }]
    }
    return $out
}
proc count {stat} {
    if { [info exists ::static::MIDEYE_SHIELD_tmm_n($stat)] } { return $::static::MIDEYE_SHIELD_tmm_n($stat) }
    return 0
}

proc rule_json {id mode expires match value} {
    return [format {{"id":"%s","mode":"%s","action":"reject","expiresAt":"%s","requires":[],"conditions":[{"type":"path","match":"%s","value":"%s"}]}} \
        $id $mode [utc_text $expires] $match $value]
}
proc set_json {issued expires rules} {
    return [format {{"schema":1,"version":%d,"issuedAt":"%s","expiresAt":"%s","rules":[%s]}} \
        $issued [utc_text $issued] [utc_text $expires] [join $rules ,]]
}
proc answer_json {payload directives} {
    set b64 [string map [list \n ""] [binary encode base64 $payload]]
    if { $directives eq "none" } { return "\{\"payload\":\"$b64\"\}" }
    return "\{\"payload\":\"$b64\",\"directives\":$directives\}"
}
proc accept {issued expires rules {directives {{"off":false,"monitor":false,"skip":[],"monitorRules":[]}}}} {
    return [CHECK_AND_HOLD_ANSWER 200 [list ETag {"e"}] [answer_json [set_json $issued $expires $rules] $directives]]
}

# --- effective mode -----------------------------------------------------------
set d0 $::D0
set sw0 {off 0 monitor_only 0}
assert {[_BUILD_EFFECTIVE_MODE vp-1 block $d0 $sw0 0] eq "block"} "block stays block"
assert {[_BUILD_EFFECTIVE_MODE vp-1 block $d0 {off 0 monitor_only 1} 0] eq "monitor"} "monitor only weakens block"
assert {[_BUILD_EFFECTIVE_MODE vp-1 block {off 0 monitor 1 skip {} monitorRules {}} $sw0 0] eq "monitor"} "monitor directive"
assert {[_BUILD_EFFECTIVE_MODE vp-1 block {off 0 monitor 0 skip {} monitorRules vp-1} $sw0 0] eq "monitor"} "monitorRules"
assert {[_BUILD_EFFECTIVE_MODE vp-1 block {off 0 monitor 0 skip {} monitorRules vp-2} $sw0 0] eq "block"} "monitorRules of another rule"
assert {[_BUILD_EFFECTIVE_MODE vp-1 block {off 0 monitor 0 skip vp-1 monitorRules vp-1} $sw0 0] eq "skip"} "skip beats monitorRules"
assert {[_BUILD_EFFECTIVE_MODE vp-1 block {off 1 monitor 0 skip vp-1 monitorRules {}} $sw0 0] eq "off"} "off beats skip"
assert {[_BUILD_EFFECTIVE_MODE vp-1 Block $d0 $sw0 0] eq "monitor"} "a mode other than block is monitor"
assert {[_BUILD_EFFECTIVE_MODE vp-1 monitor $d0 $sw0 0] eq "monitor"} "a monitor rule stays monitor"
assert {[_BUILD_EFFECTIVE_MODE vp-1 block {off 0 monitor 0 skip vp-1 monitorRules {}} {off 1 monitor_only 0} 0] eq "off"} "device off beats skip"
assert {[_BUILD_EFFECTIVE_MODE vp-1 block $d0 {off 1 monitor_only 0} 0] eq "off"} "device off turns a block rule off"
assert {[_BUILD_EFFECTIVE_MODE vp-1 block $d0 $sw0 1] eq "monitor"} "a demotion weakens block"
assert {[_BUILD_EFFECTIVE_MODE vp-1 monitor $d0 $sw0 1] eq "monitor"} "a demoted monitor rule stays monitor"
assert {[_BUILD_EFFECTIVE_MODE vp-1 block {off 1 monitor 0 skip {} monitorRules {}} $sw0 1] eq "off"} "off beats a demotion"

# --- the device switches ------------------------------------------------------
proc read_switches {off monitor_only {dry_run unset}} {
    foreach n {off monitor_only} { unset -nocomplain ::static::MIDEYE_SHIELD_vpatch_$n }
    unset -nocomplain ::static::MIDEYE_SHIELD_dry_run
    if { $off ne "unset" } { set ::static::MIDEYE_SHIELD_vpatch_off $off }
    if { $monitor_only ne "unset" } { set ::static::MIDEYE_SHIELD_vpatch_monitor_only $monitor_only }
    if { $dry_run ne "unset" } { set ::static::MIDEYE_SHIELD_dry_run $dry_run }
    return [_READ_DEVICE_SWITCHES]
}
assert {[read_switches unset unset] eq {off 0 monitor_only 1}} "missing switch statics read as not off and Monitor only"
assert {[read_switches __vpatch__off__ __vpatch__monitor_only__] eq {off 0 monitor_only 1}} "unsubstituted placeholders read as not off and Monitor only"
assert {[read_switches 1 1] eq {off 1 monitor_only 1}} "an off answer of 1 turns the device off"
assert {[read_switches 0 0] eq {off 0 monitor_only 0}} "a Monitor only answer of 0 lets a rule block"
assert {[read_switches 0 0 1] eq {off 0 monitor_only 1}} "Dry Run Mode on forces Monitor only"
assert {[read_switches 0 0 0] eq {off 0 monitor_only 0}} "Dry Run Mode off leaves the Monitor only answer"
assert {[read_switches 2 0] eq {off 0 monitor_only 0}} "an off answer other than 1 is not off"
unset -nocomplain ::static::MIDEYE_SHIELD_dry_run

# --- what the index holds -----------------------------------------------------
fresh
set idx [build [list [rec vp-1 block [expr { $::T0 + 100 }] exact /admin/] [rec vp-2 block [expr { $::T0 + 100 }] exact /]]]
array set ex [field $idx exact]
assert {[info exists ex(/admin)] && ![info exists ex(/admin/)]} "the exact key /admin/ is held as /admin"
assert {[info exists ex(/)]} "the exact key / is held as /"
assert {$ex(/admin) eq "0" && $ex(/) eq "1"} "an exact key names the position of its rule"
assert {[rule_ids $idx] eq {vp-1 vp-2}} "rules keep set order"
assert {[lindex [lindex [field $idx rules] 0] 1] eq "block"} "a rule holds its effective mode"

set two [list vp-1 block reject [expr { $::T0 + 100 }] {} [list [list type path match exact value /first] [list type path match exact value /second]]]
set idx [build [list $two]]
array set ex2 [field $idx exact]
assert {[info exists ex2(/first)] && ![info exists ex2(/second)]} "a rule with two path conditions is keyed by the first"

array unset ex3
set idx [build [list [rec vp-1 block [expr { $::T0 + 100 }] exact /admin] [rec vp-2 block [expr { $::T0 + 100 }] exact /admin/]]]
array set ex3 [field $idx exact]
assert {$ex3(/admin) eq "0 1"} "two rules on one key are both listed"

set good [rec vp-9 block [expr { $::T0 + 100 }] exact /api/login]
set method_only [list vp-1 block reject [expr { $::T0 + 100 }] {} [list [list type method in GET]]]
set unknown [list vp-2 block reject [expr { $::T0 + 100 }] {} [list [list type path match regex]]]
foreach {label rule dirs} [list \
    "a skipped rule" [rec vp-3 block [expr { $::T0 + 100 }] exact /a] {off 0 monitor 0 skip vp-3 monitorRules {}} \
    "a rule under off" [rec vp-3 block [expr { $::T0 + 100 }] exact /a] {off 1 monitor 0 skip {} monitorRules {}} \
    "a rule with no path condition" $method_only $::D0 \
    "a rule with an unknown path match" $unknown $::D0 \
    "a rule expiring at now" [rec vp-3 block $::T0 exact /a] $::D0 \
    "a rule that expired" [rec vp-3 block [expr { $::T0 - 1 }] exact /a] $::D0] {
    assert {[build [list $rule] $dirs] eq ""} "$label alone gives no index"
    set idx [build [list $rule $good] $dirs]
    if { $label eq "a rule under off" } {
        assert {$idx eq ""} "$label: off leaves nothing"
    } else {
        assert {[rule_ids $idx] eq {vp-9}} "$label is absent from rules"
    }
}
assert {[build [list]] eq ""} "no applied rules gives no index"
set sole [rec vp-3 block [expr { $::T0 + 100 }] exact /a]
set off_idx [_BUILD_FILTER_INDEX [list $sole $good] $::D0 [expr { $::T0 + 10000 }] $::T0 {off 1 monitor_only 0} {}]
assert {$off_idx eq ""} "the device off switch leaves no index"

set idx [build [list $good [rec vp-8 block [expr { $::T0 + 100 }] prefix /api/]]]
assert {[field $idx re_suffix] eq "" && [field $idx re_contains] eq ""} "without suffix and contains rules their patterns are empty"
assert {[field $idx re_prefix] eq "^"} "with a prefix rule its pattern is ^ and holds no value"
set idx [build [list [rec vp-1 block [expr { $::T0 + 100 }] suffix .php] [rec vp-2 block [expr { $::T0 + 100 }] contains /wp-admin/]]]
assert {[field $idx re_suffix] eq "^" && [field $idx re_contains] eq "^"} "with suffix and contains rules their patterns are ^"
assert {[field $idx re_prefix] eq "" && [field $idx exact] eq ""} "without exact and prefix rules those are empty"
assert {[field $idx suffix] eq [list [list .php 0]] && [field $idx contains] eq [list [list /wp-admin/ 1]]} "a pattern type lists its value and rule position"
# What _HOLD_FILTER_INDEX holds of that index, name by name, from the values the build lists.
fresh
_HOLD_FILTER_INDEX $idx
foreach name $::INDEX_NAMES {
    if { $name eq "exact" } { continue }
    set held($name) [set ::static::MIDEYE_SHIELD_vp_idx_$name]
}
assert {$held(until) == [field $idx until] && $held(rules) eq [field $idx rules] && $held(blocks) == 1} "the held until, rules and blocks are the index's"
assert {$held(prefix) eq "" && $held(suffix) eq [field $idx suffix] && $held(contains) eq [field $idx contains]} "the held prefix, suffix and contains values are the index's"
assert {$held(re_prefix) eq "" && $held(re_suffix) eq "^" && $held(re_contains) eq "^"} "the held patterns are ^ for the types that have a value"
unset held

# --- until --------------------------------------------------------------------
set a [rec vp-1 block [expr { $::T0 + 100 }] exact /a]
set b [rec vp-2 block [expr { $::T0 + 200 }] exact /b]
set c [rec vp-3 block [expr { $::T0 + 10 }] exact /c]
assert {[field [build [list $b $a] $::D0 [expr { $::T0 + 300 }] 0 [list vp-2 [expr { $::T0 + 50 }]]] until] == $::T0 + 50} "a demotion that ends earlier lowers until"
assert {[field [build [list $b $a] $::D0 [expr { $::T0 + 300 }] 0 [list vp-2 [expr { $::T0 + 150 }]]] until] == $::T0 + 100} "a demotion that ends later leaves until"
assert {[field [build [list $b $a] $::D0 [expr { $::T0 + 300 }] 0 [list vp-2 $::T0]] until] == $::T0 + 100 \
    && [lindex [lindex [field [build [list $b] $::D0 0 0 [list vp-2 $::T0]] rules] 0] 1] eq "block"} "a demotion that ends at now is over"
assert {[field [build [list $b $a] $::D0 [expr { $::T0 + 300 }] 0 [list vp-9 [expr { $::T0 + 50 }]]] until] == $::T0 + 100} "a demotion of a rule that is not indexed leaves until"
assert {[lindex [lindex [field [build [list $b] $::D0 0 0 [list vp-2 [expr { $::T0 + 50 }]]] rules] 0] 1] eq "monitor"} "a demoted rule is indexed as monitor"
assert {[field [build [list $b $a] $::D0 [expr { $::T0 + 300 }]] until] == $::T0 + 100} "until is the earliest rule expiry"
assert {[field [build [list $c $b $a] {off 0 monitor 0 skip vp-3 monitorRules {}} [expr { $::T0 + 300 }]] until] == $::T0 + 100} "a skipped rule's earlier expiry does not lower until"
assert {[field [build [list $b] $::D0 [expr { $::T0 + 150 }]] until] == $::T0 + 150} "until is the set expiry when it is earlier"

# --- blocks -------------------------------------------------------------------
assert {[field [build [list $a]] blocks] == 1} "an index with a block rule says so"
assert {[field [build [list $a] $::D0 0 1] blocks] == 0} "an index under Monitor only has no block rule"
assert {[field [build [list [rec vp-1 monitor [expr { $::T0 + 100 }] exact /a]]] blocks] == 0} "an index with only monitor rules has none"
assert {[field [build [list $a] $::D0 0 0 [list vp-1 [expr { $::T0 + 50 }]]] blocks] == 0} "a demoted block rule is not a block rule"
assert {[field [build [list $a $b] $::D0 0 0 [list vp-1 [expr { $::T0 + 50 }]]] blocks] == 1} "one block rule among demoted ones is enough"

# --- values with special characters, through the held index ---------------------
set specials [list . * + ? ( ) \[ \] \{ \} \\ ^ \$ | # { } \t [format %c 0] [format %c 233] [format %c 192]]
foreach v $specials {
    set value "/x${v}y"
    fresh
    _HOLD_FILTER_INDEX [build [list \
        [rec vp-1 block [expr { $::T0 + 100 }] prefix $value] \
        [rec vp-2 block [expr { $::T0 + 100 }] suffix $value] \
        [rec vp-3 block [expr { $::T0 + 100 }] contains $value]]]
    set label [string map [list [format %c 0] NUL \t TAB " " SPACE [format %c 233] E9 [format %c 192] C0] $v]
    assert {[_FIND_CANDIDATE_RULES [list "${value}/z"] {}] eq {0 2}} "a value at the start matches prefix and contains with $label"
    assert {[_FIND_CANDIDATE_RULES [list "/a${value}"] {}] eq {1 2}} "a value at the end matches suffix and contains with $label"
    assert {[_FIND_CANDIDATE_RULES [list "/a${value}/z"] {}] eq {2}} "a value in the middle matches contains only with $label"
    assert {[_FIND_CANDIDATE_RULES [list "/xQy/z" "/a/xQy"] {}] eq {}} "another character in its place matches nothing with $label"
}

# --- an accepted answer holds the index ---------------------------------------
fresh
set issued [expr { $::T0 - 3600 }]
set r1 [rule_json vp-0001 block [expr { $::T0 + 500 }] exact /admin]
set r2 [rule_json vp-0002 block [expr { $::T0 + 900 }] prefix /api/]
assert {[accept $issued [expr { $::T0 + 3000 }] [list $r1 $r2]] eq ""} "an answer is accepted"
assert {[llength [idx_statics]] >= 8} "the index statics are held"
assert {$::static::MIDEYE_SHIELD_vp_idx_until == $::T0 + 500} "until is set"
assert {[llength $::static::MIDEYE_SHIELD_vp_idx_rules] == 2} "both rules are indexed"
assert {[info exists ::static::MIDEYE_SHIELD_vp_idx_exact(/admin)]} "the exact key is held"
assert {$::static::MIDEYE_SHIELD_vp_idx_prefix eq [list [list /api/ 1]]} "the prefix value is held with its position"

# --- an accepted set B replaces an accepted set A ---------------------------------
fresh
accept $issued [expr { $::T0 + 3000 }] [list [rule_json vp-0001 block [expr { $::T0 + 500 }] exact /admin] \
    [rule_json vp-0002 block [expr { $::T0 + 500 }] prefix /legacy/]]
assert {[info exists ::static::MIDEYE_SHIELD_vp_idx_exact(/admin)] && $::static::MIDEYE_SHIELD_vp_idx_re_prefix ne ""} "set A is held"
assert {[accept [expr { $issued + 10 }] [expr { $::T0 + 3000 }] [list [rule_json vp-0003 block [expr { $::T0 + 800 }] exact /other]]] eq ""} "set B is accepted"
assert {![info exists ::static::MIDEYE_SHIELD_vp_idx_exact(/admin)] && [info exists ::static::MIDEYE_SHIELD_vp_idx_exact(/other)]} "a rule only in A no longer hits the exact lookup"
assert {$::static::MIDEYE_SHIELD_vp_idx_re_prefix eq "" && $::static::MIDEYE_SHIELD_vp_idx_prefix eq ""} "a rule only in A no longer hits a pattern"
assert {[llength $::static::MIDEYE_SHIELD_vp_idx_rules] == 1 && $::static::MIDEYE_SHIELD_vp_idx_until == $::T0 + 800} "only set B's rule is indexed"

# --- a refusal or a 304 leaves the index as it was --------------------------------
fresh
accept $issued [expr { $::T0 + 3000 }] [list $r1 $r2]
set before [full_state]
assert {[accept [expr { $issued - 10 }] [expr { $::T0 + 3000 }] [list [rule_json vp-0003 block [expr { $::T0 + 800 }] exact /other]]] eq "the version is lower than the one held"} "a lower version is refused"
assert {[full_state] eq $before} "a refused answer leaves all nine index statics and the set unchanged"
assert {[CHECK_AND_HOLD_ANSWER 304 {} ""] eq ""} "a 304 is accepted"
assert {[full_state] eq $before} "a 304 leaves all nine index statics unchanged"

# --- the index rebuild at a rule's expiry -----------------------------------------
fresh
accept $issued [expr { $::T0 + 300 }] [list [rule_json vp-0001 block [expr { $::T0 + 100 }] exact /a] [rule_json vp-0002 block [expr { $::T0 + 200 }] exact /b]]
assert {$::static::MIDEYE_SHIELD_vp_idx_until == $::T0 + 100} "until is the first rule's expiry"
assert {[REBUILD_FILTER_INDEX [expr { $::T0 + 100 }]] == 1} "the rebuild at the first expiry leaves an index"
assert {$::static::MIDEYE_SHIELD_vp_idx_until == $::T0 + 200} "until moves to the next rule's expiry"
assert {[llength $::static::MIDEYE_SHIELD_vp_idx_rules] == 1 && ![info exists ::static::MIDEYE_SHIELD_vp_idx_exact(/a)]} "the first rule is dropped"
assert {[REBUILD_FILTER_INDEX [expr { $::T0 + 200 }]] == 0} "the rebuild at the last rule's expiry returns 0"
assert {[idx_statics] eq ""} "no index static exists once every rule has expired"

# --- the index rebuild at the set's expiry ----------------------------------------
fresh
accept $issued [expr { $::T0 + 300 }] [list [rule_json vp-0001 block [expr { $::T0 + 500 }] exact /a]]
assert {$::static::MIDEYE_SHIELD_vp_idx_until == $::T0 + 300} "until is the set expiry when it is earlier"
assert {[REBUILD_FILTER_INDEX [expr { $::T0 + 300 }]] == 0 && [idx_statics] eq ""} "the rebuild at the set's expiry leaves nothing"
fresh
assert {[REBUILD_FILTER_INDEX $::T0] == 0 && [idx_statics] eq ""} "the rebuild with nothing held leaves nothing"
accept $issued [expr { $::T0 + 3000 }] [list $r1]
unset ::static::MIDEYE_SHIELD_vp_directives
assert {[REBUILD_FILTER_INDEX $::T0] == 0 && [idx_statics] eq ""} "the rebuild without directives leaves nothing"

# --- drop and re-init remove the index --------------------------------------------
fresh
accept $issued [expr { $::T0 + 300 }] [list $r1]
assert {[llength [idx_statics]] > 0 && [info exists ::static::MIDEYE_SHIELD_vp_idx_blocks]} "an index with a block rule is held before the drop"
set ::NOW [expr { $::T0 + 300 }]
_DROP_EXPIRED_SET
assert {[idx_statics] eq ""} "_DROP_EXPIRED_SET leaves no index static, blocks included"
fresh
accept $issued [expr { $::T0 + 3000 }] [list $r1]
run_event MIDEYE_SHIELD_VPATCH RULE_INIT
assert {[idx_statics] eq ""} "RULE_INIT leaves no index static"
unset -nocomplain ::static::MIDEYE_SHIELD_vpatch_monitor_only
run_event MIDEYE_SHIELD_VPATCH RULE_INIT
assert {![info exists ::static::MIDEYE_SHIELD_vpatch_monitor_only]} "VPATCH's RULE_INIT leaves Monitor only to COMMON"
set ::static::MIDEYE_SHIELD_vpatch_monitor_only 0
run_event MIDEYE_SHIELD_VPATCH RULE_INIT
assert {$::static::MIDEYE_SHIELD_vpatch_monitor_only == 0} "VPATCH's RULE_INIT keeps the Monitor only answer it finds"
assert {$::static::MIDEYE_SHIELD_vpatch_breaker_cap == 4096} "RULE_INIT sets the breaker cap"
set ::static::MIDEYE_SHIELD_vp_brk_demoted(vp-0001) [expr { $::T0 + 100 }]
foreach name {window seen_n hit_n} { set ::static::MIDEYE_SHIELD_vp_brk_$name 5 }
foreach name {seen hit checked} { set ::static::MIDEYE_SHIELD_vp_brk_${name}(k) 5 }
set ::static::MIDEYE_SHIELD_vp_next_due 7
run_event MIDEYE_SHIELD_VPATCH RULE_INIT
assert {[info vars ::static::MIDEYE_SHIELD_vp_brk_*] eq "" && ![info exists ::static::MIDEYE_SHIELD_vp_next_due]} "RULE_INIT unsets every breaker static, the demotions too"

# --- monitor only -----------------------------------------------------------------
fresh
set ::static::MIDEYE_SHIELD_vpatch_monitor_only 1
accept $issued [expr { $::T0 + 3000 }] [list $r1]
assert {[lindex [lindex $::static::MIDEYE_SHIELD_vp_idx_rules 0] 1] eq "monitor"} "with monitor only on, a block rule is held as monitor"
assert {![info exists ::static::MIDEYE_SHIELD_vp_idx_blocks]} "under Monitor only the index is not marked as holding a block rule"
set ::static::MIDEYE_SHIELD_vpatch_monitor_only 0
assert {[REBUILD_FILTER_INDEX $::T0] == 1} "the rebuild finds an index"
assert {[lindex [lindex $::static::MIDEYE_SHIELD_vp_idx_rules 0] 1] eq "block"} "with it off, the rebuild holds the rule as block"
assert {$::static::MIDEYE_SHIELD_vp_idx_blocks == 1} "an index with a block rule is marked"
fresh
accept $issued [expr { $::T0 + 3000 }] [list [rule_json vp-0001 monitor [expr { $::T0 + 500 }] exact /admin]]
assert {[llength [idx_statics]] > 0 && ![info exists ::static::MIDEYE_SHIELD_vp_idx_blocks]} "an index of monitor rules is not marked"

# --- the device off switch --------------------------------------------------------
fresh
accept $issued [expr { $::T0 + 3000 }] [list $r1]
set ::static::MIDEYE_SHIELD_vpatch_off 1
assert {[REBUILD_FILTER_INDEX $::T0] == 0 && [idx_statics] eq ""} "with the device off, the rebuild holds no index"
assert {[info exists ::static::MIDEYE_SHIELD_vp_applied] && [info exists ::static::MIDEYE_SHIELD_vp_expires]} "the set stays held while the device is off"
fresh
set ::static::MIDEYE_SHIELD_vpatch_off 1
accept $issued [expr { $::T0 + 3000 }] [list $r1]
assert {[idx_statics] eq "" && [info exists ::static::MIDEYE_SHIELD_vp_applied]} "a set accepted while the device is off is kept, with no index"
set ::static::MIDEYE_SHIELD_vpatch_off 0
assert {[REBUILD_FILTER_INDEX $::T0] == 1} "turning the device on rebuilds the index"

# --- a demotion ----------------------------------------------------------------------
fresh
set ::static::MIDEYE_SHIELD_vp_brk_demoted(vp-0001) [expr { $::T0 + 200 }]
accept $issued [expr { $::T0 + 3000 }] [list $r1]
assert {[lindex [lindex $::static::MIDEYE_SHIELD_vp_idx_rules 0] 1] eq "monitor"} "a demoted block rule is held as monitor"
assert {$::static::MIDEYE_SHIELD_vp_idx_until == $::T0 + 200 && ![info exists ::static::MIDEYE_SHIELD_vp_idx_blocks]} "until is the end of the demotion"
assert {[REBUILD_FILTER_INDEX [expr { $::T0 + 199 }]] == 1 && [lindex [lindex $::static::MIDEYE_SHIELD_vp_idx_rules 0] 1] eq "monitor"} "before its end the rule stays monitor"
assert {[array get ::static::MIDEYE_SHIELD_vp_brk_demoted] eq [list vp-0001 [expr { $::T0 + 200 }]]} "a running demotion is kept"
assert {[REBUILD_FILTER_INDEX [expr { $::T0 + 200 }]] == 1} "the rebuild at its end finds an index"
assert {[lindex [lindex $::static::MIDEYE_SHIELD_vp_idx_rules 0] 1] eq "block" && $::static::MIDEYE_SHIELD_vp_idx_blocks == 1} "at its end the rule is held as block again"
assert {[array names ::static::MIDEYE_SHIELD_vp_brk_demoted] eq "" && $::static::MIDEYE_SHIELD_vp_idx_until == $::T0 + 500} "the ended demotion is forgotten and until moves on"

# --- unreadable directives --------------------------------------------------------
foreach {label directives} [list \
    "absent directives" none \
    "directives that are text" {"x"} \
    "no off" {{"monitor":false,"skip":[],"monitorRules":[]}} \
    "off as text" {{"off":"false","monitor":false,"skip":[],"monitorRules":[]}} \
    "off as null" {{"off":null,"monitor":false,"skip":[],"monitorRules":[]}} \
    "monitor as a number" {{"off":false,"monitor":0,"skip":[],"monitorRules":[]}} \
    "skip as text" {{"off":false,"monitor":false,"skip":"vp-1","monitorRules":[]}} \
    "skip with a number" {{"off":false,"monitor":false,"skip":["vp-1",1],"monitorRules":[]}} \
    "no monitorRules" {{"off":false,"monitor":false,"skip":[]}} \
    "monitorRules as an object" {{"off":false,"monitor":false,"skip":[],"monitorRules":{}}}] {
    fresh
    accept $issued [expr { $::T0 + 3000 }] [list $r1]
    set before [full_state]
    set got [accept [expr { $issued + 5 }] [expr { $::T0 + 3000 }] [list $r2] $directives]
    assert {$got eq "the directives are not readable"} "$label is refused with its reason"
    assert {[count stat_vp_set_rejected] == 1} "$label is counted as a rejected set"
    assert {[full_state] eq $before} "$label leaves the set, the directives and the index unchanged"
}
fresh
accept $issued [expr { $::T0 + 3000 }] [list $r1]
assert {[accept [expr { $issued + 5 }] [expr { $::T0 + 3000 }] [list $r2] {{"off":false,"monitor":false,"skip":[],"monitorRules":[],"extra":5}}] eq ""} "an unknown directives member is ignored"
assert {[llength $::static::MIDEYE_SHIELD_vp_idx_rules] == 1 && [lindex [lindex $::static::MIDEYE_SHIELD_vp_idx_rules 0] 0] eq "vp-0002"} "the accepted set is indexed"
assert {[catch {_BUILD_DIRECTIVES ""}]} "_BUILD_DIRECTIVES throws on no object"
assert {[catch {_BUILD_DIRECTIVES [_PARSE_JSON {{"off":false}}]} msg] && $msg eq "the directives are not readable"} "_BUILD_DIRECTIVES throws on a partial object"
assert {[_BUILD_DIRECTIVES [_PARSE_JSON {{"off":true,"monitor":true,"skip":["a","b"],"monitorRules":["c"]}}]] eq {off 1 monitor 1 skip {a b} monitorRules c}} "_BUILD_DIRECTIVES reads all four members"

finish
