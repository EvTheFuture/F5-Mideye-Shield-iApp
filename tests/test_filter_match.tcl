# Rule evaluation in MIDEYE_SHIELD_FILTER: the 60 match vectors, every
# condition type, encoded variants, request headers, rate windows and a rule
# set replaced while a rate count is under way.
source [file join [file dirname [info script]] filter_harness.tcl]

set ::T0 [_PARSE_UTC_TIME 2026-10-12T09:00:00Z]

proc vector_strings {value} {
    set out [list]
    foreach item [lindex $value 1] { lappend out [vector_bytes $item] }
    return $out
}

proc is_true {value} { return [expr { [lindex $value 0] eq "t" }] }

proc reset_state {now} {
    foreach v [info vars ::static::MIDEYE_SHIELD_vp_*] { unset $v }
    array unset ::static::MIDEYE_SHIELD_tmm_n
    array unset ::TBL
    array unset ::TBL_EXP
    set ::LOGS [list]
    set ::THROWS [list]
    set ::NOW $now
}

proc lost_count {} {
    if { [info exists ::static::MIDEYE_SHIELD_tmm_n(stat_vp_rate_lost)] } {
        return $::static::MIDEYE_SHIELD_tmm_n(stat_vp_rate_lost)
    }
    return 0
}

proc request_parts {req} {
    set method [vector_bytes [_GET_JSON_MEMBER $req method]]
    set target [vector_bytes [_GET_JSON_MEMBER $req target]]
    set headers [list]
    set pairs [_GET_JSON_MEMBER $req headers]
    if { $pairs ne "" } { set headers [vector_pairs $pairs] }
    return [list $method $target $headers]
}

# --- the 60 match vectors ----------------------------------------------------
set run 0
set skipped [list]
foreach vec [lindex [_GET_JSON_MEMBER [load_vectors] match] 1] {
    set name [vector_bytes [_GET_JSON_MEMBER $vec name]]
    set rules [_GET_JSON_MEMBER $vec rules]
    set rule_ids [list]
    foreach raw [lindex $rules 1] { lappend rule_ids [vector_bytes [_GET_JSON_MEMBER $raw id]] }

    set switches [_GET_JSON_MEMBER $vec switches]
    set device_off 0
    set monitor_only 0
    if { $switches ne "" } {
        set device_off [is_true [_GET_JSON_MEMBER $switches off]]
        set monitor_only [is_true [_GET_JSON_MEMBER $switches monitorOnly]]
    }
    set demoted [list]
    if { [_GET_JSON_MEMBER $vec demoted] ne "" } { set demoted [vector_strings [_GET_JSON_MEMBER $vec demoted]] }

    set now [_PARSE_UTC_TIME [vector_bytes [_GET_JSON_MEMBER $vec now]]]
    reset_state $now
    foreach id $demoted { set ::static::MIDEYE_SHIELD_vp_brk_demoted($id) [expr { $now + 3600 }] }
    set ::static::MIDEYE_SHIELD_vpatch_off $device_off
    set caps [_GET_JSON_MEMBER $vec capabilities]
    if { [lindex $caps 0] eq "s" } {
        set ::static::MIDEYE_SHIELD_vpatch_capabilities $::ALL_CAPABILITIES
    } else {
        set ::static::MIDEYE_SHIELD_vpatch_capabilities [vector_strings $caps]
    }
    set ::static::MIDEYE_SHIELD_vpatch_monitor_only $monitor_only
    set directives [_GET_JSON_MEMBER $vec directives]
    if { $directives eq "" } { set directives [_PARSE_JSON $::FULL_DIRECTIVES] }
    hold_rules $rules $directives $now

    set expect [_GET_JSON_MEMBER $vec expect]
    set applied_ids [list]
    foreach rule $::static::MIDEYE_SHIELD_vp_applied { lappend applied_ids [lindex $rule 0] }
    set left_out [list]
    foreach rule $::static::MIDEYE_SHIELD_vp_rules {
        if { $now < [lindex $rule 3] && [lsearch -exact $applied_ids [lindex $rule 0]] < 0 } {
            lappend left_out [lindex $rule 0]
        }
    }
    assert {$left_out eq [vector_strings [_GET_JSON_MEMBER $expect leftOut]]} "$name: left out"

    set request [_GET_JSON_MEMBER $vec request]
    set source [vector_bytes [_GET_JSON_MEMBER $vec source]]
    set before [_GET_JSON_MEMBER $vec before]
    if { $before ne "" } {
        foreach entry [lindex $before 1] {
            set repeat 1
            if { [_GET_JSON_MEMBER $entry repeat] ne "" } { set repeat [lindex [_GET_JSON_MEMBER $entry repeat] 1] }
            set entry_request $request
            if { [_GET_JSON_MEMBER $entry request] ne "" } { set entry_request [_GET_JSON_MEMBER $entry request] }
            set parts [request_parts $entry_request]
            set entry_now [_PARSE_UTC_TIME [vector_bytes [_GET_JSON_MEMBER $entry now]]]
            for { set i 0 } { $i < $repeat } { incr i } {
                run_match [lindex $parts 0] [lindex $parts 1] [lindex $parts 2] [vector_bytes [_GET_JSON_MEMBER $entry source]] $entry_now
            }
        }
    }
    set parts [request_parts $request]
    set got [run_match [lindex $parts 0] [lindex $parts 1] [lindex $parts 2] $source $now]

    set expected [list]
    foreach pair [lindex [_GET_JSON_MEMBER $expect matches] 1] { lappend expected [vector_strings $pair] }
    set refused [expr { [lsearch -glob $got {* block}] >= 0 }]
    set lost 0
    set lost_member [_GET_JSON_MEMBER $expect lost]
    if { $lost_member ne "" } {
        foreach {id count} [lindex $lost_member 1] { incr lost [lindex $count 1] }
    }
    assert {$got eq $expected} "$name: matches"
    assert {$refused == [is_true [_GET_JSON_MEMBER $expect refused]]} "$name: refused"
    assert {[lost_count] == $lost} "$name: lost"
    incr run
}
assert {$skipped eq {}} "no match vector is skipped"
puts "match vectors: $run run, [llength $skipped] skipped"
assert {$run == 60} "all 60 match vectors are run"

# --- one match and one non-match for each condition type ---------------------
proc json_rule {id mode conditions} {
    return [string map [list @I $id @M $mode @C [join $conditions ,]] {{"id":"@I","mode":"@M","action":"reject","expiresAt":"2027-01-10T00:00:00Z","requires":[],"conditions":[@C]}}]
}
proc c_path {match value} {
    return [string map [list @M $match @V $value] {{"type":"path","match":"@M","value":"@V"}}]
}
proc c_name {kind name} {
    return [string map [list @K $kind @N $name] {{"type":"@K.name","name":"@N"}}]
}
proc c_value {kind name match value caseless} {
    return [string map [list @K $kind @N $name @M $match @V $value @C $caseless] {{"type":"@K.value","name":"@N","match":"@M","value":"@V","caseless":@C}}]
}
proc c_longer {kind name length} {
    return [string map [list @K $kind @N $name @L $length] {{"type":"@K.value","name":"@N","match":"longerThan","length":@L}}]
}
proc c_method {args} {
    set quoted [list]
    foreach m $args { lappend quoted "\"$m\"" }
    return [string map [list @M [join $quoted ,]] {{"type":"method","in":[@M]}}]
}
proc c_rate {over seconds} {
    return [string map [list @O $over @S $seconds] {{"type":"rate","over":@O,"seconds":@S}}]
}

proc hold_json_rules {rule_texts {directives ""}} {
    if { $directives eq "" } { set directives $::FULL_DIRECTIVES }
    set ::static::MIDEYE_SHIELD_vpatch_capabilities $::ALL_CAPABILITIES
    set ::static::MIDEYE_SHIELD_vpatch_monitor_only 0
    hold_rules [_PARSE_JSON "\[[join $rule_texts ,]\]"] [_PARSE_JSON $directives] $::T0
}
proc matched_ids {method target headers {source 192.0.2.1} {now ""}} {
    if { $now eq "" } { set now $::T0 }
    set out [list]
    foreach match [run_match $method $target $headers $source $now] { lappend out [lindex $match 0] }
    return $out
}

set ::CASES [list]
proc add_case {label conditions method target headers expected} {
    lappend ::CASES [list $label $conditions $method $target $headers $expected]
}

add_case "path exact matches" [list [c_path exact /admin]] GET /admin {} vp-0001
add_case "path exact does not match" [list [c_path exact /admin]] GET /administrator {} {}
add_case "path prefix matches" [list [c_path prefix /api]] GET /api/login {} vp-0001
add_case "path prefix does not match" [list [c_path prefix /api]] GET /ap {} {}
add_case "path suffix matches" [list [c_path suffix .php]] GET /a/index.php {} vp-0001
add_case "path suffix does not match" [list [c_path suffix .php]] GET /a/index.php5 {} {}
add_case "path contains matches" [list [c_path contains /etc/passwd]] GET /a/etc/passwd/b {} vp-0001
add_case "path contains does not match" [list [c_path contains /etc/passwd]] GET /a/etc/pass {} {}
add_case "method matches" [list [c_path prefix /] [c_method DELETE PUT]] DELETE /x {} vp-0001
add_case "method does not match" [list [c_path prefix /] [c_method DELETE PUT]] GET /x {} {}
add_case "query name matches" [list [c_path prefix /api] [c_name query id]] GET /api?id=1 {} vp-0001
add_case "query name does not match" [list [c_path prefix /api] [c_name query id]] GET /api?other=1 {} {}
add_case "header name matches" [list [c_path prefix /] [c_name header x_forwarded_host]] GET /x {X-Forwarded-Host example.test} vp-0001
add_case "header name does not match" [list [c_path prefix /] [c_name header x_forwarded_host]] GET /x {X-Forwarded-For 192.0.2.9} {}
add_case "cookie name matches" [list [c_path prefix /] [c_name cookie session]] GET /x {Cookie session=abc} vp-0001
add_case "cookie name does not match" [list [c_path prefix /] [c_name cookie session]] GET /x {Cookie other=abc} {}

proc request_with_value {kind value} {
    switch -- $kind {
        query  { return [list /api?k=[string map {+ %2B " " +} $value] {}] }
        header { return [list /api [list K $value]] }
        cookie { return [list /api [list Cookie k=$value]] }
    }
}
foreach kind {query header cookie} {
    foreach {match hit miss} {
        exact token tokens
        prefix token9 9token
        suffix 9token token9
        contains 9token9 tok
    } {
        set conditions [list [c_path prefix /api] [c_value $kind k $match token false]]
        set want [request_with_value $kind $hit]
        set no [request_with_value $kind $miss]
        add_case "$kind value $match matches" $conditions GET [lindex $want 0] [lindex $want 1] vp-0001
        add_case "$kind value $match does not match" $conditions GET [lindex $no 0] [lindex $no 1] {}
    }
    set conditions [list [c_path prefix /api] [c_longer $kind k 5]]
    set want [request_with_value $kind abcdef]
    set no [request_with_value $kind abcde]
    add_case "$kind value longerThan matches" $conditions GET [lindex $want 0] [lindex $want 1] vp-0001
    add_case "$kind value longerThan does not match" $conditions GET [lindex $no 0] [lindex $no 1] {}
    set upper [request_with_value $kind TOKEN]
    add_case "$kind value caseless matches" [list [c_path prefix /api] [c_value $kind k exact token true]] GET [lindex $upper 0] [lindex $upper 1] vp-0001
    add_case "$kind value not caseless does not match" [list [c_path prefix /api] [c_value $kind k exact token false]] GET [lindex $upper 0] [lindex $upper 1] {}
}

foreach case $::CASES {
    foreach {label conditions method target headers expected} $case {}
    reset_state $::T0
    hold_json_rules [list [json_rule vp-0001 block $conditions]]
    assert {[matched_ids $method $target $headers] eq $expected} "condition: $label"
}

# --- an evaluated rate rule counts, and the other rules count nothing ---------
reset_state $::T0
hold_json_rules [list [json_rule vp-0001 block [list [c_path prefix /p] [c_rate 5 60]]]]
matched_ids GET /p {}
assert {[llength [array names ::TBL *MIDEYE_SHIELD_vp_rate_*]] > 0} "an evaluated rate rule creates a rate key"
assert {[matched_ids GET /p {} 192.0.2.1] eq {}} "rate: two requests are not over five"
reset_state $::T0
hold_json_rules [list [json_rule vp-0001 block [list [c_path prefix /p] [c_rate 1 60]]]] \
    {{"off":false,"monitor":false,"skip":["vp-0001"],"monitorRules":[]}}
for { set i 0 } { $i < 3 } { incr i } { matched_ids GET /p {} }
assert {[array names ::TBL *MIDEYE_SHIELD_vp_rate_*] eq {}} "a skipped rule counts no rate"
reset_state $::T0
hold_json_rules [list [json_rule vp-0001 block [list [c_path prefix /p] [c_rate 1 60]]]] \
    {{"off":true,"monitor":false,"skip":[],"monitorRules":[]}}
for { set i 0 } { $i < 3 } { incr i } { matched_ids GET /p {} }
assert {[array names ::TBL *MIDEYE_SHIELD_vp_rate_*] eq {}} "an off directive counts no rate"
reset_state $::T0
hold_json_rules [list [json_rule vp-0001 block [list [c_path prefix /p] [c_method DELETE] [c_rate 1 60]]]]
matched_ids GET /p {}
assert {[array names ::TBL *MIDEYE_SHIELD_vp_rate_*] eq {}} "a rule whose other conditions fail counts no rate"

# --- encoded variants match one rule -----------------------------------------
reset_state $::T0
hold_json_rules [list [json_rule vp-0001 block [list [c_path exact /admin]]]]
foreach {label target} [list \
    upper /ADMIN \
    "percent" /%61dmin \
    "double percent" /%2561dmin \
    "dot segments" /x/../admin \
    "path parameter" "/admin;jsessionid=1" \
    "backslash" "\\admin" \
    "overlong" /%c1%a1dmin] {
    assert {[matched_ids GET $target {}] eq {vp-0001}} "path exact /admin matches $label"
}
reset_state $::T0
hold_json_rules [list [json_rule vp-0001 block [list [c_path exact /api] [c_value query id exact "1 or 1" false]]]]
foreach {label target} [list \
    "percent space" "/api?id=1%20or%201" \
    "plus" "/api?id=1+or+1" \
    "double percent" "/api?id=1%2520or%25201" \
    "semicolon separator" "/api?a=0;id=1+or+1"] {
    assert {[matched_ids GET $target {}] eq {vp-0001}} "query.value matches $label"
}
assert {[_PARSE_QUERY "a=0;id=1+or+1" &] eq [list a "0;id=1 or 1"]} "reading A sees one pair named a"

# --- request headers ---------------------------------------------------------
set ::HEADER_CALLS [list]
rename ::HTTP::header ::HTTP::header_model
proc ::HTTP::header {args} {
    lappend ::HEADER_CALLS [lindex $args 0]
    return [uplevel 1 [linsert $args 0 ::HTTP::header_model]]
}
set_request GET /x [list Cookie a=1 X-Trace 7 cookie b=2] 192.0.2.1
assert {[_READ_REQUEST_HEADERS] eq {Cookie a=1 X-Trace 7 cookie b=2}} "duplicate-case headers are read in arrival order"
assert {$::HEADER_CALLS eq {names values values}} "each distinct header name is read once"
reset_state $::T0
hold_json_rules [list [json_rule vp-0001 block [list [c_path prefix /] [c_value cookie b exact 2 false]]]]
assert {[matched_ids GET /x {Cookie a=1 cookie b=2}] eq {vp-0001}} "a second Cookie header is evaluated"
set ::HEADER_CALLS [list]
hold_json_rules [list [json_rule vp-0001 block [list [c_path prefix /] [c_name header x_trace] [c_value header x_trace exact 7 false] [c_name cookie a]]]]
assert {[matched_ids GET /x {Cookie a=1 X-Trace 7}] eq {vp-0001}} "header and cookie conditions hold together"
assert {[llength [lsearch -all $::HEADER_CALLS names]] == 1} "the headers are read once for three conditions"
rename ::HTTP::header ""
rename ::HTTP::header_model ::HTTP::header
hold_json_rules [list [json_rule vp-0001 block [list [c_path prefix /] [c_method DELETE]]]]
assert {[matched_ids POST /x {X-HTTP-Method-Override DELETE}] eq {vp-0001}} "a method override header meets a DELETE rule"
hold_json_rules [list [json_rule vp-0001 block [list [c_path prefix /] [c_method GET]]]]
assert {[matched_ids HEAD /x {}] eq {vp-0001}} "HEAD meets a GET rule"

# --- the client address is read only for a rate condition ---------------------
reset_state $::T0
hold_json_rules [list [json_rule vp-0001 block [list [c_path prefix /p]]]]
set ::THROWS IP::client_addr
assert {[matched_ids GET /p {}] eq {vp-0001}} "a rule with no rate condition never reads the client address"
hold_json_rules [list [json_rule vp-0001 block [list [c_path prefix /p] [c_rate 1 60]]]]
assert {[catch {matched_ids GET /p {}}]} "an unreadable client address at a rate condition throws"
set ::THROWS [list]

# --- rate sources ------------------------------------------------------------
assert {[_BUILD_RATE_SOURCE 192.0.2.1] eq "192.0.2.1/32"} "IPv4 gives its /32"
assert {[_BUILD_RATE_SOURCE 192.0.2.1%3] eq "192.0.2.1/32"} "a zone suffix is dropped from IPv4"
set v6 [_BUILD_RATE_SOURCE 2001:db8:0:1::1]
assert {$v6 eq "2001:db8:0:1::/64"} "IPv6 gives its first four hextets as a /64"
assert {[_BUILD_RATE_SOURCE 2001:DB8:0:1:abcd::2] eq $v6} "another host in the /64 shares the source"
assert {[_BUILD_RATE_SOURCE 2001:db8:0:1::1%2] eq $v6} "a zone suffix is dropped from IPv6"
assert {[_BUILD_RATE_SOURCE 2001:DB8:0:1:0:0:0:1] eq $v6} "the long form shares the source"
assert {[_BUILD_RATE_SOURCE ::ffff:192.0.2.1] eq "192.0.2.1/32"} "a mapped address with dots gives the IPv4 /32"
assert {[_BUILD_RATE_SOURCE ::FFFF:c000:201] eq "192.0.2.1/32"} "a mapped address in hex gives the IPv4 /32"
assert {[_BUILD_RATE_SOURCE 0:0:0:0:0:ffff:c000:201] eq "192.0.2.1/32"} "a mapped address in the long form gives the IPv4 /32"
foreach bad {garbage "" 1.2.3 256.1.1.1 ::1::2 1:2:3:4:5:6:7:8:9 a|b 2001:db8::g 01.2.3.4} {
    set code [catch { _BUILD_RATE_SOURCE $bad } message]
    assert {$code == 1 && $message eq "the client address is not readable"} "an unreadable address throws: $bad"
}

# --- the window and the cap --------------------------------------------------
reset_state $::T0
hold_json_rules [list [json_rule vp-0001 block [list [c_path prefix /p] [c_rate 1 60]]]]
set start [expr { $::T0 - $::T0 % 60 }]
for { set i 0 } { $i < 1000 } { incr i } {
    matched_ids GET /p {} 2001:db8:0:[format %x $i]::1
}
assert {[matched_ids GET /p {} 203.0.113.5] eq {}} "the 1,001st source is not a match"
assert {[lost_count] == 1} "the 1,001st source is counted as lost"
assert {[matched_ids GET /p {} 203.0.113.5] eq {}} "a lost source stays lost"
assert {[lost_count] == 2} "each evaluation of a lost source is counted"
assert {[matched_ids GET /p {} 2001:db8:0:0::7] eq {vp-0001}} "a tracked source still counts in a full window"
assert {[matched_ids GET /p {} 203.0.113.5 [expr { $start + 60 }]] eq {}} "the next window starts empty"
assert {[lost_count] == 2} "a source is tracked in the next window"
assert {[matched_ids GET /p {} 203.0.113.5 [expr { $start + 60 }]] eq {vp-0001}} "the next window counts again"

# --- a set replaced while the event is suspended in a rate count -------------
reset_state $::T0
hold_json_rules [list [json_rule vp-0001 block [list [c_path prefix /p] [c_rate 1 60]]]]
matched_ids GET /p {}
set ::SWAPPED 0
rename ::table ::table_unwrapped
proc ::table {op args} {
    if { $op eq "incr" && !$::SWAPPED } {
        set ::SWAPPED 1
        hold_json_rules [list [json_rule vp-0002 monitor [list [c_path prefix /other]]]]
    }
    return [uplevel 1 [linsert $args 0 ::table_unwrapped $op]]
}
set result [run_match GET /p {} 192.0.2.1 $::T0]
rename ::table ""
rename ::table_unwrapped ::table
assert {$::SWAPPED == 1} "the set was replaced during the rate count"
assert {[lindex $::static::MIDEYE_SHIELD_vp_idx_rules 0 0] eq "vp-0002"} "the held index is the new set"
assert {$result eq {{vp-0001 block}}} "the request finishes on the rules it started with"

# --- candidates --------------------------------------------------------------
reset_state $::T0
hold_json_rules [list \
    [json_rule vp-0001 block [list [c_path prefix /a]]] \
    [json_rule vp-0002 block [list [c_path exact /a/b]]] \
    [json_rule vp-0003 block [list [c_path contains /b]]] \
    [json_rule vp-0004 block [list [c_path suffix /c]]]]
assert {[_FIND_CANDIDATE_RULES {/a/b /a/b} {/a}] eq {0 1 2}} "candidate positions are ascending and distinct"
assert {[_FIND_CANDIDATE_RULES {/x/c} {/a}] eq {0 3}} "a waypoint tries prefix and not suffix or contains"
assert {[_FIND_CANDIDATE_RULES {/a/b/} {}] eq {0 1 2}} "exact ignores one trailing slash"
reset_state $::T0
assert {[_FIND_CANDIDATE_RULES {/a} {}] eq {}} "no held index gives no candidates"

# --- a rate outside the accepted range is false and counts nothing ------------
foreach {label over seconds} {
    "seconds 0" 1 0
    "seconds 9" 1 9
    "seconds 3601" 1 3601
    "over 0" 0 60
    "over 10001" 10001 60
} {
    reset_state $::T0
    hold_json_rules [list [json_rule vp-0001 block [list [c_path prefix /p] [c_rate $over $seconds]]]]
    for { set i 0 } { $i < 3 } { incr i } {
        assert {[matched_ids GET /p {}] eq {}} "rate $label is false"
    }
    assert {[array names ::TBL *MIDEYE_SHIELD_vp_rate_*] eq {}} "rate $label leaves no rate key"
}
foreach seconds {10 3600} {
    reset_state $::T0
    hold_json_rules [list [json_rule vp-0001 block [list [c_path prefix /p] [c_rate 1 $seconds]]]]
    matched_ids GET /p {}
    assert {[matched_ids GET /p {}] eq {vp-0001}} "rate over 1 in $seconds seconds counts"
}

# --- the evaluation reads no index static after it copies the rules -----------
set body_lines [split [info body READ_AND_EVALUATE_REQUEST] "
"]
set copy_line -1
set later_reads 0
for { set i 0 } { $i < [llength $body_lines] } { incr i } {
    set text [lindex $body_lines $i]
    if { $copy_line < 0 } {
        if { [string first vp_idx_rules $text] >= 0 } { set copy_line $i }
    } elseif { [string first vp_idx_ $text] >= 0 } {
        incr later_reads
    }
}
assert {$copy_line >= 0} "the evaluation copies the held rules"
assert {$later_reads == 0} "no index static is read after the held rules are copied"

finish
