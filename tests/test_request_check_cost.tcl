# The cost of the request check. The fast path that runs on every request while
# a rule set is loaded tests the part of the target before the first ?, folds
# the path with string tolower, matches header names with -nocase and works out
# the breaker identity once per connection. The slow path does not decode a
# path longer than 2048 bytes: it takes the waypoint overflow's branch.
source [file join [file dirname [info script]] filter_event_harness.tcl]

set ::OLD_PATH_RE {^(/(?![/.])(?:[\x21-\x24\x26-\x2e\x30-\x3a\x3c-\x3e\x40-\x5b\x5d-\x7e]|/(?![/.]))*)(?:\?|$)}
set ::NEW_BAD_RE {^(?:[^/]|$)|//|/\.|[^\x21-\x24\x26-\x3a\x3c-\x5b\x5d-\x7e]}
set ::FOLD_MAP {A a B b C c D d E e F f G g H h I i J j K k L l M m N n O o P p Q q R r S s T t U u V v W w X x Y y Z z}
set ::ROUTING_RE {x[-._ ](original|rewrite)[-._ ]url}

proc read_text {path} {
    set fh [open $path r]
    set text [read $fh]
    close $fh
    return $text
}
set ::TRAFFIC_TEXT [read_text [file join $::TESTS_DIR .. iRules MIDEYE_SHIELD_TRAFFIC.tcl]]
set ::FILTER_TEXT [read_text [file join $::TESTS_DIR .. iRules MIDEYE_SHIELD_FILTER.tcl]]

proc old_fast {target} { return [regexp $::OLD_PATH_RE $target] }
proc new_fast {target} {
    set q [string first ? $target]
    if { $q < 0 } { set path $target } else { set path [string range $target 0 [expr { $q - 1 }]] }
    return [expr { ![regexp $::NEW_BAD_RE $path] }]
}

# --- the code says what these tests test ------------------------------------------
assert {[string first $::NEW_BAD_RE $::TRAFFIC_TEXT] >= 0} "HTTP_REQUEST holds the bad-path pattern the tests compare"
assert {[string first {[string map {A a} } $::TRAFFIC_TEXT] < 0 && [string first "string tolower \$ms_vp_path" $::TRAFFIC_TEXT] >= 0} "the path is folded with string tolower"
assert {[string first "regexp -nocase \{$::ROUTING_RE\} \[HTTP::header names\]" $::TRAFFIC_TEXT] >= 0} "header names are matched with -nocase and no fold"

# --- the path check: old and new agree on fixed cases ------------------------------
foreach target {
    / /a /a/ /a/b /index.html /a%41 /a;b /a\\b /a/./b /a/../b /./a /a/. /.a /a//b //a /a/b// /a?b /a?//
    /a?/../ /?x /? ? "" a /a?b?c /a/?x=/../ /a b "/a\tb" "/a\nb" "/a\x80" "/a\n?x" "/\n" /a#b /a:b /a@b
    /a?%41 /%41 /;x /\\ /a/..%2f /a/b?c=d&e=f /~user /a~ /a.b /a/.b /a./b /a..b
} {
    assert {[old_fast $target] == [new_fast $target]} "old and new agree on [list $target]: [old_fast $target]"
}

# --- the path check: fuzz of 2000 strings, old against new on the same inputs --------
set chars [list a b / . ? % ";" "\\" " " "~" "\x80" "\n" A 1 - "#" ":" "@" "\x7f" "\x21" "\x7e"]
expr { srand(163) }
set diffs 0
set slow 0
for { set i 0 } { $i < 2000 } { incr i } {
    set s ""
    set len [expr { 1 + int(rand() * 12) }]
    for { set j 0 } { $j < $len } { incr j } { append s [lindex $chars [expr { int(rand() * [llength $chars]) }]] }
    if { rand() < 0.7 } { set s "/$s" }
    if { [old_fast $s] != [new_fast $s] } { incr diffs; if { $diffs < 5 } { puts "DIFF [list $s]" } }
    if { ![old_fast $s] } { incr slow }
}
puts "fuzz: 2000 strings, $diffs differences, $slow sent down the slow path"
assert {$diffs == 0} "fuzz: the new path check differs from the old on 0 of 2000 strings"
assert {$slow > 200 && $slow < 1800} "fuzz: both outcomes are well represented"

# --- the path fold -------------------------------------------------------------------
foreach path {/ /Admin /ADMIN/Panel /a/B-C_d.E /X~Y /a1B2 /ABCDEFGHIJKLMNOPQRSTUVWXYZ} {
    assert {[string tolower $path] eq [string map $::FOLD_MAP $path]} "string tolower folds [list $path] as the 26-pair map did"
}
set every [list]
for { set c 0x21 } { $c <= 0x7e } { incr c } { append every [format %c $c] }
assert {[string tolower $every] eq [string map $::FOLD_MAP $every]} "string tolower equals the map on every byte of 0x21-0x7e"

# --- header names: -nocase only sends more requests down the slow path ----------------
foreach {names expect} {
    "Host X-Original-URL Accept" 1
    "Host x-original-url" 1
    "Host X-ORIGINAL-URL" 1
    "X-Rewrite-Url" 1
    "X_REWRITE_URL" 1
    "X.Original.Url" 1
    "X Original Url" 1
    "Host User-Agent Accept" 0
    "X-Original-Uri" 0
    "X-Originalurl" 0
} {
    set old [regexp $::ROUTING_RE [string map $::FOLD_MAP $names]]
    set new [regexp -nocase $::ROUTING_RE $names]
    assert {$old == $expect && $new == $expect} "[list $names]: old $old, new $new, expected $expect"
}
set parts [list x X - . _ " " o O r R i I g G n N a A l L w W e E t T u U url URL original Original REWRITE rewrite Host "\x80" "\xe2\x84\xaa" k K]
expr { srand(164) }
set worse 0
set differ_ascii 0
for { set i 0 } { $i < 2000 } { incr i } {
    set s ""
    set n [expr { 2 + int(rand() * 8) }]
    for { set j 0 } { $j < $n } { incr j } { append s [lindex $parts [expr { int(rand() * [llength $parts]) }]] }
    set old [regexp $::ROUTING_RE [string map $::FOLD_MAP $s]]
    set new [regexp -nocase $::ROUTING_RE $s]
    if { $old && !$new } { incr worse }
    if { $old != $new } { incr differ_ascii }
}
puts "header fuzz: 2000 strings, $worse matched by the old test and missed by the new, $differ_ascii differ"
assert {$worse == 0} "header fuzz: -nocase never misses a name the fold matched"

# --- the fast path and the slow path through HTTP_REQUEST ------------------------------
count_calls READ_AND_BUILD_CANDIDATES
count_calls IP::client_addr
count_calls COUNT_EVALUATED_NETWORK
count_calls HTTP::has_responded
proc hold_admin {{mode block} {monitor_only 0}} {
    fresh_tmm
    hold_json_rules [list [json_rule vp-0001 $mode [list [c_path exact /admin]]]] $monitor_only
    set ::CALLS [list]
}
proc slow_path_taken {} { return [expr { [calls_of READ_AND_BUILD_CANDIDATES] > 0 }] }
proc refused_once {} { return [expr { $::RESPONDED eq {{403 content {} noserver}} }] }

foreach {label target headers slow} [list \
    "a clean path" /public {} 0 \
    "a clean path with a query" "/public?a=1&b=2" {} 0 \
    "a clean path, an encoded query" "/public?q=%41%42" {} 0 \
    "an encoded path" /pub%6cic {} 1 \
    "a dot segment" /a/../public {} 1 \
    "a trailing dot segment" /public/. {} 1 \
    "an empty segment" //public {} 1 \
    "a query holding a dot segment" "/public?x=/../" {} 0 \
    "a mixed-case clean path" /Public/Page {} 0 \
    "a routing header, mixed case" /public {X-Original-URL /admin} 1 \
    "a routing header, lower case" /public {x-rewrite-url /admin} 1 \
    "a routing header, upper case" /public {X-REWRITE-URL /admin} 1 \
    "a header that is not one" /public {X-Request-Id 1} 0 \
] {
    hold_admin
    send_request GET $target $headers
    assert {[slow_path_taken] == $slow} "$label: slow path taken $slow"
    assert {[old_fast $target] == [expr { !$slow }] || $headers ne {}} "$label: the old test sends it the same way"
}

# The folded path still finds the rule, on the fast path and the slow one.
hold_admin
send_request GET /ADMIN {}
assert {[refused_once] && ![slow_path_taken]} "/ADMIN: refused by the folded path on the fast path"
hold_admin
send_request GET /ADMIN?x=1 {}
assert {[refused_once] && ![slow_path_taken]} "/ADMIN?x=1: refused, the query is cut off"
hold_admin
send_request GET /Adm%69n {}
assert {[refused_once] && [slow_path_taken]} "/Adm%69n: refused on the slow path"
hold_admin
send_request GET /public {X-Original-URL /ADMIN}
assert {[refused_once] && [slow_path_taken]} "a routing header naming /ADMIN: refused on the slow path"

# --- a path over 2048 bytes is not decoded ------------------------------------------------
proc encoded_path {len} {
    # A path of exactly len bytes that holds %41 and stays under the waypoint cap.
    set body [string repeat %41 [expr { ($len - 1) / 3 }]]
    append body [string repeat a [expr { ($len - 1) % 3 }]]
    return /$body
}
assert {[string length [encoded_path 2048]] == 2048 && [string length [encoded_path 2049]] == 2049} "the test paths are 2048 and 2049 bytes"
set ::LONG [encoded_path 2049]
set ::EDGE [encoded_path 2048]

foreach match {exact prefix} {
    fresh_tmm
    hold_json_rules [list [json_rule vp-0001 block [list [c_path $match /admin]]]]
    set ::CALLS [list]
    send_request GET $::LONG {}
    assert {[refused_once] && [tmm_count stat_vp_refused] == 1} "block $match, 2049 bytes: refused once"
    assert {[tmm_count stat_vp_path_overflow] == 1 && [tmm_count stat_vp_monitor_matched] == 0} "block $match, 2049 bytes: overflow counted, no Monitor match"
    assert {![slow_path_taken]} "block $match, 2049 bytes: the decode is not called"
    assert {[event_leftovers] eq {}} "block $match, 2049 bytes: no temporary is left"

    set ::CALLS [list]
    send_request GET $::EDGE {}
    assert {$::RESPONDED eq {} && [tmm_count stat_vp_path_overflow] == 1 && [slow_path_taken]} "block $match, 2048 bytes: decoded as today, no new overflow"

    # The query is not capped: a short path and a long encoded query is decoded.
    set ::CALLS [list]
    send_request GET "/pub%6cic?q=[string repeat %41 5000]" {}
    assert {$::RESPONDED eq {} && [tmm_count stat_vp_path_overflow] == 1 && [slow_path_taken]} "block $match, a 15 KB query: decoded as today"
    # The cap counts the part before the first ?.
    set ::CALLS [list]
    send_request GET "[encoded_path 2048]?q=[string repeat %41 5000]" {}
    assert {$::RESPONDED eq {} && [tmm_count stat_vp_path_overflow] == 1 && [slow_path_taken]} "block $match, 2048 bytes and a 15 KB query: decoded"
    set ::CALLS [list]
    send_request GET "[encoded_path 2049]?q=1" {}
    assert {[refused_once] && [tmm_count stat_vp_path_overflow] == 2 && ![slow_path_taken]} "block $match, 2049 bytes and a query: refused, not decoded"
}

# Only Monitor rules: let through and counted as a Monitor match.
hold_admin monitor
send_request GET $::LONG {}
assert {$::RESPONDED eq {} && [tmm_count stat_vp_refused] == 0} "Monitor rule, 2049 bytes: let through"
assert {[tmm_count stat_vp_monitor_matched] == 1 && [tmm_count stat_vp_path_overflow] == 1 && ![slow_path_taken]} "Monitor rule, 2049 bytes: one Monitor match, one overflow, no decode"
# Monitor Only with a Block rule.
hold_admin block 1
send_request GET $::LONG {}
assert {$::RESPONDED eq {} && [tmm_count stat_vp_refused] == 0} "Monitor Only, 2049 bytes: let through"
assert {[tmm_count stat_vp_monitor_matched] == 1 && [tmm_count stat_vp_path_overflow] == 1 && ![slow_path_taken]} "Monitor Only, 2049 bytes: one Monitor match, one overflow, no decode"
# The count is stat_vp_path_overflow, which the paths_lost report already reads.
assert {[string first "stat_vp_path_overflow \{ set window paths_lost" [read_text [file join $::TESTS_DIR .. iRules MIDEYE_SHIELD_VPATCH.tcl]]] >= 0} "stat_vp_path_overflow feeds paths_lost: no new counter"

# --- a routing header's path over 2048 bytes is not decoded -------------------------------
foreach name {X-Original-URL x-rewrite-url} {
    foreach match {exact prefix} {
        fresh_tmm
        hold_json_rules [list [json_rule vp-0001 block [list [c_path $match /admin]]]]
        send_request GET /public [list $name [encoded_path 2049]]
        assert {[refused_once] && [tmm_count stat_vp_refused] == 1 && [tmm_count stat_vp_path_overflow] == 1} "$name, block $match, 2049 bytes: refused once, one overflow"
        assert {[tmm_count stat_vp_monitor_matched] == 0 && [event_leftovers] eq {}} "$name, block $match, 2049 bytes: no Monitor match, no temporary left"
        send_request GET /public [list $name [encoded_path 2048]]
        assert {$::RESPONDED eq {} && [tmm_count stat_vp_path_overflow] == 1} "$name, block $match, 2048 bytes: decoded, no new overflow"
        # The cap counts the path: not the query, nor an absolute target's scheme and host.
        send_request GET /public [list $name "[encoded_path 2048]?q=[string repeat a 5000]"]
        assert {$::RESPONDED eq {} && [tmm_count stat_vp_path_overflow] == 1} "$name, block $match, 2048 bytes and a long query: let through"
        send_request GET /public [list $name "https://www.example.com[encoded_path 2048]"]
        assert {$::RESPONDED eq {} && [tmm_count stat_vp_path_overflow] == 1} "$name, block $match, 2048 bytes after a host: let through"
    }
}
# Padding a routing header does not hide the other one, nor the request's own path.
hold_admin
send_request GET /public [list X-Original-URL [encoded_path 2049] X-Original-URL /admin]
assert {[refused_once]} "a long first value and /admin in the last: refused"
send_request GET /admin [list X-Original-URL [encoded_path 2049]]
assert {[refused_once]} "/admin and a long routing header: refused"
# Only Monitor rules: let through and counted.
hold_admin monitor
send_request GET /public [list X-Original-URL [encoded_path 2049]]
assert {$::RESPONDED eq {} && [tmm_count stat_vp_refused] == 0} "Monitor rule, a long routing header: let through"
assert {[tmm_count stat_vp_monitor_matched] == 1 && [tmm_count stat_vp_path_overflow] == 1} "Monitor rule, a long routing header: one Monitor match, one overflow"
# No decode is spent on it: the long value's paths are not among the candidates.
rename _RESOLVE_PATH _RESOLVE_PATH_real
set ::RESOLVED_LENGTHS [list]
proc _RESOLVE_PATH {raw cap args} { lappend ::RESOLVED_LENGTHS [string length $raw]; return [eval _RESOLVE_PATH_real [list $raw $cap] $args] }
set c [_BUILD_CANDIDATE_PATHS GET /public [list X-Original-URL [encoded_path 2049] X-Rewrite-URL [encoded_path 2048]]]
assert {$::RESOLVED_LENGTHS eq {7 2048} && [lindex $c 2] == 1} "only the path and the routing path within the cap are decoded: $::RESOLVED_LENGTHS"
rename _RESOLVE_PATH {}
rename _RESOLVE_PATH_real _RESOLVE_PATH

# A routing target needs only R1, so the second dot-segment pass runs for the request's own path only.
rename _REMOVE_DOT_SEGMENTS _REMOVE_DOT_SEGMENTS_real
set ::DOT_PASSES 0
proc _REMOVE_DOT_SEGMENTS {path cap} { incr ::DOT_PASSES; return [_REMOVE_DOT_SEGMENTS_real $path $cap] }
set both [_RESOLVE_PATH /a//../b 6]
assert {$::DOT_PASSES == 2 && [lindex $both 0] eq "/a/b" && [lindex $both 1] eq "/b"} "R1 and R2 of a path take two passes: $::DOT_PASSES"
set ::DOT_PASSES 0
set first_only [_RESOLVE_PATH /a//../b 0 0]
assert {$::DOT_PASSES == 1 && [lindex $first_only 0] eq [lindex $both 0] && [lindex $first_only 1] eq ""} "R1 alone takes one pass and leaves R2 empty: $::DOT_PASSES"
set ::DOT_PASSES 0
set c [_BUILD_CANDIDATE_PATHS GET /public [list X-Original-URL /admin X-Rewrite-URL /other]]
assert {$::DOT_PASSES == 4 && [lindex $c 0] eq {/public /admin /other}} "the path takes two passes and each of two routing targets one: $::DOT_PASSES"
rename _REMOVE_DOT_SEGMENTS {}
rename _REMOVE_DOT_SEGMENTS_real _REMOVE_DOT_SEGMENTS

# --- a % that starts no escape costs no commands ---------------------------------------------
# info cmdcount counts the Tcl commands a decode runs, so this does not depend on the machine.
proc decode_commands {text} {
    set before [info cmdcount]
    _DECODE_PERCENT_PASS $text
    return [expr { [info cmdcount] - $before }]
}
foreach {label unit} {"lone %" % "a cut-short escape" %4 "no hex digits" %zz "a wide character" %u20ac} {
    set text [string range [string repeat $unit 2048] 0 2047]
    assert {[_DECODE_PERCENT_PASS $text] eq $text} "$label, 2048 bytes: unchanged"
    assert {[decode_commands $text] < 50} "$label, 2048 bytes: under 50 commands ([decode_commands $text])"
}
assert {[decode_commands [string repeat a 2048]] < 10} "no %: under 10 commands"
assert {[_DECODE_PERCENT_PASS "%%41%4%42%u0043%u20ac%u00%44%"] eq "%A%4BC%u20ac%u00D%"} "escapes among junk are still decoded"
assert {[_DECODE_PERCENT_PASS "%u004A%u004a%u007E%4A%4a%u00fF%u008A"] eq "JJ~JJ%u00fF%u008A"} "hex digits in both cases are decoded, in both forms"

# A long path with no path rule: nothing to refuse or match.
fresh_tmm
hold_json_rules [list [json_rule vp-0001 block [list [c_name header X-Token]]]]
set ::CALLS [list]
send_request GET $::LONG {}
assert {$::RESPONDED eq {} && [tmm_count stat_vp_refused] == 0 && [tmm_count stat_vp_monitor_matched] == 0} "no path rule, 2049 bytes: let through, nothing matched"

# The proc itself, called as the slow path calls it.
hold_admin
set_request GET $::LONG {} 192.0.2.1
set ::CALLS [list]
assert {[DECODE_EVALUATE_AND_APPLY $::NOW $::LONG] == 1 && ![slow_path_taken]} "DECODE_EVALUATE_AND_APPLY refuses 2049 bytes without decoding"
assert {[string first 2048 $::FILTER_TEXT] >= 0} "the cap is 2048"

# --- the breaker identity -----------------------------------------------------------------
proc identity_of_old {vs addr} {
    set seen "$vs $addr"
    regexp {^[^ ]+ (?:[0-9]+\.[0-9]+\.[0-9]+\.|[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}:)} $seen seen
    return $seen
}
set ::SEEN [list]
# The real counter reads the address again, when it counts a network; this one only records the identity.
proc COUNT_EVALUATED_NETWORK__counted {now seen} { lappend ::SEEN $seen }

proc hold_prefix_block {} {
    fresh_tmm
    hold_json_rules [list [json_rule vp-0001 block [list [c_path prefix /admin]]]]
    set ::CALLS [list]
    set ::SEEN [list]
    unset -nocomplain ::ms_vpatch_net
}
proc same_connection {on} { set ::SAME_CONNECTION $on }

# Two requests on one connection read the address once and count the same network.
hold_prefix_block
same_connection 1
send_request GET /public {} 203.0.113.77
send_request GET /public {} 203.0.113.77
assert {[calls_of IP::client_addr] == 1} "two requests on one connection: the address is read once"
assert {[calls_of COUNT_EVALUATED_NETWORK] == 2 && [llength [lsort -unique $::SEEN]] == 1} "both requests are counted, for one identity"
assert {[calls_of HTTP::has_responded] == 2} "the answered test costs one call a request: two requests, two calls"
assert {[lindex $::SEEN 0] eq [identity_of_old /Common/vs_test 203.0.113.77]} "IPv4: the identity is the one the old code built: [lindex $::SEEN 0]"
assert {[info exists ::ms_vpatch_net] && $::ms_vpatch_net eq [identity_of_old /Common/vs_test 203.0.113.77]} "the connection variable holds it"
assert {[event_leftovers] eq {}} "and it is not an ms_vp_ temporary"

# A missing variable is worked out on the spot.
unset ::ms_vpatch_net
send_request GET /public {} 203.0.113.77
assert {[calls_of IP::client_addr] == 2 && [lindex $::SEEN end] eq [identity_of_old /Common/vs_test 203.0.113.77]} "a missing variable: computed on the spot, same value"
assert {[info exists ::ms_vpatch_net]} "and kept for the next request"
same_connection 0

# An unticked Virtual Server stops before it: the call is made only where the check runs.
hold_prefix_block
array unset ::static::MIDEYE_SHIELD_vpatch_vs /Common/vs_test
set ::static::MIDEYE_SHIELD_vpatch_vs(/Common/vs_other) 1
send_request GET /public {} 203.0.113.77
assert {[calls_of HTTP::has_responded] == 0} "an unticked Virtual Server: no call"
fresh_tmm

# Each connection has its own: a new one reads the address again.
hold_prefix_block
send_request GET /public {} 198.51.100.9
send_request GET /public {} 198.51.101.9
assert {[calls_of IP::client_addr] == 2 && [lindex $::SEEN 0] ne [lindex $::SEEN 1]} "two connections: two reads, two networks"

# IPv4 and IPv6, same value as before.
foreach addr {10.1.2.3 192.0.2.254 2001:db8:abcd:12:34:56:78:9 fe80::1 ::1 2001:db8::7 1:2:3:4:5:6:7:8} {
    hold_prefix_block
    send_request GET /public {} $addr
    assert {[lindex $::SEEN 0] eq [identity_of_old /Common/vs_test $addr]} "$addr: identity [list [lindex $::SEEN 0]] as before"
}

# An address that cannot be read counts as a breaker error and is retried by the next request.
hold_prefix_block
same_connection 1
set ::THROWS [list IP::client_addr]
send_request GET /public {} 203.0.113.77
assert {[tmm_count stat_vp_breaker_errors] == 1 && ![info exists ::ms_vpatch_net]} "an unreadable address: one breaker error, nothing kept"
set ::THROWS [list]
send_request GET /public {} 203.0.113.77
assert {[tmm_count stat_vp_breaker_errors] == 1 && [info exists ::ms_vpatch_net]} "the next request computes it"
same_connection 0

# Only a held Block rule needs the identity.
fresh_tmm
hold_json_rules [list [json_rule vp-0001 monitor [list [c_path prefix /admin]]]]
unset -nocomplain ::ms_vpatch_net
set ::CALLS [list]
send_request GET /public {} 203.0.113.77
assert {[calls_of IP::client_addr] == 0 && ![info exists ::ms_vpatch_net]} "only Monitor rules: the address is not read, nothing is kept"

finish
