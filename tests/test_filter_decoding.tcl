source [file join [file dirname [info script]] filter_harness.tcl]

# The strings of a parsed JSON array.
proc vector_strings {value} {
    set out [list]
    foreach item [lindex $value 1] { lappend out [vector_bytes $item] }
    return $out
}

# Counts every join, so a test can bound the waypoint builds by the work done.
set ::JOINS 0
proc count_joins {body} {
    set ::JOINS 0
    rename join join_model
    proc join {args} { incr ::JOINS; return [eval [linsert $args 0 join_model]] }
    set code [catch { uplevel 1 $body } result]
    rename join ""
    rename join_model join
    if { $code } { error $result }
    return $result
}

# The euro sign, a character above U+00FF.
set euro [format %c 8364]

# --- the 62 decoding vectors -------------------------------------------------
set vectors [_GET_JSON_MEMBER [load_vectors] decoding]
set ran 0
foreach vec [lindex $vectors 1] {
    set name [vector_bytes [_GET_JSON_MEMBER $vec name]]
    set req  [_GET_JSON_MEMBER $vec request]
    set exp  [_GET_JSON_MEMBER $vec expect]
    set m [vector_bytes [_GET_JSON_MEMBER $req method]]
    set t [vector_bytes [_GET_JSON_MEMBER $req target]]
    set h [list]
    set header_value [_GET_JSON_MEMBER $req headers]
    if { $header_value ne "" } { set h [vector_pairs $header_value] }

    set c [_BUILD_CANDIDATE_PATHS $m $t $h]
    set f [_FOLD_HEADERS $h]
    set q [lindex [_SPLIT_TARGET $t [expr { [_UPPER_CASE $m] eq "CONNECT" }]] 1]
    set query_a [_PARSE_QUERY $q &]
    set query_b [_PARSE_QUERY $q "&;"]

    assert {[lindex $c 0] eq [vector_strings [_GET_JSON_MEMBER $exp resolved]]} "$name: resolved"
    assert {[lindex $c 1] eq [vector_strings [_GET_JSON_MEMBER $exp waypoints]]} "$name: waypoints"
    assert {[lindex $c 2] == [lindex [_GET_JSON_MEMBER $exp overflow] 1]} "$name: overflow"
    assert {$query_a eq [vector_pairs [_GET_JSON_MEMBER $exp queryA]]} "$name: queryA"
    assert {$query_b eq [vector_pairs [_GET_JSON_MEMBER $exp queryB]]} "$name: queryB"
    assert {[_PARSE_COOKIES $f ";"] eq [vector_pairs [_GET_JSON_MEMBER $exp cookieA]]} "$name: cookieA"
    assert {[_PARSE_COOKIES $f ";,"] eq [vector_pairs [_GET_JSON_MEMBER $exp cookieB]]} "$name: cookieB"
    set methods [_BUILD_METHOD_SET $m $f [concat $query_a $query_b]]
    assert {[lsort $methods] eq [lsort [vector_strings [_GET_JSON_MEMBER $exp methods]]]} "$name: methods"
    set expected_headers [_GET_JSON_MEMBER $exp headers]
    if { $expected_headers ne "" } {
        assert {$f eq [vector_pairs $expected_headers]} "$name: headers"
    }
    incr ran
}
assert {$ran == 62} "all 62 decoding vectors ran"

# --- byte strings and folding ------------------------------------------------
assert {[_BUILD_BYTE_STRING "/caf\xe9"] eq "/caf\xe9"} "a byte string comes back unchanged"
assert {[_BUILD_BYTE_STRING "/$euro"] eq "/\xe2\x82\xac"} "a character above U+00FF becomes its UTF-8 bytes"
assert {[_BUILD_BYTE_STRING "\xe9$euro"] eq "\xc3\xa9\xe2\x82\xac"} "in a decoded string every character from U+0080 up becomes its UTF-8 bytes"
assert {[_FOLD_CASE "/ADMIN\xc0\xe9"] eq "/admin\xc0\xe9"} "only A to Z fold"
assert {[_FOLD_NAME "X-Api.Key Id\xc9"] eq "x_api_key_id\xc9"} "a name folds A to Z down and - . space to _"
assert {[_UPPER_CASE "get\xe9"] eq "GET\xe9"} "a to z fold up"

# --- percent decoding --------------------------------------------------------
assert {[_PERCENT_DECODE "%252e"] eq "."} "two passes"
assert {[_PERCENT_DECODE "%25252e"] eq "%2e"} "never a third pass"
assert {[_PERCENT_DECODE "%c0%ae"] eq "."} "the overlong pair folds after the passes"
assert {[_PERCENT_DECODE "%u002e%u0080%G1%"] eq ".%u0080%G1%"} "%u below 0080 only; a bad escape stays"
assert {[_PERCENT_DECODE "100%"] eq "100%"} "a lone percent at the end stays"
assert {[_PERCENT_DECODE "%4"] eq "%4"} "a short escape stays"
assert {[_PERCENT_DECODE "/a\xc0"] eq "/a\xc0"} "an overlong lead byte with no continuation stays"
assert {[_PERCENT_DECODE "[format %c 193][format %c 161]dmin"] eq "admin"} "an overlong pair makes its ASCII byte"
assert {[_DECODE_PATH "/Admin;jsessionid=1/%2E%2E\\Users;x/y"] eq "/admin/../users/y"} "path: decode, backslash, cut at semicolon, fold"

# --- targets -----------------------------------------------------------------
assert {[_SPLIT_TARGET "*" 0] eq [list "" ""]} "an asterisk target has no path"
assert {[_SPLIT_TARGET "h.example:443" 1] eq [list "" ""]} "a CONNECT target has no path"
assert {[_SPLIT_TARGET "http://h.example/a?b" 0] eq [list "/a" "b"]} "absolute form gives path and query"
assert {[_SPLIT_TARGET "http://h.example?b=1" 0] eq [list "/" "b=1"]} "absolute form with no path is root"
assert {[_SPLIT_TARGET "a/b?c" 0] eq [list "/a/b" "c"]} "a path with no leading slash gets one"

# --- queries, cookies and methods ---------------------------------------------
assert {[_PARSE_QUERY "a+b=c+d" &] eq [list a_b "c d"]} "+ is a space before decoding, name folded"
assert {[_PARSE_QUERY "a=1;b=2" &] eq [list a "1;b=2"]} "reading A splits on & only"
assert {[_PARSE_QUERY "a=1;b=2&&" "&;"] eq [list a 1 b 2]} "reading B splits on & and ;, empty parts dropped"
set folded [_FOLD_HEADERS [list Cookie {a=1; B-c="x y",d=2} X-Api-Key " k1 "]]
assert {$folded eq [list cookie {a=1; B-c="x y",d=2} x_api_key k1]} "headers fold their names and trim spaces and tabs"
assert {[_PARSE_COOKIES $folded ";"] eq [list a 1 b_c {"x y",d=2}]} "cookies A split on ; only, and a value that does not end in a quote keeps them"
assert {[_PARSE_COOKIES $folded ";,"] eq [list a 1 b_c {x y} d 2]} "cookies B split on ; and ,, and drop the quotes"
assert {[lsort [_BUILD_METHOD_SET head [list x_http_method_override put] [list _method delete]]] eq [lsort {HEAD GET PUT DELETE}]} "HEAD adds GET; overrides add their value"
assert {[_BUILD_METHOD_SET get {} [concat [list _method get] [list _method get]]] eq {GET}} "a method set holds no repeats"
set pairs [list]
for { set n 0 } { $n < 3000 } { incr n } { lappend pairs _method m$n }
set ::SEARCHES 0
rename lsearch lsearch_model
proc lsearch {args} { incr ::SEARCHES; return [eval [linsert $args 0 lsearch_model]] }
set methods [_BUILD_METHOD_SET head {} $pairs]
rename lsearch ""
rename lsearch_model lsearch
assert {[llength $methods] == 3002 && [lindex $methods 0] eq "HEAD" && [lindex $methods 1] eq "M0" && [lindex $methods end] eq "GET"} "3000 distinct _method values keep their order and HEAD adds GET"
assert {$::SEARCHES == 1} "the method set searches its list once, not once per item ($::SEARCHES searches)"

# --- routing headers ---------------------------------------------------------
set routed [list X-Original-URL " /a " x.original\ url /b X-ORIGINAL-URL /c X-REWRITE-URL /d X-Rewrite-Url /d]
assert {[_BUILD_ROUTING_TARGETS $routed] eq {/a /c /d}} "the first and last instance of each header, each once"
assert {[_BUILD_ROUTING_TARGETS [list X-Original-URL /only]] eq {/only}} "one instance counts once"
assert {[_BUILD_ROUTING_TARGETS [list X-Forwarded-For 192.0.2.1]] eq {}} "other headers are not routing targets"
set c [_BUILD_CANDIDATE_PATHS GET "/" [list X-Original-URL "/Admin/../Secret//x?a=1"]]
assert {[lindex $c 0] eq {/ /secret/x}} "a routing header adds only its R1"
set c [_BUILD_CANDIDATE_PATHS CONNECT "h.example:443" [list X-Original-URL /admin]]
assert {$c eq [list /admin {} 0]} "a CONNECT target has no path but its routing header counts"
set c [_BUILD_CANDIDATE_PATHS OPTIONS "*" [list X-Original-URL /admin]]
assert {$c eq [list /admin {} 0]} "an asterisk target has no path but its routing header counts"
set c [_BUILD_CANDIDATE_PATHS GET "http://h.example/a?b" {}]
assert {$c eq [list /a {} 0]} "absolute form resolves its path"

# --- dot segments ------------------------------------------------------------
assert {[_REMOVE_DOT_SEGMENTS "/a/b/../c" 13] eq [list /a/c /a/b/ 0]} "a .. pops one segment and records the waypoint"
assert {[_REMOVE_DOT_SEGMENTS "/a/." 13] eq [list /a/ {} 0]} "a final . leaves the trailing slash"
assert {[_REMOVE_DOT_SEGMENTS "/a/.." 13] eq [list / /a/ 0]} "a final .. leaves the trailing slash"
assert {[_REMOVE_DOT_SEGMENTS "/.." 13] eq [list / / 0]} "a .. above the root stays at the root"
assert {[_REMOVE_DOT_SEGMENTS "//a/../b" 13] eq [list //b /a/ 0]} "a waypoint collapses runs of slashes"
assert {[_REMOVE_DOT_SEGMENTS "/a/../b" 0] eq [list /b {} 1]} "a cap of 0 builds no waypoint and says it stopped"
assert {[_REMOVE_DOT_SEGMENTS "/a/b/../../a/b/../.." 13] eq [list / [list /a/b/ /a/] 0]} "waypoints are kept once"

# --- candidate paths: at most 6 resolved and 12 candidates ---------------------
set many [list X-Original-URL /r1 X-Original-URL /r2 X-Rewrite-URL /r3 X-Rewrite-URL /r4]
set c [_BUILD_CANDIDATE_PATHS GET "/x//../y/a/b/c/d/e/f/g/h/../../../../../../../.." $many]
assert {[lindex $c 0] eq {/x/y/ /y/ /r1 /r2 /r3 /r4}} "R1, R2 and four routing R1s are the six resolved paths"
assert {[llength [lindex $c 1]] == 6} "six waypoints are kept"
assert {[lindex $c 2] == 3} "the rest of the waypoints are overflow"
assert {[llength [lindex $c 0]] + [llength [lindex $c 1]] == 12} "at most 12 candidates"
assert {[lindex [lindex $c 1] 0] eq "/x/"} "the waypoints are in order"

# --- a crafted long path stays bounded -----------------------------------------
set long "[string repeat /a 8000][string repeat /.. 8000]"
set walk [count_joins { _REMOVE_DOT_SEGMENTS $long 13 }]
assert {$::JOINS == 15} "13 waypoint builds, the 14th waypoint that shows the cap and one output build for 8000 segments ($::JOINS joins)"
assert {[llength [lindex $walk 1]] == 13 && [lindex $walk 2] == 1} "building stopped at the cap and said so"
assert {[lindex $walk 0] eq "/"} "the resolved path is still computed in full"
set c [_BUILD_CANDIDATE_PATHS GET $long {}]
set first_six [list]
for { set depth 8000 } { $depth > 7994 } { incr depth -1 } { lappend first_six "[string repeat /a $depth]/" }
assert {[lindex $c 1] eq $first_six} "its first six waypoints are the reference's"
assert {[lindex $c 2] > 0} "and it reports overflow"

set repeated "[string repeat /a 5000][string repeat /../a 4000]"
set walk [count_joins { _REMOVE_DOT_SEGMENTS $repeated 13 }]
assert {$::JOINS == 53} "repeated waypoints are not builds, but at most 52 looks and one output build are made ($::JOINS joins)"
assert {[lindex $walk 1] eq [list "[string repeat /a 5000]/"] && [lindex $walk 2] == 1} "one distinct waypoint, and building stopped at the limit of looks"
assert {[lindex $walk 0] eq [string repeat /a 5000]} "the resolved path is still computed in full"
set c [count_joins { _BUILD_CANDIDATE_PATHS GET $repeated {} }]
assert {$::JOINS <= 56} "a candidate build looks at most 52 times and joins two outputs ($::JOINS joins)"
assert {[lindex $c 0] eq [list [string repeat /a 5000]]} "its resolved path is the full R1"
assert {[lindex $c 1] eq [list "[string repeat /a 5000]/"]} "its waypoint is the reference's"
assert {[lindex $c 2] >= 1} "it reports overflow: more than 52 repeated waypoints is a path no client sends, and it is refused like any overflow"

set encoded "/x/[string repeat %2e%2e/ 4000]"
set c [count_joins { _BUILD_CANDIDATE_PATHS GET $encoded {} }]
assert {$::JOINS <= 16} "a long run of escapes builds at most 13 waypoints ($::JOINS joins)"
assert {[lindex $c 0] eq {/} && [lindex $c 1] eq {/x/}} "its resolved path and first waypoint are the reference's"
assert {[lindex $c 2] >= 1} "and it reports overflow"

# --- banned commands ---------------------------------------------------------
foreach banned {"string tolower" "string toupper" "-nocase" "URI::decode" "string is xdigit"} {
    assert {[string first $banned $::FILTER_CODE] < 0} "FILTER never uses $banned"
}
finish
