# The rule-set reader: a strict JSON parser, a UTC time parser and a UTF-8
# encoder, all in Tcl 8.4 with no dict and no encoding command.
source [file join [file dirname [info script]] vpatch_harness.tcl]

proc hex {s} { binary scan $s H* h; return $h }
proc parses {text} { expr { ![catch { _PARSE_JSON $text }] } }
proc str {json} { return [lindex [_PARSE_JSON $json] 1] }

# --- strings ----------------------------------------------------------------
assert {[str {"a\"b\\c\/d\b\f\n\r\t"}] eq "a\"b\\c/d\b\f\n\r\t"} "simple escapes"
assert {[hex [str {"\u00e9"}]] eq "c3a9"}      "e-acute is two bytes"
assert {[hex [str {"\u20ac"}]] eq "e282ac"}    "euro sign is three bytes"
assert {[hex [str {"\ud83d\ude00"}]] eq "f09f9880"} "a surrogate pair is four bytes"
assert {[hex [str {"\u0000"}]] eq "00"}        "NUL is one byte"
assert {[str {"\\u0041"}] eq {\u0041}}         "an escaped backslash keeps the u-escape literal"
assert {[hex [str "\"\xc3\xa9\""]] eq "c3a9"}  "raw bytes pass through"
assert {[str {"plain text"}] eq "plain text"}  "no backslash, unchanged"
assert {[_PARSE_JSON {"x"}] eq [list s x]}     "a string is {s bytes}"

foreach {label text} {
    "lone high surrogate"      {"\ud83d"}
    "lone low surrogate"       {"\ude00"}
    "high surrogate then text" {"\ud83dx"}
    "unknown escape"           {"\x"}
    "short unicode escape"     {"\u12"}
    "unterminated string"      {"abc}
    "truncated literal"        {tru}
    "leading zero"             {01}
    "lone minus"               {-}
    "trailing dot"             {1.}
    "trailing comma"           {[1,]}
    "missing member value"     {{"a":}}
    "missing colon"            {{"a" 1}}
    "missing comma"            {[1 2]}
    "trailing token"           {{} x}
    "two values"               {{}{}}
    "empty text"               {}
    "whitespace only"          { 	
}
    "form feed between tokens" "\[1,\f2\]"
} {
    assert {![parses $text]} "refused: $label"
}
assert {[catch { _PARSE_JSON "\[1,\f2\]" } msg] && [string match "json: *" $msg]} \
    "an error reads json: <what>"

# --- values -----------------------------------------------------------------
assert {[_PARSE_JSON {-1.5e3}] eq {n -1.5e3}} "number keeps its text"
assert {[_PARSE_JSON true]  eq {t}} "true"
assert {[_PARSE_JSON false] eq {f}} "false"
assert {[_PARSE_JSON null]  eq {z}} "null"
assert {[_GET_JSON_MEMBER [_PARSE_JSON {{"a":1,"a":2}}] a] eq {n 2}} "a repeated key: the last wins"
assert {[llength [lindex [_PARSE_JSON {{"a":1,"a":2}}] 1]] == 2} "a repeated key is stored once"
assert {[_GET_JSON_MEMBER [_PARSE_JSON {{"a":1,"zzz":[true]}}] zzz] eq {a t}} "unknown members are present"
assert {[_GET_JSON_MEMBER [_PARSE_JSON {{"a":1}}] b] eq ""} "an absent member is empty"
assert {[_GET_JSON_MEMBER [_PARSE_JSON {[1]}] a] eq ""} "a non-object has no members"
assert {[_PARSE_JSON "\{\n\t\"a\" :\r\n \[ 1 , \"x\" \]\n\}"] eq {o {a {a {{n 1} {s x}}}}}} \
    "newlines and tabs between tokens"
assert {[_PARSE_JSON {[]}] eq {a {}}} "empty array"
assert {[_PARSE_JSON {{}}] eq {o {}}} "empty object"

# --- depth ------------------------------------------------------------------
assert {[parses [string repeat "\[" 16][string repeat "\]" 16]]} "16 nested arrays parse"
assert {![parses [string repeat "\[" 17][string repeat "\]" 17]]} "17 nested arrays are refused"
assert {![parses [string repeat "\[" 17]]} "17 unclosed arrays are refused"

# --- strings that do not close -----------------------------------------------
# The tokeniser would scan to the end of the text again at each such quote.
rename _TOKENISE_JSON real_tokenise
proc _TOKENISE_JSON {text} { incr ::TOKENISED; return [real_tokenise $text] }
foreach {text what} [list \
    "\{\"a"                        "a string with no closing quote" \
    "\[\"a\\\"\]"                  "a string whose last quote is escaped" \
    "\{\"[string repeat {\"} 2000]" "2,000 escaped quotes in a string that never closes" \
    "\{[string repeat {\"} 2000]"  "2,000 escaped quotes outside a string" \
    "\[\\\]"                       "a backslash before the first string" \
    "\[\"a\"\\\]"                  "a backslash after a string"] {
    set ::TOKENISED 0
    set refused [catch { _PARSE_JSON $text } msg]
    assert {$refused && [string match "json: *" $msg]} "refused: $what"
    assert {$::TOKENISED == 0} "not tokenised: $what"
}
set ::TOKENISED 0
assert {[str "\"[string repeat {\"} 2000]\""] eq [string repeat "\"" 2000]} "2,000 escaped quotes inside a string parse"
assert {$::TOKENISED == 1} "a text whose strings all close is tokenised"
assert {[str {"a\\"}] eq "a\\"} "a string that ends in an escaped backslash parses"
assert {[str "\"a\\\\\\\"b\""] eq "a\\\"b"} "an escaped backslash before an escaped quote parses"
set ms [expr { [lindex [time { catch { _PARSE_JSON "\{\"[string repeat {\"} 40000]" } } 1] 0] / 1000 }]
puts "tclsh refusal of 80 KB of escaped quotes: $ms ms (measured, not a TMM figure)"
assert {$ms < 1000} "80 KB of escaped quotes are refused in linear time"
rename _TOKENISE_JSON {}
rename real_tokenise _TOKENISE_JSON

# --- time -------------------------------------------------------------------
foreach {text epoch} {
    1970-01-01T00:00:00Z 0
    2000-02-29T00:00:00Z 951782400
    2024-02-29T12:34:56Z 1709210096
    2038-01-19T03:14:08Z 2147483648
    2026-10-12T00:00:00Z 1791763200
    2026-10-19T00:00:00Z 1792368000
    2100-02-28T00:00:00Z 4107456000
    2100-03-01T00:00:00Z 4107542400
    2400-02-29T23:59:59Z 13574649599
    2026-08-09T08:09:09Z 1786262949
    9999-12-31T23:59:59Z 253402300799
} {
    assert {[_PARSE_UTC_TIME $text] eq $epoch} "time $text is $epoch"
}
foreach text {
    1969-12-31T23:59:59Z 2026-02-29T00:00:00Z 2100-02-29T00:00:00Z
    2026-13-01T00:00:00Z 2026-04-31T00:00:00Z 2026-10-12T24:00:00Z
    2026-10-12T00:60:00Z 2026-10-12T00:00:60Z 2026-10-12T00:00:00z
    2026-10-12T00:00:00+00:00 2026-10-12T00:00:00.5Z
    2026-00-12T00:00:00Z 2026-10-00T00:00:00Z 120261-10-12T00:00:00Z
} {
    assert {[_PARSE_UTC_TIME $text] eq ""} "time refused: $text"
}
assert {[_PARSE_UTC_TIME "2026-10-12 00:00:00Z"] eq ""}  "time refused: space for T"
assert {[_PARSE_UTC_TIME " 2026-10-12T00:00:00Z"] eq ""} "time refused: leading space"
assert {[_PARSE_UTC_TIME "2026-10-12T00:00:00Z\n"] eq ""} "time refused: trailing newline"
assert {[_PARSE_UTC_TIME ""] eq ""} "time refused: empty"

# --- UTF-8 ------------------------------------------------------------------
assert {[hex [_ENCODE_UTF8 0x24]]    eq "24"}       "UTF-8 of U+0024"
assert {[hex [_ENCODE_UTF8 0xE9]]    eq "c3a9"}     "UTF-8 of U+00E9"
assert {[hex [_ENCODE_UTF8 0x20AC]]  eq "e282ac"}   "UTF-8 of U+20AC"
assert {[hex [_ENCODE_UTF8 0x1F600]] eq "f09f9880"} "UTF-8 of U+1F600"

# --- size -------------------------------------------------------------------
set rule {{"id":"r-0000","mode":"block","conditions":[{"type":"header","name":"X-Probe","value":"a\u00e9b\"c"}]}}
set body "\["
for {set i 0} {$i < 3900} {incr i} {
    if { $i } { append body "," }
    append body $rule
}
append body "\]"
set us [lindex [time { set big [_PARSE_JSON $body] } 1] 0]
puts "tclsh parse of [string length $body] bytes: [expr { $us / 1e6 }] s (estimated, not a TMM figure)"
assert {[llength [lindex $big 1]] == 3900} "the large payload parses to 3900 rules"

finish
