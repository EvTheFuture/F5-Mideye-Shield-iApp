# A single byte of invalid UTF-8 makes the whole batch POST unparseable,
# dropping up to 1000 buffered events from other clients.
source [file join [file dirname [info script]] common_harness.tcl]

assert {[_JSON_ESCAPE {plain}] eq {plain}} "plain string is unchanged"
assert {[_JSON_ESCAPE "a\"b"] eq {a\"b}} "double quote is escaped"
assert {[_JSON_ESCAPE "a\\b"] eq {a\\b}} "backslash is escaped"
assert {[_JSON_ESCAPE "a\nb"] eq {a\nb}} "newline becomes \\n"
assert {[_JSON_ESCAPE "a\tb"] eq {a\tb}} "tab becomes \\t"
assert {[_JSON_ESCAPE [format %c 1]] eq {\u0001}} "C0 control becomes \\u00xx"
assert {[_JSON_ESCAPE [format %c 255]] eq {\u00ff}} "non-ASCII byte becomes \\u00xx"
assert {[_JSON_ESCAPE {/Common/vs_test}] eq {/Common/vs_test}} "virtual server path is unchanged"

# The fast path is only safe while it and the full map agree exactly, so pin
# that over every byte value rather than trusting the reasoning.
proc _JSON_ESCAPE_FULL { value } {
    return [string map $static::MIDEYE_SHIELD_json_map $value]
}
set mismatched [list]
for { set c 0 } { $c < 256 } { incr c } {
    set s "x[format %c $c]y"
    if { [_JSON_ESCAPE $s] ne [_JSON_ESCAPE_FULL $s] } { lappend mismatched $c }
}
assert {[llength $mismatched] == 0} "fast path agrees with the full map on every byte value"

# A value that is printable ASCII apart from one byte must still take the full
# map, or that byte would leave unescaped.
assert {[_JSON_ESCAPE "ok[format %c 200]ok"] eq {ok\u00c8ok}} "one high byte in an ASCII value still escapes"
assert {[_JSON_ESCAPE "a b\"c\\d~"] eq {a b\"c\\d~}} "the fast path still escapes quote and backslash"

# However TMM hands a value over, what leaves is ASCII.
set bs   [format %c 92]
set euro [format %c 0x20ac]
assert {[_JSON_ESCAPE "x${euro}y"] eq "x${bs}u20acy"} "a character above U+00FF becomes a u-escape"
set want "${bs}u00e9${bs}u20ac${bs}\"${bs}n"
assert {[_JSON_ESCAPE "[format %c 0xe9]${euro}\"[format %c 10]"] eq $want} "bytes, wide characters and plain escapes mix"
set mixed ""
foreach code {0 31 34 92 127 128 255 256 2047 2048 55296 65533 65535} { append mixed [format %c $code] }
assert {![regexp {[^ -~]} [_JSON_ESCAPE $mixed]]} "the result is printable ASCII for any input"

# A lone surrogate escape is not text: the API's JSON reader rejects the string, and the batch with it.
assert {[_JSON_ESCAPE "a[format %c 0xd800]b"] eq "a${bs}ufffdb"} "a surrogate becomes the replacement character"
assert {[_JSON_ESCAPE "[format %c 0xdfff]"] eq "${bs}ufffd"} "also the last of the range"
assert {[_JSON_ESCAPE "[format %c 0xd7ff][format %c 0xe000]"] eq "${bs}ud7ff${bs}ue000"} "the characters either side of it keep their code"

finish
