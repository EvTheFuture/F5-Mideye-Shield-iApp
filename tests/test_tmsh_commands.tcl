# Tests tests/tmsh_commands.tcl: the measured tmsh command list and the checks built on it.
set here [file dirname [info script]]
source [file join $here assert.tcl]
source [file join $here tmsh_commands.tcl]

proc scratch_file {text} {
    set path [file join $::here "scratch-[pid]-[incr ::n].txt"]
    set fh [open $path w]
    fconfigure $fh -translation binary
    puts -nonewline $fh $text
    close $fh
    return $path
}
set n 0

set deploy [tmsh_commands deploy]
assert {[llength $deploy] == 33} "the deploy list has 33 commands (got [llength $deploy])"
assert {"reset-stats" in $deploy && "get_config" in $deploy} "the list keeps hyphenated and underscored names whole"

set lf [scratch_file "# note\ndeploy b\n\ndeploy a\nform c\n"]
set crlf [scratch_file "# note\r\ndeploy b\r\n\r\ndeploy a\r\nform c\r\n"]
assert {[tmsh_commands deploy $lf] eq {a b}} "a list file is read by interpreter"
assert {[tmsh_commands deploy $crlf] eq [tmsh_commands deploy $lf]} "a CRLF file gives the same names as an LF file"
assert {[catch {tmsh_commands form [scratch_file "deploy a\n"]}]} "a file with no line for the interpreter raises an error"
assert {[catch {tmsh_commands deploy [file join $here no-such-list.txt]}]} "a missing file raises an error"
set messy [scratch_file "deploy b\ndeploy a\ndeploy b\nform z\n"]
assert {[tmsh_commands deploy $messy] eq {a b}} "a file with unsorted and duplicate lines gives a sorted list without duplicates"
file delete $lf $crlf $messy
foreach f [glob -nocomplain -directory $here scratch-*.txt] { file delete $f }

assert {[unlisted_tmsh {set x [tmsh::nope a]} {get_config}] eq "nope"} "an unlisted call in brackets is found"
assert {[unlisted_tmsh {catch { ::tmsh::nope }} {}] eq "nope"} "a fully qualified call is found"
assert {[unlisted_tmsh {tmsh::get_config x} {get_config}] eq ""} "a listed call is not reported"
assert {[unlisted_tmsh {# tmsh::nope} {}] eq ""} "a call in a comment line is not checked"
assert {[unlisted_tmsh {set p "[tmsh::nope]"} {}] eq "nope"} "a call inside a quoted string is checked"
assert {[unlisted_tmsh {tmsh::reset-stats x} {reset-stats}] eq ""} "a hyphenated listed call is not reported"
assert {[unlisted_tmsh {tmsh::reset-stats x} {reset}] eq "reset-stats"} "a hyphenated name is taken whole"
assert {[unlisted_tmsh "tmsh::b\ntmsh::a\ntmsh::b" {}] eq "a b"} "names are sorted and unique"

set i [interp create]
$i eval {namespace eval ::tmsh {}; proc tmsh::nope {} {}; proc tmsh::pwd {} {}}
assert {[unlisted_stubs $i {pwd}] eq "nope"} "an unlisted stub is found"
interp delete $i

finish
