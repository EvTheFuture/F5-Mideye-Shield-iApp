# HSSR's http_req sets one local variable per "-option value" pair: the variable
# the option names. Each option given is set to the value given, and an option
# not given keeps its default.
#
# The values are read in http_req's own frame, right after the options are parsed:
# with no -key, http_req next evaluates IP::client_addr, and the stub here reads
# every option's variable one level up. -key skips that call, so it is checked in
# the error line that http_req logs.
source [file join [file dirname [info script]] assert.tcl]
rename dict ""
source [file join [file dirname [info script]] when_stub.tcl]
namespace eval ::static {}

set ::ROOT [file join [file dirname [info script]] ..]
if { [info exists ::env(IRULE_DIR)] } { set ::ROOT $::env(IRULE_DIR) }

# starts_with is a TMM expr operator that desktop Tcl lacks. Only the option
# check uses it before the values are read, so only that one is mapped.
set f [open [file join $::ROOT HSSR HSSR.tcl] r]
set src [read $f]
close $f
set check {!($n starts_with "-")}
assert {[regexp -all "***=$check" $src] == 1} "the option check is found once"
uplevel #0 [string map [list $check {![string match "-*" $n]}] $src]

set S_OPTS [list body cookies form headers hostname key method nocache ns passwd proxy rbody \
            rcookies rformat rheaders state tag type uri userid virt]
set N_OPTS [list debug expect idle maxbody maxtime munch redir sniff timeout wait]
assert {$static::HSSR_s_opts eq $S_OPTS} "the string options are the ones this test sets"
assert {$static::HSSR_n_opts eq $N_OPTS} "the integer options are the ones this test sets"

set ::LOGS [list]
proc log {facility msg} { lappend ::LOGS $msg }
namespace eval ::IP {}
proc ::IP::client_addr {} {
    array unset ::SEEN
    foreach opt [concat $::S_OPTS $::N_OPTS] {
        if { [uplevel 1 [list info exists $opt]] } { set ::SEEN($opt) [uplevel 1 [list set $opt]] }
    }
    return 192.0.2.10
}

# --- each option given is set to its value -------------------------------------
set args [list]
array set want {}
foreach opt $S_OPTS {
    if { $opt eq "key" } { continue }
    lappend args -$opt "value of $opt"
    set want($opt) "value of $opt"
}
set n 101
foreach opt $N_OPTS {
    lappend args -$opt $n
    set want($opt) $n
    incr n
}
catch { http_req {*}$args }
foreach opt [concat $S_OPTS $N_OPTS] {
    if { $opt eq "key" } { continue }
    assert {[info exists ::SEEN($opt)] && $::SEEN($opt) eq $want($opt)} "-$opt sets $opt"
}

# --- an option not given keeps its default -------------------------------------
catch { http_req -uri "https://shield.example.com/api" }
assert {$::SEEN(uri) eq "https://shield.example.com/api"} "-uri alone sets uri"
assert {$::SEEN(method) eq "GET"} "method keeps its default"
assert {$::SEEN(timeout) == 7500} "timeout keeps its default"
assert {$::SEEN(headers) eq {! !}} "headers keeps its default"

# --- -key ----------------------------------------------------------------------
set ::LOGS [list]
array unset ::SEEN
assert {[catch { http_req -key "198.51.100.7:443" -tag "T" -uri "no scheme" } err]} "a malformed URI raises"
assert {$err eq "http_req malformed -uri no scheme"} "the error names the URI"
assert {$::LOGS eq [list "T 198.51.100.7:443: http_req malformed -uri no scheme"]} "-key sets key, shown in the log line"
assert {[array size ::SEEN] == 0} "with -key, the client address is not read"

# --- options it refuses --------------------------------------------------------
assert {[catch { http_req -uri "https://shield.example.com/api" -colour red } err] && \
        $err eq "http_req option '-colour' not recognized"} "an unknown option is refused"
assert {[catch { http_req -uri "https://shield.example.com/api" -timeout 2s } err] && \
        $err eq "http_req option -timeout value must be integer"} "an integer option refuses a non-integer"
finish
