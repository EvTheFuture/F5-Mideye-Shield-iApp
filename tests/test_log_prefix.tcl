# Every Shield log line starts with the iApp version. The tests run unsubstituted,
# so the version is the placeholder the deploy fills.
source [file join [file dirname [info script]] common_harness.tcl]

set ::LOGGED [list]
set ::ACCESS [list]
proc log {args} { lappend ::LOGGED [lindex $args end] }
namespace eval ACCESS {
    proc log {args} { lappend ::ACCESS [lindex $args end] }
}
set ::SID ""
set ::ADDR 1
proc ACCESS::session {args} {
    if { $::SID eq "throw" } { error "no session" }
    return $::SID
}
namespace eval IP {
    proc client_addr {} { if { !$::ADDR } { error "no client" }; return "10.0.0.1" }
}
namespace eval TCP { proc client_port {} { return 1234 } }

proc reset {sid addr} {
    set ::LOGGED [list]
    set ::ACCESS [list]
    set ::SID $sid
    set ::ADDR $addr
}
set V "v__iapp_version__ "

reset "" 1
_LOG_COMMON info "msg"
assert {$::LOGGED eq [list "${V}<10.0.0.1:1234>: msg"]} "a client line starts with the version: $::LOGGED"
assert {$::ACCESS eq [list "${V}msg"]} "so does the access log line: $::ACCESS"

reset "" 0
_LOG_COMMON info "msg"
assert {$::LOGGED eq [list "${V}msg"]} "a line with no client address starts with the version: $::LOGGED"
assert {$::ACCESS eq {}} "and makes no access log call"

reset "abc123" 1
_LOG_COMMON warning "msg"
assert {$::LOGGED eq [list "${V}abc123: msg"]} "a session line starts with the version: $::LOGGED"
assert {$::ACCESS eq [list "${V}msg"]} "and so does its access log line: $::ACCESS"

reset "" 0
_LOG_COMMON info "msg" true
assert {$::LOGGED eq [list "${V}MIDEYE_SHIELD: msg"]} "a noname line: $::LOGGED"
assert {[llength $::ACCESS] == 1 && [string match "${V}*" [lindex $::ACCESS 0]]} "a noname line reaches the access log with the version"

reset "" 0
_LOG_COMMON info "msg"
assert {[llength $::ACCESS] == 0} "no id and no noname: no access log call"

reset "" 1
set long [string repeat x 2000]
_LOG_COMMON info $long
assert {[llength $::LOGGED] == 3} "2000 characters make 3 chunks"
assert {[string match "${V}<10.0.0.1:1234>: x*" [lindex $::LOGGED 0]]} "the first chunk has the prefix"
assert {[lindex $::LOGGED 1] eq [string repeat x 750] && [lindex $::LOGGED 2] eq [string repeat x 500]} "later chunks carry no prefix"
assert {[lindex $::ACCESS 0] eq "${V}[string repeat x 750]" && [lindex $::ACCESS 1] eq [string repeat x 750]} "the access log prefix is on the first chunk only"

finish
