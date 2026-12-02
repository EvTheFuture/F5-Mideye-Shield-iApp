# TMOS checks an iRule's events and commands against the Virtual Server's
# profiles when the iRule is attached. An event TRAFFIC did not have
# before can refuse the attach, or the iApp reconfigure, on a Virtual Server it
# runs on today: a CLIENTSSL_ or SERVERSSL_ event, for one.
source [file join [file dirname [info script]] assert.tcl]

set fh [open [file join [file dirname [info script]] .. iRules MIDEYE_SHIELD_TRAFFIC.tcl]]
set src [read $fh]
close $fh

set events [list]
foreach {line name} [regexp -all -line -inline {^\s*when\s+(\S+)} $src] {
    lappend events $name
}
set expected {RULE_INIT CLIENT_ACCEPTED CLIENT_DATA HTTP_REQUEST HTTP_RESPONSE CLIENT_CLOSED}
assert {[lsort $events] eq [lsort $expected]} \
    "TRAFFIC handles exactly the events it attached with before (has: $events)"
assert {[regexp -all -line {^\s*when\s+HTTP_REQUEST\s+priority\s+100\s+\{} $src] == 1} \
    "TRAFFIC's one HTTP_REQUEST handler runs at priority 100"

finish
