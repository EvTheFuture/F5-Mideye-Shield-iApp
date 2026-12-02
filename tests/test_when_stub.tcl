# The test harness runs every handler of an event, lowest priority first.
source [file join [file dirname [info script]] assert.tcl]
source [file join [file dirname [info script]] when_stub.tcl]

set path [file join [file dirname [file tempfile]] MIDEYE_SHIELD_STUBTEST.tcl]
set fh [open $path w]
puts $fh {when HTTP_REQUEST priority 500 { lappend ::ORDER h500 }}
puts $fh {when HTTP_REQUEST priority 100 { lappend ::ORDER h100; return }}
puts $fh {when HTTP_RESPONSE priority 600 { lappend ::ORDER r600 }}
puts $fh {when HTTP_RESPONSE { lappend ::ORDER r500 }}
puts $fh {when CLIENT_CLOSED { error "ERR_VAL" }}
puts $fh {when CLIENT_ACCEPTED { set stub_local 1 }}
close $fh
set ::ORDER {}
source $path

run_handlers MIDEYE_SHIELD_STUBTEST HTTP_REQUEST
assert {$::ORDER eq {h100 h500}} "handlers run lowest priority first, and a return ends only its own handler"
assert {[string match *h500* $::EVENT_BODY(MIDEYE_SHIELD_STUBTEST,HTTP_REQUEST)]} "EVENT_BODY names the default-priority handler"
set ::ORDER {}; run_handlers MIDEYE_SHIELD_STUBTEST HTTP_RESPONSE
assert {$::ORDER eq {r500 r600}} "a handler without a priority runs at 500"
assert {[catch { run_handlers MIDEYE_SHIELD_STUBTEST CLIENT_CLOSED } msg] == 1 && $msg eq "ERR_VAL"} "an error leaves run_handlers"
source $path; set ::ORDER {}; run_handlers MIDEYE_SHIELD_STUBTEST HTTP_REQUEST
assert {$::ORDER eq {h100 h500}} "sourcing a rule again runs each handler once"
assert {[catch { run_handlers MIDEYE_SHIELD_STUBTEST NO_SUCH_EVENT }] == 1} "an event with no handler is an error"

proc in_frame {} {
    run_handlers MIDEYE_SHIELD_STUBTEST CLIENT_ACCEPTED 1
    return [info exists stub_local]
}
assert {[in_frame] && ![info exists ::stub_local]} "level 1 leaves the handler's variable in the caller's frame, not the global one"

file delete $path
finish
