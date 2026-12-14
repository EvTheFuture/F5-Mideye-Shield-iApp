# MIDEYE_SHIELD_SETTINGS sets the traffic switch. TRAFFIC may start first, or beside a
# SETTINGS without it: reporting is then off, and no event throws, because TMM resets
# the connection on an error an event does not catch.
source [file join [file dirname [info script]] fp_harness.tcl]

namespace eval IP { proc client_addr {} { return 203.0.113.7 } }
namespace eval TCP {
    proc collect {args} { incr ::COLLECTED }
    proc payload {args} { error "read without a collect" }
}
namespace eval HTTP {
    proc uri {} { return /login }
    proc method {} { return GET }
    proc version {} { return 1.1 }
    proc status {} { return 200 }
    proc header {args} { return [list] }
}
proc escaped {} {
    set ::COLLECTED 0
    set out [list]
    foreach ev {CLIENT_ACCEPTED CLIENT_DATA HTTP_REQUEST HTTP_RESPONSE CLIENT_CLOSED} {
        if { [catch { run_handlers MIDEYE_SHIELD_TRAFFIC $ev } err] } { lappend out "$ev: $err" }
    }
    return $out
}
proc start_rule {rule} { source [file join [file dirname [info script]] .. iRules $rule.tcl] }

unset static::MIDEYE_SHIELD_traffic_enabled
start_rule MIDEYE_SHIELD_TRAFFIC_LIB
start_rule MIDEYE_SHIELD_TRAFFIC
assert {[escaped] eq {}} "TRAFFIC started and no COMMON set the switch: no event throws: [escaped]"
assert {$::COLLECTED == 0} "and nothing is collected: missing means off"

start_rule MIDEYE_SHIELD_SETTINGS
assert {$static::MIDEYE_SHIELD_traffic_enabled eq "__traffic__enabled__"} "SETTINGS starting after TRAFFIC sets the switch"

set static::MIDEYE_SHIELD_traffic_enabled 1
start_rule MIDEYE_SHIELD_TRAFFIC
assert {$static::MIDEYE_SHIELD_traffic_enabled eq "1"} "TRAFFIC starting after SETTINGS leaves the switch as it is"

finish
