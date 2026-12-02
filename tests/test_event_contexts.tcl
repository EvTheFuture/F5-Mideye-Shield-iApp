# The BIG-IP checks, when an iRule loads, every command in every proc an event
# can reach through "call", against what that event allows:
#
#   010716a0:3: Command TCP::collect at procedure .../MIDEYE_SHIELD_COMMON::
#   _WAIT_FOR_FETCH is not allowed under event ACCESS_POLICY_AGENT_EVENT.
#
# tclsh has no such check, so this test models it for the commands known to
# matter: it builds each event's call graph and looks for those commands
# written out in the procs it reaches. A command kept in a variable and run
# through eval ("set TCP_COLLECT {TCP::collect}") is invisible to the BIG-IP
# check, and so is not counted here either.
source [file join [file dirname [info script]] assert.tcl]

set root [file join [file dirname [info script]] ..]

# rule -> {event body ...}, proc -> {rule body}
array set EVENTS {}
array set PROCS  {}
foreach path [lsort [glob [file join $root iRules *.tcl]]] {
    set rule [file rootname [file tail $path]]
    set i [interp create]
    $i eval {
        namespace eval ::static {}
        set ::EV [list]
        proc when {event args} { lappend ::EV $event [lindex $args end] }
    }
    set before [$i eval {info procs}]
    $i eval [list source $path]
    set EVENTS($rule) [$i eval {set ::EV}]
    foreach p [$i eval {info procs}] {
        if { [lsearch -exact $before $p] < 0 } {
            set PROCS($p) [list $rule [$i eval [list info body $p]]]
        }
    }
    interp delete $i
}

# The procs a script calls, directly and through them.
proc reachable {body} {
    set seen [list]
    set todo [list $body]
    while { [llength $todo] > 0 } {
        set b [lindex $todo 0]
        set todo [lrange $todo 1 end]
        foreach {m rule name} [regexp -all -inline {call /__partition__/(\w+)::(\w+)} $b] {
            if { [lsearch -exact $seen $name] >= 0 || ![info exists ::PROCS($name)] } { continue }
            lappend seen $name
            lappend todo [lindex $::PROCS($name) 1]
        }
    }
    return $seen
}

# Lines of a proc body that use cmd written out: not comments, and not the
# "set VAR {cmd}" that keeps it in a variable.
proc uses {body cmd} {
    set hits [list]
    foreach line [split $body "\n"] {
        set t [string trim $line]
        if { [string index $t 0] eq "#" } { continue }
        if { [regexp "^set \\w+ \\{$cmd\\}$" $t] } { continue }
        if { [string first $cmd $t] >= 0 } { lappend hits $t }
    }
    return $hits
}

# What each kind of event may not reach. The first is the error above; the
# second is a design rule, since only a box could say whether it holds.
set RULES {
    {ACCESS_*}      {TCP::collect TCP::release TCP::payload}
    {SERVERSSL_*}   {ACCESS::}
}

set checked 0
foreach rule [lsort [array names EVENTS]] {
    foreach {event body} $EVENTS($rule) {
        foreach {pattern cmds} $RULES {
            if { ![string match $pattern $event] } { continue }
            foreach p [reachable $body] {
                foreach cmd $cmds {
                    incr checked
                    set hits [uses [lindex $PROCS($p) 1] $cmd]
                    assert {[llength $hits] == 0} \
                        "$rule $event does not reach $cmd written out (in $p)"
                }
            }
        }
    }
}
assert {$checked > 0} "the check found events and procs to look at"

# The two event kinds the rules name are really reached.
assert {[lsearch -exact [reachable [lindex $EVENTS(MIDEYE_SHIELD_APM) 1]] _WAIT_FOR_FETCH] >= 0} \
    "APM's ACCESS_POLICY_AGENT_EVENT reaches the score waiter, which is why it matters"
assert {![regexp {TCP::|TCP_} [lindex $PROCS(_WAIT_FOR_FETCH) 1]]} \
    "the waiter runs no TCP command, not even through a variable"

finish
