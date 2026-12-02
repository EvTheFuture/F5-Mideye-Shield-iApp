# =============================================================================
# when_stub.tcl - the `when` and run_handlers a harness gives a rule file.
#
# A rule may hold several handlers of one event at different priorities. They
# are kept per priority, and run_handlers runs them lowest priority first, as
# TMM does.
# =============================================================================
array set ::EVENT_BODY {}
proc when {event args} {
    set body [lindex $args end]
    set prio 500
    if { [lindex $args 0] eq "priority" } { set prio [lindex $args 1] }
    set rule [file rootname [file tail [info script]]]
    if { $event eq "RULE_INIT" } { uplevel #0 $body }
    set ::EVENT_BODY($rule,$event,$prio) $body
    # These keys keep naming the default-priority handler.
    if { $prio == 500 || ![info exists ::EVENT_BODY($rule,$event)] } {
        set ::EVENT_BODY($event) $body
        set ::EVENT_BODY($rule,$event) $body
    }
}

# level #0 is the global frame; 1 runs the bodies in the caller's frame.
proc run_handlers {rule event {level #0}} {
    set prios [list]
    foreach key [array names ::EVENT_BODY $rule,$event,*] {
        lappend prios [lindex [split $key ,] end]
    }
    if { [llength $prios] == 0 } { error "no handler of $event in $rule" }
    foreach prio [lsort -integer $prios] {
        set code [catch { uplevel $level $::EVENT_BODY($rule,$event,$prio) } msg]
        if { $code == 1 } { error $msg }
        if { $code != 0 && $code != 2 } { return -code $code $msg }
    }
}
