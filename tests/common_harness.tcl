# =============================================================================
# common_harness.tcl - load MIDEYE_SHIELD_COMMON.tcl procs into plain tclsh.
#
# TMM runs a Tcl 8.4 interpreter with no dict command. Remove it here so any
# accidental use in the sourced procs fails loudly instead of passing on a
# desktop 8.6.
# =============================================================================
rename dict ""

# Run the iRule's own RULE_INIT so constants under test come from the source of
# truth rather than a copy here that drifts. Other event bodies are kept so a
# test can drive them against stubbed iRule commands.
source [file join [file dirname [info script]] when_stub.tcl]

namespace eval ::static {}
# The connection check keeps state per TMM in static:: variables it writes at
# runtime. A test models one TMM; reset_tmm starts it afresh, as a TMM that has
# just started is. A rule reload is not: statics survive it, and RULE_INIT
# clears only some of them.
proc reset_tmm {} {
    foreach v [info vars ::static::MIDEYE_SHIELD_tmm_*] { unset $v }
}

# In TMM a proc is reached as call /__partition__/RULE::PROC. Here they are
# plain procs, so dispatch on the name after the last colon.
proc call {target args} {
    return [uplevel 1 [linsert $args 0 [lindex [split $target ":"] end]]]
}

# --- clock ------------------------------------------------------------------
# Fixed and advanced by hand, so the time-based flush trigger and the per-event
# TTL are tested rather than waited for.
set ::NOW 1786000000
proc clock {sub args} {
    switch -- $sub {
        seconds { return $::NOW }
        format  { return "2026-08-14T09:00:00+0200" }
    }
}
proc advance {secs} { incr ::NOW $secs }

# --- session table ----------------------------------------------------------
source [file join [file dirname [info script]] table_model.tcl]

# --- iRule commands ---------------------------------------------------------
set ::VIRTUAL_NAME "/Common/vs_test"
proc virtual {args} { return $::VIRTUAL_NAME }

source [file join [file dirname [info script]] .. iRules MIDEYE_SHIELD_SETTINGS.tcl]
source [file join [file dirname [info script]] .. iRules MIDEYE_SHIELD_COMMON.tcl]
source [file join [file dirname [info script]] .. iRules MIDEYE_SHIELD_EVENT_BUFFER.tcl]

source [file join [file dirname [info script]] assert.tcl]
