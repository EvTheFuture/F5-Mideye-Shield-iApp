# =============================================================================
# vpatch_harness.tcl - load MIDEYE_SHIELD_VPATCH.tcl procs into plain tclsh.
#
# TMM runs a Tcl 8.4 interpreter with no dict command. Remove it here so any
# accidental use in the sourced procs fails loudly instead of passing on a
# desktop 8.6.
# =============================================================================
rename dict ""

source [file join [file dirname [info script]] when_stub.tcl]

namespace eval ::static {}

# In TMM a proc is reached as call /__partition__/RULE::PROC. Here they are
# plain procs, so dispatch on the name after the last colon.
proc call {target args} {
    return [uplevel 1 [linsert $args 0 [lindex [split $target ":"] end]]]
}

set ::NOW 1786000000
proc clock {sub args} {
    switch -- $sub {
        seconds { return $::NOW }
        default { error "clock $sub is not stubbed" }
    }
}

set ::LOGS     [list]
set ::REQUESTS [list]

proc reset_tmm {} {
    foreach v [info vars ::static::MIDEYE_SHIELD_tmm_*] { unset $v }
}

proc reset_vp {} {
    foreach v [info vars ::static::MIDEYE_SHIELD_vp_*] { unset $v }
    set ::static::MIDEYE_SHIELD_vpatch_monitor_only 1
    set ::LOGS     [list]
    set ::REQUESTS [list]
    reset_tmm
    set ::NOW 1786000000
}

proc b64decode {text} { return [binary decode base64 $text] }

proc LOG_INFO    {args} { lappend ::LOGS "INFO [join $args]" }
proc LOG_WARNING {args} { lappend ::LOGS "WARNING [join $args]" }
proc LOG_ERROR   {args} { lappend ::LOGS "ERROR [join $args]" }
proc LOG_DEBUG   {args} { lappend ::LOGS "DEBUG [join $args]" }

# Count of log lines matching a glob.
proc logged {pattern} {
    set n 0
    foreach l $::LOGS { if { [string match $pattern $l] } { incr n } }
    return $n
}

proc class {args} { return 0 }

# Rule-set payload text. -issued and -expires are epochs; -version, -schema
# and -rules are JSON text (-schema none leaves the member out).
proc make_set {args} {
    array set o [list -issued [expr { $::NOW - 3600 }] -version "" -schema 1 -expires "" -rules "\[\]"]
    array set o $args
    if { $o(-version) eq "" } { set o(-version) $o(-issued) }
    if { $o(-expires) eq "" } { set o(-expires) [expr { $o(-issued) + 604800 }] }
    set members [list]
    if { $o(-schema) ne "none" } { lappend members "\"schema\":$o(-schema)" }
    lappend members "\"version\":$o(-version)" \
        "\"issuedAt\":\"[utc_text $o(-issued)]\"" \
        "\"expiresAt\":\"[utc_text $o(-expires)]\"" \
        "\"rules\":$o(-rules)"
    return "\{[join $members ,]\}"
}

set ::FULL_DIRECTIVES {{"off":false,"monitor":false,"skip":[],"monitorRules":[]}}

# The 200 answer body around a payload text.
proc make_answer {payload_text directives_json} {
    set b64 [string map [list \n ""] [binary encode base64 $payload_text]]
    return "\{\"payload\":\"$b64\",\"directives\":$directives_json\}"
}

source [file join [file dirname [info script]] utc_text.tcl]
source [file join [file dirname [info script]] .. iRules MIDEYE_SHIELD_VPATCH.tcl]

source [file join [file dirname [info script]] assert.tcl]
