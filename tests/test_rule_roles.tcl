# Each rule is either attached to a virtual server (events only, no procs) or a
# library (procs only, no event but RULE_INIT).
source [file join [file dirname [info script]] assert.tcl]

set root [file join [file dirname [info script]] ..]

proc rule_lines {file} {
    set fh [open [file join $::root iRules $file.tcl] r]
    set text [read $fh]
    close $fh
    return [split $text "\n"]
}

proc proc_names {file} {
    set names [list]
    foreach line [rule_lines $file] {
        if { [regexp {^proc\s+(\S+)} $line -> name] } { lappend names $name }
    }
    return $names
}

proc event_names {file} {
    set names [list]
    foreach line [rule_lines $file] {
        if { [regexp {^when\s+(\S+)} $line -> name] } { lappend names $name }
    }
    return $names
}

# The text of COMMON's RULE_INIT event: from its header to the first closing brace in column 0.
proc common_rule_init {} {
    set text [join [rule_lines MIDEYE_SHIELD_COMMON] [format %c 10]]
    set start [string first "when RULE_INIT " $text]
    set end [string first "[format %c 10]\}" $text $start]
    return [string range $text $start $end]
}

set ATTACHED {MIDEYE_SHIELD_CERT_CHECK MIDEYE_SHIELD_CONNECTION MIDEYE_SHIELD_APM MIDEYE_SHIELD_TRAFFIC}

# {rule procname...}
set LIBRARY_PROCS {
    {MIDEYE_SHIELD_CERT_CHECK_LIB _NAME_MATCHES _CERT_NAMES}
    {MIDEYE_SHIELD_TRAFFIC_LIB _BLANK_QUERY_VALUES _HEADER_VALUE_CAP _MAP_HTTP_VERSION _MAP_TLS_VERSION _ALPN_2CHAR _PARSE_CLIENTHELLO _FINGERPRINT_HELLO ENQUEUE_TRAFFIC REPORT_EVENT _FULL_SENT_RECENTLY _SET_TMM_MARK _NOTE_FULL_QUEUED _OPEN_JA4_LIST _ADD_TO_JA4_LIST _FLUSHED _START_BUDGET_SECOND _TAKE_REQUEST_BUDGET _WARN_THROTTLED _DRAIN_SHARED_BUFFER}
    {MIDEYE_SHIELD_EVENT_BUFFER _LIMITS _HELD _BUFFER_EVENT _DROP_BUFFERED _ENQUEUE_EVENT _ENQUEUE_EVENT_DEFERRED _IS_DUE _FLUSH_IF_DUE _RELEASE_FLUSH_LOCK _BACK_OFF _FLUSH_EVENTS}
}

foreach rule $ATTACHED {
    assert {[llength [proc_names $rule]] == 0} "$rule defines no proc"
}

foreach entry $LIBRARY_PROCS {
    set rule [lindex $entry 0]
    set want [lsort [lrange $entry 1 end]]
    assert {[file exists [file join $root iRules $rule.tcl]]} "$rule exists"
    if { ![file exists [file join $root iRules $rule.tcl]] } { continue }
    assert {[lsort [proc_names $rule]] eq $want} "$rule defines exactly its procs"
    set others [list]
    foreach e [event_names $rule] {
        if { $e ne "RULE_INIT" } { lappend others $e }
    }
    assert {[llength $others] == 0} "$rule has no event but RULE_INIT"
}

# The settings rule holds the form answers and no proc.
set settings_file [file join $root iRules MIDEYE_SHIELD_SETTINGS.tcl]
assert {[file exists $settings_file]} "MIDEYE_SHIELD_SETTINGS exists"
if { [file exists $settings_file] } {
    assert {[llength [proc_names MIDEYE_SHIELD_SETTINGS]] == 0} "MIDEYE_SHIELD_SETTINGS defines no proc"
    assert {[event_names MIDEYE_SHIELD_SETTINGS] eq {RULE_INIT}} "MIDEYE_SHIELD_SETTINGS has only RULE_INIT"
}
assert {![regexp {"__[a-z_]+__"} [common_rule_init]]} "COMMON's RULE_INIT holds no form answer placeholder"

foreach old {MIDEYE_SHIELD_CERT_CHECK MIDEYE_SHIELD_TRAFFIC} {
    set stale [list]
    foreach f [glob -directory [file join $root iRules] *.tcl] {
        set fh [open $f r]
        set text [read $fh]
        close $fh
        if { [string first "/__partition__/${old}::" $text] >= 0 } {
            lappend stale [file tail $f]
        }
    }
    assert {[llength $stale] == 0} "no call path into $old remains"
}

# Procs that moved out of COMMON: COMMON defines none, and no call path names it.
set MOVED_FROM_COMMON {
    {MIDEYE_SHIELD_EVENT_BUFFER _LIMITS _HELD _BUFFER_EVENT _DROP_BUFFERED _ENQUEUE_EVENT _ENQUEUE_EVENT_DEFERRED _IS_DUE _FLUSH_IF_DUE _RELEASE_FLUSH_LOCK _BACK_OFF _FLUSH_EVENTS}
}
set common_procs [proc_names MIDEYE_SHIELD_COMMON]
foreach entry $MOVED_FROM_COMMON {
    foreach p [lrange $entry 1 end] {
        assert {[lsearch -exact $common_procs $p] < 0} "COMMON no longer defines $p"
        set stale [list]
        foreach f [glob -directory [file join $root iRules] *.tcl] {
            set fh [open $f r]
            set text [read $fh]
            close $fh
            if { [regexp "MIDEYE_SHIELD_COMMON::${p}\\y" $text] } { lappend stale [file tail $f] }
        }
        assert {[llength $stale] == 0} "no call path to MIDEYE_SHIELD_COMMON::$p remains"
    }
}

finish
