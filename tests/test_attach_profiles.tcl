# TMOS checks the commands and events of an iRule against the profiles of the
# Virtual Server when the rule is attached, and follows every `call` into the
# library, at any depth. A plain-HTTP Virtual Server has no client-SSL and no
# Access profile. So for each rule that attaches there, nothing it reaches may
# hold a literal SSL:: command, and TRAFFIC holds no CLIENTSSL_, SERVERSSL_ or
# ACCESS_ event. An ACCESS:: command in a reached proc is listed, not failed:
# it did not block the attach (measured on TMOS 21.1, 2026-11-20).
source [file join [file dirname [info script]] assert.tcl]

set rules_dir [file join [file dirname [info script]] .. iRules]

proc read_lines {path} {
    set f [open $path r]
    set text [read $f]
    close $f
    set out [list]
    foreach line [split $text "\n"] {
        set line [string trimright $line "\r"]
        if { ![regexp {^\s*#} $line] } { lappend out $line }
    }
    return $out
}

# The body of "proc NAME" in a rule file: from its proc line to the next line
# that is a lone closing brace. {} when the rule file or the proc is missing.
proc proc_body {rule name} {
    set body [list]
    set in 0
    set path [file join $::rules_dir $rule.tcl]
    if { ![file exists $path] } { return $body }
    foreach line [read_lines $path] {
        if { !$in && [regexp "^proc +$name +\{" $line] } { set in 1 }
        if { $in } {
            lappend body $line
            if { $line eq "\}" } { break }
        }
    }
    return $body
}

# Whether the line runs the command: at its start, or after [ { or ; .
proc runs {prefix line} {
    return [regexp [string map [list PREFIX $prefix] {(^|[\x5b\x7b;])\s*PREFIX::}] $line]
}

# Every proc the entry rule reaches through `call`, as {rule::proc chain body ...}.
proc reached {entry} {
    set queue [list [list [read_lines [file join $::rules_dir $entry.tcl]] $entry]]
    array set seen {}
    set result [list]
    while { [llength $queue] } {
        set item [lindex $queue 0]
        set queue [lrange $queue 1 end]
        set chain [lindex $item 1]
        foreach line [lindex $item 0] {
            foreach {all rule proc} [regexp -all -inline {call\s+/__partition__/(MIDEYE_SHIELD_[A-Z0-9_]+)::([A-Za-z_0-9]+)} $line] {
                set key "${rule}::$proc"
                if { [info exists seen($key)] } { continue }
                set seen($key) 1
                set body [proc_body $rule $proc]
                set next "$chain -> $key"
                if { [llength $body] == 0 } { lappend ::unresolved $next }
                lappend result $key $next $body
                lappend queue [list $body $next]
            }
        }
    }
    return $result
}

# {ssl-hits access-hits reached-proc-count} for the entry rule.
proc scan {entry} {
    set ssl [list]
    set access [list]
    set units [list $entry $entry [read_lines [file join $::rules_dir $entry.tcl]]]
    set reached [reached $entry]
    foreach {key chain body} [concat $units $reached] {
        foreach line $body {
            if { [runs SSL $line] }    { lappend ssl "$chain: [string trim $line]" }
            if { [runs ACCESS $line] } { lappend access "$chain: [string trim $line]" }
        }
    }
    return [list $ssl $access [expr { [llength $reached] / 3 }]]
}

set unresolved [list]
set why "TMOS checks every proc a rule reaches against the Virtual Server's profiles at attach, and a plain-HTTP Virtual Server has no SSL profile"
foreach entry {MIDEYE_SHIELD_TRAFFIC MIDEYE_SHIELD_CONNECTION} {
    set unresolved [list]
    foreach {ssl access n} [scan $entry] break
    assert {[llength $unresolved] == 0} "$entry: every call resolves to a proc in its rule file, so none is skipped; unresolved: $unresolved"
    assert {$n > 0} "$entry: the scan reached at least one proc"
    assert {[llength $ssl] == 0} "$entry reaches no SSL:: command ($why): $ssl"
    foreach hit $access {
        puts "NOTE  reached; an ACCESS:: command did not block the attach (measured on TMOS 21.1, 2026-11-20): $hit"
    }
}

set traffic_reaches [list]
foreach {key chain body} [reached MIDEYE_SHIELD_TRAFFIC] { lappend traffic_reaches $key }
assert {[lsearch -exact $traffic_reaches MIDEYE_SHIELD_FILTER::APPLY_MATCHES] >= 0} "TRAFFIC's scan reaches the check's procs in FILTER"
assert {[lsearch -exact $traffic_reaches MIDEYE_SHIELD_VPATCH::CLAIM_AND_SEND_DUE_REPORT] >= 0} "TRAFFIC's scan reaches the hit report's sender in VPATCH"

set code [join [read_lines [file join $rules_dir MIDEYE_SHIELD_TRAFFIC.tcl]] "\n"]
assert {![regexp {when\s+(CLIENTSSL_|SERVERSSL_|ACCESS_)} $code]} "TRAFFIC holds no CLIENTSSL_, SERVERSSL_ or ACCESS_ event: $why"

finish
