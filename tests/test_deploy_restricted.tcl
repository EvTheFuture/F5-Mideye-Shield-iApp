# Runs the deploy test in a Tcl safe interpreter, as a BIG-IP runs a template for a
# user without exec. While tests/known-failures.txt lists a restricted line, the
# run must fail with that text; a fix deletes the line.
set here [file dirname [info script]]

if { [lindex $argv 0] eq "--child" } {
    set ::RESTRICTED 1
    source [file join $here test_deploy_dry_run.tcl]
    return
}

source [file join $here assert.tcl]

set fh [open [file join $here known-failures.txt] r]
set lines [split [read $fh] "\n"]
close $fh
set keys [list]
foreach line $lines {
    set line [string trim [string map [list "\r" ""] $line]]
    if { $line eq "" || [string index $line 0] eq "#" } { continue }
    if { [regexp {^restricted(\s|$)} $line] } {
        lappend keys [string trim [string range $line [string length restricted] end]]
    }
}
if { [llength $keys] > 1 } { error "known-failures.txt lists more than one restricted line" }

if { [llength $keys] == 0 } {
    set ::RESTRICTED 1
    source [file join $here test_deploy_dry_run.tcl]
} else {
    set key [lindex $keys 0]
    set failed [catch {exec [info nameofexecutable] [file normalize [info script]] --child 2>@1} out]
    if { !$failed } {
        assert 0 "the restricted deploy run passes now: delete its restricted line from tests/known-failures.txt"
    } elseif { [string first $key $out] >= 0 } {
        assert 1 "the restricted deploy run fails as listed: $key"
    } else {
        puts $out
        assert 0 "the restricted deploy run fails with something not listed"
    }
    finish
}
