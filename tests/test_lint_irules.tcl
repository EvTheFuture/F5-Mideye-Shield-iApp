# tools/lint-irules.sh refuses every Tcl form after 8.4 that lint/refused.tcl lists, and nothing in accepted.tcl.
source [file join [file dirname [info script]] assert.tcl]

set here [file dirname [file normalize [info script]]]
set lint [file join [file dirname $here] tools lint-irules.sh]
# A CRLF checkout (Windows autocrlf) breaks "set -o pipefail", so run an LF copy.
# The bash on this PATH may be a WSL one that cannot open C:/ paths, so work in a fresh temp
# directory with relative names, and remove it on every exit path.
close [file tempfile workdir MIDEYE_LINT_]
file delete $workdir
file mkdir $workdir
set start [pwd]
cd $workdir
set lf_lint lint.sh
set fh [open $lint rb]
set body [string map [list "\r\n" "\n"] [read $fh]]
close $fh
set fh [open $lf_lint wb]
puts -nonewline $fh $body
close $fh
set scratch case.tcl

proc lint_status {file} {
    if { [catch { exec bash $::lf_lint $file } out opts] } {
        set code [lindex [dict get $opts -errorcode] 0]
        if { $code eq "CHILDSTATUS" } { return [lindex [dict get $opts -errorcode] 2] }
        return -1
    }
    return 0
}

proc lines_of {path} {
    set fh [open $path r]
    set lines [split [read $fh] "\n"]
    close $fh
    set keep {}
    foreach l $lines {
        if { [string trim $l] ne "" && ![string match "#*" [string trim $l]] } { lappend keep $l }
    }
    return $keep
}

set rc [catch {
foreach line [lines_of [file join $here lint refused.tcl]] {
        set fh [open $scratch w]
        puts $fh $line
        close $fh
        assert {[lint_status $scratch] == 1} "lint refuses: [string trim $line]"
    }
    
    # Linted from a copy: this bash cannot see the checkout under its C:/ spelling.
    file copy -force [file join $here lint accepted.tcl] $scratch
    assert {[lint_status $scratch] == 0} "lint accepts the whole near-miss file"
    foreach line [lines_of [file join $here lint accepted.tcl]] {
        set fh [open $scratch w]
        puts $fh $line
        close $fh
        assert {[lint_status $scratch] == 0} "lint accepts: [string trim $line]"
    }
} err]
cd $start
# Windows may hold the directory for a moment after the last bash exits.
for {set i 0} {$i < 20 && [file exists $workdir] && [catch {file delete -force $workdir}]} {incr i} { after 200 }
if { $rc } { puts "ERROR  $err"; incr ::fail }
finish
