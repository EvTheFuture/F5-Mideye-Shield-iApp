# Runs one test as tclsh would, and writes each file it opens or sources, in
# this interpreter or any interpreter it creates, one per line to <reads file>.
#
# Usage: tclsh tools/trace-reads.tcl <reads file> <test file> ?arg ...?

namespace eval ::trace_reads {
    variable out [open [lindex $::argv 0] w]
    fconfigure $out -buffering line -encoding utf-8

    proc note {path} {
        variable out
        # A leading | is a pipeline, not a file.
        if { [string index $path 0] ne "|" } {
            puts $out [file normalize $path]
        }
    }
    proc on_source {cmd op} { note [lindex $cmd end] }
    proc on_open {cmd op} { note [lindex $cmd 1] }
    proc on_interp {parent cmd code result op} {
        if { $code == 0 && [lindex $cmd 1] eq "create" } {
            watch [concat $parent [list $result]]
        }
    }
    # A child gets aliases rather than procs: tests compare a child's procs.
    proc watch {child} {
        interp alias $child trace_reads_source {} ::trace_reads::on_source
        interp alias $child trace_reads_open {} ::trace_reads::on_open
        interp alias $child trace_reads_interp {} ::trace_reads::on_interp $child
        interp eval $child {
            catch { trace add execution source enter trace_reads_source }
            catch { trace add execution open enter trace_reads_open }
            catch { trace add execution interp leave trace_reads_interp }
        }
    }
}

trace add execution source enter ::trace_reads::on_source
trace add execution open enter ::trace_reads::on_open
trace add execution interp leave [list ::trace_reads::on_interp {}]

set argv0 [lindex $argv 1]
set argv [lrange $argv 2 end]
set argc [llength $argv]
source $argv0
