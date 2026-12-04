# Runs every Tcl block of the form in a safe interpreter (no exec, file or open), as a
# BIG-IP does for a user without exec, with stub tmsh reads.
set here [file dirname [info script]]
source [file join $here assert.tcl]
source [file join $here tmsh_commands.tcl]

# Returns {name body} pairs for each choice/multichoice field that carries a tcl block.
proc form_blocks {text} {
    set blocks [list]
    set section ""
    set offset 0
    foreach line [split $text "\n"] {
        set lineEnd [expr { $offset + [string length $line] }]
        set next [expr { $lineEnd + 1 }]
        if { [regexp {^\s*section (\w+) \{} $line -> name] } {
            set section $name
        } elseif { [regexp {^\s*(choice|multichoice)\s+(\w+)\y.*\ytcl \{\s*$} $line -> kind field] } {
            set start $next
            set depth 1
            set i $start
            set len [string length $text]
            while { $i < $len } {
                set c [string index $text $i]
                if { $c eq "\\" } {
                    incr i 2
                    continue
                }
                if { $c eq "\{" } {
                    incr depth
                } elseif { $c eq "\}" } {
                    incr depth -1
                    if { $depth == 0 } { break }
                }
                incr i
            }
            lappend blocks [list "$section.$field" [string range $text $start [expr { $i - 1 }]]]
        }
        set offset $next
    }
    return $blocks
}

# Counts the lines that end in a tcl block, whichever field they belong to.
proc count_tcl_lines {text} {
    set total 0
    foreach line [split $text "\n"] {
        if { [regexp {\ytcl \{\s*$} $line] } { incr total }
    }
    return $total
}

proc form_box {objects} {
    set si [interp create -safe]
    $si eval [list set ::PWD /Common/MIDEYE_SHIELD.app]
    $si eval {namespace eval tmsh {}}
    $si eval {
        proc tmsh::pwd {} { return $::PWD }
        proc tmsh::cd {f} { set ::PWD $f }
    }
    $si eval [list proc tmsh::get_config {args} "return [list $objects]"]
    $si eval {
        proc tmsh::get_name {o} { return $o }
        proc tmsh::get_field_value {o f} { error "field not found: $f" }
    }
    return $si
}

proc run_block {body objects} {
    set si [form_box $objects]
    $si eval [list proc form_block {} $body]
    set code [catch {$si eval form_block} result]
    interp delete $si
    return [list $code $result]
}

set fh [open [file normalize [file join $here .. iApp MIDEYE_SHIELD.tmpl]] r]
set raw [read $fh]
close $fh
set raw [string map [list "\r" ""] $raw]
set lines [split $raw "\n"]
set idx -1
set n 0
foreach l $lines {
    if { [string trim $l] eq "presentation \{" } { set idx $n; break }
    incr n
}
if { $idx < 0 } { error "no presentation block in the template" }
set presentation [join [lrange $lines $idx end] "\n"]

set blocks [form_blocks $presentation]
assert {[llength $blocks] == [count_tcl_lines $presentation]} "every tcl block of the form is found ([llength $blocks] of [count_tcl_lines $presentation])"
assert {[llength $blocks] >= 2} "the form has at least two Tcl blocks ([llength $blocks] found)"

set two {/Common/profile_a /Common/vs_b}
set seenSsl 0
foreach b $blocks {
    lassign $b name body
    set unlisted [unlisted_tmsh $body [tmsh_commands form]]
    assert {$unlisted eq ""} "$name calls only tmsh commands the form interpreter has ($unlisted)"
    lassign [run_block $body {}] code result
    assert {$code == 0} "$name runs in a safe interpreter with nothing to list"
    lassign [run_block $body $two] code result
    assert {$code == 0} "$name runs in a safe interpreter with two objects"
    if { $name eq "hssr.ssl_profile" } {
        set seenSsl 1
        assert {[string first /Common/profile_a $result] >= 0} "the SSL profile list names the profiles tmsh returns"
    }
}

assert {$seenSsl} "the form has the SSL profile block"

set box [form_box {}]
set unlisted [unlisted_stubs $box [tmsh_commands form]]
interp delete $box
assert {$unlisted eq ""} "the form box stubs only tmsh commands the form interpreter has ($unlisted)"

set sample "presentation \{\n  section one \{\n    choice a display \"large\" tcl \{\n      set x \\{ \\}\n      set z \\}\n      if \{ 1 \} \{ set y nested \}\n    \} display \"xlarge\"\n    multichoice b tcl \{\n      return 1\n    \} display \"xlarge\"\n  \}\n\}\n"
set found [form_blocks $sample]
assert {[llength $found] == 2 && [lindex $found 0 0] eq "one.a" && [lindex $found 1 0] eq "one.b"} "a block whose closing brace shares its line is found"
assert {[string match "*nested \}\n    " [lindex $found 0 1]]} "a body with escaped and nested braces is extracted whole"

set skipped "presentation \{\n  section one \{\n    editchoice a display \"large\" tcl \{\n      return 1\n    \}\n  \}\n\}\n"
assert {[llength [form_blocks $skipped]] != [count_tcl_lines $skipped]} "a tcl block on an unread field line is counted as missed"

finish
