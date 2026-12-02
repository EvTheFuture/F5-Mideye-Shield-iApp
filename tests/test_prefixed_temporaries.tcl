# A variable set in a `when` handler belongs to the connection, and every iRule on the Virtual
# Server shares it. A customer iRule that keeps `ip` or `uri` from one event to the next finds it
# gone, or holding Mideye's value, when a plain name of ours collides. So every variable a handler
# of these iRules sets, unsets or binds starts with ms_ (or is a static::).
#
# What this reads: the `when` bodies of the four iRules that sit on a customer's Virtual Server. It
# splits Tcl into commands and words, goes into every braced and bracketed word as a script, and
# names the variable of: set (with a value), unset, incr, append, lappend, lset, foreach, catch's
# result variable, scan, binary scan, regexp, regsub, array set, array unset, upvar, global and
# variable.
#
# What it does not catch: a variable named by another variable (set $name), a command that binds a
# variable by a way not listed (a switch -matchvar, gets), a variable a called proc binds in the
# caller's frame with upvar (none do), and a script built as a string and run with eval. A braced
# word that is data, not a script, is parsed as one too; that can only add a name, never hide one.
source [file join [file dirname [info script]] assert.tcl]

set ::ROOT [file join [file dirname [info script]] ..]
if { [info exists ::env(IRULE_DIR)] } { set ::ROOT $::env(IRULE_DIR) }

# --- a small Tcl command splitter ---------------------------------------------
# Index of the brace that closes the one at i.
proc match_brace {s i} {
    set depth 0
    set n [string length $s]
    for {set j $i} {$j < $n} {incr j} {
        set c [string index $s $j]
        if { $c eq "\\" } { incr j; continue }
        if { $c eq "\{" } { incr depth }
        if { $c eq "\}" } { incr depth -1; if { $depth == 0 } { return $j } }
    }
    error "unbalanced brace"
}

# Index of the bracket that closes the one at i.
proc match_bracket {s i} {
    set depth 0
    set n [string length $s]
    for {set j $i} {$j < $n} {incr j} {
        set c [string index $s $j]
        if { $c eq "\\" } { incr j; continue }
        if { $c eq "\{" } { set j [match_brace $s $j]; continue }
        if { $c eq "\[" } { incr depth }
        if { $c eq "\]" } { incr depth -1; if { $depth == 0 } { return $j } }
    }
    error "unbalanced bracket"
}

# The commands of a script, each a list of {kind text}, kind being brace, quote or bare. Every
# braced word and every [..] inside a word is parsed in turn, so the result holds the commands of
# the nested scripts too.
proc commands {script} {
    set out [list]
    set n [string length $script]
    set i 0
    set words [list]
    set at_start 1
    while { $i < $n } {
        set c [string index $script $i]
        if { $c eq " " || $c eq "\t" || $c eq "\r" } { incr i; continue }
        if { $c eq "\\" && [string index $script [expr { $i + 1 }]] eq "\n" } {
            incr i 2
            continue
        }
        if { $c eq "\n" || $c eq ";" } {
            if { [llength $words] } { lappend out $words; set words [list] }
            set at_start 1
            incr i
            continue
        }
        if { $c eq "#" && [llength $words] == 0 } {
            while { $i < $n } {
                set d [string index $script $i]
                if { $d eq "\\" } { incr i 2; continue }
                if { $d eq "\n" } { break }
                incr i
            }
            continue
        }
        if { $c eq "\{" } {
            set e [match_brace $script $i]
            set text [string range $script [expr { $i + 1 }] [expr { $e - 1 }]]
            lappend words [list brace $text]
            if { [catch { foreach sub [commands $text] { lappend out $sub } }] } { }
            set i [expr { $e + 1 }]
            continue
        }
        # A quoted or bare word, up to the next unquoted space; [..] stays whole.
        set quoted [expr { $c eq "\"" }]
        set start $i
        if { $quoted } { incr i }
        while { $i < $n } {
            set d [string index $script $i]
            if { $d eq "\\" } { incr i 2; continue }
            if { $d eq "\[" } {
                set e [match_bracket $script $i]
                set inner [string range $script [expr { $i + 1 }] [expr { $e - 1 }]]
                if { [catch { foreach sub [commands $inner] { lappend out $sub } }] } { }
                set i [expr { $e + 1 }]
                continue
            }
            if { $d eq "\{" && !$quoted } { set i [expr { [match_brace $script $i] + 1 }]; continue }
            if { $quoted && $d eq "\"" && $i > $start } { incr i; break }
            if { !$quoted && ($d eq " " || $d eq "\t" || $d eq "\n" || $d eq "\r" || $d eq ";") } { break }
            incr i
        }
        set text [string range $script $start [expr { $i - 1 }]]
        lappend words [list [expr { $quoted ? "quote" : "bare" }] $text]
    }
    if { [llength $words] } { lappend out $words }
    return $out
}

# The `when` bodies of an iRule file, as {event body} pairs.
proc when_bodies {path} {
    set f [open $path r]
    set text [read $f]
    close $f
    set text [string map [list "\r\n" "\n"] $text]
    set bodies [list]
    # Top level only: a proc's body is a braced word of its own and is not entered.
    set n [string length $text]
    set i 0
    while { $i < $n } {
        set c [string index $text $i]
        if { $c eq "#" } {
            while { $i < $n && [string index $text $i] ne "\n" } { incr i }
            continue
        }
        if { [regexp -start $i {\Awhen\s+(\w+)\s+(?:priority\s+\d+\s+)?\{} $text -> event] } {
            regexp -start $i -indices {\{} $text span
            set open [lindex $span 0]
            set close [match_brace $text $open]
            lappend bodies [list $event [string range $text [expr { $open + 1 }] [expr { $close - 1 }]]]
            set i [expr { $close + 1 }]
            continue
        }
        if { $c eq "\{" } { set i [expr { [match_brace $text $i] + 1 }]; continue }
        incr i
    }
    return $bodies
}

# --- the variables a command sets, unsets or binds ----------------------------
proc names_in {word} {
    lassign_ $word kind text
    if { $kind eq "brace" } { return [split_list $text] }
    return [list $text]
}
proc lassign_ {l ka va} {
    uplevel 1 [list set $ka [lindex $l 0]]
    uplevel 1 [list set $va [lindex $l 1]]
}
proc split_list {text} {
    if { [catch { llength $text }] } { return [list] }
    return $text
}
proc text_of {words i} { return [lindex [lindex $words $i] 1] }

# Variable names a command touches, one per element.
proc written {words} {
    set cmd [text_of $words 0]
    set n [llength $words]
    set found [list]
    switch -- $cmd {
        set { if { $n >= 3 } { lappend found [text_of $words 1] } }
        incr - append - lappend - lset { if { $n >= 2 } { lappend found [text_of $words 1] } }
        unset {
            for {set i 1} {$i < $n} {incr i} {
                set w [text_of $words $i]
                if { $w eq "-nocomplain" || $w eq "--" } { continue }
                foreach x [names_in [lindex $words $i]] { lappend found $x }
            }
        }
        foreach {
            for {set i 1} {$i < $n - 1} {incr i 2} {
                foreach x [names_in [lindex $words $i]] { lappend found $x }
            }
        }
        catch { if { $n >= 3 } { lappend found [text_of $words 2] } }
        scan { for {set i 3} {$i < $n} {incr i} { lappend found [text_of $words $i] } }
        binary {
            if { [text_of $words 1] eq "scan" } {
                for {set i 4} {$i < $n} {incr i} { lappend found [text_of $words $i] }
            }
        }
        regexp - regsub {
            set i 1
            while { $i < $n && [string match -* [text_of $words $i]] } {
                set w [text_of $words $i]
                incr i
                if { $w eq "--" } { break }
                if { $w eq "-start" } { incr i }
            }
            # pattern and string; regsub also has the substitution
            incr i [expr { $cmd eq "regexp" ? 2 : 3 }]
            for {} {$i < $n} {incr i} { lappend found [text_of $words $i] }
        }
        array {
            if { $n >= 3 && [lsearch -exact {set unset} [text_of $words 1]] >= 0 } { lappend found [text_of $words 2] }
        }
        upvar {
            for {set i 2} {$i < $n} {incr i 2} { lappend found [text_of $words $i] }
        }
        global - variable {
            for {set i 1} {$i < $n} {incr i} { lappend found [text_of $words $i] }
        }
    }
    return $found
}

# The names in one iRule that carry no Mideye prefix: {event command name} triples.
proc plain_names {path} {
    set bad [list]
    foreach pair [when_bodies $path] {
        lassign_ $pair event body
        foreach words [commands $body] {
            if { [lindex [lindex $words 0] 0] ne "bare" } { continue }
            foreach name [written $words] {
                if { [string first "\$" $name] >= 0 || [string first "\[" $name] >= 0 } { continue }
                regsub {\(.*\)$} $name {} base
                if { $base eq "" } { continue }
                if { [string match ms_* $base] || [string match static::* $base] || [string match ::static::* $base] } { continue }
                lappend bad [list $event [text_of $words 0] $base]
            }
        }
    }
    return $bad
}

# --- self-check: the parser sees what it should -------------------------------
set sample {
    set a 1
    set b
    unset -nocomplain c d \
        e
    if { [catch { foreach f [list 1 2] { lappend g $f } } h] } { incr i }
    regexp {x} $s -> j
    scan $s %d k
    binary scan $s H32 l
    # set m 1
    set ms_ok 1
    set static::ok 1
    set n($k) 1
    array set o {}
}
set seen [list]
foreach w [commands $sample] { foreach n [written $w] { lappend seen $n } }
assert {[lsort $seen] eq [lsort {a c d e f g h i -> j k l ms_ok static::ok n($k) o}]} "the parser finds each kind of binding in a sample"

proc lmap_ {l} {
    set out [list]
    foreach x $l { lappend out "[lindex $x 0]:[lindex $x 2]" }
    return $out
}

# --- the iRules ---------------------------------------------------------------
foreach name {MIDEYE_SHIELD_TRAFFIC MIDEYE_SHIELD_CONNECTION MIDEYE_SHIELD_APM MIDEYE_SHIELD_CERT_CHECK} {
    set path [file join $::ROOT iRules $name.tcl]
    set bodies [when_bodies $path]
    assert {[llength $bodies] > 0} "$name: handlers found"
    set bad [plain_names $path]
    assert {[llength $bad] == 0} "$name: no variable without ms_ in a handler[expr { [llength $bad] ? " - [lsort -unique [lmap_ $bad]]" : "" }]"
}
finish
