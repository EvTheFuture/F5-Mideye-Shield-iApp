# TMM warns at every load (mcpd 01071859, "variable reference used where variable name expected")
# when a command that wants a variable name is given $name: [info exists $x], [set $x], unset $x.
# A customer sees the warning on each deploy. So no iRule the template installs names a variable
# through another variable's value: the Shield iRules, and the vendored HSSR/ that it bundles.
#
# The template's implementation Tcl (iApp/MIDEYE_SHIELD.tmpl, run by scriptd on each deploy) loads
# through the same checker, so the template and the builder that emits its Tcl are read too.
#
# What this reads: every line of iRules/*.tcl, HSSR/*.tcl, iApp/MIDEYE_SHIELD.tmpl and
# iApp/builder/generate_iapp.py that is not a whole-line comment. It does not parse
# Tcl, so it looks for the command followed at once by $ (after -nocomplain or --, for unset).
source [file join [file dirname [info script]] assert.tcl]

set ::ROOT [file join [file dirname [info script]] ..]
if { [info exists ::env(IRULE_DIR)] } { set ::ROOT $::env(IRULE_DIR) }

# A command starts a line, or follows [ { or ;. "@" in a pattern stands for that start.
set ::START {(^|\[|\{|;)\s*}
set ::FORMS [list \
    {@info\s+exists\s+\$} \
    {@(set|incr|append|lappend)\s+\$} \
    {@unset\s+(-nocomplain\s+)?(--\s+)?\$} {(^|[^[:alnum:]_:])::\w+\$}]

# The line numbers and text of each reference in a file's text.
proc references {text} {
    set hits [list]
    set n 0
    foreach line [split $text "\n"] {
        incr n
        if { [regexp {^\s*#} $line] } { continue }
        foreach form $::FORMS {
            if { [regexp [string map [list @ $::START] $form] $line] } {
                lappend hits "$n: [string trim $line]"
                break
            }
        }
    }
    return $hits
}

# --- self-check: the patterns see each form, and only those -------------------
foreach {line want} [list     {if { [info exists $v] } {}} 1     {lappend x [set $v]} 1     {set $v 1} 1     {unset $v} 1     {unset -nocomplain $v} 1     {unset -nocomplain a $v} 0     {incr $v} 1     {append $v x} 1     {lappend $v x} 1     {set x $v} 0     {info exists x} 0     {if { [table incr $key] > 1 } {}} 0     {# set $v} 0     {info exists ::attach__${lc}_status} 1     {set x [set ::name${lc}]} 1     {info exists ::attach__traffic_status} 0     {set static::x_$v 1} 0    {set ms_x [list $a $b]} 0] {
    assert {([llength [references $line]] > 0) == $want} "pattern: $line -> $want"
}

# --- the iRules ---------------------------------------------------------------
set files [lsort [glob -directory [file join $::ROOT iRules] *.tcl]]
assert {[llength $files] > 0} "the Shield iRules are found"
set hssr [lsort [glob -nocomplain -directory [file join $::ROOT HSSR] *.tcl]]
assert {[llength $hssr] == 2} "the bundled HSSR iRules are found"
lappend files {*}$hssr
foreach extra {{iApp MIDEYE_SHIELD.tmpl} {iApp builder generate_iapp.py}} {
    set path [file join $::ROOT {*}$extra]
    assert {[file exists $path]} "[file tail $path] is found"
    lappend files $path
}
foreach path $files {
    set f [open $path r]
    set text [string map [list "\r\n" "\n"] [read $f]]
    close $f
    set hits [references $text]
    assert {[llength $hits] == 0} "[file tail $path]: no variable reference where a name is expected[expr { [llength $hits] ? " - [join $hits { | }]" : "" }]"
}
finish
