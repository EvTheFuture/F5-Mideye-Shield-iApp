# The documented access-policy branch must fail open: with MIDEYE_SHIELD_APM
# not attached the variable is unset, and "== 1" then denies every login.
source [file join [file dirname [info script]] assert.tcl]

set root [file join [file dirname [info script]] ..]
proc slurp {path} {
    set f [open $path r]
    set text [read $f]
    close $f
    return $text
}

set files [concat [glob -directory [file join $root iRules] *.tcl] \
                  [file join $root README.md] \
                  [glob -nocomplain -directory [file join $root docs] *.md]                   [file join $root iApp MIDEYE_SHIELD.tmpl]]
foreach path $files {
    assert {![regexp {shield\.allow\]\s*(==|eq)\s*"?1"?} [slurp $path]]} "[file tail $path] does not document == 1 or eq 1"
}

foreach path [list [file join $root iRules MIDEYE_SHIELD_APM.tcl] [file join $root iRules MIDEYE_SHIELD_COMMON.tcl] [file join $root README.md]] {
    assert {[string first {shield.allow] != 0} [slurp $path]] >= 0} "[file tail $path] documents != 0"
}
finish
