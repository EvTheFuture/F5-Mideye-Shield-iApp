# The tmsh commands each BIG-IP interpreter has, and checks against them.
# A new command needs a lab measurement before it joins tests/tmsh-commands.txt.
# The directory is read when this file is sourced: info script is empty at call time.
set ::tmsh_commands_dir [file dirname [info script]]
proc tmsh_commands {interp {file ""}} {
    if { $file eq "" } { set file [file join $::tmsh_commands_dir tmsh-commands.txt] }
    set fh [open $file r]
    set text [read $fh]
    close $fh
    set names [list]
    set found 0
    foreach line [split [string map [list "\r" ""] $text] "\n"] {
        set line [string trim $line]
        if { $line eq "" || [string index $line 0] eq "#" } { continue }
        if { [lindex $line 0] eq $interp } {
            set found 1
            lappend names [lindex $line 1]
        }
    }
    if { !$found } { error "$file has no line for the $interp interpreter" }
    return [lsort -unique $names]
}
proc unlisted_tmsh {code allowed} {
    set code [regsub -all -line {^\s*#.*$} $code ""]
    set bad [list]
    foreach {- cmd} [regexp -all -inline -line {(?:^|[\[;\{])\s*(?:::)?tmsh::([\w-]+)} $code] {
        if { $cmd ni $allowed } { lappend bad $cmd }
    }
    return [lsort -unique $bad]
}
proc unlisted_stubs {interp allowed} {
    set bad [list]
    foreach cmd [$interp eval {info commands ::tmsh::*}] {
        set name [string range $cmd [string length ::tmsh::] end]
        if { $name ni $allowed } { lappend bad $name }
    }
    return [lsort $bad]
}
