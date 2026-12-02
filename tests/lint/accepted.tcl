# Near misses the lint must accept. Each non-comment line is checked on its own as well as together.
# lmap lseq tailcall yieldto zlib timerate lremove lpop lprepend ledit unload mentioned in prose
# string cat, string reverse, string insert, lsearch -stride and expr {1 in {1 2}} in a comment
   # namespace ensemble, clock add, interp limit, switch -matchvar, return -options
set lmapping 1
set reverse_count 2
set lpop_count 3
set tailcallers {}
set zlib_level 4
set unloaded 1
set s [string length $a]
set s [string first x $a]
set s [string range $a 0 2]
set s [string map {a b} $a]
set s [string tolower $a]
set s [string equal $a $b]
set s [string trim $a]
set s [string index $a end]
set s [string repeat x 3]
if { [string is integer -strict $a] } { set a 1 }
if { [string is double -strict $a] } { set a 1 }
set n [namespace eval ::x { set y 1 }]
set i [lsearch -exact $l x]
set i [lsearch -inline -glob $l {type path *}]
set i [lsearch -all -exact $l x]
set i [lsearch -sorted $l x]
set i [lsearch -regexp $l {(?i)^a$}]
set s [lsort -integer -decreasing -index 1 $l]
set s [lsort -integer -unique $l]
set s [lsort -index 0 $l]
switch -- $a { a { set x 1 } }
switch -glob -- $a { a* { set x 1 } }
switch -exact -- $a { a { set x 1 } }
return -code error "message"
return -2
return [list type $kind in $methods]
set s [clock seconds]
set s [clock format $now -format {%Y} -gmt 1]
set s [clock clicks -milliseconds]
set s [info exists a]
set s [info commands foo]
binary scan $data H12 hex
set x [expr {$a * $b}]
set x [expr {$a eq $b}]
set x [expr {int(min($a, $b))}]
set stars "***"
if { $a } { set m "the item is in the list" }
if { $a } { log "value in $list or ni $list" }
call /__partition__/X::LOG "it matched requests from $hits of $n networks in the window"
set x [lindex $list end-1]
set a(in) 1
set x [array get a]
set x [regsub -all {a} $s b]
set path "/in/path"
log "bool(x) and entier(y) are quoted words"
if {$msg eq "user logged in now"} { set a 1 }
if {[string match "* in *" $s]} { set a 1 }
if {[class match $ip equals dg] && $x eq "sign in please"} { set a 1 }
if {$msg eq "not in the list ni"} { set a 1 }
return -code error "bad -level 3 value"
return -code error "unknown -options given"
return -code error "unknown -errorstack and -errorline"
set x [lsearch $l "a -nocase b"]
set x [lsearch $l "a -stride b -index c"]
set x [lsort $l "a -nocase b"]
set x [lsort $l "-indices"]
set x [switch -- $a "-matchvar x" { a { set x 1 } }]
set x [regsub -all "a -command b" $s c]
set x [expr {$a*$b}]
set x [expr {$a * $b}]
set pattern "a**b"
set x [string match *x* $a]
