# One construct per line; the lint must refuse each line on its own. Lines starting with # are skipped.
lmap x $l { string toupper $x }
set r [lmap x $l { incr x }]
set r [lseq 1 to 10]
tailcall other_proc 1
yieldto some_cmd
set z [zlib compress $data]
set t [timerate { set a 1 }]
set l [lremove $l 0]
set v [lpop l]
lprepend l a
ledit l 0 0 a
unload $lib
oo::class create Foo
set s [tcl::mathop::+ 1 2]
set s [string cat $a $b]
set s [string reverse $a]
set s [string insert $a 1 x]
if { [string is entier -strict $a] } { set a 1 }
if { [string is wideinteger -strict $a] } { set a 1 }
if { [string is list $a] } { set a 1 }
if { [string is dict $a] } { set a 1 }
namespace ensemble create
namespace path ::other
namespace upvar ::ns v v
namespace unknown handler
set f [info frame 0]
set c [info coroutine]
set e [info errorstack]
set when [clock add $now 1 hour]
set us [clock microseconds]
set ms [clock milliseconds]
set b [binary encode base64 $data]
set b [binary decode hex $data]
set t [file tempfile name]
interp limit {} command -value 10
interp bgerror {} handler
interp cancel
encoding dirs
array default set cache 0
set i [lsearch -stride 2 $l x]
set i [lsearch -bisect -integer $l 5]
set i [lsearch -index 1 $l x]
set i [lsearch -subindices -index {0 1} $l x]
set i [lsearch -nocase $l x]
set s [lsort -stride 2 $l]
set s [lsort -indices $l]
set s [lsort -nocase $l]
switch -matchvar m -regexp -- $a { {^(a)} { set x 1 } }
switch -indexvar m -regexp -- $a { {^(a)} { set x 1 } }
switch -nocase -- $a { a { set x 1 } }
regsub -command -all {a} $s handler out
return -options $opts $res
return -level 0 $res
return -errorstack $s
set x [expr {2 ** 3}]
if { $a in $list } { set x 1 }
if { $a ni $list } { set x 1 }
} elseif { $a in {1 2} } {
while { $a ni $list } { incr i }
for {set i 0} {$i in $list} {incr i} { set x 1 }
set x [expr {1 in {1 2}}]
set x [expr {entier($a)}]
set x [expr {isqrt($a)}]
if { bool($a) } { set x 1 }
set x [expr {$a**2}]
set x [expr {2**3}]
if {$msg eq "a in b" && $a in $b} { set a 1 }
if {$a in "x y"} { set a 1 }
return -code error -level 1 "text -level y"
return -code error "msg" -options $o
