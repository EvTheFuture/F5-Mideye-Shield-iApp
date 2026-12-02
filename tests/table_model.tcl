# Session table model shared by the harnesses. Expiry reads ::NOW, which a
# harness that drives time sets and advances.
if { ![info exists ::NOW] } { set ::NOW 1786000000 }

# --- session table ----------------------------------------------------------
# table incr and table add are atomic on a real BIG-IP. Here they are simply
# indivisible, which is the property the buffer relies on.
array set ::TBL     {}
array set ::TBL_EXP {}

# F5 documents that table add does not overwrite an existing entry, but not
# what it returns when it declines. The flush lock must not depend on the
# answer, so lock tests run under both readings.
set ::TABLE_ADD_RETURNS_EXISTING 1

proc _tbl_expire {} {
    foreach k [array names ::TBL_EXP] {
        if { $::TBL_EXP($k) <= $::NOW } { unset -nocomplain ::TBL($k) ::TBL_EXP($k) }
    }
}
# A numeric lifetime ends the entry whatever the idle timeout; idle timeouts
# are not modelled, so a numeric timeout alone is taken as the expiry.
proc _tbl_ttl {k timeout {lifetime ""}} {
    unset -nocomplain ::TBL_EXP($k)
    if { [string is integer -strict $lifetime] } { set timeout $lifetime }
    if { $timeout eq "" || $timeout eq "indefinite" } { return }
    set ::TBL_EXP($k) [expr { $::NOW + $timeout }]
}
# A script run once inside the next table command, just before it returns: a
# test's stand-in for another connection that runs while this one is suspended.
set ::TABLE_HOOK ""

proc table {op args} {
    set result [uplevel 0 [linsert $args 0 _table_run $op]]
    if { $::TABLE_HOOK ne "" } {
        set hook $::TABLE_HOOK
        set ::TABLE_HOOK ""
        uplevel #0 $hook
    }
    return $result
}
proc _table_run {op args} {
    # Idle timeouts are not modelled, so -notouch changes nothing here.
    set sub ""
    set excl 0
    set mustexist 0
    set count 0
    set has_sub 0
    while { [llength $args] > 0 } {
        switch -- [lindex $args 0] {
            -notouch   { set args [lrange $args 1 end] }
            -excl      { set excl 1 ; set args [lrange $args 1 end] }
            -mustexist { set mustexist 1 ; set args [lrange $args 1 end] }
            -count     { set count 1 ; set args [lrange $args 1 end] }
            -subtable {
                set sub     [lindex $args 1]
                set has_sub 1
                set args    [lrange $args 2 end]
            }
            default { break }
        }
    }
    _tbl_expire
    if { $op eq "keys" } {
        if { !$has_sub } { error "table keys needs -subtable" }
        set names [list]
        set prefix "$sub/"
        foreach k [array names ::TBL] {
            if { [string first $prefix $k] == 0 } { lappend names [string range $k [string length $prefix] end] }
        }
        if { $count } { return [llength $names] }
        return [lsort $names]
    }
    set k   "$sub/[lindex $args 0]"
    set val [lindex $args 1]
    switch -- $op {
        set {
            if { $excl && [info exists ::TBL($k)] } { return $::TBL($k) }
            if { $mustexist && ![info exists ::TBL($k)] } { return "" }
            set ::TBL($k) $val
            _tbl_ttl $k [lindex $args 2] [lindex $args 3]
            return $val
        }
        add {
            if { [info exists ::TBL($k)] } {
                if { $::TABLE_ADD_RETURNS_EXISTING } { return $::TBL($k) }
                return ""
            }
            set ::TBL($k) $val
            _tbl_ttl $k [lindex $args 2] [lindex $args 3]
            return $val
        }
        incr {
            if { $val eq "" } { set val 1 }
            if { ![info exists ::TBL($k)] } { set ::TBL($k) 0 }
            incr ::TBL($k) $val
            return $::TBL($k)
        }
        lookup { if { [info exists ::TBL($k)] } { return $::TBL($k) } ; return "" }
        delete { unset -nocomplain ::TBL($k) ::TBL_EXP($k) ; return "" }
    }
}
