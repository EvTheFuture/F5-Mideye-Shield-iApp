# The harness pieces the breaker tests rely on: table keys, the table hook,
# switching TMM, one source per /24, and the virtual and LOG_ALERT stubs.
source [file join [file dirname [info script]] filter_event_harness.tcl]

# --- table keys -------------------------------------------------------------
fresh_tmm
table set -subtable nets a 1 60 60
table set -subtable nets b 1 10 10
table set -subtable other c 1 60 60
assert {[table keys -subtable nets -count] == 2} "counts the subtable's live keys"
assert {[table keys -subtable nets -notouch -count] == 2} "-notouch after -subtable"
assert {[table keys -count -subtable nets] == 2} "-count before -subtable"
assert {[table keys -subtable nets] eq "a b"} "without -count the names come back"
incr ::NOW 10
assert {[table keys -subtable nets -count] == 1} "a key past its timeout is not counted"
assert {[table keys -subtable nets] eq "a"} "and its name is gone"
assert {[table keys -subtable other -count] == 1} "another subtable is counted on its own"
assert {[catch {table keys -count}]} "keys without -subtable throws"
assert {[catch {table keys}]} "bare keys throws"

# --- the breaker's calls parse ----------------------------------------------
table add -subtable cells k1 v 30 30
assert {[table lookup -notouch -subtable cells k1] eq "v"} "lookup -notouch -subtable"
table set -subtable cells k1 w 30 30
assert {[table lookup -subtable cells k1] eq "w"} "set -subtable with a lifetime"
assert {[table add -subtable cells k1 x 30 30] eq "w"} "add keeps the existing value"

# --- the hook ---------------------------------------------------------------
fresh_tmm
set ::HOOK_RUNS 0
set ::TABLE_HOOK {incr ::HOOK_RUNS; table set -subtable nets hooked 1 60 60}
set seen [table lookup -subtable nets hooked]
assert {$seen eq ""} "the command's result is read before the hook runs"
assert {$::HOOK_RUNS == 1} "the hook ran inside that command"
assert {$::TABLE_HOOK eq ""} "and was cleared"
assert {[table lookup -subtable nets hooked] eq "1"} "the hook's write is visible afterwards"
assert {$::HOOK_RUNS == 1} "the next command does not run it again"

# --- switch_tmm -------------------------------------------------------------
fresh_tmm
set ::static::MIDEYE_SHIELD_vp_brk_count(r1) 3
set ::static::MIDEYE_SHIELD_tmm_second 42
set ::static::MIDEYE_SHIELD_vp_marker present
table set -subtable nets shared 1 60 60
set ::static::MIDEYE_SHIELD_vpatch_off "0"
switch_tmm B
assert {![array exists ::static::MIDEYE_SHIELD_vp_brk_count]} "an array on A is absent on B"
assert {![info exists ::static::MIDEYE_SHIELD_tmm_second]} "a tmm_ static on A is absent on B"
assert {![info exists ::static::MIDEYE_SHIELD_vp_marker]} "a vp_ scalar on A is absent on B"
assert {[table keys -subtable nets -count] == 1} "a table key set on A is seen on B"
assert {[info exists ::static::MIDEYE_SHIELD_vpatch_off]} "a settings static is kept on B"
set ::static::MIDEYE_SHIELD_vp_brk_count(r1) 9
set ::static::MIDEYE_SHIELD_vpatch_off "1"
switch_tmm A
assert {$::static::MIDEYE_SHIELD_vp_brk_count(r1) == 3} "A's array is back"
assert {$::static::MIDEYE_SHIELD_tmm_second == 42} "A's tmm_ static is back"
assert {$::static::MIDEYE_SHIELD_vp_marker eq "present"} "A's scalar is back"
assert {$::static::MIDEYE_SHIELD_vpatch_off eq "1"} "a settings static is the same on both"
switch_tmm B
assert {$::static::MIDEYE_SHIELD_vp_brk_count(r1) == 9} "B's array is back"
fresh_tmm
assert {![info exists ::static::MIDEYE_SHIELD_vp_marker]} "fresh_tmm starts on a clean A"
switch_tmm B
assert {![array exists ::static::MIDEYE_SHIELD_vp_brk_count]} "and forgets what B held"
switch_tmm A

# --- send_from_network ------------------------------------------------------
fresh_tmm
foreach {n want} {0 198.18.0.1 255 198.18.255.1 256 198.19.0.1 511 198.19.255.1} {
    send_from_network $n /
    assert {$::REQ_SOURCE eq $want} "network $n comes from $want"
}
assert {$::REQ_METHOD eq "GET" && $::REQ_HEADERS eq ""} "a GET with no headers"

# --- stubs ------------------------------------------------------------------
fresh_tmm
assert {[virtual name] eq "/Common/vs_test"} "virtual name returns the default"
set ::VIRTUAL_NAME /Common/vs_other
fresh_tmm
assert {[virtual name] eq "/Common/vs_test"} "fresh_tmm resets it"
set ::THROWS [list "virtual name"]
assert {[catch {virtual name}]} "virtual name throws on request"
set ::THROWS [list]
assert {[catch {virtual pool}]} "any other subcommand is an error"
set ::THROWS [list "table keys"]
assert {[catch {table keys -subtable nets -count}]} "table keys throws on request"
set ::THROWS [list]
LOG_ALERT x
assert {[lindex $::LOGS end] eq "ALERT x"} "LOG_ALERT appends ALERT x"

finish
