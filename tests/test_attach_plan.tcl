# The attach plan: what the deploy does for each Virtual Server, from the form's ticks,
# the iApp's record of its own attachments and the fit codes. Pure Tcl, no tmsh.
source [file join [file dirname [info script]] assert.tcl]

set root [file join [file dirname [info script]] ..]
set fh [open [file join $root iApp MIDEYE_SHIELD.tmpl] r]
set text [read $fh]
close $fh

# Define the two procs from the template's implementation block.
foreach name {_MIDEYE_SHIELD_attach_plan _MIDEYE_SHIELD_attach_rules} {
    if { [regexp -lineanchor "^proc $name \{.*?^\}\r?$" $text body] } {
        eval $body
    }
}

set A /Common/vs_a
set B /Common/vs_b

proc plan {answered ticks record fit} {
    return [_MIDEYE_SHIELD_attach_plan $answered $ticks $record $fit]
}
proc actions_of {r} { return [lindex $r 0] }
proc record_of {r} { return [lindex $r 1] }

if { [llength [info procs _MIDEYE_SHIELD_attach_plan]] == 0 || [llength [info procs _MIDEYE_SHIELD_attach_rules]] == 0 } {
    assert {0} "the template defines _MIDEYE_SHIELD_attach_plan and _MIDEYE_SHIELD_attach_rules"
    finish
}

# --- one test for each row of the table ---
set r [plan {TRAFFIC} [list TRAFFIC [list $A]] {} [list TRAFFIC,$A fits]]
assert {[actions_of $r] eq [list [list add TRAFFIC $A fits]] && [record_of $r] eq [list $A TRAFFIC]} "row_ticked_fits_adds"
set r [plan {TRAFFIC} [list TRAFFIC [list $A]] [list $A CONNECTION] [list TRAFFIC,$A fits]]
assert {[record_of $r] eq [list $A CONNECTION,TRAFFIC]} "row_ticked_fits_adds_to_an_existing_entry"
set r [plan {TRAFFIC} [list TRAFFIC [list $A]] [list $A TRAFFIC] [list TRAFFIC,$A fits]]
assert {[lindex [lindex [actions_of $r] 0] 0] eq "add"} "row_ticked_in_record_fits_adds"
set r [plan {TRAFFIC} [list TRAFFIC [list $A]] {} [list TRAFFIC,$A ours]]
assert {[actions_of $r] eq [list [list adopt TRAFFIC $A ours]] && [record_of $r] eq [list $A TRAFFIC]} "row_ticked_ours_not_recorded_adopts"
set rec [list $A TRAFFIC]
set r [plan {TRAFFIC} [list TRAFFIC [list $A]] $rec [list TRAFFIC,$A ours]]
assert {[actions_of $r] eq {} && [record_of $r] eq $rec} "row_ticked_ours_recorded_keeps"
foreach code {copy unread owned partition no_http no_access not_tcp} {
    set rec [list $A TRAFFIC]
    set r [plan {TRAFFIC} [list TRAFFIC [list $A]] $rec [list TRAFFIC,$A $code]]
    assert {[actions_of $r] eq [list [list skip TRAFFIC $A $code]] && [record_of $r] eq $rec} "row_ticked_${code}_skips_and_keeps"
    set r [plan {TRAFFIC} [list TRAFFIC [list $A]] {} [list TRAFFIC,$A $code]]
    assert {[actions_of $r] eq [list [list skip TRAFFIC $A $code]] && [record_of $r] eq {}} "row_ticked_${code}_unrecorded_stays_unrecorded"
}
set r [plan {TRAFFIC} [list TRAFFIC [list $A]] [list $A TRAFFIC] {}]
assert {[actions_of $r] eq [list [list skip TRAFFIC $A gone]] && [record_of $r] eq {}} "row_ticked_gone_skips_and_drops"
set r [plan {TRAFFIC} {} [list $A TRAFFIC] [list TRAFFIC,$A ours]]
assert {[actions_of $r] eq [list [list remove TRAFFIC $A ours]] && [record_of $r] eq {}} "row_unticked_recorded_ours_removes"
set rec [list $A TRAFFIC]
set r [plan {TRAFFIC} {} $rec [list TRAFFIC,$A unread]]
assert {[actions_of $r] eq [list [list skip TRAFFIC $A unread]] && [record_of $r] eq $rec} "row_unticked_recorded_unread_skips_and_keeps"
foreach code {copy owned partition no_http no_access not_tcp fits} {
    set r [plan {TRAFFIC} {} [list $A TRAFFIC] [list TRAFFIC,$A $code]]
    assert {[actions_of $r] eq [list [list drop TRAFFIC $A $code]] && [record_of $r] eq {}} "row_unticked_recorded_${code}_drops"
}
set r [plan {TRAFFIC} {} [list $A TRAFFIC] {}]
assert {[actions_of $r] eq [list [list drop TRAFFIC $A gone]] && [record_of $r] eq {}} "row_unticked_recorded_gone_drops"
foreach code {ours fits copy unread} {
    set rec [list $B CONNECTION]
    set r [plan {TRAFFIC} {} $rec [list TRAFFIC,$A $code]]
    assert {[actions_of $r] eq {} && [record_of $r] eq $rec} "row_unticked_unrecorded_${code}_changes_nothing"
}

# --- the named extra tests ---
set rec [list $A CONNECTION,TRAFFIC $B APM]
set r [plan {} [list TRAFFIC [list $A]] $rec [list TRAFFIC,$A fits]]
assert {[actions_of $r] eq {} && [record_of $r] eq $rec} "older_answers_change_nothing"
set r [plan {TRAFFIC} [list TRAFFIC [list $A $B]] [list $B TRAFFIC] [list TRAFFIC,$A fits]]
assert {[lsearch -exact [actions_of $r] [list skip TRAFFIC $B gone]] >= 0 && [record_of $r] eq [list $A TRAFFIC]} "ticked_but_gone_is_skipped"
set r [plan {TRAFFIC} [list TRAFFIC [list $A]] {} {}]
assert {[actions_of $r] eq [list [list skip TRAFFIC $A gone]] && [record_of $r] eq {}} "ticked_unrecorded_gone_is_skipped"
set rec [list $A TRAFFIC]
set r [plan {TRAFFIC} [list TRAFFIC [list $A]] $rec [list TRAFFIC,$A unread]]
set s [plan {TRAFFIC} {} $rec [list TRAFFIC,$A unread]]
assert {[record_of $r] eq $rec && [record_of $s] eq $rec} "unread_keeps_its_record"
set rec [list $A APM]
set r [plan {TRAFFIC} {} $rec [list TRAFFIC,$A ours]]
assert {[actions_of $r] eq {} && [record_of $r] eq $rec} "an_iRule_not_answered_keeps_its_entries"
set r [plan {CONNECTION TRAFFIC APM} [list APM [list $A] TRAFFIC [list $A] CONNECTION [list $A]] {} \
    [list APM,$A fits TRAFFIC,$A fits CONNECTION,$A fits]]
assert {[record_of $r] eq [list $A CONNECTION,TRAFFIC,APM]} "record_keeps_the_fixed_iRule_order"
set r [plan {CONNECTION TRAFFIC} [list TRAFFIC [list $B $A] CONNECTION [list $B]] {} \
    [list TRAFFIC,$A fits TRAFFIC,$B fits CONNECTION,$B fits]]
assert {[actions_of $r] eq [list [list add TRAFFIC $A fits] [list add CONNECTION $B fits] [list add TRAFFIC $B fits]]} "actions_sort_by_path_then_iRule"
set r [plan {TRAFFIC} [list TRAFFIC [list $A $B]] [list $B TRAFFIC] [list TRAFFIC,$A fits TRAFFIC,$B ours]]
assert {[record_of $r] eq [list $B TRAFFIC $A TRAFFIC]} "record_keeps_the_order_of_its_paths"
set r [plan {TRAFFIC} {} [list $A TRAFFIC] [list TRAFFIC,$A ours]]
assert {[record_of $r] eq {}} "no_empty_record_entries"

# --- the rules list of one Virtual Server ---
set own /Common/svc.app/MIDEYE_SHIELD_TRAFFIC
set own_c /Common/svc.app/MIDEYE_SHIELD_CONNECTION
set mine [list /Common/x /Common/y]
assert {[_MIDEYE_SHIELD_attach_rules $mine $own 1] eq [list /Common/x /Common/y $own]} "traffic_goes_last"
assert {[_MIDEYE_SHIELD_attach_rules $mine $own_c 1] eq [list $own_c /Common/x /Common/y]} "connection_goes_first"
assert {[_MIDEYE_SHIELD_attach_rules [list /Common/x $own /Common/y] $own 0] eq $mine} "other_rules_keep_their_order"
set copy /Common/MIDEYE_SHIELD_TRAFFIC
assert {[_MIDEYE_SHIELD_attach_rules [list $copy /Common/x] $own 0] eq [list $copy /Common/x]} "another_copy_is_not_touched"
assert {[_MIDEYE_SHIELD_attach_rules [list $copy /Common/x] $own 1] eq [list $copy /Common/x $own]} "another_copy_does_not_count_as_ours"
assert {[_MIDEYE_SHIELD_attach_rules [list /Common/x $own] $own 1] eq [list /Common/x $own]} "add_never_duplicates"
assert {[_MIDEYE_SHIELD_attach_rules $mine $own 0] eq $mine} "remove_when_absent_changes_nothing"
assert {[_MIDEYE_SHIELD_attach_rules {} $own 1] eq [list $own]} "add_to_an_empty_list"

finish
