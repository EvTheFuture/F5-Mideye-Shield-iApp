# The Virtual Servers ticked for virtual patching reach COMMON as a per-TMM
# lookup by full path. Rule bodies later read it to decide who is patched.
source [file join [file dirname [info script]] common_harness.tcl]

proc load_answer {answer} {
    uplevel #0 [string map [list __vpatch__virtual_servers__ $answer] $::EVENT_BODY(MIDEYE_SHIELD_SETTINGS,RULE_INIT)]
}
proc ticked {} { return [lsort [array names ::static::MIDEYE_SHIELD_vpatch_vs]] }

load_answer {/Common/vs_a /Common/f.app/vs_b}
assert {[ticked] eq {/Common/f.app/vs_b /Common/vs_a} && $::static::MIDEYE_SHIELD_vpatch_in_use == 1} \
    "two ticked Virtual Servers, a folder path included, are looked up by full path"
load_answer {/Common/vs_b}
assert {[ticked] eq {/Common/vs_b}} "a reconfigure that unticks a Virtual Server drops it"
load_answer {}
assert {[ticked] eq {} && $::static::MIDEYE_SHIELD_vpatch_in_use == 0} \
    "nothing ticked: no lookup and virtual patching is not in use"
uplevel #0 $::EVENT_BODY(MIDEYE_SHIELD_SETTINGS,RULE_INIT)
assert {[ticked] eq {} && $::static::MIDEYE_SHIELD_vpatch_in_use == 0} "a body loaded without its answer ticks nothing"
load_answer {vs_a Common/vs_b}
assert {[ticked] eq {}} "a name that is not a full path is never matched"
load_answer "/Common/vs_a \{/Common/vs_b"
assert {[ticked] eq {} && $::static::MIDEYE_SHIELD_vpatch_in_use == 0} "an answer that is not a Tcl list ticks nothing"
finish
