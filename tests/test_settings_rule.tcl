# The settings rule holds the form answers. COMMON's RULE_INIT and the settings
# rule's both clear the per-TMM caches that outlive a rule reload.
source [file join [file dirname [info script]] common_harness.tcl]

set SETTINGS_INIT $::EVENT_BODY(MIDEYE_SHIELD_SETTINGS,RULE_INIT)
set COMMON_INIT   $::EVENT_BODY(MIDEYE_SHIELD_COMMON,RULE_INIT)

assert {$::static::MIDEYE_SHIELD_api_timeout == 2500} \
    "an answer that is not a whole number falls back to the form default"

proc set_caches {} {
    set ::static::MIDEYE_SHIELD_tmm_score(1.2.3.4) 20
    set ::static::MIDEYE_SHIELD_tmm_second 5
    set ::static::MIDEYE_SHIELD_tmm_allow_until(1.2.3.4) 9
}
proc caches_gone {} {
    return [expr { ![info exists ::static::MIDEYE_SHIELD_tmm_score(1.2.3.4)]
        && ![info exists ::static::MIDEYE_SHIELD_tmm_second]
        && ![info exists ::static::MIDEYE_SHIELD_tmm_allow_until(1.2.3.4)] }]
}

foreach {rule body} [list SETTINGS $SETTINGS_INIT COMMON $COMMON_INIT] {
    set_caches
    uplevel #0 $body
    assert {[caches_gone]} "$rule's RULE_INIT clears the score copies, the second and the allows"

    catch { unset ::static::MIDEYE_SHIELD_vp_applied }
    set ::static::MIDEYE_SHIELD_vp_idx_until 77
    uplevel #0 $body
    assert {$::static::MIDEYE_SHIELD_vp_idx_until == 77} "$rule's RULE_INIT leaves the index alone when none was applied"
    set ::static::MIDEYE_SHIELD_vp_applied 1
    uplevel #0 $body
    assert {$::static::MIDEYE_SHIELD_vp_idx_until == 0} "$rule's RULE_INIT has the index built again when one was applied"
    unset ::static::MIDEYE_SHIELD_vp_applied
}

uplevel #0 [string map [list __vpatch__virtual_servers__ {/Common/vs_a /Common/f.app/vs_b not_a_path}] $SETTINGS_INIT]
assert {[lsort [array names ::static::MIDEYE_SHIELD_vpatch_vs]] eq {/Common/f.app/vs_b /Common/vs_a} \
    && $::static::MIDEYE_SHIELD_vpatch_in_use == 1} "vpatch_vs lists the ticked paths"

assert {![regexp {MIDEYE_SHIELD_(max_batch_bytes|signin_context|json_map)} \
    $SETTINGS_INIT]} "the settings rule sets none of COMMON's own constants"
assert {[info exists ::static::MIDEYE_SHIELD_max_batch_bytes] && [info exists ::static::MIDEYE_SHIELD_signin_context]} \
    "COMMON's RULE_INIT sets its own constants"
finish
