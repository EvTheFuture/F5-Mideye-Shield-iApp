# =============================================================================
# filter_event_harness.tcl - drive the MIDEYE_SHIELD_FILTER events through the
# filter harness: rule builders, a fresh TMM, one request, one close.
# =============================================================================
source [file join [file dirname [info script]] filter_harness.tcl]

proc json_rule {id mode conditions {expires 2027-01-10T00:00:00Z}} {
    return [string map [list @I $id @M $mode @C [join $conditions ,] @E $expires] {{"id":"@I","mode":"@M","action":"reject","expiresAt":"@E","requires":[],"conditions":[@C]}}]
}
proc c_path {match value} {
    return [string map [list @M $match @V $value] {{"type":"path","match":"@M","value":"@V"}}]
}
proc c_name {kind name} {
    return [string map [list @K $kind @N $name] {{"type":"@K.name","name":"@N"}}]
}
proc c_value {kind name match value caseless} {
    return [string map [list @K $kind @N $name @M $match @V $value @C $caseless] {{"type":"@K.value","name":"@N","match":"@M","value":"@V","caseless":@C}}]
}
proc c_rate {over seconds} {
    return [string map [list @O $over @S $seconds] {{"type":"rate","over":@O,"seconds":@S}}]
}

# A new TMM: no statics, no counters, no table, no log, the clock at its start.
proc fresh_tmm {} {
    array unset ::SAVED_TMM
    set ::CURRENT_TMM A
    set ::TABLE_HOOK ""
    set ::VIRTUAL_NAME /Common/vs_test
    foreach v [info vars ::static::MIDEYE_SHIELD_vp_*] { unset $v }
    array unset ::static::MIDEYE_SHIELD_tmm_n
    unset -nocomplain ::static::MIDEYE_SHIELD_tmm_second ::static::MIDEYE_SHIELD_tmm_close_due
    array unset ::TBL
    array unset ::TBL_EXP
    set ::LOGS [list]
    set ::THROWS [list]
    set ::RESPONDED [list]
    set ::RESPOND_HEADERS [list]
    set ::EVENT_CALLS [list]
    set ::ACTIONS [list]
    set ::NOW 1786000000
    set ::static::MIDEYE_SHIELD_log_debug 0
    set ::static::MIDEYE_SHIELD_vpatch_capabilities $::ALL_CAPABILITIES
    set ::static::MIDEYE_SHIELD_vpatch_monitor_only 0
    set ::static::MIDEYE_SHIELD_vpatch_off "0"
    set ::static::MIDEYE_SHIELD_vpatch_breaker_cap 4096
    set ::static::MIDEYE_SHIELD_vp_rep_due [expr { $::NOW + 3600 }]
    array unset ::static::MIDEYE_SHIELD_vpatch_vs
    set ::static::MIDEYE_SHIELD_vpatch_vs(/Common/vs_test) 1
    set ::static::MIDEYE_SHIELD_traffic_enabled 0
    set ::static::MIDEYE_SHIELD_vpatch_in_use 1
}

# Tick Virtual Servers, as COMMON does for each one the admin ticked.
proc tick {args} {
    foreach path $args { set ::static::MIDEYE_SHIELD_vpatch_vs($path) 1 }
}

# Another TMM: its own vp_* and tmm_* statics, the same session table, settings
# and log. The pattern vp_* does not match the settings vpatch_*.
proc switch_tmm {name} {
    set saved [list]
    foreach v [info vars ::static::MIDEYE_SHIELD_vp_*] {
        if { [array exists $v] } { lappend saved $v array [array get $v] } else { lappend saved $v scalar [set $v] }
        unset $v
    }
    foreach v [info vars ::static::MIDEYE_SHIELD_tmm_*] {
        if { [array exists $v] } { lappend saved $v array [array get $v] } else { lappend saved $v scalar [set $v] }
        unset $v
    }
    set ::SAVED_TMM($::CURRENT_TMM) $saved
    set ::CURRENT_TMM $name
    if { [info exists ::SAVED_TMM($name)] } {
        foreach {v kind value} $::SAVED_TMM($name) {
            if { $kind eq "array" } { array set $v $value } else { set $v $value }
        }
    }
}

# Hold rules, given as JSON text, at the current clock. monitor_only is
# applied before the index is built.
proc hold_json_rules {rule_texts {monitor_only 0}} {
    set ::static::MIDEYE_SHIELD_vpatch_capabilities $::ALL_CAPABILITIES
    set ::static::MIDEYE_SHIELD_vpatch_monitor_only $monitor_only
    hold_rules [_PARSE_JSON "\[[join $rule_texts ,]\]"] [_PARSE_JSON $::FULL_DIRECTIVES] $::NOW
}

# What a counter holds: this TMM's count plus what housekeeping moved to the table.
proc count {stat} {
    set n 0
    if { [info exists ::static::MIDEYE_SHIELD_tmm_n($stat)] } { incr n $::static::MIDEYE_SHIELD_tmm_n($stat) }
    set moved [table lookup -subtable MIDEYE_SHIELD $stat]
    if { $moved ne "" } { incr n $moved }
    return $n
}
proc tmm_count {stat} {
    if { [info exists ::static::MIDEYE_SHIELD_tmm_n($stat)] } { return $::static::MIDEYE_SHIELD_tmm_n($stat) }
    return 0
}

proc logged_count {pattern} {
    set n 0
    foreach l $::LOGS { if { [string match $pattern $l] } { incr n } }
    return $n
}

# The event temporaries still set in the global frame the events run in.
proc event_leftovers {} { return [lsort [info vars ::ms_vp_*]] }

# One request through HTTP_REQUEST. An error escaping the event is the
# caller's failure to see: it comes back as the result.
set ::VP_REQUEST_RULE MIDEYE_SHIELD_TRAFFIC
set ::VP_CLOSE_RULE MIDEYE_SHIELD_TRAFFIC
proc send_request {method target headers {source 192.0.2.1}} {
    set_request $method $target $headers $source
    # A request is its own connection state: the answer to an earlier one does not block its reads.
    set ::RESPONDED [list]
    set ::RESPOND_HEADERS [list]
    set ::EVENT_CALLS [list]
    set ::ACTIONS [list]
    # And a request is its own connection unless a test sets ::SAME_CONNECTION: the breaker identity is kept per connection.
    if { ![info exists ::SAME_CONNECTION] || !$::SAME_CONNECTION } { unset -nocomplain ::ms_vpatch_net }
    return [catch { run_handlers $::VP_REQUEST_RULE HTTP_REQUEST }]
}

# One GET with no headers from the n-th /24: 198.18.0.0 to 198.19.1.0.
proc send_from_network {n target} {
    if { $n < 256 } { set source 198.18.$n.1 } else { set source 198.19.[expr { $n - 256 }].1 }
    return [send_request GET $target [list] $source]
}

proc close_connection {} {
    return [catch { run_handlers $::VP_CLOSE_RULE CLIENT_CLOSED }]
}

# Calls of a proc, counted by a forwarder under the same name.
set ::CALLS [list]
proc count_calls {name} {
    rename $name ${name}__counted
    proc $name {args} [string map [list @N $name] {
        lappend ::CALLS @N
        return [uplevel 1 [linsert $args 0 @N__counted]]
    }]
}
proc calls_of {name} {
    set n 0
    foreach c $::CALLS { if { $c eq $name } { incr n } }
    return $n
}

# A rule that needs a header, a cookie, a query value and a rate count, and a
# request that is refused on its second arrival.
set ::GUARD_TARGET  "/admin/panel?id=17"
set ::GUARD_HEADERS [list X-Token abc Cookie session=s1]
proc hold_guard_rules {} {
    hold_json_rules [list [json_rule vp-0001 block [list \
        [c_path prefix /admin] \
        [c_value header x_token exact abc false] \
        [c_value cookie session exact s1 false] \
        [c_value query id exact 17 false] \
        [c_rate 1 10]]]]
}

# The guard request with cmd throwing. The first arrival of the rate window is
# sent without the throw, except for a table command, which the first arrival
# already reaches. Returns 1 when an error escaped the event.
proc send_guard_request {cmd} {
    fresh_tmm
    hold_guard_rules
    if { ![string match "table *" $cmd] } {
        send_request GET $::GUARD_TARGET $::GUARD_HEADERS
    }
    set ::RESPONDED [list]
    set ::LOGS [list]
    array unset ::static::MIDEYE_SHIELD_tmm_n
    set ::THROWS [list $cmd]
    return [send_request GET $::GUARD_TARGET $::GUARD_HEADERS]
}

# What a refusal does to the connection: one 403 that closes it, then HTTP_REQUEST is disabled
# for later iRules, once and never the whole connection's events.
proc assert_refusal_closes {label} {
    assert {$::RESPOND_HEADERS eq {{Connection close}}} "$label: the 403 carries Connection close"
    assert {$::EVENT_CALLS eq {{HTTP_REQUEST disable}}} "$label: HTTP_REQUEST is disabled once"
    assert {$::ACTIONS eq {respond {event HTTP_REQUEST disable}}} "$label: the disable follows the answer"
    assert {[lsearch -exact [join $::EVENT_CALLS] all] < 0} "$label: no event is disabled but HTTP_REQUEST"
}
# A refusal by protocol version. setup holds the rules (it runs fresh_tmm); send sends the refused request.
# HTTP/1.x closes and disables; HTTP/2, and a version that cannot be read, answer as before and disable nothing.
# The version is read before the answer: the stub throws on a read after it.
proc assert_answered_plain {label} {
    assert {$::RESPONDED eq {{403 content {} noserver}} && [tmm_count stat_vp_refused] == 1} "$label: one 403"
    assert {$::RESPOND_HEADERS eq {{}} && $::EVENT_CALLS eq {} && $::ACTIONS eq {respond}} "$label: no Connection header, no event call"
}
proc assert_version_cases {label setup send} {
    foreach {v closes} {1.1 1 1.0 1 2.0 0 2 0} {
        uplevel 1 $setup
        set ::REQ_VERSION $v
        uplevel 1 $send
        set ::REQ_VERSION 1.1
        assert {$::RESPONDED eq {{403 content {} noserver}} && [tmm_count stat_vp_refused] == 1} "$label, HTTP/$v: one 403"
        if { $closes } {
            assert_refusal_closes "$label, HTTP/$v"
        } else {
            assert_answered_plain "$label, HTTP/$v"
        }
    }
    uplevel 1 $setup
    set ::THROWS [list HTTP::version]
    uplevel 1 $send
    set ::THROWS [list]
    assert {[tmm_count stat_vp_eval_errors] == 0} "$label, HTTP::version throws: no error is counted"
    assert_answered_plain "$label, HTTP::version throws"
}
# A request that was not answered touches neither.
proc assert_no_refusal_effects {label} {
    assert {$::RESPOND_HEADERS eq {} && $::EVENT_CALLS eq {} && $::ACTIONS eq {}} "$label: no answer, no event call"
}
