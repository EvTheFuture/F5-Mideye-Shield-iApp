# =============================================================================
# tmm_harness.tcl - several TMMs, each a Tcl interpreter with COMMON and
# TRAFFIC loaded and its own static:: variables. They share what a BIG-IP
# shares between TMMs: the session table, the clock and the API.
# =============================================================================
set ::HERE [file dirname [file normalize [info script]]]
source [file join $::HERE table_model.tcl]
source [file join $::HERE assert.tcl]

# A table command can suspend the event, and other connections on the TMM run
# meanwhile: a script set here runs once, inside the next "table set".
set ::DURING_TABLE_SET ""
rename table _table_model_shared
proc table {op args} {
    if { $op eq "set" && $::DURING_TABLE_SET ne "" } {
        set during $::DURING_TABLE_SET
        set ::DURING_TABLE_SET ""
        uplevel #0 $during
    }
    return [uplevel 1 [linsert $args 0 _table_model_shared $op]]
}

set ::NOW 1786000000
proc advance {secs} { incr ::NOW $secs }
proc tmm_clock {sub args} {
    switch -- $sub {
        seconds { return $::NOW }
        format  { return "2026-10-28T09:00:00+0100" }
    }
}

# What reached the API, in order: one {tmm status body} per POST.
set ::POSTS       [list]
set ::POST_RESULT 201
proc api_post {tmm reqargs} {
    array set o $reqargs
    lappend ::POSTS [list $tmm $::POST_RESULT $o(-body)]
    if { $::POST_RESULT eq "throw" } { error "sideband unavailable" }
    return $::POST_RESULT
}

# A request as test_repeat_client.tcl drives it, with the client's values read
# from the TMM's own globals.
set ::TMM_STUBS {
    namespace eval IP  { proc client_addr {} { return $::CLIENT_IP } }
    namespace eval SSL { proc cipher {args} { return "TLS_AES_128_GCM_SHA256" } }
    namespace eval HTTP {
        proc method  {} { return "GET" }
        proc version {} { return [expr { [info exists ::HTTP_VERSION] ? $::HTTP_VERSION : "1.1" }] }
        proc host    {} { return "portal.example.com" }
        proc path    {} { return "/" }
        proc status  {} { return 200 }
        proc header {args} {
            switch -- [lindex $args 0] {
                names   { return [list Host User-Agent] }
                exists  { return [expr { [lindex $args 1] eq "User-Agent" }] }
                value   { if { [lindex $args 1] eq "User-Agent" } { return $::UA } ; return "" }
            }
        }
    }
    namespace eval TMM { proc cmp_count {} { return $::CMP_COUNT } }
    proc _GET_VALID_TOKEN {} { return "tok-123" }
    proc _BUILD_HSSR_ARGS {varname method uri {token ""} {extra {}}} {
        upvar 1 $varname a
        set a [list -method $method -uri $uri]
    }
    proc LOG_WARNING {args} { lappend ::LOGS [join $args] }
    proc LOG_INFO    {args} {}
    set ::LOGS [list]
    set static::MIDEYE_SHIELD_traffic_enabled        1
    set static::MIDEYE_SHIELD_traffic_sensor_id      "bigip-lab-1"
    set static::MIDEYE_SHIELD_traffic_batch_size     1000
    set static::MIDEYE_SHIELD_traffic_flush_interval 10
    set static::MIDEYE_SHIELD_traffic_max_buffer     5000
    set static::MIDEYE_SHIELD_api_base_url           "https://shield.example.com/api"
}

# tmm_new: a TMM of a box with count TMMs, as it is once TMM has started.
proc tmm_new {name {count 2}} {
    interp create $name
    $name eval [list source [file join $::HERE fp_harness.tcl]]
    $name eval { rename table "" ; rename clock "" }
    interp alias $name table {} table
    interp alias $name clock {} tmm_clock
    interp alias $name http_req {} api_post $name
    $name eval [list set ::CMP_COUNT $count]
    $name eval $::TMM_STUBS
}

# reload: the rules loaded again, as a reconfigure does. Statics stay, and
# RULE_INIT runs again.
proc reload {tmm} {
    $tmm eval [list source [file join $::HERE .. iRules MIDEYE_SHIELD_SETTINGS.tcl]]
    $tmm eval [list source [file join $::HERE .. iRules MIDEYE_SHIELD_COMMON.tcl]]
    $tmm eval [list source [file join $::HERE .. iRules MIDEYE_SHIELD_EVENT_BUFFER.tcl]]
    $tmm eval [list source [file join $::HERE .. iRules MIDEYE_SHIELD_TRAFFIC_LIB.tcl]]
    $tmm eval [list source [file join $::HERE .. iRules MIDEYE_SHIELD_TRAFFIC.tcl]]
    $tmm eval { proc LOG_DEBUG {args} {} }
    $tmm eval $::TMM_STUBS
}

# connection: one request from a client on a TMM, with its response and close.
proc connection {tmm ip ua ja4} {
    $tmm eval [list set ::CLIENT_IP $ip]
    $tmm eval [list set ::UA $ua]
    $tmm eval [list set ::JA4 $ja4]
    $tmm eval {
        unset -nocomplain ms_traffic_reported ms_traffic_shed ms_traffic_pend_ep ms_traffic_pend_dp ms_traffic_pend_src \
            ms_traffic_pend_seen
        set ms_traffic_ja3 "cd08e31494f9531f560d64c695473da9"
        set ms_traffic_tls_version "TLSv1.3"
        set ms_traffic_alpn "h2"
        set ms_traffic_ja4 $::JA4
        uplevel #0 $::EVENT_BODY(HTTP_REQUEST)
        uplevel #0 $::EVENT_BODY(HTTP_RESPONSE)
        uplevel #0 $::EVENT_BODY(CLIENT_CLOSED)
    }
}

# HTTP/2: each stream starts from a copy of the connection's variables as they
# were after CLIENT_DATA, so nothing a stream sets reaches the next one.
proc http2_begin {tmm} {
    $tmm eval {
        set ::HTTP_VERSION 2.0
        set ::CONN {}
        foreach v [info globals ms_traffic_*] { lappend ::CONN $v [set ::$v] }
    }
}
proc http2_request {tmm} {
    $tmm eval {
        foreach v [info globals ms_traffic_*] { unset ::$v }
        foreach {v val} $::CONN { set ::$v $val }
        uplevel #0 $::EVENT_BODY(HTTP_REQUEST)
    }
}
proc http2_end {tmm} { $tmm eval { unset -nocomplain ::HTTP_VERSION ::CONN } }

# The events the API accepted, in the order it accepted them.
proc accepted_events {} {
    set out [list]
    foreach p $::POSTS {
        if { ![string match "2*" [lindex $p 1]] } { continue }
        set inner [string range [lindex $p 2] [string length "\{\"events\":\["] end-2]
        # Split at the commas between top-level objects, outside strings.
        set depth 0; set instr 0; set esc 0; set start 0
        for { set i 0 } { $i < [string length $inner] } { incr i } {
            set c [string index $inner $i]
            if { $instr } {
                if { $esc } { set esc 0 } elseif { $c eq "\\" } { set esc 1 } elseif { $c eq "\"" } { set instr 0 }
                continue
            }
            switch -- $c {
                "\"" { set instr 1 }
                "\{" - "\[" { incr depth }
                "\}" - "\]" { incr depth -1 }
                ","  { if { $depth == 0 } { lappend out [string range $inner $start [expr { $i - 1 }]]; set start [expr { $i + 1 }] } }
            }
        }
        if { $start < [string length $inner] } { lappend out [string range $inner $start end] }
    }
    return $out
}
proc full_event {e} { return [string match {*"userAgent":*} $e] }
