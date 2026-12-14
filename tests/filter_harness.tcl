# =============================================================================
# filter_harness.tcl - load MIDEYE_SHIELD_FILTER.tcl into plain tclsh, with the
# HTTP commands it reads stubbed and the virtual-patching vectors loadable.
# =============================================================================
set ::TESTS_DIR [file dirname [info script]]
source [file join $::TESTS_DIR common_harness.tcl]

set ::LOGS [list]
source [file join $::TESTS_DIR .. iRules MIDEYE_SHIELD_VPATCH.tcl]
source [file join $::TESTS_DIR .. iRules MIDEYE_SHIELD_FILTER.tcl]
source [file join $::TESTS_DIR .. iRules MIDEYE_SHIELD_TRAFFIC_LIB.tcl]
source [file join $::TESTS_DIR .. iRules MIDEYE_SHIELD_TRAFFIC.tcl]

# The FILTER source without its comment lines, for scans of what the code says.
proc read_code_without_comments {path} {
    set fh [open $path r]
    set text [read $fh]
    close $fh
    set out [list]
    foreach line [split $text "\n"] {
        if { ![regexp {^\s*#} $line] } { lappend out $line }
    }
    return [join $out "\n"]
}
set ::FILTER_CODE [read_code_without_comments [file join $::TESTS_DIR .. iRules MIDEYE_SHIELD_FILTER.tcl]]

proc b64decode {text} { return [binary decode base64 $text] }

proc LOG_INFO    {args} { lappend ::LOGS "INFO [join $args]" }
proc LOG_WARNING {args} { lappend ::LOGS "WARNING [join $args]" }
proc LOG_ALERT   {args} { lappend ::LOGS "ALERT [join $args]" }
proc LOG_ERROR   {args} { lappend ::LOGS "ERROR [join $args]" }
proc LOG_DEBUG   {args} { lappend ::LOGS "DEBUG [join $args]" }

proc class {args} { return 0 }

# Every stubbed command throws when its name is in ::THROWS.
set ::THROWS    [list]
set ::RESPONDED [list]
set ::RESPOND_HEADERS [list]
set ::EVENT_CALLS [list]
set ::ACTIONS [list]
proc throws {name} { if { [lsearch -exact $::THROWS $name] >= 0 } { error "ERR_VAL" } }
# TMOS refuses every request read once the iRule has answered.
proc after_respond {} { if { $::RESPONDED ne {} } { error "Can't call after responding - ERR_NOT_SUPPORTED" } }

set ::VIRTUAL_NAME /Common/vs_test
proc virtual {sub args} {
    if { $sub ne "name" } { error "virtual $sub is not stubbed" }
    throws "virtual name"
    return $::VIRTUAL_NAME
}

rename table table_model
proc table {op args} {
    throws "table $op"
    return [uplevel 1 [linsert $args 0 table_model $op]]
}

set ::REQ_METHOD  GET
set ::REQ_TARGET  /
set ::REQ_HEADERS [list]
set ::REQ_SOURCE  192.0.2.1
set ::REQ_VERSION 1.1

# headers is a flat raw-header list: name value name value.
proc set_request {method target headers source} {
    set ::REQ_METHOD  $method
    set ::REQ_TARGET  $target
    set ::REQ_HEADERS $headers
    set ::REQ_SOURCE  $source
}

# The event command: each call is kept whole, in order with the answers in ACTIONS.
proc event {args} { throws "event [lindex $args 0]"; lappend ::EVENT_CALLS $args; lappend ::ACTIONS "event $args" }
namespace eval IP { proc client_addr {} { throws IP::client_addr; return $::REQ_SOURCE } }
namespace eval HTTP {
    proc uri    {} { after_respond; throws HTTP::uri;    return $::REQ_TARGET }
    proc method {} { after_respond; throws HTTP::method; return $::REQ_METHOD }
    # The other request reads TRAFFIC makes. The same guard, so none can pass unnoticed.
    proc version     {} { after_respond; throws HTTP::version;     return $::REQ_VERSION }
    proc host        {} { after_respond; throws HTTP::host;        return example.com }
    proc cookie      {args} { after_respond; throws HTTP::cookie;  return "" }
    proc request_num {} { after_respond; throws HTTP::request_num; return 1 }
    proc path        {} { after_respond; throws HTTP::path;        return $::REQ_TARGET }
    # RESPONDED holds the status, content and server-header arguments; the header arguments after them go to RESPOND_HEADERS.
    proc respond {args} { throws HTTP::respond; lappend ::RESPONDED [lrange $args 0 3]; lappend ::RESPOND_HEADERS [lrange $args 4 end]; lappend ::ACTIONS respond }
    # The one request command TMOS allows after an answer.
    proc has_responded {} { throws HTTP::has_responded; return [expr { $::RESPONDED ne {} }] }
    proc header {args} {
        after_respond
        throws "HTTP::header [lindex $args 0]"
        switch -- [lindex $args 0] {
            names {
                set out [list]
                foreach {name value} $::REQ_HEADERS { lappend out $name }
                return $out
            }
            values {
                set want [string tolower [lindex $args 1]]
                set out [list]
                foreach {name value} $::REQ_HEADERS {
                    if { [string tolower $name] eq $want } { lappend out $value }
                }
                return $out
            }
            default { error "HTTP::header [lindex $args 0] is not stubbed" }
        }
    }
}

# The parsed JSON value of the vectors file.
proc load_vectors {} {
    set fh [open [file join $::TESTS_DIR vectors-v1.json] r]
    fconfigure $fh -encoding iso8859-1
    set text [read $fh]
    close $fh
    return [_PARSE_JSON $text]
}

# The bytes of a vector string: {s text}, or {o {hex {s HEX}}} for raw bytes.
proc vector_bytes {value} {
    switch -- [lindex $value 0] {
        s { return [lindex $value 1] }
        o {
            set hex [_GET_JSON_MEMBER $value hex]
            if { [lindex $hex 0] ne "s" } { error "vector_bytes: an object holds no hex member" }
            return [binary format H* [lindex $hex 1]]
        }
        default { error "vector_bytes: [lindex $value 0] is not a string value" }
    }
}

# A JSON array of {name value} pairs as a flat list of bytes.
proc vector_pairs {value} {
    set out [list]
    foreach pair [lindex $value 1] {
        foreach item [lindex $pair 1] { lappend out [vector_bytes $item] }
    }
    return $out
}

set ::FULL_DIRECTIVES {{"off":false,"monitor":false,"skip":[],"monitorRules":[]}}

# The 24 capability names a device can declare.
set ::ALL_CAPABILITIES [list method rate query.name header.name cookie.name \
    path.exact path.prefix path.suffix path.contains]
foreach kind {query header cookie} {
    foreach match {exact prefix suffix contains length} { lappend ::ALL_CAPABILITIES $kind.value.$match }
}

# Hold a rule set as a TMM does after it accepts one. rules and directives are
# parsed JSON values; now is epoch seconds.
proc hold_rules {rules directives now} {
    set parsed [list]
    foreach raw [lindex $rules 1] { lappend parsed [_PARSE_RULE $raw] }
    set selected [_SELECT_APPLIED_RULES $parsed $static::MIDEYE_SHIELD_vpatch_capabilities]
    set static::MIDEYE_SHIELD_vp_rules      $parsed
    set static::MIDEYE_SHIELD_vp_applied    [lindex $selected 0]
    set static::MIDEYE_SHIELD_vp_left_out   [lindex $selected 1]
    set static::MIDEYE_SHIELD_vp_directives [_BUILD_DIRECTIVES $directives]
    set static::MIDEYE_SHIELD_vp_expires    [expr { $now + 86400 }]
    if { [llength [info procs REBUILD_FILTER_INDEX]] } { REBUILD_FILTER_INDEX $now }
}

# The candidates of a request and the rules it matches at time now (epoch
# seconds), as the request event would build them. headers is name value name value.
proc run_match {method target headers source now} {
    set_request $method $target $headers $source
    set ::NOW $now
    set uri [_BUILD_BYTE_STRING [HTTP::uri]]
    set candidates [_BUILD_CANDIDATE_PATHS $method $uri $headers]
    return [READ_AND_EVALUATE_REQUEST $now $uri [lindex $candidates 0] [lindex $candidates 1]]
}

proc run_event {rule event} {
    uplevel #0 $::EVENT_BODY($rule,$event)
}
