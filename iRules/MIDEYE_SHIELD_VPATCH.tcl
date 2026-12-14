# =============================================================================
# iRule   : MIDEYE_SHIELD_VPATCH
# Version : 0.1.7
# Author  : Mideye
# Date    : 2026-10-27
#
# Purpose
# -------
# Library iRule for virtual patching. It fetches the Shield rule set, checks it
# and holds it in per-TMM statics. It has no traffic events of its own; the
# other Mideye Shield iRules call its procs.
#
#
# Dependencies - iRules (call targets)
# -------------------------------------
#   /__partition__/MIDEYE_SHIELD_COMMON
#       Shared library: _BUILD_HSSR_ARGS, _COUNT_LOST_COUNTERS, _FORGET_TOKEN_ON_401,
#       _FORM_ENCODE, _GET_VALID_TOKEN, _HOUSEKEEP, _JSON_ESCAPE, _LOG_THROTTLED,
#       _SENSOR_ID and LOG_*.
# =============================================================================

when RULE_INIT {
    set static::MIDEYE_SHIELD_vpatch_capabilities [list method rate query.name header.name cookie.name \
        path.exact path.prefix path.suffix path.contains \
        query.value.exact query.value.prefix query.value.suffix query.value.contains query.value.length \
        header.value.exact header.value.prefix header.value.suffix header.value.contains header.value.length \
        cookie.value.exact cookie.value.prefix cookie.value.suffix cookie.value.contains cookie.value.length]
    set static::MIDEYE_SHIELD_vpatch_poll_interval 300
    set static::MIDEYE_SHIELD_vpatch_poll_jitter 60
    set static::MIDEYE_SHIELD_vpatch_max_depth 16
    set static::MIDEYE_SHIELD_vpatch_max_lifetime 604800
    set static::MIDEYE_SHIELD_vpatch_max_clock_ahead 300
    set static::MIDEYE_SHIELD_vpatch_breaker_cap 4096
    # The rule-contract limits. A rule past them is left out, which bounds the values FILTER scans per request.
    set static::MIDEYE_SHIELD_vpatch_max_rules 100
    set static::MIDEYE_SHIELD_vpatch_max_contains_rules 25
    set static::MIDEYE_SHIELD_vpatch_max_conditions 8
    set static::MIDEYE_SHIELD_vpatch_max_methods 4
    set static::MIDEYE_SHIELD_vpatch_max_path_bytes 256
    set static::MIDEYE_SHIELD_vpatch_max_text_bytes 128
    # The hit report's caps that more than one site reads.
    set static::MIDEYE_SHIELD_vpatch_rep_max_rules 200
    set static::MIDEYE_SHIELD_vpatch_rep_max_trips 200
    set static::MIDEYE_SHIELD_vpatch_rep_max_sources_a_rule 50
    set static::MIDEYE_SHIELD_vpatch_rep_max_sources 500
    # A whole count of up to 12 digits, and one control character.
    set static::MIDEYE_SHIELD_vpatch_count_pattern {^(0|[1-9][0-9]{0,11})$}
    set static::MIDEYE_SHIELD_vpatch_control_pattern {[\x00-\x1f\x7f]}

    # The held statics without their vp_ prefix (the index ones without vp_idx_). Every clearing site reads these two lists.
    set static::MIDEYE_SHIELD_vpatch_set_names {etag version expires rules applied left_out directives}
    set static::MIDEYE_SHIELD_vpatch_index_names {until rules exact prefix suffix contains re_prefix re_suffix re_contains blocks}

    # A reload may change the capabilities, so it starts from nothing held.
    foreach name [concat {next_due last_failure last_failure_time brk_window brk_seen brk_seen_n brk_hit brk_hit_n brk_checked brk_demoted} \
        $static::MIDEYE_SHIELD_vpatch_set_names] {
        catch { unset static::MIDEYE_SHIELD_vp_$name }
    }
    foreach name $static::MIDEYE_SHIELD_vpatch_index_names {
        catch { unset static::MIDEYE_SHIELD_vp_idx_$name }
    }
}

# ---------------------------------------------------------------------------
# proc: _ENCODE_UTF8
#
# The UTF-8 bytes of a code point, as a byte string.
# ---------------------------------------------------------------------------
proc _ENCODE_UTF8 { cp } {
    if { $cp < 0x80 } {
        return [format %c $cp]
    }
    if { $cp < 0x800 } {
        return [format %c%c [expr { 0xC0 | ($cp >> 6) }] [expr { 0x80 | ($cp & 0x3F) }]]
    }
    if { $cp < 0x10000 } {
        return [format %c%c%c [expr { 0xE0 | ($cp >> 12) }] \
            [expr { 0x80 | (($cp >> 6) & 0x3F) }] [expr { 0x80 | ($cp & 0x3F) }]]
    }
    return [format %c%c%c%c [expr { 0xF0 | ($cp >> 18) }] \
        [expr { 0x80 | (($cp >> 12) & 0x3F) }] [expr { 0x80 | (($cp >> 6) & 0x3F) }] \
        [expr { 0x80 | ($cp & 0x3F) }]]
}

# ---------------------------------------------------------------------------
# proc: _UNESCAPE_JSON_STRING
#
# The bytes of a JSON string body (quotes removed). Raw bytes pass through.
# Errors on an unknown escape and on a lone or misordered surrogate.
# ---------------------------------------------------------------------------
proc _UNESCAPE_JSON_STRING { body } {
    if { [string first "\\" $body] < 0 } {
        return $body
    }
    set pieces [regexp -all -inline {\\u[0-9a-fA-F]{4}|\\.|[^\\]+} $body]
    set count [llength $pieces]
    set out ""
    for { set i 0 } { $i < $count } { incr i } {
        set p [lindex $pieces $i]
        if { [string index $p 0] ne "\\" } {
            append out $p
            continue
        }
        set c [string index $p 1]
        if { $c eq "u" && [string length $p] == 6 } {
            scan [string range $p 2 end] %x cp
            if { $cp >= 0xDC00 && $cp <= 0xDFFF } {
                error "json: lone low surrogate"
            }
            if { $cp >= 0xD800 && $cp <= 0xDBFF } {
                set next [lindex $pieces [expr { $i + 1 }]]
                if { [string length $next] != 6 || [string range $next 0 1] ne "\\u" } {
                    error "json: lone high surrogate"
                }
                scan [string range $next 2 end] %x low
                if { $low < 0xDC00 || $low > 0xDFFF } {
                    error "json: lone high surrogate"
                }
                set cp [expr { 0x10000 + (($cp - 0xD800) << 10) + ($low - 0xDC00) }]
                incr i
            }
            append out [call /__partition__/MIDEYE_SHIELD_VPATCH::_ENCODE_UTF8 $cp]
            continue
        }
        switch -exact -- $c {
            "\"" { append out "\"" }
            "\\" { append out "\\" }
            "/"  { append out "/" }
            b    { append out "\b" }
            f    { append out "\f" }
            n    { append out "\n" }
            r    { append out "\r" }
            t    { append out "\t" }
            default { error "json: bad escape" }
        }
    }
    return $out
}

# ---------------------------------------------------------------------------
# proc: _TOKENISE_JSON
#
# The text as a list of tokens. Anything that is not a JSON token becomes a
# one-character token the reader refuses.
# ---------------------------------------------------------------------------
proc _TOKENISE_JSON { text } {
    return [regexp -all -inline {"[^"\\]*(?:\\.[^"\\]*)*"|-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][-+]?[0-9]+)?|true|false|null|[][{}:,]|[^ \t\n\r]} $text]
}

# ---------------------------------------------------------------------------
# proc: _PARSE_JSON_VALUE
#
# Reads one value from the token list at the index held in idx_var, advances
# that index past it and returns the value.
# ---------------------------------------------------------------------------
proc _PARSE_JSON_VALUE { tokens_var idx_var depth } {
    upvar 1 $tokens_var tokens
    upvar 1 $idx_var idx

    if { $idx >= [llength $tokens] } {
        error "json: unexpected end"
    }
    set tok [lindex $tokens $idx]
    incr idx
    set first [string index $tok 0]

    if { $first eq "\"" && [string length $tok] >= 2 } {
        return [list s [call /__partition__/MIDEYE_SHIELD_VPATCH::_UNESCAPE_JSON_STRING \
            [string range $tok 1 end-1]]]
    }
    if { $tok eq "true" }  { return [list t] }
    if { $tok eq "false" } { return [list f] }
    if { $tok eq "null" }  { return [list z] }
    if { [regexp {^-?[0-9]} $tok] } {
        return [list n $tok]
    }
    if { $first ne "\[" && $first ne "\{" } {
        error "json: unexpected token"
    }
    if { $depth >= $static::MIDEYE_SHIELD_vpatch_max_depth } {
        error "json: nested too deeply"
    }

    set is_array [expr { $first eq "\[" }]
    set close [expr { $is_array ? "\]" : "\}" }]
    set items [list]
    array set seen {}

    if { [lindex $tokens $idx] eq $close } {
        incr idx
    } else {
        while { 1 } {
            if { !$is_array } {
                set key_tok [lindex $tokens $idx]
                if { [string length $key_tok] < 2 || [string index $key_tok 0] ne "\"" } {
                    error "json: member name is not a string"
                }
                incr idx
                if { [lindex $tokens $idx] ne ":" } {
                    error "json: missing colon"
                }
                incr idx
                set key [call /__partition__/MIDEYE_SHIELD_VPATCH::_UNESCAPE_JSON_STRING \
                    [string range $key_tok 1 end-1]]
            }
            set value [call /__partition__/MIDEYE_SHIELD_VPATCH::_PARSE_JSON_VALUE tokens idx [expr { $depth + 1 }]]
            if { $is_array } {
                lappend items $value
            } elseif { [info exists seen($key)] } {
                lset items $seen($key) $value
            } else {
                set seen($key) [expr { [llength $items] + 1 }]
                lappend items $key $value
            }
            set sep [lindex $tokens $idx]
            incr idx
            if { $sep eq $close } {
                break
            }
            if { $sep ne "," } {
                error "json: expected , or $close"
            }
        }
    }
    return [list [expr { $is_array ? "a" : "o" }] $items]
}

# ---------------------------------------------------------------------------
# proc: _PARSE_JSON
#
# The one JSON value in text, as {s bytes} {n text} {t} {f} {z} {a values}
# or {o key value ...}. Errors with "json: <what>" on anything else.
# ---------------------------------------------------------------------------
proc _PARSE_JSON { text } {
    # In linear time: at each quote that never closes, the tokeniser would scan to the end of the text.
    if { ![regexp {\A[^"\\]*(?:"[^"\\]*(?:\\.[^"\\]*)*"[^"\\]*)*\Z} $text] } {
        error "json: a string does not close"
    }
    set tokens [call /__partition__/MIDEYE_SHIELD_VPATCH::_TOKENISE_JSON $text]
    set idx 0
    set value [call /__partition__/MIDEYE_SHIELD_VPATCH::_PARSE_JSON_VALUE tokens idx 0]
    if { $idx != [llength $tokens] } {
        error "json: text after the value"
    }
    return $value
}

# ---------------------------------------------------------------------------
# proc: _IS_JSON_OBJECT_TEXT
#
# 1 when the first character of text after leading white space is an opening
# brace, so text can be an object; 0 otherwise. "\x7b" is that brace, and a
# literal one would unbalance this body.
# ---------------------------------------------------------------------------
proc _IS_JSON_OBJECT_TEXT { text } {
    return [expr { [string index [string trimleft $text] 0] eq "\x7b" }]
}

# ---------------------------------------------------------------------------
# proc: _GET_JSON_MEMBER
#
# The value of an object's member, or "" when absent or not an object.
# ---------------------------------------------------------------------------
proc _GET_JSON_MEMBER { object member } {
    if { [lindex $object 0] ne "o" } {
        return ""
    }
    foreach {key value} [lindex $object 1] {
        if { $key eq $member } {
            return $value
        }
    }
    return ""
}

# ---------------------------------------------------------------------------
# proc: _PARSE_UTC_TIME
#
# Epoch seconds of YYYY-MM-DDTHH:MM:SSZ, or "" for anything else.
# ---------------------------------------------------------------------------
proc _PARSE_UTC_TIME { text } {
    if { ![regexp {^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})Z$} $text -> ys mos ds hs mis ss] } {
        return ""
    }
    # scan, never expr: expr reads 08 and 09 as bad octal.
    scan $ys %d y
    scan $mos %d mo
    scan $ds %d d
    scan $hs %d h
    scan $mis %d mi
    scan $ss %d s
    if { $y < 1970 || $mo < 1 || $mo > 12 || $d < 1 || $h > 23 || $mi > 59 || $s > 59 } {
        return ""
    }
    set leap [expr { $y % 4 == 0 && ($y % 100 != 0 || $y % 400 == 0) }]
    set last [lindex {31 28 31 30 31 30 31 31 30 31 30 31} [expr { $mo - 1 }]]
    if { $mo == 2 && $leap } {
        set last 29
    }
    if { $d > $last } {
        return ""
    }
    # Days from the civil date, with the year starting in March.
    if { $mo <= 2 } {
        incr y -1
    }
    set era [expr { $y / 400 }]
    set yoe [expr { $y - $era * 400 }]
    set mp [expr { $mo > 2 ? $mo - 3 : $mo + 9 }]
    set doy [expr { (153 * $mp + 2) / 5 + $d - 1 }]
    set doe [expr { $yoe * 365 + $yoe / 4 - $yoe / 100 + $doy }]
    set days [expr { $era * 146097 + $doe - 719468 }]
    return [expr { $days * 86400 + $h * 3600 + $mi * 60 + $s }]
}

# ---------------------------------------------------------------------------
# proc: _DECODE_PAYLOAD
#
# The bytes of a base64 payload. Throws the section 9 reason on any failure;
# the bytes are not checked as UTF-8.
# ---------------------------------------------------------------------------
proc _DECODE_PAYLOAD { text } {
    if { [catch { b64decode $text } bytes] } {
        error "the payload is not UTF-8 JSON"
    }
    return $bytes
}

# ---------------------------------------------------------------------------
# proc: _GET_TEXT_MEMBER
#
# The bytes of a string member. Throws "<what> is not text" for any other value.
# ---------------------------------------------------------------------------
proc _GET_TEXT_MEMBER { object member what } {
    set value [call /__partition__/MIDEYE_SHIELD_VPATCH::_GET_JSON_MEMBER $object $member]
    if { [lindex $value 0] ne "s" } {
        error "$what is not text"
    }
    return [lindex $value 1]
}

# ---------------------------------------------------------------------------
# proc: _GET_WHOLE_MEMBER
#
# A whole number member as text. Booleans, fractions, exponents, negatives
# and more than 18 digits are not whole numbers.
# ---------------------------------------------------------------------------
proc _GET_WHOLE_MEMBER { object member } {
    set value [call /__partition__/MIDEYE_SHIELD_VPATCH::_GET_JSON_MEMBER $object $member]
    set text [lindex $value 1]
    if { [lindex $value 0] ne "n" || ![regexp {^(?:0|-0|[1-9][0-9]{0,17})$} $text] } {
        error "$member is not a whole number"
    }
    if { $text eq "-0" } {
        return 0
    }
    return $text
}

# ---------------------------------------------------------------------------
# proc: _GET_TIME_MEMBER
#
# A UTC time member as epoch seconds.
# ---------------------------------------------------------------------------
proc _GET_TIME_MEMBER { object member } {
    set value [call /__partition__/MIDEYE_SHIELD_VPATCH::_GET_JSON_MEMBER $object $member]
    set epoch ""
    if { [lindex $value 0] eq "s" } {
        set epoch [call /__partition__/MIDEYE_SHIELD_VPATCH::_PARSE_UTC_TIME [lindex $value 1]]
    }
    if { $epoch eq "" } {
        error "$member is not a UTC time"
    }
    return $epoch
}

# ---------------------------------------------------------------------------
# proc: _GET_LIST_MEMBER
#
# The values of an array member.
# ---------------------------------------------------------------------------
proc _GET_LIST_MEMBER { object member } {
    set value [call /__partition__/MIDEYE_SHIELD_VPATCH::_GET_JSON_MEMBER $object $member]
    if { [lindex $value 0] ne "a" } {
        error "$member is not a list"
    }
    return [lindex $value 1]
}

# ---------------------------------------------------------------------------
# proc: _PARSE_VALUE_CONDITION
#
# A query.value, header.value or cookie.value condition as a flat key/value
# list. An unknown match is held with its name only.
# ---------------------------------------------------------------------------
proc _PARSE_VALUE_CONDITION { type raw } {
    set match [call /__partition__/MIDEYE_SHIELD_VPATCH::_GET_TEXT_MEMBER $raw match match]
    set name [call /__partition__/MIDEYE_SHIELD_VPATCH::_GET_TEXT_MEMBER $raw name name]
    set held [list type $type match $match name $name]
    if { $match eq "longerThan" } {
        lappend held length [call /__partition__/MIDEYE_SHIELD_VPATCH::_GET_WHOLE_MEMBER $raw length]
        return $held
    }
    if { [lsearch -exact {exact prefix suffix contains} $match] < 0 } {
        return $held
    }
    set caseless 0
    set flag [call /__partition__/MIDEYE_SHIELD_VPATCH::_GET_JSON_MEMBER $raw caseless]
    if { $flag ne "" } {
        set tag [lindex $flag 0]
        if { $tag ne "t" && $tag ne "f" } {
            error "caseless is not true or false"
        }
        set caseless [expr { $tag eq "t" }]
    }
    lappend held value [call /__partition__/MIDEYE_SHIELD_VPATCH::_GET_TEXT_MEMBER $raw value value] caseless $caseless
    return $held
}

# ---------------------------------------------------------------------------
# proc: _PARSE_CONDITION
#
# A condition as a flat key/value list. Unknown members are ignored; an
# unknown type is held as read.
# ---------------------------------------------------------------------------
proc _PARSE_CONDITION { raw } {
    set type [call /__partition__/MIDEYE_SHIELD_VPATCH::_GET_JSON_MEMBER $raw type]
    if { [lindex $type 0] ne "s" } {
        error "a condition has no type"
    }
    set kind [lindex $type 1]
    if { $kind eq "method" } {
        set methods [list]
        foreach item [call /__partition__/MIDEYE_SHIELD_VPATCH::_GET_LIST_MEMBER $raw in] {
            if { [lindex $item 0] ne "s" } {
                error "a method is not text"
            }
            lappend methods [lindex $item 1]
        }
        return [list type $kind in $methods]
    }
    if { $kind eq "rate" } {
        set over [call /__partition__/MIDEYE_SHIELD_VPATCH::_GET_WHOLE_MEMBER $raw over]
        set seconds [call /__partition__/MIDEYE_SHIELD_VPATCH::_GET_WHOLE_MEMBER $raw seconds]
        return [list type $kind over $over seconds $seconds]
    }
    if { $kind eq "path" } {
        set match [call /__partition__/MIDEYE_SHIELD_VPATCH::_GET_TEXT_MEMBER $raw match match]
        set held [list type $kind match $match]
        if { [lsearch -exact {exact prefix suffix contains} $match] >= 0 } {
            lappend held value [call /__partition__/MIDEYE_SHIELD_VPATCH::_GET_TEXT_MEMBER $raw value value]
        }
        return $held
    }
    if { $kind eq "query.name" || $kind eq "header.name" || $kind eq "cookie.name" } {
        return [list type $kind name [call /__partition__/MIDEYE_SHIELD_VPATCH::_GET_TEXT_MEMBER $raw name name]]
    }
    if { $kind eq "query.value" || $kind eq "header.value" || $kind eq "cookie.value" } {
        return [call /__partition__/MIDEYE_SHIELD_VPATCH::_PARSE_VALUE_CONDITION $kind $raw]
    }
    return [list type $kind]
}

# ---------------------------------------------------------------------------
# proc: _PARSE_RULE
#
# A rule as {id mode action expiresEpoch requires conditions}. Unknown members
# are ignored; action is "" when the rule has none.
# ---------------------------------------------------------------------------
proc _PARSE_RULE { raw } {
    if { [lindex $raw 0] ne "o" } {
        error "a rule is not an object"
    }
    set id [call /__partition__/MIDEYE_SHIELD_VPATCH::_GET_TEXT_MEMBER $raw id id]
    set mode [call /__partition__/MIDEYE_SHIELD_VPATCH::_GET_TEXT_MEMBER $raw mode mode]
    set expires [call /__partition__/MIDEYE_SHIELD_VPATCH::_GET_TIME_MEMBER $raw expiresAt]
    set requires [list]
    foreach item [call /__partition__/MIDEYE_SHIELD_VPATCH::_GET_LIST_MEMBER $raw requires] {
        if { [lindex $item 0] ne "s" } {
            error "a capability is not text"
        }
        lappend requires [lindex $item 1]
    }
    set conditions [list]
    foreach item [call /__partition__/MIDEYE_SHIELD_VPATCH::_GET_LIST_MEMBER $raw conditions] {
        lappend conditions [call /__partition__/MIDEYE_SHIELD_VPATCH::_PARSE_CONDITION $item]
    }
    set action [call /__partition__/MIDEYE_SHIELD_VPATCH::_GET_JSON_MEMBER $raw action]
    if { [lindex $action 0] eq "s" } {
        set action [lindex $action 1]
    } else {
        set action ""
    }
    return [list $id $mode $action $expires $requires $conditions]
}

# ---------------------------------------------------------------------------
# proc: _PARSE_RULE_SET
#
# {version issuedAt expiresAt rules} from the payload bytes, times as epoch
# seconds. Throws the reason the payload cannot be read, the schema first.
# ---------------------------------------------------------------------------
proc _PARSE_RULE_SET { payload } {
    if { [catch { call /__partition__/MIDEYE_SHIELD_VPATCH::_PARSE_JSON $payload } document] } {
        error "the payload is not UTF-8 JSON"
    }
    if { [lindex $document 0] ne "o" } {
        error "the payload is not a JSON object"
    }
    set schema [call /__partition__/MIDEYE_SHIELD_VPATCH::_GET_JSON_MEMBER $document schema]
    if { [lindex $schema 0] ne "n" || [lindex $schema 1] ne "1" } {
        error "the schema is unknown"
    }
    set version [call /__partition__/MIDEYE_SHIELD_VPATCH::_GET_WHOLE_MEMBER $document version]
    set issued [call /__partition__/MIDEYE_SHIELD_VPATCH::_GET_TIME_MEMBER $document issuedAt]
    set expires [call /__partition__/MIDEYE_SHIELD_VPATCH::_GET_TIME_MEMBER $document expiresAt]
    set rules [list]
    foreach item [call /__partition__/MIDEYE_SHIELD_VPATCH::_GET_LIST_MEMBER $document rules] {
        lappend rules [call /__partition__/MIDEYE_SHIELD_VPATCH::_PARSE_RULE $item]
    }
    return [list $version $issued $expires $rules]
}

# ---------------------------------------------------------------------------
# proc: _CHECK_RULE_SET
#
# "" when the device accepts the set, else the first failing section 9
# reason. held_version "" means none held; an equal version passes.
# ---------------------------------------------------------------------------
proc _CHECK_RULE_SET { version issued expires now held_version } {
    if { $version != $issued } {
        return "the version is not issuedAt in Unix seconds"
    }
    if { $issued - $now > $static::MIDEYE_SHIELD_vpatch_max_clock_ahead } {
        return "issuedAt is more than 5 minutes in the future"
    }
    if { $expires - $issued > $static::MIDEYE_SHIELD_vpatch_max_lifetime } {
        return "expiresAt is more than 7 days after issuedAt"
    }
    if { $expires <= $now } {
        return "expiresAt has passed"
    }
    if { $held_version ne "" && $version < $held_version } {
        return "the version is lower than the one held"
    }
    return ""
}

# ---------------------------------------------------------------------------
# proc: _FIND_HEADER
#
# The value of the first header called name, ignoring case, else "". Headers
# are the flat name/value list HSSR returns.
# ---------------------------------------------------------------------------
proc _FIND_HEADER { headers name } {
    foreach { key value } $headers {
        if { [string equal -nocase $key $name] } {
            return $value
        }
    }
    return ""
}

# ---------------------------------------------------------------------------
# proc: _COUNT_VPATCH
#
# Adds 1 to the per-TMM counter stat: a fetch, a refusal, a match, an error, a
# breaker trip or a loss. Tcl 8.4 incr does not create, and this TMM's
# housekeeping may not have run yet.
# Also counts the window copy of eval errors, rate losses and path overflows.
# ---------------------------------------------------------------------------
proc _COUNT_VPATCH { stat } {
    if { [info exists static::MIDEYE_SHIELD_tmm_n($stat)] } {
        incr static::MIDEYE_SHIELD_tmm_n($stat)
    } else {
        set static::MIDEYE_SHIELD_tmm_n($stat) 1
    }
    switch -- $stat {
        stat_vp_eval_errors  { set window errors }
        stat_vp_rate_lost    { set window rate_lost }
        stat_vp_path_overflow { set window paths_lost }
        default { return }
    }
    if { [info exists static::MIDEYE_SHIELD_vp_rep_n($window)] } {
        incr static::MIDEYE_SHIELD_vp_rep_n($window)
    } else {
        set static::MIDEYE_SHIELD_vp_rep_n($window) 1
    }
}

# ---------------------------------------------------------------------------
# proc: _COUNT_REPORT_MATCHES
#
# Counts one request's matches for this window's hit report. matches is
# {{id mode} ...} in effective mode. A count that does not fit goes to the
# entry's overflow, or to the lost counters. The caps read size counters:
# array size walks the whole array. The variable named handled_count_var, if
# given, holds how many matches are handled so far, so a caller that catches a
# throw knows how many are left.
# ---------------------------------------------------------------------------
proc _COUNT_REPORT_MATCHES { matches address {handled_count_var ""} } {
    if { $handled_count_var ne "" } {
        upvar 1 $handled_count_var handled_count
    }
    set handled_count 0
    if { ![info exists static::MIDEYE_SHIELD_vp_rep_hits_size] } {
        set static::MIDEYE_SHIELD_vp_rep_hits_size 0
        set static::MIDEYE_SHIELD_vp_rep_addresses_size 0
        set static::MIDEYE_SHIELD_vp_rep_over_size 0
    }
    foreach match $matches {
        set entry [list [lindex $match 0] [lindex $match 1]]
        if { ![info exists static::MIDEYE_SHIELD_vp_rep_over($entry)] } {
            if { $static::MIDEYE_SHIELD_vp_rep_over_size >= 200 } {
                call /__partition__/MIDEYE_SHIELD_COMMON::_COUNT_LOST_COUNTERS 1
                incr handled_count
                continue
            }
            set static::MIDEYE_SHIELD_vp_rep_over($entry) 0
            incr static::MIDEYE_SHIELD_vp_rep_over_size
        }
        set key [list [lindex $match 0] [lindex $match 1] $address]
        if { [info exists static::MIDEYE_SHIELD_vp_rep_hits($key)] } {
            incr static::MIDEYE_SHIELD_vp_rep_hits($key)
        } elseif { $static::MIDEYE_SHIELD_vp_rep_hits_size < 1024 \
            && ([info exists static::MIDEYE_SHIELD_vp_rep_addresses($address)] || $static::MIDEYE_SHIELD_vp_rep_addresses_size < 128) } {
            if { ![info exists static::MIDEYE_SHIELD_vp_rep_addresses($address)] } {
                set static::MIDEYE_SHIELD_vp_rep_addresses($address) 1
                incr static::MIDEYE_SHIELD_vp_rep_addresses_size
            }
            set static::MIDEYE_SHIELD_vp_rep_hits($key) 1
            incr static::MIDEYE_SHIELD_vp_rep_hits_size
        } else {
            incr static::MIDEYE_SHIELD_vp_rep_over($entry)
        }
        incr handled_count
    }
}

# ---------------------------------------------------------------------------
# proc: _RECORD_REPORT_TRIP
#
# Holds a breaker trip, rule id and the end of its demotion, for this window's
# report. A trip beyond 200 goes to the lost counters.
# ---------------------------------------------------------------------------
proc _RECORD_REPORT_TRIP { id until } {
    if { ![info exists static::MIDEYE_SHIELD_vp_rep_trips] } {
        set static::MIDEYE_SHIELD_vp_rep_trips [list]
    }
    if { [llength $static::MIDEYE_SHIELD_vp_rep_trips] < $static::MIDEYE_SHIELD_vpatch_rep_max_trips } {
        lappend static::MIDEYE_SHIELD_vp_rep_trips [list $id $until]
    } else {
        call /__partition__/MIDEYE_SHIELD_COMMON::_COUNT_LOST_COUNTERS 1
    }
}

# ---------------------------------------------------------------------------
# proc: _READ_AND_MERGE_REPORT_WINDOW
#
# One entry, in the format the window writer stores, that sums every TMM's
# entry of the window. An entry that does not parse, or cannot be read, is
# skipped and adds 1 to lost: a lower bound of what the window lost. It sets
# marks_on in MIDEYE_SHIELD_vp_rep_taken_<window> first, then takes each
# entry's mark there and merges only the entries it took. An entry whose mark
# a late writer took is skipped, not lost: the writer kept its counts. A hit
# source that is not one of the forms _BUILD_REPORT_SOURCE builds makes the
# entry unusable: Shield refuses the whole report.
# ---------------------------------------------------------------------------
proc _READ_AND_MERGE_REPORT_WINDOW { window } {
    array set sum [list evaluated 0 errors 0 rate_lost 0 paths_lost 0 lost 0]
    set trips [list]
    # The two source forms _BUILD_REPORT_SOURCE builds; Shield refuses a report with any other.
    set octet {(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])}
    set hextet {(0|[1-9a-f][0-9a-f]{0,3})}
    set source_form "^(${octet}\\.${octet}\\.${octet}\\.${octet}|${hextet}:${hextet}:${hextet}:${hextet}::/64)\$"
    set subtable MIDEYE_SHIELD_vp_rep_$window
    set marks MIDEYE_SHIELD_vp_rep_taken_$window
    set mark [call /__partition__/MIDEYE_SHIELD_VPATCH::_NEW_TOKEN "m [clock clicks]"]
    # Before any key is listed. If this set throws, late writers of the window lose their entries as before this change.
    catch { table set -subtable $marks marks_on 1 7200 7200 }
    foreach key [table keys -subtable $subtable] {
        # An entry is merged only when this takes its mark; a late writer that took it keeps its counts.
        set holder ""
        if { [catch {
            table add -subtable $marks $key $mark 7200 7200
            set holder [table lookup -notouch -subtable $marks $key]
        }] || $holder eq "" } {
            # Read the mark once more, then add once more if it is free. Three table failures in a row, then a late writer taking the free mark, count an entry as lost and put it back.
            if { [catch { table lookup -notouch -subtable $marks $key } holder] } {
                set holder ""
            }
            if { $holder eq "" } {
                if { [catch {
                    table add -subtable $marks $key $mark 7200 7200
                    set holder [table lookup -notouch -subtable $marks $key]
                }] || $holder eq "" } {
                    incr sum(lost)
                    continue
                }
            }
        }
        if { $holder ne $mark } {
            continue
        }
        if { [catch { table lookup -notouch -subtable $subtable $key } value] } {
            incr sum(lost)
            continue
        }
        array unset entry
        array set entry [list evaluated 0 errors 0 rate_lost 0 paths_lost 0 lost 0 hits [list] over [list] trips [list]]
        if { [catch {
            array set entry $value
            foreach name {evaluated errors rate_lost paths_lost lost} {
                if { ![regexp $static::MIDEYE_SHIELD_vpatch_count_pattern $entry($name)] } {
                    error "$name is no count"
                }
            }
            foreach { part width } {hits 3 over 2} {
                if { [llength $entry($part)] % 2 } {
                    error "$part is no list of pairs"
                }
                foreach { item count } $entry($part) {
                    if { [llength $item] != $width || ![regexp $static::MIDEYE_SHIELD_vpatch_count_pattern $count] } {
                        error "$part holds a bad pair"
                    }
                    if { $part eq "hits" && ![regexp $source_form [lindex $item 2]] } {
                        error "$part holds a bad source"
                    }
                }
            }
            foreach trip $entry(trips) {
                if { [llength $trip] != 2 || ![regexp $static::MIDEYE_SHIELD_vpatch_count_pattern [lindex $trip 1]] } {
                    error "trips holds a bad trip"
                }
            }
        }] } {
            incr sum(lost)
            continue
        }
        foreach name {evaluated errors rate_lost paths_lost lost} {
            incr sum($name) $entry($name)
        }
        foreach { item count } $entry(hits) {
            if { ![info exists hit($item)] } {
                set hit($item) 0
            }
            incr hit($item) $count
        }
        foreach { item count } $entry(over) {
            if { ![info exists over($item)] } {
                set over($item) 0
            }
            incr over($item) $count
        }
        foreach trip $entry(trips) {
            lappend trips $trip
        }
    }
    return [list evaluated $sum(evaluated) errors $sum(errors) rate_lost $sum(rate_lost) paths_lost $sum(paths_lost) lost $sum(lost) \
        hits [array get hit] over [array get over] trips $trips]
}

# ---------------------------------------------------------------------------
# proc: _CLAMP_REPORT_COUNT
#
# A count within the 0 to 1000000000 the report accepts.
# ---------------------------------------------------------------------------
proc _CLAMP_REPORT_COUNT { count } {
    if { $count < 0 } {
        return 0
    }
    if { $count > 1000000000 } {
        return 1000000000
    }
    return $count
}

# ---------------------------------------------------------------------------
# proc: _IS_REPORT_ID
#
# 1 when id is a rule id Shield accepts in a report: 1 to the id length cap
# characters, no control character.
# ---------------------------------------------------------------------------
proc _IS_REPORT_ID { id } {
    return [expr { [string length $id] >= 1 && [string length $id] <= 64 \
        && ![regexp $static::MIDEYE_SHIELD_vpatch_control_pattern $id] }]
}

# ---------------------------------------------------------------------------
# proc: _BUILD_REPORT_BODY
#
# The JSON text of one window's hit report, from the merged entry and the
# reports lost since the last accepted one. What Shield would refuse is left
# out and counted as lost: an invalid id, and entries, sources and trips past
# the report caps in RULE_INIT. ruleSet is left out when the ETag is
# one Shield refuses. "" when there is no usable sourceId.
# ---------------------------------------------------------------------------
proc _BUILD_REPORT_BODY { window merged lost_reports } {
    set source_id [string range [call /__partition__/MIDEYE_SHIELD_COMMON::_SENSOR_ID] 0 255]
    if { $source_id eq "" || [regexp $static::MIDEYE_SHIELD_vpatch_control_pattern $source_id] } {
        return ""
    }
    array set m [list evaluated 0 errors 0 rate_lost 0 paths_lost 0 lost 0 hits [list] over [list] trips [list]]
    array set m $merged
    set time_format {%Y-%m-%dT%H:%M:%SZ}
    set lost_counters $m(lost)

    foreach { key count } $m(hits) {
        set entry [list [lindex $key 0] [lindex $key 1]]
        if { ![info exists total($entry)] } {
            set total($entry) 0
            set overflow($entry) 0
        }
        incr total($entry) $count
        lappend listed($entry) [list [lindex $key 2] $count]
    }
    foreach { entry count } $m(over) {
        if { ![info exists total($entry)] } {
            set total($entry) 0
            set overflow($entry) 0
        }
        incr total($entry) $count
        incr overflow($entry) $count
    }
    if { [info exists static::MIDEYE_SHIELD_vp_idx_rules] && [info exists static::MIDEYE_SHIELD_vp_idx_until] \
        && [clock seconds] < $static::MIDEYE_SHIELD_vp_idx_until } {
        foreach rule $static::MIDEYE_SHIELD_vp_idx_rules {
            set entry [list [lindex $rule 0] [lindex $rule 1]]
            if { ![info exists total($entry)] } {
                set total($entry) 0
                set overflow($entry) 0
            }
        }
    }

    set kept [list]
    foreach entry [array names total] {
        set id [lindex $entry 0]
        if { ![call /__partition__/MIDEYE_SHIELD_VPATCH::_IS_REPORT_ID $id] \
            || ([lindex $entry 1] ne "monitor" && [lindex $entry 1] ne "block") } {
            incr lost_counters $total($entry)
        } else {
            lappend kept [list $entry $total($entry)]
        }
    }
    set kept [lsort -integer -decreasing -index 1 [lsort -index 0 $kept]]
    foreach item [lrange $kept $static::MIDEYE_SHIELD_vpatch_rep_max_rules end] {
        incr lost_counters [lindex $item 1]
    }
    set kept [lsort -index 0 [lrange $kept 0 [expr { $static::MIDEYE_SHIELD_vpatch_rep_max_rules - 1 }]]]

    set all_sources [list]
    foreach item $kept {
        set entry [lindex $item 0]
        set shown [list]
        if { [info exists listed($entry)] } {
            set shown [lsort -integer -decreasing -index 1 [lsort -index 0 $listed($entry)]]
        }
        foreach source [lrange $shown $static::MIDEYE_SHIELD_vpatch_rep_max_sources_a_rule end] {
            incr overflow($entry) [lindex $source 1]
        }
        set shown [lrange $shown 0 [expr { $static::MIDEYE_SHIELD_vpatch_rep_max_sources_a_rule - 1 }]]
        set listed($entry) $shown
        foreach source $shown {
            lappend all_sources [list $entry [lindex $source 0] [lindex $source 1]]
        }
    }
    if { [llength $all_sources] > $static::MIDEYE_SHIELD_vpatch_rep_max_sources } {
        set ranked [lsort -integer -decreasing -index 2 [lsort -index 0 [lsort -index 1 $all_sources]]]
        foreach dropped [lrange $ranked $static::MIDEYE_SHIELD_vpatch_rep_max_sources end] {
            set entry [lindex $dropped 0]
            set cut([list $entry [lindex $dropped 1]]) 1
            incr overflow($entry) [lindex $dropped 2]
        }
        foreach item $kept {
            set entry [lindex $item 0]
            set shown [list]
            foreach source $listed($entry) {
                if { ![info exists cut([list $entry [lindex $source 0]])] } {
                    lappend shown $source
                }
            }
            set listed($entry) $shown
        }
    }

    set trips [list]
    foreach trip $m(trips) {
        set id [lindex $trip 0]
        if { ![call /__partition__/MIDEYE_SHIELD_VPATCH::_IS_REPORT_ID $id] \
            || [llength $trips] >= $static::MIDEYE_SHIELD_vpatch_rep_max_trips || [catch { clock format [lindex $trip 1] -format $time_format -gmt 1 } until] } {
            incr lost_counters
            continue
        }
        lappend trips "\{\"ruleId\":\"[call /__partition__/MIDEYE_SHIELD_COMMON::_JSON_ESCAPE $id]\",\"until\":\"$until\"\}"
    }

    set rules [list]
    foreach item $kept {
        set entry [lindex $item 0]
        set sources [list]
        foreach source $listed($entry) {
            lappend sources [string map [list @S [call /__partition__/MIDEYE_SHIELD_COMMON::_JSON_ESCAPE [lindex $source 0]] \
                @C [call /__partition__/MIDEYE_SHIELD_VPATCH::_CLAMP_REPORT_COUNT [lindex $source 1]]] {{"source":"@S","count":@C}}]
        }
        lappend rules [string map [list @I [call /__partition__/MIDEYE_SHIELD_COMMON::_JSON_ESCAPE [lindex $entry 0]] @M [lindex $entry 1] \
            @S [join $sources ,] @O [call /__partition__/MIDEYE_SHIELD_VPATCH::_CLAMP_REPORT_COUNT $overflow($entry)]] \
            {{"id":"@I","mode":"@M","sources":[@S],"overflowCount":@O}}]
    }

    set etag ""
    if { [info exists static::MIDEYE_SHIELD_vp_etag] } {
        set etag $static::MIDEYE_SHIELD_vp_etag
    }
    set rule_set ""
    if { [call /__partition__/MIDEYE_SHIELD_VPATCH::_HAS_LIVE_SET] == 1 && [info exists static::MIDEYE_SHIELD_vp_version] \
        && [regexp {^(0|-?[1-9][0-9]*)$} $static::MIDEYE_SHIELD_vp_version] \
        && [string length $etag] <= 256 && ![regexp $static::MIDEYE_SHIELD_vpatch_control_pattern $etag] } {
        set failure ""
        if { [info exists static::MIDEYE_SHIELD_vp_last_failure] && [info exists static::MIDEYE_SHIELD_vp_last_failure_time] \
            && ![catch { clock format $static::MIDEYE_SHIELD_vp_last_failure_time -format $time_format -gmt 1 } at] } {
            regsub -all $static::MIDEYE_SHIELD_vpatch_control_pattern $static::MIDEYE_SHIELD_vp_last_failure " " reason
            set failure [string map [list @A $at @R [call /__partition__/MIDEYE_SHIELD_COMMON::_JSON_ESCAPE [string range $reason 0 127]]] \
                {,"lastFetchFailure":{"at":"@A","reason":"@R"}}]
        }
        set rule_set [string map [list @V $static::MIDEYE_SHIELD_vp_version @E [call /__partition__/MIDEYE_SHIELD_COMMON::_JSON_ESCAPE $etag] @F $failure] \
            {,"ruleSet":{"version":@V,"etag":"@E"@F}}]
    }

    set lost [string map [list \
        @LR [call /__partition__/MIDEYE_SHIELD_VPATCH::_CLAMP_REPORT_COUNT $lost_reports] \
        @LC [call /__partition__/MIDEYE_SHIELD_VPATCH::_CLAMP_REPORT_COUNT $lost_counters] \
        @LS [call /__partition__/MIDEYE_SHIELD_VPATCH::_CLAMP_REPORT_COUNT $m(rate_lost)] \
        @LP [call /__partition__/MIDEYE_SHIELD_VPATCH::_CLAMP_REPORT_COUNT $m(paths_lost)]] \
        {{"reports":@LR,"counters":@LC,"rateSources":@LS,"candidatePaths":@LP}}]
    return [string map [list \
        @ID [call /__partition__/MIDEYE_SHIELD_COMMON::_JSON_ESCAPE $source_id] \
        @WS [clock format $window -format $time_format -gmt 1] \
        @RS $rule_set \
        @EV [call /__partition__/MIDEYE_SHIELD_VPATCH::_CLAMP_REPORT_COUNT $m(evaluated)] \
        @RU [join $rules ,] \
        @TR [join $trips ,] \
        @LO $lost \
        @ER [call /__partition__/MIDEYE_SHIELD_VPATCH::_CLAMP_REPORT_COUNT $m(errors)]] \
        {{"schema":1,"sourceId":"@ID","windowStart":"@WS"@RS,"requestsEvaluated":@EV,"rules":[@RU],"breakerTrips":[@TR],"lost":@LO,"evaluationErrors":@ER}}]
}

# ---------------------------------------------------------------------------
# proc: _COUNT_LOST_REPORTS
#
# Adds n to lost_total, which only grows. A report carries what lost_total
# holds above lost_acked, the mark of what an accepted report has carried.
# ---------------------------------------------------------------------------
proc _COUNT_LOST_REPORTS { n } {
    table add -subtable MIDEYE_SHIELD_vp_rep lost_total 0 indefinite indefinite
    table incr -subtable MIDEYE_SHIELD_vp_rep lost_total $n
}

# ---------------------------------------------------------------------------
# proc: _READ_LOST_REPORTS
#
# {lost_total carried}: the total, or "" when it is not known, and the lost
# reports a report built now carries. A mark that is not known is 0. A value
# that is set but no count is reset to 0: an increment throws on it for ever.
# ---------------------------------------------------------------------------
proc _READ_LOST_REPORTS {} {
    set total [table lookup -notouch -subtable MIDEYE_SHIELD_vp_rep lost_total]
    set acked [table lookup -notouch -subtable MIDEYE_SHIELD_vp_rep lost_acked]
    if { ![regexp $static::MIDEYE_SHIELD_vpatch_count_pattern $total] } {
        if { $total ne "" } {
            table set -subtable MIDEYE_SHIELD_vp_rep lost_total 0 indefinite indefinite
            table set -subtable MIDEYE_SHIELD_vp_rep lost_acked 0 indefinite indefinite
        }
        return [list "" 0]
    }
    if { ![regexp $static::MIDEYE_SHIELD_vpatch_count_pattern $acked] } {
        if { $acked ne "" } {
            table set -subtable MIDEYE_SHIELD_vp_rep lost_acked 0 indefinite indefinite
        }
        set acked 0
    }
    if { $total < $acked } {
        return [list $total 0]
    }
    return [list $total [expr { $total - $acked }]]
}

# ---------------------------------------------------------------------------
# proc: _IS_USABLE_REPORT_POINTER
#
# 1 when the pointer is a positive whole multiple of 300.
# ---------------------------------------------------------------------------
proc _IS_USABLE_REPORT_POINTER { pointer } {
    if { ![regexp {^[1-9][0-9]{0,11}$} $pointer] } {
        return 0
    }
    return [expr { $pointer % 300 == 0 }]
}

# ---------------------------------------------------------------------------
# proc: _CLAIM_DUE_REPORT_WINDOW
#
# The start of the window this TMM now holds the claim on, moved past in the
# pointer before it returns, or "" when none is due or another TMM holds it.
# A window more than 12 windows old is skipped and counted as lost. A missing
# or malformed pointer starts at the window after the current one. A pointer
# ahead of the clock waits, is never moved back, and sets the next check at
# most an hour away. A claim that is stored and then not read back is left to
# end: it may be another TMM's. The next check is 10 seconds away when another
# TMM holds the claim and 60 when the claim's table call throws. It is also 60
# when a table call on the pointer throws or the pointer cannot be moved.
# ---------------------------------------------------------------------------
proc _CLAIM_DUE_REPORT_WINDOW { now } {
    set current [expr { $now - $now % 300 }]
    set last [expr { $current - 300 }]
    if { [catch {
        table add -subtable MIDEYE_SHIELD_vp_rep next [expr { $current + 300 }] indefinite indefinite
        set pointer [table lookup -notouch -subtable MIDEYE_SHIELD_vp_rep next]
        if { ![call /__partition__/MIDEYE_SHIELD_VPATCH::_IS_USABLE_REPORT_POINTER $pointer] } {
            # Every TMM sees a bad pointer in the same second: read it again so a
            # reset does not undo the move another TMM has just made.
            set pointer [table lookup -notouch -subtable MIDEYE_SHIELD_vp_rep next]
            if { ![call /__partition__/MIDEYE_SHIELD_VPATCH::_IS_USABLE_REPORT_POINTER $pointer] } {
                set pointer [expr { $current + 300 }]
                table set -subtable MIDEYE_SHIELD_vp_rep next $pointer indefinite indefinite
            }
        }
    }] } {
        set static::MIDEYE_SHIELD_vp_rep_due [expr { $now + 60 }]
        return ""
    }
    if { $now < $pointer + 330 } {
        set due [expr { $pointer + 330 }]
        if { $due > $now + 3600 } {
            set due [expr { $now + 3600 }]
        }
        set static::MIDEYE_SHIELD_vp_rep_due $due
        return ""
    }

    set token [call /__partition__/MIDEYE_SHIELD_VPATCH::_NEW_TOKEN [clock clicks]]
    if { [catch {
        table add -subtable MIDEYE_SHIELD_vp_rep claim_$pointer $token 600 600
        set holder [table lookup -notouch -subtable MIDEYE_SHIELD_vp_rep claim_$pointer]
    }] } {
        set static::MIDEYE_SHIELD_vp_rep_due [expr { $now + 60 }]
        return ""
    }
    if { $holder ne $token } {
        # The holder moves the pointer within seconds; a dead one's claim lasts 600.
        set static::MIDEYE_SHIELD_vp_rep_due [expr { $now + 10 }]
        return ""
    }

    # The claim is ours: a pointer that cannot move must not strand it.
    set oldest [expr { $last - 3300 }]
    if { $pointer < $oldest } {
        if { [catch { table set -subtable MIDEYE_SHIELD_vp_rep next $oldest indefinite indefinite }] } {
            catch { table delete -subtable MIDEYE_SHIELD_vp_rep claim_$pointer }
            set static::MIDEYE_SHIELD_vp_rep_due [expr { $now + 60 }]
            return ""
        }
        call /__partition__/MIDEYE_SHIELD_VPATCH::_COUNT_LOST_REPORTS [expr { ($oldest - $pointer) / 300 }]
        return ""
    }
    if { [catch { table set -subtable MIDEYE_SHIELD_vp_rep next [expr { $pointer + 300 }] indefinite indefinite }] } {
        catch { table delete -subtable MIDEYE_SHIELD_vp_rep claim_$pointer }
        set static::MIDEYE_SHIELD_vp_rep_due [expr { $now + 60 }]
        return ""
    }
    return $pointer
}

# ---------------------------------------------------------------------------
# proc: _POST_REPORT_AND_APPLY_ANSWER
#
# Sends the body and applies Shield's answer; returns the status, or "" when
# there is no token. total is the lost_total read when the body was built. Sets
# the variable named accepted in the caller to 1 on a 202, before any other
# bookkeeping. A throw from the send or the bookkeeping is the caller's to catch.
# ---------------------------------------------------------------------------
proc _POST_REPORT_AND_APPLY_ANSWER { body total accepted_var } {
    upvar 1 $accepted_var accepted

    set token [call /__partition__/MIDEYE_SHIELD_COMMON::_GET_VALID_TOKEN]
    if { $token eq "" } {
        call /__partition__/MIDEYE_SHIELD_VPATCH::_COUNT_LOST_REPORTS 1
        catch { call /__partition__/MIDEYE_SHIELD_COMMON::_LOG_THROTTLED vp_report_no_token warning "virtual patching: the hit report was not sent, there is no API token" }
        return ""
    }

    call /__partition__/MIDEYE_SHIELD_COMMON::_BUILD_HSSR_ARGS ARGS "POST" "${static::MIDEYE_SHIELD_api_base_url}/virtual-patching/reports" $token
    lappend ARGS -body $body -type "application/json"
    set status [call __hssr_irule__::http_req $ARGS]

    if { $status eq "202" } {
        set accepted 1
        if { $total ne "" } {
            set acked [table lookup -notouch -subtable MIDEYE_SHIELD_vp_rep lost_acked]
            if { ![regexp $static::MIDEYE_SHIELD_vpatch_count_pattern $acked] || $total > $acked } {
                table set -subtable MIDEYE_SHIELD_vp_rep lost_acked $total indefinite indefinite
            }
        }
        return $status
    }

    if { $status eq "401" } {
        call /__partition__/MIDEYE_SHIELD_COMMON::_FORGET_TOKEN_ON_401 $status
    } elseif { $status eq "403" || $status eq "404" || $status eq "422" } {
        table set -subtable MIDEYE_SHIELD_vp_rep hold 1 indefinite 3600
    }
    call /__partition__/MIDEYE_SHIELD_VPATCH::_COUNT_LOST_REPORTS 1
    catch { call /__partition__/MIDEYE_SHIELD_COMMON::_LOG_THROTTLED vp_report_answer warning "virtual patching: the hit report was answered $status" }
    return $status
}

# ---------------------------------------------------------------------------
# proc: CLAIM_AND_SEND_DUE_REPORT
#
# Sends the report of the next due window when this TMM wins its claim. Never
# throws. The next check is set before any table command, which can suspend
# the event: other closes on this TMM then skip. A window that is claimed and
# then not accepted is counted as lost; a window is never sent twice.
# ---------------------------------------------------------------------------
proc CLAIM_AND_SEND_DUE_REPORT { now } {
    set static::MIDEYE_SHIELD_vp_rep_due [expr { $now + 1 }]
    set claimed 0
    set accepted 0
    if { [catch {
        set window [call /__partition__/MIDEYE_SHIELD_VPATCH::_CLAIM_DUE_REPORT_WINDOW $now]
        if { $window ne "" } {
            set claimed 1
            if { [table lookup -notouch -subtable MIDEYE_SHIELD_vp_rep hold] ne "" } {
                call /__partition__/MIDEYE_SHIELD_VPATCH::_COUNT_LOST_REPORTS 1
            } else {
                set lost [call /__partition__/MIDEYE_SHIELD_VPATCH::_READ_LOST_REPORTS]
                set body [call /__partition__/MIDEYE_SHIELD_VPATCH::_BUILD_REPORT_BODY $window \
                    [call /__partition__/MIDEYE_SHIELD_VPATCH::_READ_AND_MERGE_REPORT_WINDOW $window] [lindex $lost 1]]
                if { $body eq "" } {
                    call /__partition__/MIDEYE_SHIELD_VPATCH::_COUNT_LOST_REPORTS 1
                } else {
                    call /__partition__/MIDEYE_SHIELD_VPATCH::_POST_REPORT_AND_APPLY_ANSWER $body [lindex $lost 0] accepted
                }
            }
        }
    }] } {
        if { $claimed && !$accepted } {
            catch { call /__partition__/MIDEYE_SHIELD_VPATCH::_COUNT_LOST_REPORTS 1 }
        }
        catch { call /__partition__/MIDEYE_SHIELD_COMMON::_LOG_THROTTLED vp_report_failed warning "virtual patching: the hit report failed" }
    }
}

# ---------------------------------------------------------------------------
# proc: _BUILD_DIRECTIVES
#
# {off monitor skip monitorRules} as a flat list from the directives object.
# Throws when the object, a member or a skip element is absent or of the wrong
# type: a weakening that cannot be read must not be taken as none.
# ---------------------------------------------------------------------------
proc _BUILD_DIRECTIVES { object } {
    if { [lindex $object 0] ne "o" } {
        error "the directives are not readable"
    }
    set held [list]
    foreach name {off monitor} {
        set tag [lindex [call /__partition__/MIDEYE_SHIELD_VPATCH::_GET_JSON_MEMBER $object $name] 0]
        if { $tag ne "t" && $tag ne "f" } {
            error "the directives are not readable"
        }
        lappend held $name [expr { $tag eq "t" }]
    }
    foreach name {skip monitorRules} {
        set value [call /__partition__/MIDEYE_SHIELD_VPATCH::_GET_JSON_MEMBER $object $name]
        if { [lindex $value 0] ne "a" } {
            error "the directives are not readable"
        }
        set ids [list]
        foreach item [lindex $value 1] {
            if { [lindex $item 0] ne "s" } {
                error "the directives are not readable"
            }
            lappend ids [lindex $item 1]
        }
        lappend held $name $ids
    }
    return $held
}

# ---------------------------------------------------------------------------
# proc: _IS_WITHIN_RULE_LIMITS
#
# 1 when a rule's conditions keep within the rule-contract limits: at most 8
# conditions and 4 methods, path values up to 256 bytes, and other names and
# values up to 128 bytes.
# ---------------------------------------------------------------------------
proc _IS_WITHIN_RULE_LIMITS { conditions } {
    if { [llength $conditions] > $static::MIDEYE_SHIELD_vpatch_max_conditions } {
        return 0
    }
    foreach condition $conditions {
        array unset cond
        array set cond $condition
        set max $static::MIDEYE_SHIELD_vpatch_max_text_bytes
        if { $cond(type) eq "path" } {
            set max $static::MIDEYE_SHIELD_vpatch_max_path_bytes
        }
        foreach key {name value} {
            if { [info exists cond($key)] && [string length $cond($key)] > $max } {
                return 0
            }
        }
        if { [info exists cond(in)] && [llength $cond(in)] > $static::MIDEYE_SHIELD_vpatch_max_methods } {
            return 0
        }
    }
    return 1
}

# ---------------------------------------------------------------------------
# proc: _SELECT_APPLIED_RULES
#
# {applied left_out_count}. A rule applies only when every name it requires
# is in capabilities and it keeps within the limits, so a rule is applied
# whole or left out, never weakened. Rules past the 100th applied, or past
# the 25th applied with a contains path, are left out.
# ---------------------------------------------------------------------------
proc _SELECT_APPLIED_RULES { rules capabilities } {
    set applied [list]
    set left_out 0
    set contains 0
    foreach rule $rules {
        set fits [call /__partition__/MIDEYE_SHIELD_VPATCH::_IS_WITHIN_RULE_LIMITS [lindex $rule 5]]
        if { [llength $applied] >= $static::MIDEYE_SHIELD_vpatch_max_rules } {
            set fits 0
        }
        foreach name [lindex $rule 4] {
            if { [lsearch -exact $capabilities $name] < 0 } {
                set fits 0
                break
            }
        }
        # A path condition is held as {type path match <match> ...}.
        set first_path [lsearch -inline -glob [lindex $rule 5] {type path *}]
        if { $fits && [lindex $first_path 3] eq "contains" } {
            set fits [expr { $contains < $static::MIDEYE_SHIELD_vpatch_max_contains_rules }]
            incr contains $fits
        }
        if { $fits } {
            lappend applied $rule
        } else {
            incr left_out
        }
    }
    return [list $applied $left_out]
}

# ---------------------------------------------------------------------------
# proc: _READ_DEVICE_SWITCHES
#
# {off 0|1 monitor_only 0|1} from the settings. Off only on an answer of 1.
# Monitor only unless the answer is 0, and always while Dry Run Mode is on.
# ---------------------------------------------------------------------------
proc _READ_DEVICE_SWITCHES {} {
    set off [expr { [info exists static::MIDEYE_SHIELD_vpatch_off] && $static::MIDEYE_SHIELD_vpatch_off eq "1" }]
    set monitor_only [expr { ![info exists static::MIDEYE_SHIELD_vpatch_monitor_only] \
        || $static::MIDEYE_SHIELD_vpatch_monitor_only ne "0" \
        || ([info exists static::MIDEYE_SHIELD_dry_run] && $static::MIDEYE_SHIELD_dry_run eq "1") }]
    return [list off $off monitor_only $monitor_only]
}

# ---------------------------------------------------------------------------
# proc: _BUILD_EFFECTIVE_MODE
#
# off, skip, monitor or block: the weakest of the rule's mode, the directives,
# the device switches and whether the rule is demoted (0 or 1).
# ---------------------------------------------------------------------------
proc _BUILD_EFFECTIVE_MODE { id mode directives switches demoted } {
    array set held $directives
    array set device $switches
    if { $held(off) || $device(off) } {
        return off
    }
    if { [lsearch -exact $held(skip) $id] >= 0 } {
        return skip
    }
    if { $mode eq "block" && !$held(monitor) && !$device(monitor_only) && !$demoted \
        && [lsearch -exact $held(monitorRules) $id] < 0 } {
        return block
    }
    return monitor
}

# ---------------------------------------------------------------------------
# proc: _BUILD_FILTER_INDEX
#
# The ten index values, in the order of the index names in RULE_INIT, for the applied
# rules that can still match; "" when none can. A rule is indexed by its first
# path condition. rules holds id, mode and conditions for each. exact_pairs is
# an array get list from the trimmed exact value to rule positions. prefix,
# suffix and contains hold a value and a position. Each pattern is "^" when
# its type has a value, else "": only an older FILTER reads them. No pattern
# holds a value: FILTER compares the held values with string commands. The last value is 1
# when an indexed rule is Block, else 0. demotions is an array get list from a
# rule id to the time its demotion ends; until is never later than that.
# ---------------------------------------------------------------------------
proc _BUILD_FILTER_INDEX { applied directives set_expires now switches demotions } {
    set until $set_expires
    set blocks 0
    array set demoted $demotions
    set rules [list]
    array set exact {}
    set lists(prefix) [list]
    set lists(suffix) [list]
    set lists(contains) [list]

    foreach rule $applied {
        if { [lindex $rule 3] <= $now } {
            continue
        }
        set is_demoted [expr { [info exists demoted([lindex $rule 0])] && $demoted([lindex $rule 0]) > $now }]
        set mode [call /__partition__/MIDEYE_SHIELD_VPATCH::_BUILD_EFFECTIVE_MODE [lindex $rule 0] [lindex $rule 1] $directives $switches $is_demoted]
        if { $mode ne "block" && $mode ne "monitor" } {
            continue
        }
        set match ""
        foreach condition [lindex $rule 5] {
            array unset cond
            array set cond $condition
            if { $cond(type) eq "path" } {
                if { [info exists cond(match)] && [info exists cond(value)] \
                    && [lsearch -exact {exact prefix suffix contains} $cond(match)] >= 0 } {
                    set match $cond(match)
                    set value $cond(value)
                }
                break
            }
        }
        if { $match eq "" } {
            continue
        }

        set position [llength $rules]
        lappend rules [list [lindex $rule 0] $mode [lindex $rule 5]]
        if { [lindex $rule 3] < $until } {
            set until [lindex $rule 3]
        }
        if { $is_demoted && $demoted([lindex $rule 0]) < $until } {
            set until $demoted([lindex $rule 0])
        }
        if { $mode eq "block" } {
            set blocks 1
        }
        if { $match eq "exact" } {
            if { [string length $value] > 1 && [string index $value end] eq "/" } {
                set value [string range $value 0 end-1]
            }
            lappend exact($value) $position
        } else {
            lappend lists($match) [list $value $position]
        }
    }
    if { [llength $rules] == 0 } {
        return ""
    }

    foreach type {prefix suffix contains} {
        set pattern($type) ""
        if { [llength $lists($type)] } {
            set pattern($type) "^"
        }
    }
    return [list $until $rules [array get exact] $lists(prefix) $lists(suffix) $lists(contains) $pattern(prefix) $pattern(suffix) $pattern(contains) $blocks]
}

# ---------------------------------------------------------------------------
# proc: _START_BREAKER_WINDOW
#
# Forgets the last window's sightings and counts and opens the window at start.
# ---------------------------------------------------------------------------
proc _START_BREAKER_WINDOW { start } {
    unset -nocomplain static::MIDEYE_SHIELD_vp_brk_seen static::MIDEYE_SHIELD_vp_brk_hit static::MIDEYE_SHIELD_vp_brk_checked
    set static::MIDEYE_SHIELD_vp_brk_seen_n 0
    set static::MIDEYE_SHIELD_vp_brk_hit_n 0
    set static::MIDEYE_SHIELD_vp_brk_window $start
}

# ---------------------------------------------------------------------------
# proc: _HOLD_FILTER_INDEX
#
# Replaces the held index with the one _BUILD_FILTER_INDEX built; "" leaves
# none. Plain commands only: nothing here can suspend the event, so no other
# connection sees a half-held index.
# ---------------------------------------------------------------------------
proc _HOLD_FILTER_INDEX { index } {
    foreach name $static::MIDEYE_SHIELD_vpatch_index_names {
        catch { unset static::MIDEYE_SHIELD_vp_idx_$name }
    }
    if { $index eq "" } {
        return
    }
    foreach { until rules exact_pairs prefix_values suffix_values contains_values \
        prefix_pattern suffix_pattern contains_pattern has_block } $index break
    set static::MIDEYE_SHIELD_vp_idx_until $until
    set static::MIDEYE_SHIELD_vp_idx_rules $rules
    array set static::MIDEYE_SHIELD_vp_idx_exact $exact_pairs
    set static::MIDEYE_SHIELD_vp_idx_prefix $prefix_values
    set static::MIDEYE_SHIELD_vp_idx_suffix $suffix_values
    set static::MIDEYE_SHIELD_vp_idx_contains $contains_values
    set static::MIDEYE_SHIELD_vp_idx_re_prefix $prefix_pattern
    set static::MIDEYE_SHIELD_vp_idx_re_suffix $suffix_pattern
    set static::MIDEYE_SHIELD_vp_idx_re_contains $contains_pattern
    if { $has_block } {
        set static::MIDEYE_SHIELD_vp_idx_blocks 1
        if { ![info exists static::MIDEYE_SHIELD_vp_brk_window] } {
            call /__partition__/MIDEYE_SHIELD_VPATCH::_START_BREAKER_WINDOW 0
        }
    }
}

# ---------------------------------------------------------------------------
# proc: REBUILD_FILTER_INDEX
#
# Builds the index again from the held set at time now, when a rule or the set
# has expired, and forgets demotions that have ended. 1 when an index is held
# afterwards, else 0. No table command and no log, so it cannot suspend the
# event.
# ---------------------------------------------------------------------------
proc REBUILD_FILTER_INDEX { now } {
    foreach id [array names static::MIDEYE_SHIELD_vp_brk_demoted] {
        if { $static::MIDEYE_SHIELD_vp_brk_demoted($id) <= $now } {
            unset static::MIDEYE_SHIELD_vp_brk_demoted($id)
        }
    }
    set index ""
    if { [info exists static::MIDEYE_SHIELD_vp_applied] && [info exists static::MIDEYE_SHIELD_vp_directives] \
        && [call /__partition__/MIDEYE_SHIELD_VPATCH::_HAS_LIVE_SET $now] } {
        set index [call /__partition__/MIDEYE_SHIELD_VPATCH::_BUILD_FILTER_INDEX $static::MIDEYE_SHIELD_vp_applied \
            $static::MIDEYE_SHIELD_vp_directives $static::MIDEYE_SHIELD_vp_expires $now \
            [call /__partition__/MIDEYE_SHIELD_VPATCH::_READ_DEVICE_SWITCHES] [array get static::MIDEYE_SHIELD_vp_brk_demoted]]
    }
    call /__partition__/MIDEYE_SHIELD_VPATCH::_HOLD_FILTER_INDEX $index
    return [expr { $index ne "" }]
}

# ---------------------------------------------------------------------------
# proc: DEMOTE_RULE_AND_LOG
#
# Demotes rule id to Monitor for one hour on the whole device and holds the
# demotion on this TMM. Counts and logs the trip once for the device; reason
# ends the log line.
# ---------------------------------------------------------------------------
proc DEMOTE_RULE_AND_LOG { id now reason } {
    set token [call /__partition__/MIDEYE_SHIELD_VPATCH::_NEW_TOKEN [expr { $now + 3600 }]]
    table add -subtable MIDEYE_SHIELD_vp_demoted $id $token 3600 3600
    set held [table lookup -notouch -subtable MIDEYE_SHIELD_vp_demoted $id]
    set end [lindex $held 0]
    if { ![string is integer -strict $end] || $end <= $now } {
        table set -subtable MIDEYE_SHIELD_vp_demoted $id $token 3600 3600
        set held $token
        set end [lindex $token 0]
    }
    call /__partition__/MIDEYE_SHIELD_VPATCH::HOLD_DEMOTION_AND_REBUILD $id $end $now
    if { $held eq $token } {
        call /__partition__/MIDEYE_SHIELD_VPATCH::_COUNT_VPATCH stat_vp_breaker_trips
        catch { call /__partition__/MIDEYE_SHIELD_VPATCH::_RECORD_REPORT_TRIP $id $end }
        call /__partition__/MIDEYE_SHIELD_COMMON::LOG_ALERT "virtual patching: rule $id is in Monitor until [clock format $end -format {%Y-%m-%d %H:%M:%S} -gmt 1] UTC: $reason"
    }
}

# ---------------------------------------------------------------------------
# proc: HOLD_DEMOTION_AND_REBUILD
#
# Holds the demotion of rule id until end on this TMM and rebuilds the index.
# ---------------------------------------------------------------------------
proc HOLD_DEMOTION_AND_REBUILD { id end now } {
    set static::MIDEYE_SHIELD_vp_brk_demoted($id) $end
    call /__partition__/MIDEYE_SHIELD_VPATCH::REBUILD_FILTER_INDEX $now
}

# ---------------------------------------------------------------------------
# proc: _HAS_LIVE_SET
#
# 1 when this TMM holds a rule set that has not expired at time now, else 0.
# Without now it reads the clock, and a clock that throws gives 0.
# ---------------------------------------------------------------------------
proc _HAS_LIVE_SET { {now ""} } {
    if { ![info exists static::MIDEYE_SHIELD_vp_expires] || ($now eq "" && [catch { clock seconds } now]) } {
        return 0
    }
    return [expr { $now < $static::MIDEYE_SHIELD_vp_expires }]
}

# ---------------------------------------------------------------------------
# proc: _DROP_EXPIRED_SET
#
# Forgets a held set whose expiresAt has passed, ETag and directives with it,
# so the next fetch is unconditional. The due time is kept.
# ---------------------------------------------------------------------------
proc _DROP_EXPIRED_SET {} {
    if { ![info exists static::MIDEYE_SHIELD_vp_expires] || [catch { clock seconds } now] \
        || $now < $static::MIDEYE_SHIELD_vp_expires } {
        return
    }
    foreach name $static::MIDEYE_SHIELD_vpatch_set_names {
        catch { unset static::MIDEYE_SHIELD_vp_$name }
    }
    set static::MIDEYE_SHIELD_vp_last_failure_time $now
    set static::MIDEYE_SHIELD_vp_last_failure "expiresAt has passed"
    # Last of the state changes; an index left behind ends at idx_until, which is never past the set's expiry.
    catch { call /__partition__/MIDEYE_SHIELD_VPATCH::_HOLD_FILTER_INDEX "" }
    catch { call /__partition__/MIDEYE_SHIELD_COMMON::_LOG_THROTTLED vp_set_expired warning "The held rule set is dropped: expiresAt has passed" }
}

# ---------------------------------------------------------------------------
# proc: _RECORD_AND_LOG_FAILURE
#
# Records why no rule set was taken and logs it, at most once per 10 seconds.
# ---------------------------------------------------------------------------
proc _RECORD_AND_LOG_FAILURE { reason } {
    if { ![catch { clock seconds } now] } {
        set static::MIDEYE_SHIELD_vp_last_failure_time $now
        set static::MIDEYE_SHIELD_vp_last_failure $reason
    }
    catch { call /__partition__/MIDEYE_SHIELD_COMMON::_LOG_THROTTLED vp_fetch_failed warning "Rule set not held: $reason" }
}

# ---------------------------------------------------------------------------
# proc: CHECK_AND_HOLD_ANSWER
#
# Handles one answer of the rule-set endpoint. "" when the set was accepted or
# the held one is current (304), else the reason, which is also counted,
# logged and recorded. A refused answer changes nothing held. Never throws.
# ---------------------------------------------------------------------------
proc CHECK_AND_HOLD_ANSWER { status headers body } {
    set reason ""
    set stat stat_vp_fetch_failed
    set info ""
    if { [catch {
        if { $status eq "304" } {
            set stat stat_vp_fetch_304
        } elseif { $status eq "200" } {
            set stat stat_vp_set_rejected
            set now [clock seconds]
            # A text that cannot be an object is refused before it is tokenised.
            if { ![call /__partition__/MIDEYE_SHIELD_VPATCH::_IS_JSON_OBJECT_TEXT $body] \
                || [catch { call /__partition__/MIDEYE_SHIELD_VPATCH::_PARSE_JSON $body } answer] } {
                error "the answer is not JSON"
            }
            set text [call /__partition__/MIDEYE_SHIELD_VPATCH::_GET_TEXT_MEMBER $answer payload payload]
            set payload [call /__partition__/MIDEYE_SHIELD_VPATCH::_DECODE_PAYLOAD $text]
            if { ![call /__partition__/MIDEYE_SHIELD_VPATCH::_IS_JSON_OBJECT_TEXT $payload] } {
                error "the payload is not UTF-8 JSON"
            }
            set parsed [call /__partition__/MIDEYE_SHIELD_VPATCH::_PARSE_RULE_SET $payload]
            set version [lindex $parsed 0]
            set expires [lindex $parsed 2]
            set held_version ""
            if { [info exists static::MIDEYE_SHIELD_vp_version] && [call /__partition__/MIDEYE_SHIELD_VPATCH::_HAS_LIVE_SET $now] } {
                set held_version $static::MIDEYE_SHIELD_vp_version
            }
            set reason [call /__partition__/MIDEYE_SHIELD_VPATCH::_CHECK_RULE_SET $version [lindex $parsed 1] $expires $now $held_version]
            if { $reason eq "" } {
                set rules [lindex $parsed 3]
                set selected [call /__partition__/MIDEYE_SHIELD_VPATCH::_SELECT_APPLIED_RULES $rules $static::MIDEYE_SHIELD_vpatch_capabilities]
                set directives [call /__partition__/MIDEYE_SHIELD_VPATCH::_BUILD_DIRECTIVES \
                    [call /__partition__/MIDEYE_SHIELD_VPATCH::_GET_JSON_MEMBER $answer directives]]
                set etag [call /__partition__/MIDEYE_SHIELD_VPATCH::_FIND_HEADER $headers etag]
                if { [string length $etag] > 256 || ![regexp {^[!-~]+$} $etag] } {
                    set etag ""
                }
                set index [call /__partition__/MIDEYE_SHIELD_VPATCH::_BUILD_FILTER_INDEX [lindex $selected 0] $directives $expires $now \
                    [call /__partition__/MIDEYE_SHIELD_VPATCH::_READ_DEVICE_SWITCHES] [array get static::MIDEYE_SHIELD_vp_brk_demoted]]

                # Plain commands only: nothing here can suspend the event, so
                # no other connection sees a half-held set.
                call /__partition__/MIDEYE_SHIELD_VPATCH::_HOLD_FILTER_INDEX $index
                set static::MIDEYE_SHIELD_vp_version $version
                set static::MIDEYE_SHIELD_vp_expires $expires
                set static::MIDEYE_SHIELD_vp_rules $rules
                set static::MIDEYE_SHIELD_vp_applied [lindex $selected 0]
                set static::MIDEYE_SHIELD_vp_left_out [lindex $selected 1]
                set static::MIDEYE_SHIELD_vp_directives $directives
                if { $etag ne "" } {
                    set static::MIDEYE_SHIELD_vp_etag $etag
                } else {
                    catch { unset static::MIDEYE_SHIELD_vp_etag }
                }

                set stat stat_vp_fetch_200
                set info "version $version, [llength $rules] rules, [llength [lindex $selected 0]] applied, [lindex $selected 1] left out"
            }
        } elseif { $status eq "401" } {
            call /__partition__/MIDEYE_SHIELD_COMMON::_FORGET_TOKEN_ON_401 $status
            set reason "the API answered 401"
        } elseif { $status eq "555" || ![string is integer -strict $status] } {
            set reason "the API did not answer"
            if { $body ne "" } {
                regsub -all $static::MIDEYE_SHIELD_vpatch_control_pattern $body " " body
                append reason ": [string range $body 0 199]"
            }
        } else {
            set reason "the API answered $status"
        }
    } err] } {
        set reason $err
        if { $reason eq "" } {
            set reason "the answer was refused"
        }
    }

    catch { call /__partition__/MIDEYE_SHIELD_VPATCH::_COUNT_VPATCH $stat }
    if { $reason ne "" } {
        catch { call /__partition__/MIDEYE_SHIELD_VPATCH::_RECORD_AND_LOG_FAILURE $reason }
    } else {
        catch { unset static::MIDEYE_SHIELD_vp_last_failure }
        catch { unset static::MIDEYE_SHIELD_vp_last_failure_time }
        if { $info ne "" } {
            catch { call /__partition__/MIDEYE_SHIELD_COMMON::LOG_INFO $info }
        }
    }
    return $reason
}

# ---------------------------------------------------------------------------
# proc: _PICK_JITTER
#
# A whole number of seconds from 0 to the poll jitter, so TMMs do not all
# fetch at once.
# ---------------------------------------------------------------------------
proc _PICK_JITTER {} {
    return [expr { int(rand() * ($static::MIDEYE_SHIELD_vpatch_poll_jitter + 1)) }]
}

# ---------------------------------------------------------------------------
# proc: _NEW_TOKEN
#
# A claim token: prefix, a space and a random whole number below 10^9. Callers
# that compare tokens give a prefix that differs between TMMs or moments.
# ---------------------------------------------------------------------------
proc _NEW_TOKEN { prefix } {
    return "$prefix [expr { int(rand() * 1000000000) }]"
}

# ---------------------------------------------------------------------------
# proc: _BUILD_FETCH_ARGS
#
# Appends the HSSR arguments of the rule-set request to the caller's list:
# the conditional GET, and -rbody and -rheaders naming RESP_BODY and
# RESP_HEADERS, which the caller must hold.
# ---------------------------------------------------------------------------
proc _BUILD_FETCH_ARGS { var_name token } {
    upvar 1 $var_name ARGS

    set params [list]
    set sensor [string range [call /__partition__/MIDEYE_SHIELD_COMMON::_SENSOR_ID] 0 255]
    if { $sensor ne "" } {
        lappend params "sourceId=[call /__partition__/MIDEYE_SHIELD_COMMON::_FORM_ENCODE $sensor]"
    }
    set names [list]
    foreach name $static::MIDEYE_SHIELD_vpatch_capabilities {
        lappend names [call /__partition__/MIDEYE_SHIELD_COMMON::_FORM_ENCODE $name]
    }
    lappend params "capabilities=[join $names ,]"

    set extra [list]
    if { [info exists static::MIDEYE_SHIELD_vp_etag] } {
        lappend extra "If-None-Match" $static::MIDEYE_SHIELD_vp_etag
    }
    lappend extra "Connection" "close"

    call /__partition__/MIDEYE_SHIELD_COMMON::_BUILD_HSSR_ARGS ARGS "GET" "${static::MIDEYE_SHIELD_api_base_url}/virtual-patching/rule-set?[join $params &]" $token $extra

    # Section 8's limits keep a set under about 507 kB as base64 in the answer.
    lappend ARGS -maxbody 655360
    lappend ARGS -rbody RESP_BODY -rheaders RESP_HEADERS
}

# ---------------------------------------------------------------------------
# proc: REFRESH_RULE_SET
#
# Fetches the rule set now, whether or not it is due, and hands the answer to
# CHECK_AND_HOLD_ANSWER. Never throws. The next due time is set before
# anything that can suspend the event, so a second close on this TMM sees
# "not due" while this call waits on the network.
# ---------------------------------------------------------------------------
proc REFRESH_RULE_SET {} {
    if { [catch {
        set static::MIDEYE_SHIELD_vp_next_due [expr { [clock seconds] + $static::MIDEYE_SHIELD_vpatch_poll_interval + [call /__partition__/MIDEYE_SHIELD_VPATCH::_PICK_JITTER] }]
    } err] } {
        catch { call /__partition__/MIDEYE_SHIELD_VPATCH::_RECORD_AND_LOG_FAILURE "the next fetch could not be scheduled: $err" }
        return
    }

    catch { call /__partition__/MIDEYE_SHIELD_VPATCH::_DROP_EXPIRED_SET }

    if { [catch { call /__partition__/MIDEYE_SHIELD_COMMON::_GET_VALID_TOKEN } token] } {
        set token ""
    }
    if { $token eq "" } {
        catch { call /__partition__/MIDEYE_SHIELD_VPATCH::_COUNT_VPATCH stat_vp_fetch_failed }
        catch { call /__partition__/MIDEYE_SHIELD_VPATCH::_RECORD_AND_LOG_FAILURE "no API token" }
        return
    }

    set RESP_BODY ""
    set RESP_HEADERS ""
    set status ""
    set args_list [list]
    if { [catch {
        call /__partition__/MIDEYE_SHIELD_VPATCH::_BUILD_FETCH_ARGS args_list $token
        set status [call __hssr_irule__::http_req $args_list]
    } err] } {
        set status ""
        set RESP_BODY $err
        # An older COMMON lacks _HSSR_FAILURE_TEXT during an upgrade or a rollback.
        catch { set RESP_BODY [call /__partition__/MIDEYE_SHIELD_COMMON::_HSSR_FAILURE_TEXT $err] }
    }
    catch { call /__partition__/MIDEYE_SHIELD_VPATCH::CHECK_AND_HOLD_ANSWER $status $RESP_HEADERS $RESP_BODY }

    # Without this call, the counts reach the table only while a request is scored.
    catch { call /__partition__/MIDEYE_SHIELD_COMMON::_HOUSEKEEP [clock seconds] }
}
