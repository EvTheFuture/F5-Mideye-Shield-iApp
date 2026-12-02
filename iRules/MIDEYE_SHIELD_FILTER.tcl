# =============================================================================
# iRule   : MIDEYE_SHIELD_FILTER
# Version : 0.2.7
# Author  : Mideye
# Date    : 2026-11-27
#
# Purpose
# -------
# A library for MIDEYE_SHIELD_TRAFFIC's virtual-patching check; attach nothing.
# It has no traffic events, only a RULE_INIT that sets two case-fold maps, so
# an attached copy still does nothing.
#
#
# Dependencies - iRules (call targets)
# -------------------------------------
#   /__partition__/MIDEYE_SHIELD_VPATCH
#       Rule set statics, counters and demotion: _COUNT_VPATCH,
#       _COUNT_REPORT_MATCHES, _ENCODE_UTF8, _START_BREAKER_WINDOW,
#       DEMOTE_RULE_AND_LOG and HOLD_DEMOTION_AND_REBUILD.
#   /__partition__/MIDEYE_SHIELD_COMMON
#       Shared library: _BUILD_RATE_SOURCE, _COUNT_LOST_COUNTERS,
#       _LOG_THROTTLED and LOG_DEBUG.
# =============================================================================

# ---------------------------------------------------------------------------
# proc: _BUILD_BYTE_STRING
#
# Text with one character per byte. A string with a character above U+00FF is
# a decoded form, so each character from U+0080 up becomes its UTF-8 bytes.
# Call it once for each list a TMM command returns.
# ---------------------------------------------------------------------------
proc _BUILD_BYTE_STRING { text } {
    if { ![regexp {[^\x00-\xff]} $text] } {
        return $text
    }
    set out ""
    foreach char [split $text ""] {
        scan $char %c code
        if { $code < 0x80 } {
            append out $char
        } else {
            append out [call /__partition__/MIDEYE_SHIELD_VPATCH::_ENCODE_UTF8 $code]
        }
    }
    return $out
}

# The fold maps: A to Z as a to z, and the same with - . and space as _.
when RULE_INIT {
    set static::MIDEYE_SHIELD_fold_ascii_map {A a B b C c D d E e F f G g H h I i J j K k L l M m N n O o P p Q q R r S s T t U u V v W w X x Y y Z z}
    set static::MIDEYE_SHIELD_fold_name_map [concat $static::MIDEYE_SHIELD_fold_ascii_map [list - _ . _ " " _]]
}

# ---------------------------------------------------------------------------
# proc: _FOLD_CASE
#
# The bytes with A to Z lower-cased and every other byte unchanged.
# ---------------------------------------------------------------------------
proc _FOLD_CASE { bytes } {
    return [string map $static::MIDEYE_SHIELD_fold_ascii_map $bytes]
}

# ---------------------------------------------------------------------------
# proc: _FOLD_NAME
#
# A name as rules write it: A to Z lower-cased, then - . and space as _.
# ---------------------------------------------------------------------------
proc _FOLD_NAME { bytes } {
    return [string map $static::MIDEYE_SHIELD_fold_name_map $bytes]
}

# ---------------------------------------------------------------------------
# proc: _UPPER_CASE
#
# The bytes with a to z upper-cased and every other byte unchanged.
# ---------------------------------------------------------------------------
proc _UPPER_CASE { bytes } {
    return [string map {a A b B c C d D e E f F g G h H i I j J k K l L m M n N o O p P q Q r R s S t T u U v V w W x X y Y z Z} $bytes]
}

# ---------------------------------------------------------------------------
# proc: _DECODE_PERCENT_PASS
#
# One pass over %XX, and over %uXXXX when it is below 0080. Any other % stays,
# and costs no command: a client can send thousands.
# ---------------------------------------------------------------------------
proc _DECODE_PERCENT_PASS { bytes } {
    if { [string first % $bytes] < 0 } {
        return $bytes
    }
    set out ""
    set start 0
    while { [regexp -indices -start $start {%(?:[0-9A-Fa-f]{2}|u00[0-7][0-9A-Fa-f])} $bytes found] } {
        set last [lindex $found 1]
        append out [string range $bytes $start [expr { [lindex $found 0] - 1 }]]
        # The last two digits are the code in both forms.
        scan [string range $bytes [expr { $last - 1 }] $last] %x code
        append out [format %c $code]
        set start [expr { $last + 1 }]
    }
    append out [string range $bytes $start end]
    return $out
}

# ---------------------------------------------------------------------------
# proc: _DECODE_OVERLONG
#
# Each C0 or C1 byte followed by 80 to BF becomes the ASCII byte it spells.
# ---------------------------------------------------------------------------
proc _DECODE_OVERLONG { bytes } {
    set out ""
    set start 0
    while { [regexp -indices -start $start {[\xc0\xc1][\x80-\xbf]} $bytes found] } {
        set first [lindex $found 0]
        append out [string range $bytes $start [expr { $first - 1 }]]
        scan [string range $bytes $first [expr { $first + 1 }]] %c%c lead follow
        append out [format %c [expr { (($lead & 0x1F) << 6) | ($follow & 0x3F) }]]
        set start [expr { $first + 2 }]
    }
    if { $start == 0 } {
        return $bytes
    }
    append out [string range $bytes $start end]
    return $out
}

# ---------------------------------------------------------------------------
# proc: _PERCENT_DECODE
#
# Two percent-decoding passes, then overlong ASCII. Nothing is decoded again.
# ---------------------------------------------------------------------------
proc _PERCENT_DECODE { bytes } {
    set once [call /__partition__/MIDEYE_SHIELD_FILTER::_DECODE_PERCENT_PASS $bytes]
    set twice [call /__partition__/MIDEYE_SHIELD_FILTER::_DECODE_PERCENT_PASS $once]
    return [call /__partition__/MIDEYE_SHIELD_FILTER::_DECODE_OVERLONG $twice]
}

# ---------------------------------------------------------------------------
# proc: _DECODE_PATH
#
# A raw path percent-decoded, backslashes read as slashes, each segment cut at
# its first semicolon, and A to Z folded.
# ---------------------------------------------------------------------------
proc _DECODE_PATH { raw_path } {
    set decoded [string map [list "\\" /] [call /__partition__/MIDEYE_SHIELD_FILTER::_PERCENT_DECODE $raw_path]]
    regsub -all {;[^/]*} $decoded "" decoded
    return [call /__partition__/MIDEYE_SHIELD_FILTER::_FOLD_CASE $decoded]
}

# ---------------------------------------------------------------------------
# proc: _SPLIT_TARGET
#
# {path query} of a request target. The path is empty for an asterisk or a
# CONNECT target; otherwise it starts with a slash.
# ---------------------------------------------------------------------------
proc _SPLIT_TARGET { target is_connect } {
    if { $is_connect || $target eq "*" } {
        return [list "" ""]
    }
    if { [regexp -indices {^[A-Za-z][A-Za-z0-9+.-]*://} $target scheme] } {
        set rest [string range $target [expr { [lindex $scheme 1] + 1 }] end]
        set slash [string first / $rest]
        set mark [string first ? $rest]
        if { $slash < 0 || ($mark >= 0 && $mark < $slash) } {
            set slash $mark
        }
        if { $slash < 0 } {
            set target ""
        } else {
            set target [string range $rest $slash end]
        }
    }
    set mark [string first ? $target]
    if { $mark < 0 } {
        set path $target
        set query ""
    } else {
        set path [string range $target 0 [expr { $mark - 1 }]]
        set query [string range $target [expr { $mark + 1 }] end]
    }
    if { [string index $path 0] ne "/" } {
        set path /$path
    }
    return [list $path $query]
}

# ---------------------------------------------------------------------------
# proc: _REMOVE_DOT_SEGMENTS
#
# {output waypoints stopped} for a path that starts with a slash. A waypoint is
# the output so far at each .. with a slash added and runs of slashes
# collapsed. Each distinct waypoint counts against waypoint_cap; a repeat does
# not. A new waypoint after the cap, or more than four times the cap of
# waypoints looked at, builds nothing more and sets stopped to 1. The output is
# always computed in full.
# ---------------------------------------------------------------------------
proc _REMOVE_DOT_SEGMENTS { path waypoint_cap } {
    set segments [split $path /]
    set count [llength $segments]
    set stack [list]
    set depth 0
    set built 0
    set looked 0
    set look_cap [expr { $waypoint_cap * 4 }]
    set stopped 0
    set waypoints [list]
    for { set i 1 } { $i < $count } { incr i } {
        set segment [lindex $segments $i]
        set is_last [expr { $i == $count - 1 }]
        if { $segment eq "." } {
            if { !$is_last } {
                continue
            }
            set segment ""
        } elseif { $segment eq ".." } {
            if { $stopped || $looked >= $look_cap } {
                set stopped 1
            } else {
                incr looked
                set output ""
                if { $depth > 0 } {
                    set output /[join [lrange $stack 0 [expr { $depth - 1 }]] /]
                }
                regsub -all {/{2,}} $output/ / waypoint
                if { ![info exists seen($waypoint)] } {
                    if { $built < $waypoint_cap } {
                        incr built
                        set seen($waypoint) 1
                        lappend waypoints $waypoint
                    } else {
                        set stopped 1
                    }
                }
            }
            if { $depth > 0 } {
                incr depth -1
            }
            if { !$is_last } {
                continue
            }
            set segment ""
        }
        if { $depth < [llength $stack] } {
            lset stack $depth $segment
        } else {
            lappend stack $segment
        }
        incr depth
    }
    set output ""
    if { $depth > 0 } {
        set output /[join [lrange $stack 0 [expr { $depth - 1 }]] /]
    }
    return [list $output $waypoints $stopped]
}

# ---------------------------------------------------------------------------
# proc: _RESOLVE_PATH
#
# {r1 r2 waypoints stopped} of a raw path. R1 removes dot segments from the
# decoded path and then collapses slashes. R2 collapses first. Only R1 builds
# waypoints. With want_r2 0, r2 is empty and is not built.
# ---------------------------------------------------------------------------
proc _RESOLVE_PATH { raw_path waypoint_cap {want_r2 1} } {
    set decoded [call /__partition__/MIDEYE_SHIELD_FILTER::_DECODE_PATH $raw_path]
    set first [call /__partition__/MIDEYE_SHIELD_FILTER::_REMOVE_DOT_SEGMENTS $decoded $waypoint_cap]
    regsub -all {/{2,}} [lindex $first 0] / r1
    set r2 ""
    if { $want_r2 } {
        regsub -all {/{2,}} $decoded / collapsed
        set second [call /__partition__/MIDEYE_SHIELD_FILTER::_REMOVE_DOT_SEGMENTS $collapsed 0]
        set r2 [lindex $second 0]
    }
    return [list $r1 $r2 [lindex $first 1] [lindex $first 2]]
}

# ---------------------------------------------------------------------------
# proc: _BUILD_ROUTING_TARGETS
#
# The first and last X-Original-URL, then the first and last X-Rewrite-URL,
# each when present and each once. raw_headers is name value name value.
# ---------------------------------------------------------------------------
proc _BUILD_ROUTING_TARGETS { raw_headers } {
    set original [list]
    set rewrite [list]
    foreach {name value} $raw_headers {
        set folded [call /__partition__/MIDEYE_SHIELD_FILTER::_FOLD_NAME $name]
        if { $folded eq "x_original_url" } {
            lappend original [string trim $value " \t"]
        } elseif { $folded eq "x_rewrite_url" } {
            lappend rewrite [string trim $value " \t"]
        }
    }
    set targets [list]
    foreach chosen [list $original $rewrite] {
        if { [llength $chosen] == 0 } {
            continue
        }
        foreach value [list [lindex $chosen 0] [lindex $chosen end]] {
            if { [lsearch -exact $targets $value] < 0 } {
                lappend targets $value
            }
        }
    }
    return $targets
}

# ---------------------------------------------------------------------------
# proc: _BUILD_CANDIDATE_PATHS
#
# {resolved waypoints overflow}. resolved is R1, R2 and each routing target's
# R1, once each. A routing target whose path is over 2048 bytes is not decoded
# and shows as an overflow, as the request's own path does. waypoints are the
# distinct waypoints not in resolved, at most the kept count. Waypoint builds
# stop at the kept count, plus the most resolved paths that drop out of kept,
# plus one to show overflow. When building stopped, overflow is a lower bound
# that is above 0.
# ---------------------------------------------------------------------------
proc _BUILD_CANDIDATE_PATHS { method target raw_headers } {
    set keep 6
    set resolved_most 6
    set is_connect [expr { [call /__partition__/MIDEYE_SHIELD_FILTER::_UPPER_CASE $method] eq "CONNECT" }]
    set raw_path [lindex [call /__partition__/MIDEYE_SHIELD_FILTER::_SPLIT_TARGET $target $is_connect] 0]
    set resolved [list]
    set built [list]
    set stopped 0
    if { $raw_path ne "" } {
        set own [call /__partition__/MIDEYE_SHIELD_FILTER::_RESOLVE_PATH $raw_path [expr { $keep + $resolved_most + 1 }]]
        lappend resolved [lindex $own 0] [lindex $own 1]
        set built [lindex $own 2]
        set stopped [lindex $own 3]
    }
    foreach routing [call /__partition__/MIDEYE_SHIELD_FILTER::_BUILD_ROUTING_TARGETS $raw_headers] {
        set routed_path [lindex [call /__partition__/MIDEYE_SHIELD_FILTER::_SPLIT_TARGET $routing 0] 0]
        if { [string length $routed_path] > 2048 } {
            set stopped 1
        } elseif { $routed_path ne "" } {
            lappend resolved [lindex [call /__partition__/MIDEYE_SHIELD_FILTER::_RESOLVE_PATH $routed_path 0 0] 0]
        }
    }
    set unique [list]
    foreach path $resolved {
        if { [lsearch -exact $unique $path] < 0 } {
            lappend unique $path
        }
    }
    set kept [list]
    foreach waypoint $built {
        if { [lsearch -exact $unique $waypoint] < 0 } {
            lappend kept $waypoint
        }
    }
    set overflow [expr { [llength $kept] - $keep }]
    if { $overflow < 0 } {
        set overflow 0
    }
    if { $stopped && $overflow == 0 } {
        set overflow 1
    }
    return [list $unique [lrange $kept 0 [expr { $keep - 1 }]] $overflow]
}

# ---------------------------------------------------------------------------
# proc: _FOLD_HEADERS
#
# raw_headers (name value name value) with each name folded and each value
# trimmed of spaces and tabs.
# ---------------------------------------------------------------------------
proc _FOLD_HEADERS { raw_headers } {
    set out [list]
    foreach {name value} $raw_headers {
        lappend out [call /__partition__/MIDEYE_SHIELD_FILTER::_FOLD_NAME $name] [string trim $value " \t"]
    }
    return $out
}

# ---------------------------------------------------------------------------
# proc: _PARSE_QUERY
#
# name value name value of a raw query. separators is & (reading A) or &;
# (reading B). A + is a space; names are decoded and folded, values decoded.
# ---------------------------------------------------------------------------
proc _PARSE_QUERY { raw_query separators } {
    set out [list]
    foreach part [split $raw_query $separators] {
        if { $part eq "" } {
            continue
        }
        set part [string map [list + " "] $part]
        set mark [string first = $part]
        if { $mark < 0 } {
            set name $part
            set value ""
        } else {
            set name [string range $part 0 [expr { $mark - 1 }]]
            set value [string range $part [expr { $mark + 1 }] end]
        }
        lappend out [call /__partition__/MIDEYE_SHIELD_FILTER::_FOLD_NAME [call /__partition__/MIDEYE_SHIELD_FILTER::_PERCENT_DECODE $name]] \
            [call /__partition__/MIDEYE_SHIELD_FILTER::_PERCENT_DECODE $value]
    }
    return $out
}

# ---------------------------------------------------------------------------
# proc: _PARSE_COOKIES
#
# name value name value of every cookie header in folded_headers. separators
# is ; (reading A) or ;, (reading B). A value in double quotes loses them.
# ---------------------------------------------------------------------------
proc _PARSE_COOKIES { folded_headers separators } {
    set out [list]
    foreach {name header_value} $folded_headers {
        if { $name ne "cookie" } {
            continue
        }
        foreach piece [split $header_value $separators] {
            set part [string trim $piece " "]
            if { $part eq "" } {
                continue
            }
            set mark [string first = $part]
            if { $mark < 0 } {
                set cookie_name $part
                set value ""
            } else {
                set cookie_name [string range $part 0 [expr { $mark - 1 }]]
                set value [string range $part [expr { $mark + 1 }] end]
            }
            set value [call /__partition__/MIDEYE_SHIELD_FILTER::_PERCENT_DECODE $value]
            if { [string length $value] >= 2 && [string index $value 0] eq "\"" && [string index $value end] eq "\"" } {
                set value [string range $value 1 end-1]
            }
            lappend out [call /__partition__/MIDEYE_SHIELD_FILTER::_FOLD_NAME [call /__partition__/MIDEYE_SHIELD_FILTER::_PERCENT_DECODE $cookie_name]] $value
        }
    }
    return $out
}

# ---------------------------------------------------------------------------
# proc: _BUILD_METHOD_SET
#
# The methods a request counts as, once each: its own, each override header
# value, each _method query value, and GET when HEAD is there.
# query_pairs is reading A and reading B joined with concat.
# ---------------------------------------------------------------------------
proc _BUILD_METHOD_SET { method folded_headers query_pairs } {
    set methods [list [call /__partition__/MIDEYE_SHIELD_FILTER::_UPPER_CASE $method]]
    foreach {name value} $folded_headers {
        if { $name eq "x_http_method_override" || $name eq "x_http_method" || $name eq "x_method_override" } {
            lappend methods [call /__partition__/MIDEYE_SHIELD_FILTER::_UPPER_CASE $value]
        }
    }
    foreach {name value} $query_pairs {
        if { $name eq "_method" } {
            lappend methods [call /__partition__/MIDEYE_SHIELD_FILTER::_UPPER_CASE $value]
        }
    }
    if { [lsearch -exact $methods HEAD] >= 0 } {
        lappend methods GET
    }
    set unique [list]
    foreach item $methods {
        if { ![info exists seen($item)] } {
            set seen($item) 1
            lappend unique $item
        }
    }
    return $unique
}

# ---------------------------------------------------------------------------
# proc: _READ_REQUEST_HEADERS
#
# The request headers as name value name value, in arrival order, as bytes.
# Each distinct name folded by A to Z is read once; its instances are handed
# out in turn, so Cookie then cookie gives two pairs.
# ---------------------------------------------------------------------------
proc _READ_REQUEST_HEADERS {} {
    set raw_names [HTTP::header names]
    set names [call /__partition__/MIDEYE_SHIELD_FILTER::_BUILD_BYTE_STRING $raw_names]
    set out [list]
    foreach raw_name $raw_names name $names {
        set key [call /__partition__/MIDEYE_SHIELD_FILTER::_FOLD_CASE $name]
        if { ![info exists values($key)] } {
            set values($key) [call /__partition__/MIDEYE_SHIELD_FILTER::_BUILD_BYTE_STRING [HTTP::header values $raw_name]]
            set next($key) 0
        }
        lappend out $name [lindex $values($key) $next($key)]
        incr next($key)
    }
    return $out
}

# ---------------------------------------------------------------------------
# proc: _BUILD_NETWORK
#
# The breaker's network of a client address: a.b.c.0/24 for IPv4 and for
# IPv4-mapped IPv6, else h1:h2:h3::/48. Throws when the address is not readable.
# ---------------------------------------------------------------------------
proc _BUILD_NETWORK { address } {
    set source [call /__partition__/MIDEYE_SHIELD_COMMON::_BUILD_RATE_SOURCE $address]
    if { [regexp {^([0-9]+\.[0-9]+\.[0-9]+)\.[0-9]+/32$} $source -> head] } {
        return $head.0/24
    }
    if { ![regexp {^([0-9a-f]+:[0-9a-f]+:[0-9a-f]+):} $source -> head] } {
        error "no network for the rate source $source"
    }
    return ${head}::/48
}

# ---------------------------------------------------------------------------
# proc: COUNT_EVALUATED_NETWORK
#
# Adds this request's network to the evaluated networks of its virtual server
# in the current window, and records the sighting on this TMM.
# ---------------------------------------------------------------------------
proc COUNT_EVALUATED_NETWORK { now seen } {
    set start [expr { $now - $now % 900 }]
    if { $start != $static::MIDEYE_SHIELD_vp_brk_window } {
        call /__partition__/MIDEYE_SHIELD_VPATCH::_START_BREAKER_WINDOW $start
    }
    set network [call /__partition__/MIDEYE_SHIELD_FILTER::_BUILD_NETWORK [IP::client_addr]]
    set ttl [expr { $start + 900 - $now }]
    table add -subtable MIDEYE_SHIELD_vp_net_${start}_[virtual name] $network 1 $ttl $ttl
    # The add can suspend; a sighting is recorded only in the window it was counted in.
    if { $start == $static::MIDEYE_SHIELD_vp_brk_window && ![info exists static::MIDEYE_SHIELD_vp_brk_seen($seen)] } {
        set static::MIDEYE_SHIELD_vp_brk_seen($seen) $network
        incr static::MIDEYE_SHIELD_vp_brk_seen_n
    }
}

# ---------------------------------------------------------------------------
# proc: COUNT_HIT_AND_DEMOTE_RULE
#
# 1 when the Block rule id must pass this request in Monitor: it is demoted
# already, or this hit trips it. Otherwise counts the request's network for
# the rule once per window on this TMM, and returns 0.
# ---------------------------------------------------------------------------
proc COUNT_HIT_AND_DEMOTE_RULE { now id } {
    if { [info exists static::MIDEYE_SHIELD_vp_brk_demoted($id)] && $static::MIDEYE_SHIELD_vp_brk_demoted($id) > $now } {
        return 1
    }
    if { ![info exists static::MIDEYE_SHIELD_vp_brk_checked($id)] || $static::MIDEYE_SHIELD_vp_brk_checked($id) != $now } {
        set static::MIDEYE_SHIELD_vp_brk_checked($id) $now
        set end [lindex [table lookup -notouch -subtable MIDEYE_SHIELD_vp_demoted $id] 0]
        if { [string is integer -strict $end] && $end > $now } {
            call /__partition__/MIDEYE_SHIELD_VPATCH::HOLD_DEMOTION_AND_REBUILD $id $end $now
            return 1
        }
    }
    set start [expr { $now - $now % 900 }]
    if { ![info exists static::MIDEYE_SHIELD_vp_brk_window] || $start != $static::MIDEYE_SHIELD_vp_brk_window } {
        call /__partition__/MIDEYE_SHIELD_VPATCH::_START_BREAKER_WINDOW $start
    }
    set vs [virtual name]
    set seen "$vs [IP::client_addr]"
    regexp {^[^ ]+ (?:[0-9]+\.[0-9]+\.[0-9]+\.|[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}:)} $seen seen
    set key "$id $seen"
    if { [info exists static::MIDEYE_SHIELD_vp_brk_hit($key)] } {
        return 0
    }
    if { $static::MIDEYE_SHIELD_vp_brk_hit_n >= $static::MIDEYE_SHIELD_vpatch_breaker_cap } {
        call /__partition__/MIDEYE_SHIELD_VPATCH::DEMOTE_RULE_AND_LOG $id $now "the breaker's count of matched networks is full"
        return 1
    }
    if { [info exists static::MIDEYE_SHIELD_vp_brk_seen($seen)] } {
        set network $static::MIDEYE_SHIELD_vp_brk_seen($seen)
    } else {
        set network [call /__partition__/MIDEYE_SHIELD_FILTER::_BUILD_NETWORK [IP::client_addr]]
    }
    set ttl [expr { $start + 900 - $now }]
    set hits_table MIDEYE_SHIELD_vp_hit_${start}_${id}_$vs
    table add -subtable $hits_table $network 1 $ttl $ttl
    set hits [table keys -subtable $hits_table -count]
    if { $start == $static::MIDEYE_SHIELD_vp_brk_window && ![info exists static::MIDEYE_SHIELD_vp_brk_hit($key)] } {
        set static::MIDEYE_SHIELD_vp_brk_hit($key) 1
        incr static::MIDEYE_SHIELD_vp_brk_hit_n
    }
    if { $hits < 20 } {
        return 0
    }
    set evaluated [table keys -subtable MIDEYE_SHIELD_vp_net_${start}_$vs -count]
    if { $hits * 5 <= $evaluated } {
        return 0
    }
    call /__partition__/MIDEYE_SHIELD_VPATCH::DEMOTE_RULE_AND_LOG $id $now "it matched requests from $hits of $evaluated networks on $vs in the current 15-minute window"
    return 1
}

# ---------------------------------------------------------------------------
# proc: _BUILD_PATH_WITHOUT_TRAILING_SLASH
#
# The path with one final slash removed, unless the path is only a slash.
# ---------------------------------------------------------------------------
proc _BUILD_PATH_WITHOUT_TRAILING_SLASH { path } {
    if { [string length $path] > 1 && [string index $path end] eq "/" } {
        return [string range $path 0 end-1]
    }
    return $path
}

# ---------------------------------------------------------------------------
# proc: _HAS_TEXT_MATCH
#
# 1 when actual is, starts with, ends with or holds wanted, as match says.
# ---------------------------------------------------------------------------
proc _HAS_TEXT_MATCH { match actual wanted } {
    set wanted_length [string length $wanted]
    switch -- $match {
        exact {
            return [expr { $actual eq $wanted }]
        }
        prefix {
            return [expr { [string range $actual 0 [expr { $wanted_length - 1 }]] eq $wanted }]
        }
        suffix {
            return [expr { [string range $actual [expr { [string length $actual] - $wanted_length }] end] eq $wanted }]
        }
        contains {
            return [expr { $wanted_length == 0 || [string first $wanted $actual] >= 0 }]
        }
    }
    return 0
}

# ---------------------------------------------------------------------------
# proc: _FIND_CANDIDATE_RULES
#
# The ascending, distinct positions in the held index of the rules whose
# indexed path condition holds for a resolved path or a waypoint. Waypoints
# are tried for exact and prefix only.
# ---------------------------------------------------------------------------
proc _FIND_CANDIDATE_RULES { resolved waypoints } {
    set found [list]
    if { ![info exists static::MIDEYE_SHIELD_vp_idx_rules] } {
        return $found
    }
    foreach path [concat $resolved $waypoints] {
        set key [call /__partition__/MIDEYE_SHIELD_FILTER::_BUILD_PATH_WITHOUT_TRAILING_SLASH $path]
        if { [info exists static::MIDEYE_SHIELD_vp_idx_exact($key)] } {
            set found [concat $found $static::MIDEYE_SHIELD_vp_idx_exact($key)]
        }
    }
    # The comparisons of _HAS_TEXT_MATCH, inline: a large set then costs no
    # call per value. A regexp built from the values can crash TMM.
    foreach path [concat $resolved $waypoints] {
        foreach entry $static::MIDEYE_SHIELD_vp_idx_prefix {
            if { [string range $path 0 [expr { [string length [lindex $entry 0]] - 1 }]] eq [lindex $entry 0] } {
                lappend found [lindex $entry 1]
            }
        }
    }
    foreach path $resolved {
        set length [string length $path]
        foreach entry $static::MIDEYE_SHIELD_vp_idx_suffix {
            if { [string range $path [expr { $length - [string length [lindex $entry 0]] }] end] eq [lindex $entry 0] } {
                lappend found [lindex $entry 1]
            }
        }
        foreach entry $static::MIDEYE_SHIELD_vp_idx_contains {
            if { [lindex $entry 0] eq "" || [string first [lindex $entry 0] $path] >= 0 } {
                lappend found [lindex $entry 1]
            }
        }
    }
    return [lsort -integer -unique $found]
}

# ---------------------------------------------------------------------------
# proc: _HAS_PATH
#
# 1 when the path condition holds for a resolved path or, for exact and
# prefix, a waypoint. Exact ignores one trailing slash on both sides.
# ---------------------------------------------------------------------------
proc _HAS_PATH { condition resolved waypoints } {
    array set cond $condition
    if { ![info exists cond(match)] || ![info exists cond(value)] } {
        return 0
    }
    set match $cond(match)
    set candidates $resolved
    if { $match eq "exact" || $match eq "prefix" } {
        set candidates [concat $resolved $waypoints]
    }
    if { $match eq "exact" } {
        set wanted [call /__partition__/MIDEYE_SHIELD_FILTER::_BUILD_PATH_WITHOUT_TRAILING_SLASH $cond(value)]
        foreach path $candidates {
            if { [call /__partition__/MIDEYE_SHIELD_FILTER::_BUILD_PATH_WITHOUT_TRAILING_SLASH $path] eq $wanted } {
                return 1
            }
        }
        return 0
    }
    foreach path $candidates {
        if { [call /__partition__/MIDEYE_SHIELD_FILTER::_HAS_TEXT_MATCH $match $path $cond(value)] } {
            return 1
        }
    }
    return 0
}

# ---------------------------------------------------------------------------
# proc: _HAS_NAME
#
# 1 when a pair with the condition's name is in any reading. A reading is a
# name value name value list.
# ---------------------------------------------------------------------------
proc _HAS_NAME { condition readings } {
    array set cond $condition
    foreach pairs $readings {
        foreach {name value} $pairs {
            if { $name eq $cond(name) } {
                return 1
            }
        }
    }
    return 0
}

# ---------------------------------------------------------------------------
# proc: _HAS_VALUE
#
# 1 when, in any reading, a value of the condition's name matches, or the
# values joined with a comma are longer than length for longerThan. An unknown
# match is 0.
# ---------------------------------------------------------------------------
proc _HAS_VALUE { condition readings } {
    array set cond $condition
    if { ![info exists cond(match)] } {
        return 0
    }
    if { $cond(match) eq "longerThan" } {
        foreach pairs $readings {
            set joined [list]
            foreach {name value} $pairs {
                if { $name eq $cond(name) } {
                    lappend joined $value
                }
            }
            if { [llength $joined] > 0 && [string length [join $joined ,]] > $cond(length) } {
                return 1
            }
        }
        return 0
    }
    if { ![info exists cond(value)] } {
        return 0
    }
    set wanted $cond(value)
    if { $cond(caseless) } {
        set wanted [call /__partition__/MIDEYE_SHIELD_FILTER::_FOLD_CASE $wanted]
    }
    foreach pairs $readings {
        foreach {name value} $pairs {
            if { $name ne $cond(name) } {
                continue
            }
            if { $cond(caseless) } {
                set value [call /__partition__/MIDEYE_SHIELD_FILTER::_FOLD_CASE $value]
            }
            if { [call /__partition__/MIDEYE_SHIELD_FILTER::_HAS_TEXT_MATCH $cond(match) $value $wanted] } {
                return 1
            }
        }
    }
    return 0
}

# ---------------------------------------------------------------------------
# proc: _COUNT_RATE_AND_CHECK
#
# Counts this request for its source in the rule's window and returns 1 when
# the source's count is above over. A rate outside 1 to 10000 over 10 to 3600
# seconds is 0 and counts nothing. At most 1000 sources are tracked in a
# window; a request from one more is counted as lost and returns 0.
# table add may report an existing key, so it is never read for the answer.
# ---------------------------------------------------------------------------
proc _COUNT_RATE_AND_CHECK { rule_id over seconds source now } {
    if { $over < 1 || $over > 10000 || $seconds < 10 || $seconds > 3600 } {
        return 0
    }
    set start [expr { $now - $now % $seconds }]
    set ttl [expr { $start + $seconds - $now }]
    set prefix MIDEYE_SHIELD_vp_rate_${rule_id}_${start}_
    set source_key $prefix$source
    set sources_key ${prefix}sources
    if { [table lookup -notouch $source_key] eq "" } {
        table add $sources_key 0 $ttl $ttl
        if { [table incr $sources_key] > 1000 } {
            call /__partition__/MIDEYE_SHIELD_VPATCH::_COUNT_VPATCH stat_vp_rate_lost
            return 0
        }
        table add $source_key 0 $ttl $ttl
    }
    return [expr { [table incr $source_key] > $over }]
}

# ---------------------------------------------------------------------------
# proc: _STORE_REQUEST_PART
#
# Sets parts(name) in the caller's array, reading or decoding it on first need
# only. Names: method, headers, raw_query, query_over, query_a, query_b,
# cookies_a, cookies_b, methods. query_over is 1 when the raw query is over
# 4096 bytes: it is then never parsed, and methods is never asked for.
# ---------------------------------------------------------------------------
proc _STORE_REQUEST_PART { parts_var uri name } {
    upvar 1 $parts_var parts
    if { [info exists parts($name)] } {
        return
    }
    switch -- $name {
        method {
            set parts(method) [call /__partition__/MIDEYE_SHIELD_FILTER::_BUILD_BYTE_STRING [HTTP::method]]
        }
        headers {
            set parts(headers) [call /__partition__/MIDEYE_SHIELD_FILTER::_FOLD_HEADERS [call /__partition__/MIDEYE_SHIELD_FILTER::_READ_REQUEST_HEADERS]]
        }
        raw_query {
            call /__partition__/MIDEYE_SHIELD_FILTER::_STORE_REQUEST_PART parts $uri method
            set is_connect [expr { [call /__partition__/MIDEYE_SHIELD_FILTER::_UPPER_CASE $parts(method)] eq "CONNECT" }]
            set parts(raw_query) [lindex [call /__partition__/MIDEYE_SHIELD_FILTER::_SPLIT_TARGET $uri $is_connect] 1]
        }
        query_over {
            call /__partition__/MIDEYE_SHIELD_FILTER::_STORE_REQUEST_PART parts $uri raw_query
            set parts(query_over) [expr { [string length $parts(raw_query)] > 4096 }]
        }
        query_a - query_b {
            call /__partition__/MIDEYE_SHIELD_FILTER::_STORE_REQUEST_PART parts $uri raw_query
            set separators &
            if { $name eq "query_b" } {
                set separators &\;
            }
            set parts($name) [call /__partition__/MIDEYE_SHIELD_FILTER::_PARSE_QUERY $parts(raw_query) $separators]
        }
        cookies_a - cookies_b {
            call /__partition__/MIDEYE_SHIELD_FILTER::_STORE_REQUEST_PART parts $uri headers
            set separators \;
            if { $name eq "cookies_b" } {
                set separators \;,
            }
            set parts($name) [call /__partition__/MIDEYE_SHIELD_FILTER::_PARSE_COOKIES $parts(headers) $separators]
        }
        methods {
            foreach need {method headers query_a query_b} {
                call /__partition__/MIDEYE_SHIELD_FILTER::_STORE_REQUEST_PART parts $uri $need
            }
            set parts(methods) [call /__partition__/MIDEYE_SHIELD_FILTER::_BUILD_METHOD_SET $parts(method) $parts(headers) [concat $parts(query_a) $parts(query_b)]]
        }
    }
}

# ---------------------------------------------------------------------------
# proc: READ_AND_EVALUATE_REQUEST
#
# {{id mode} ...} in set order: every candidate rule whose conditions all hold.
# uri is the request target as bytes. Rate conditions are counted last, and only
# for a rule whose other conditions hold. The held rules are copied before the
# first table command, which can suspend the event.
# A query over 4096 bytes is not parsed: it counts as matching each query and method condition.
# ---------------------------------------------------------------------------
proc READ_AND_EVALUATE_REQUEST { now uri resolved waypoints } {
    set candidates [call /__partition__/MIDEYE_SHIELD_FILTER::_FIND_CANDIDATE_RULES $resolved $waypoints]
    set matches [list]
    if { [llength $candidates] == 0 } {
        return $matches
    }
    set rules $static::MIDEYE_SHIELD_vp_idx_rules
    foreach position $candidates {
        set rule [lindex $rules $position]
        set holds 1
        set rates [list]
        foreach condition [lindex $rule 2] {
            set type [lindex $condition 1]
            if { $type eq "rate" } {
                lappend rates $condition
                continue
            }
            if { $type eq "method" || $type eq "query.name" || $type eq "query.value" } {
                call /__partition__/MIDEYE_SHIELD_FILTER::_STORE_REQUEST_PART parts $uri query_over
                if { $parts(query_over) } {
                    # Over 4096 bytes the query is not parsed and the condition counts as held:
                    # parsing only the first 4 KB would let a client pad it.
                    # stat_vp_path_overflow feeds paths_lost: no new counter.
                    if { ![info exists query_counted] } {
                        set query_counted 1
                        call /__partition__/MIDEYE_SHIELD_VPATCH::_COUNT_VPATCH stat_vp_path_overflow
                    }
                    set holds 1
                    continue
                }
            }
            switch -glob -- $type {
                path {
                    set holds [call /__partition__/MIDEYE_SHIELD_FILTER::_HAS_PATH $condition $resolved $waypoints]
                }
                method {
                    call /__partition__/MIDEYE_SHIELD_FILTER::_STORE_REQUEST_PART parts $uri methods
                    set holds 0
                    array unset cond
                    array set cond $condition
                    foreach wanted $cond(in) {
                        if { [lsearch -exact $parts(methods) $wanted] >= 0 } {
                            set holds 1
                            break
                        }
                    }
                }
                query.name - query.value {
                    call /__partition__/MIDEYE_SHIELD_FILTER::_STORE_REQUEST_PART parts $uri query_a
                    call /__partition__/MIDEYE_SHIELD_FILTER::_STORE_REQUEST_PART parts $uri query_b
                    if { $type eq "query.name" } {
                        set holds [call /__partition__/MIDEYE_SHIELD_FILTER::_HAS_NAME $condition [list $parts(query_a) $parts(query_b)]]
                    } else {
                        set holds [call /__partition__/MIDEYE_SHIELD_FILTER::_HAS_VALUE $condition [list $parts(query_a) $parts(query_b)]]
                    }
                }
                cookie.name - cookie.value {
                    call /__partition__/MIDEYE_SHIELD_FILTER::_STORE_REQUEST_PART parts $uri cookies_a
                    call /__partition__/MIDEYE_SHIELD_FILTER::_STORE_REQUEST_PART parts $uri cookies_b
                    if { $type eq "cookie.name" } {
                        set holds [call /__partition__/MIDEYE_SHIELD_FILTER::_HAS_NAME $condition [list $parts(cookies_a) $parts(cookies_b)]]
                    } else {
                        set holds [call /__partition__/MIDEYE_SHIELD_FILTER::_HAS_VALUE $condition [list $parts(cookies_a) $parts(cookies_b)]]
                    }
                }
                header.name - header.value {
                    call /__partition__/MIDEYE_SHIELD_FILTER::_STORE_REQUEST_PART parts $uri headers
                    if { $type eq "header.name" } {
                        set holds [call /__partition__/MIDEYE_SHIELD_FILTER::_HAS_NAME $condition [list $parts(headers)]]
                    } else {
                        set holds [call /__partition__/MIDEYE_SHIELD_FILTER::_HAS_VALUE $condition [list $parts(headers)]]
                    }
                }
                default {
                    set holds 0
                }
            }
            if { !$holds } {
                break
            }
        }
        if { !$holds } {
            continue
        }
        foreach condition $rates {
            if { ![info exists source] } {
                set source [call /__partition__/MIDEYE_SHIELD_COMMON::_BUILD_RATE_SOURCE [IP::client_addr]]
            }
            array unset cond
            array set cond $condition
            if { ![call /__partition__/MIDEYE_SHIELD_FILTER::_COUNT_RATE_AND_CHECK [lindex $rule 0] $cond(over) $cond(seconds) $source $now] } {
                set holds 0
                break
            }
        }
        if { $holds } {
            lappend matches [list [lindex $rule 0] [lindex $rule 1]]
        }
    }
    return $matches
}

# ---------------------------------------------------------------------------
# proc: READ_AND_BUILD_CANDIDATES
#
# {resolved waypoints overflow} of the request, for its target uri as bytes.
# The headers are read only when one may be X-Original-URL or X-Rewrite-URL.
# HTTP_REQUEST tests the names with -nocase, which matches at least what this fold does.
# ---------------------------------------------------------------------------
proc READ_AND_BUILD_CANDIDATES { uri } {
    set method [call /__partition__/MIDEYE_SHIELD_FILTER::_BUILD_BYTE_STRING [HTTP::method]]
    set headers [list]
    if { [regexp {x[-._ ](original|rewrite)[-._ ]url} [string map $static::MIDEYE_SHIELD_fold_ascii_map [HTTP::header names]]] } {
        set headers [call /__partition__/MIDEYE_SHIELD_FILTER::_READ_REQUEST_HEADERS]
    }
    return [call /__partition__/MIDEYE_SHIELD_FILTER::_BUILD_CANDIDATE_PATHS $method $uri $headers]
}

# ---------------------------------------------------------------------------
# proc: _REFUSE_REQUEST
#
# Answers the request 403 and counts it. On HTTP/1.x the answer closes the
# connection and stops later iRules' HTTP_REQUEST, whose request reads would
# reset it; HTTP/2 keeps its connection, so it is left as before. A version
# that cannot be read is not HTTP/1.x.
# ---------------------------------------------------------------------------
proc _REFUSE_REQUEST {} {
    set http_version ""
    catch { set http_version [HTTP::version] }
    if { [string match "1.*" $http_version] } {
        HTTP::respond 403 content "" noserver Connection close
        catch { event HTTP_REQUEST disable }
    } else {
        HTTP::respond 403 content "" noserver
    }
    call /__partition__/MIDEYE_SHIELD_VPATCH::_COUNT_VPATCH stat_vp_refused
}

# ---------------------------------------------------------------------------
# proc: APPLY_MATCHES
#
# Counts the Monitor matches once and answers 403 once for any Block match,
# then counts that, and counts each match for the hit report. 1 when it
# answered. matches is {{id mode} ...}. A Block match of a demoted rule, or one
# that trips the breaker, counts as Monitor.
# ---------------------------------------------------------------------------
proc APPLY_MATCHES { now matches } {
    set monitored 0
    set refused 0
    set handled [list]
    foreach match $matches {
        set mode [lindex $match 1]
        if { $mode eq "block" } {
            if { [catch { call /__partition__/MIDEYE_SHIELD_FILTER::COUNT_HIT_AND_DEMOTE_RULE $now [lindex $match 0] } demoted] } {
                set demoted 1
                catch { call /__partition__/MIDEYE_SHIELD_VPATCH::_COUNT_VPATCH stat_vp_breaker_errors }
                catch { call /__partition__/MIDEYE_SHIELD_COMMON::_LOG_THROTTLED vp_breaker_hit_error warning "virtual patching: a Block match passed in Monitor after a breaker error" }
            }
            if { $demoted } {
                set mode monitor
            }
        }
        lappend handled [list [lindex $match 0] $mode]
        if { $static::MIDEYE_SHIELD_log_debug == 1 } {
            call /__partition__/MIDEYE_SHIELD_COMMON::LOG_DEBUG "virtual patching: rule [lindex $match 0] matched in $mode"
        }
        if { $mode eq "block" } {
            set refused 1
        } else {
            set monitored 1
        }
    }
    if { $monitored } {
        call /__partition__/MIDEYE_SHIELD_VPATCH::_COUNT_VPATCH stat_vp_monitor_matched
    }
    if { $refused } {
        call /__partition__/MIDEYE_SHIELD_FILTER::_REFUSE_REQUEST
    }
    set handled_count 0
    if { $handled ne "" && [catch { call /__partition__/MIDEYE_SHIELD_VPATCH::_COUNT_REPORT_MATCHES $handled [IP::client_addr] handled_count }] } {
        catch { call /__partition__/MIDEYE_SHIELD_COMMON::_COUNT_LOST_COUNTERS [expr { [llength $handled] - $handled_count }] }
    }
    return $refused
}

# ---------------------------------------------------------------------------
# proc: DECODE_EVALUATE_AND_APPLY
#
# The check of a request that left the fast path: decodes its candidate paths
# (reading routing headers), counts an overflow, evaluates the rules and
# applies the matches. uri is bytes. A path over 2048 bytes (the part before the
# first ?) is not decoded: its work grows with its length, so it counts as an
# overflow. A request whose waypoints overflow is not evaluated: with a Block
# rule that has a path condition it gets 403, with a Monitor rule that has one
# it counts as a Monitor match, and with none it is evaluated as any other.
# 1 when it answered.
# ---------------------------------------------------------------------------
proc DECODE_EVALUATE_AND_APPLY { now uri } {
    set path_end [string first "?" $uri]
    if { $path_end < 0 } { set path_end [string length $uri] }
    if { $path_end > 2048 } {
        set found [list [list] [list] 1]
    } else {
        set found [call /__partition__/MIDEYE_SHIELD_FILTER::READ_AND_BUILD_CANDIDATES $uri]
    }
    if { [lindex $found 2] > 0 } {
        call /__partition__/MIDEYE_SHIELD_VPATCH::_COUNT_VPATCH stat_vp_path_overflow
        # The waypoints that matter may be the ones not built, so the kept ones decide nothing. The held index
        # has only rules with a path condition, and vp_idx_blocks only when one of them is an effective Block.
        # This is no rule match: no rule id, no breaker count.
        if { [info exists static::MIDEYE_SHIELD_vp_idx_blocks] } {
            call /__partition__/MIDEYE_SHIELD_FILTER::_REFUSE_REQUEST
            return 1
        }
        if { [info exists static::MIDEYE_SHIELD_vp_idx_rules] } {
            call /__partition__/MIDEYE_SHIELD_VPATCH::_COUNT_VPATCH stat_vp_monitor_matched
            return 0
        }
    }
    return [call /__partition__/MIDEYE_SHIELD_FILTER::APPLY_MATCHES $now [call /__partition__/MIDEYE_SHIELD_FILTER::READ_AND_EVALUATE_REQUEST $now $uri [lindex $found 0] [lindex $found 1]]]
}
