# =============================================================================
# iRule   : MIDEYE_SHIELD_TRAFFIC
# Version : 0.3.17
# Author  : Mideye
# Date    : 2026-12-10
#
# Purpose
# -------
# This iRule reports TLS and HTTP client fingerprints for all traffic reaching
# a protected Virtual Server, not only for authentication attempts. JA3 and JA4
# are computed from the raw ClientHello; a client's first HTTP request also
# reports its shape, again at most every five minutes, and its other requests on
# any connection only what can differ, with the JA4 that names it. An event
# is built in HTTP_REQUEST and reported when the response arrives, carrying
# the status the origin answered with, inside httpContext: a 404 tells a probe
# from a request the application serves.
#
# After the API rejects that event shape, MIDEYE_SHIELD_COMMON sets the session
# table key MIDEYE_SHIELD_TRAFFIC_OLD_SHAPE for a while, and events then keep
# the earlier shape: the path in destination, no host, and the User-Agent as
# an object.
#
# Apply this iRule where the client speaks first - TLS, and HTTP over it.
# CLIENT_ACCEPTED collects the handshake, which holds the serverside connection
# back until the client sends, so a server-first protocol (SSH, SMTP, FTP)
# hangs until the TCP profile times it out. It also attaches to a plain-HTTP
# Virtual Server, where the event has no tlsContext.
#
# Reporting is on by default and can be turned off in the iApp. That stops the
# traffic events only: virtual patching still runs on the Virtual Servers ticked
# for it, so the iRule is not inert. Another iRule on the Virtual Server that
# releases the handshake before CLIENT_DATA reads it (none of ours does) leaves
# the events without a TLS fingerprint; the connection logs one warning.
#
# See docs/traffic-intelligence.md for the event shape and the design notes.
#
#
# Privacy
# -------
# Header NAMES are reported in the order the client sent them, header VALUES
# only for Host, Accept-Language, User-Agent, Sec-CH-UA, Sec-CH-UA-Mobile,
# Sec-CH-UA-Platform, Signature-Agent, Signature-Input and Signature. The
# Host and the request target are reported, the query string included, and headers in
# traffic_forbidden_headers not at all. Nor is a header whose name is not an
# RFC 9110 token: the Shield API would reject it, and with it the whole batch.
# The full event also carries the IP TTL, the TCP round-trip time and the time
# from the ClientHello to the first request of the client's connection. An event
# in the new shape carries a hash of the APM session cookie (MRHSession), never
# the cookie itself. Each event names the Virtual Server the request came through.
# docs/traffic-intelligence.md lists everything that leaves the device.
#
#
# Dependencies - iRules (call targets)
# -------------------------------------
#   /__partition__/MIDEYE_SHIELD_TRAFFIC_LIB
#       Library rule holding all procs of this rule: ENQUEUE_TRAFFIC,
#       REPORT_EVENT and the _-prefixed ones. It also carries the BSD notice for
#       the ClientHello parsing.
#
#   /__partition__/MIDEYE_SHIELD_COMMON
#       Shared library: _CIPHER_SUITE_MEMBER, _HOUSEKEEP, _JSON_ESCAPE,
#       _LOG_THROTTLED, _SENSOR_ID and LOG_*. Upstream 1.0.5's COMMON has
#       neither _LOG_THROTTLED nor _SENSOR_ID; each is called in a catch.
#
#   /__partition__/MIDEYE_SHIELD_EVENT_BUFFER
#       Library for the event buffers: _FLUSH_IF_DUE.
#
#   /__partition__/MIDEYE_SHIELD_SETTINGS
#       Not called. Its RULE_INIT declares the traffic_* settings.
#
#   /__partition__/MIDEYE_SHIELD_VPATCH
#       REFRESH_RULE_SET, reached at CLIENT_CLOSED for the rule-set refresh;
#       CLAIM_AND_SEND_DUE_REPORT, there too, for the hit report;
#       REBUILD_FILTER_INDEX and _COUNT_VPATCH, for the request check.
#
#   /__partition__/MIDEYE_SHIELD_FILTER
#       The request check's procs: APPLY_MATCHES, COUNT_EVALUATED_NETWORK,
#       DECODE_EVALUATE_AND_APPLY, READ_AND_EVALUATE_REQUEST,
#       _BUILD_BYTE_STRING, _FIND_CANDIDATE_RULES and _UPPER_CASE. HTTP_REQUEST
#       runs the check on the Virtual Servers COMMON's vpatch_vs lists.
#
#
# Dependencies - Session Table (subtable)
# ----------------------------------------
# "MIDEYE_SHIELD_TRAFFIC_SEEN" holds "<address> <JA4> <crc32 of User-Agent>"
# once the API has accepted that client's full fingerprint, until five
# minutes after it was queued. Its value is the second it ends.
#
# "MIDEYE_SHIELD_TRAFFIC" is the buffer of a COMMON before 0.9.26, which
# _DRAIN_SHARED_BUFFER empties.
#
# "MIDEYE_SHIELD" (COMMON's counters) gets stat_traffic_shed_conns,
# stat_traffic_shed_requests and stat_traffic_hello_refused, added to by
# _START_BUDGET_SECOND; and logged_traffic_shed, logged_traffic_request_setup,
# logged_traffic_request_capture, logged_traffic_response_capture and
# logged_traffic_close_report, set through COMMON's _LOG_THROTTLED to hold
# each warning to one in 10 seconds.
#
#
# Per-TMM state
# -------------
# Events wait in the buffer "MIDEYE_SHIELD_TRAFFIC" in MIDEYE_SHIELD_EVENT_BUFFER, one per TMM.
#
#   MIDEYE_SHIELD_tmm_seen(<key>)  Second this TMM's mark for a client ends
#   MIDEYE_SHIELD_tmm_seen_n       Marks inserted since they were last emptied
#   MIDEYE_SHIELD_tmm_mark(<n>)    "<end> <key>" of the full event queued as number <n>
#   MIDEYE_SHIELD_tmm_orph(<key>)  Present while a full event of <key> is queued and not yet
#                                  accepted; the numbers of the client's JA4-only events
#                                  queued behind it, dropped if that full event is lost
#   MIDEYE_SHIELD_tmm_orph_n       Inserts into the records since they were last emptied
#   MIDEYE_SHIELD_tmm_ti(sec)      Second the counts below belong to
#   MIDEYE_SHIELD_tmm_ti(max)      This TMM's budget for that second, 0 = no limit
#   MIDEYE_SHIELD_tmm_ti(conns)    Connections handled in full that second
#   MIDEYE_SHIELD_tmm_ti(reqs)     Requests that second that took from the request
#                                  count, past a connection's first, shed ones included
#   MIDEYE_SHIELD_tmm_ti(shed_conns), (shed_reqs)
#                                  What that second shed, added to the session
#                                  table's stat_traffic_shed_* counters by the next
#                                  connection or request that starts a second on this TMM
#   MIDEYE_SHIELD_tmm_ti(hello_refused)
#                                  ClientHellos that second not fingerprinted, added to
#                                  stat_traffic_hello_refused the same way
#   MIDEYE_SHIELD_tmm_ti_ip(<address>)
#                                  Second this TMM last handled <address> in full
#   MIDEYE_SHIELD_tmm_ti_ip_n      Addresses inserted since they were last emptied
#
# "MIDEYE_SHIELD_TRAFFIC_OLD_SHAPE", in the default table, is 1 while events
# keep the shape from before httpContext held the host and the request target.
# Each TMM reads it at most once a second, so a switch or its end reaches every
# TMM within a second. A TMM keeps its copy in two statics, written at runtime
# and never set in RULE_INIT, so a missing copy means "read now":
#   MIDEYE_SHIELD_traffic_tmm_old_shape         1 or 0, as that TMM last read it
#   MIDEYE_SHIELD_traffic_tmm_old_shape_second  The second of that read
# =============================================================================

when RULE_INIT {
    # MIDEYE_SHIELD_SETTINGS sets the switch, and may start later or be older: missing means off.
    if { ![info exists static::MIDEYE_SHIELD_traffic_enabled] } { set static::MIDEYE_SHIELD_traffic_enabled 0 }

    # Parsing limits, not iApp settings. The user-facing traffic_* settings are
    # declared in MIDEYE_SHIELD_SETTINGS' RULE_INIT.
    set static::MIDEYE_SHIELD_traffic_max_record 17408
    set static::MIDEYE_SHIELD_traffic_max_iter   256

    # The budget's state, created once: statics survive a reload and keep their counts.
    foreach ms_t_ti_f { sec max conns reqs shed_conns shed_reqs hello_refused } {
        if { ![info exists static::MIDEYE_SHIELD_tmm_ti($ms_t_ti_f)] } { set static::MIDEYE_SHIELD_tmm_ti($ms_t_ti_f) 0 }
    }
    unset ms_t_ti_f
    if { ![info exists static::MIDEYE_SHIELD_tmm_ti_ip_n] } { set static::MIDEYE_SHIELD_tmm_ti_ip_n 0 }

    # The 16 GREASE values (RFC 8701), each mapped to nothing, so one string map
    # drops them from a list of 4-hex entries.
    set static::MIDEYE_SHIELD_traffic_grease_map {0a0a {} 1a1a {} 2a2a {} 3a3a {} 4a4a {} 5a5a {} 6a6a {} 7a7a {} 8a8a {} 9a9a {} aaaa {} baba {} caca {} dada {} eaea {} fafa {}}

    # Byte bounds on one event. The batch settings count events, not bytes, and
    # header names come from the client, up to 256 bytes each. Without these,
    # one request within the HTTP profile's default limits could produce an
    # event past 16 kB.
    set static::MIDEYE_SHIELD_traffic_max_headers 2048
    set static::MIDEYE_SHIELD_traffic_max_event   8192

    # Never reported, not even by name. Cookie is absent on purpose: its
    # presence is a fingerprint ingredient. Of its values, only MRHSession is read, to hash it.
    set static::MIDEYE_SHIELD_traffic_forbidden_headers "authorization set-cookie x-api-key x-auth-token proxy-authorization x-csrf-token x-xsrf-token"
}

# ===========================================================================
# E V E N T S
# ===========================================================================

when CLIENT_ACCEPTED {
    # CLIENT_DATA reads this when another iRule's TCP::collect fires it.
    set ms_traffic_ch_pending 0

    # Only an explicit 1 reports; an unsubstituted placeholder stays silent.
    if { $static::MIDEYE_SHIELD_traffic_enabled == 1 } {
        # This TMM's budget: half of it for any client, the rest for an address
        # not handled in the last 300 seconds. A shed connection is not collected.
        set ms_t_ti_now [clock seconds]
        if { $static::MIDEYE_SHIELD_tmm_ti(sec) != $ms_t_ti_now } {
            call /__partition__/MIDEYE_SHIELD_TRAFFIC_LIB::_START_BUDGET_SECOND $ms_t_ti_now
        }
        if { $static::MIDEYE_SHIELD_tmm_ti(max) == 0 } {
            set ms_traffic_ch_pending 1
            TCP::collect
        } elseif { $static::MIDEYE_SHIELD_tmm_ti(conns) >= $static::MIDEYE_SHIELD_tmm_ti(max) } {
            # Whole budget used: shed without reading the address.
            set ms_traffic_shed 1
            incr static::MIDEYE_SHIELD_tmm_ti(shed_conns)
        } else {
            set ms_t_ti_ip [IP::client_addr]
            if { 2 * $static::MIDEYE_SHIELD_tmm_ti(conns) < $static::MIDEYE_SHIELD_tmm_ti(max)
                 || !([info exists static::MIDEYE_SHIELD_tmm_ti_ip($ms_t_ti_ip)]
                      && $ms_t_ti_now - $static::MIDEYE_SHIELD_tmm_ti_ip($ms_t_ti_ip) < 300) } {
                incr static::MIDEYE_SHIELD_tmm_ti(conns)
                set static::MIDEYE_SHIELD_tmm_ti_ip($ms_t_ti_ip) $ms_t_ti_now
                set ms_traffic_ch_pending 1
                TCP::collect
            } else {
                set ms_traffic_shed 1
                incr static::MIDEYE_SHIELD_tmm_ti(shed_conns)
            }
            unset ms_t_ti_ip
        }
        unset ms_t_ti_now
    }
}

when CLIENT_DATA {
    # Only act on the collection this iRule started.
    if { ![info exists ms_traffic_ch_pending] || $ms_traffic_ch_pending != 1 } {
        return
    }

    # A variable lives until the connection closes, so every exit unsets the
    # temporaries it set: they are memory held for each open connection.
    set ms_t_payload [TCP::payload]
    set ms_t_plen    [TCP::payload length]
    set ms_t_pos     0
    set ms_t_nrec    0
    set ms_t_body    ""
    set ms_t_state   ""

    # One handshake message may be spread over several records, as a client or a
    # middlebox can send it. The records are read from the start each time more
    # bytes arrive, because TCP::collect keeps what it has. States: wait (ask
    # for more), other (the first record is not a handshake), refuse (a hello
    # that will not be fingerprinted), done (the handshake message is complete).
    while { $ms_t_state eq "" } {
        if { $ms_t_plen < $ms_t_pos + 5 } {
            set ms_t_want  [expr { $ms_t_pos + 5 }]
            set ms_t_state wait
            break
        }
        binary scan $ms_t_payload @${ms_t_pos}cx2S ms_t_content_type ms_t_rlen
        set ms_t_end [expr { $ms_t_pos + 5 + ($ms_t_rlen & 0xffff) }]
        if { ($ms_t_content_type & 0xff) != 0x16 } {
            set ms_t_state [expr { $ms_t_nrec == 0 ? "other" : "refuse" }]
        } elseif { $ms_t_nrec >= 8 || $ms_t_end > $static::MIDEYE_SHIELD_traffic_max_record } {
            set ms_t_state refuse
        } elseif { $ms_t_plen < $ms_t_end } {
            set ms_t_want  $ms_t_end
            set ms_t_state wait
        } else {
            append ms_t_body [string range $ms_t_payload [expr { $ms_t_pos + 5 }] [expr { $ms_t_end - 1 }]]
            incr ms_t_nrec
            set ms_t_pos $ms_t_end
            if { [string length $ms_t_body] >= 4 } {
                binary scan $ms_t_body cH6 ms_t_hs_type ms_t_hs_len
                set ms_t_need [expr { 4 + [scan $ms_t_hs_len %x] }]
                if { ($ms_t_hs_type & 0xff) != 1 || $ms_t_need + 5 > $static::MIDEYE_SHIELD_traffic_max_record } {
                    set ms_t_state refuse
                } elseif { [string length $ms_t_body] >= $ms_t_need } {
                    set ms_t_state done
                }
            }
        }
    }

    if { $ms_t_state eq "wait" } {
        TCP::collect $ms_t_want
        unset -nocomplain ms_t_payload ms_t_plen ms_t_pos ms_t_nrec ms_t_body ms_t_state ms_t_want ms_t_content_type ms_t_rlen ms_t_end ms_t_hs_type ms_t_hs_len ms_t_need
        return
    }

    set ms_traffic_ch_pending 0

    # Plain HTTP or anything else that is not TLS is not a ClientHello: released, not counted.
    if { $ms_t_state eq "other" } {
        TCP::release
        unset -nocomplain ms_t_payload ms_t_plen ms_t_pos ms_t_nrec ms_t_body ms_t_state ms_t_content_type ms_t_rlen ms_t_end
        return
    }

    # The records were more than one: the parser gets one record of the same version.
    if { $ms_t_state eq "done" && $ms_t_nrec > 1 } {
        set ms_t_payload "[binary format c 0x16][string range $ms_t_payload 1 2][binary format S [string length $ms_t_body]]$ms_t_body"
        set ms_t_pos     [string length $ms_t_payload]
    }
    set ms_t_total_needed $ms_t_pos
    set ms_t_refused      [expr { $ms_t_state eq "refuse" }]

    # Everything between the collect and the release is caught: an error that
    # skipped TCP::release would leave TMM to reset the connection.
    if { !$ms_t_refused && [catch {
        set ms_t_hello [call /__partition__/MIDEYE_SHIELD_TRAFFIC_LIB::_PARSE_CLIENTHELLO $ms_t_payload $ms_t_total_needed]
        if { $ms_t_hello eq "" } {
            set ms_t_refused 1
        } else {
            foreach { ms_traffic_ja3 ms_traffic_ja4 ms_t_ver ms_traffic_alpn } [call /__partition__/MIDEYE_SHIELD_TRAFFIC_LIB::_FINGERPRINT_HELLO $ms_t_hello] break
            set ms_traffic_tls_version [call /__partition__/MIDEYE_SHIELD_TRAFFIC_LIB::_MAP_TLS_VERSION $ms_t_ver]
            call /__partition__/MIDEYE_SHIELD_COMMON::LOG_DEBUG "traffic-intel: fingerprint src=[IP::client_addr] ja3=$ms_traffic_ja3 ja4=$ms_traffic_ja4"
        }
    } ms_t_err] } {
        set ms_t_refused 1
        call /__partition__/MIDEYE_SHIELD_COMMON::LOG_DEBUG "traffic-intel: ClientHello capture failed -> '$ms_t_err'"
    }

    # A hello that is not fingerprinted is counted on this TMM; _START_BUDGET_SECOND adds it to the session table.
    if { $ms_t_refused } {
        catch { incr static::MIDEYE_SHIELD_tmm_ti(hello_refused) }
    }

    # The handshake time starts as the release passes the hello on.
    catch { set ms_traffic_hello_ms [clock clicks -milliseconds] }
    TCP::release
    unset -nocomplain ms_t_payload ms_t_plen ms_t_pos ms_t_nrec ms_t_body ms_t_state ms_t_content_type ms_t_rlen ms_t_end \
        ms_t_hs_type ms_t_hs_len ms_t_need ms_t_total_needed ms_t_refused ms_t_hello ms_t_ver ms_t_err
}

# Priority 100: the request is recorded before any iRule at the default priority answers it.
when HTTP_REQUEST priority 100 {
    if { $static::MIDEYE_SHIELD_traffic_enabled == 1 && ![info exists ms_traffic_shed] } {
        # The handshake time ends here, not in a CLIENTSSL_ event: TMOS checks events against the profiles at attach.
        if { [info exists ms_traffic_hello_ms] } {
            catch {
                # HTTP::request_num counts HTTP/2 streams (measured on TMOS 21.1); HTTP/3 is not timed.
                # APM's own URIs raise no HTTP_REQUEST here, so only request 1 on the connection is certain to follow the handshake.
                if { [string match {[12]*} [HTTP::version]] && [HTTP::request_num] == 1 } {
                    set ms_t_hs_ms [expr { [clock clicks -milliseconds] - $ms_traffic_hello_ms }]
                    # Whole milliseconds up to 60 s, else unknown: the API rejects the batch for anything else.
                    if { [string is integer -strict $ms_t_hs_ms] && $ms_t_hs_ms >= 0 && $ms_t_hs_ms <= 60000 } {
                        set ms_traffic_handshake_ms $ms_t_hs_ms
                    }
                }
            }
            unset -nocomplain ms_traffic_hello_ms ms_t_hs_ms
        }

        set ms_t_ti_skip 0
        set ms_t_ti_now [clock seconds]
        if { [catch {
            # Reaching a request with the collect still outstanding means another
            # iRule released it before CLIENT_DATA could parse the handshake.
            # Said once per connection, because the symptom is otherwise silence.
            if { [info exists ms_traffic_ch_pending] && $ms_traffic_ch_pending == 1 } {
                set ms_traffic_ch_pending 0
                call /__partition__/MIDEYE_SHIELD_COMMON::LOG_WARNING "traffic-intel: no ClientHello captured; another iRule on this Virtual Server released the handshake first"
            }

            # An event still held from the previous request means the box answered
            # that one itself (a redirect, a logon page, a block page), which fires
            # no HTTP_RESPONSE. It is reported now, without a status. Over HTTP/1.x
            # a response cannot still be on its way: TMM does not start the next
            # request until the previous one has been answered.
            if { [info exists ms_traffic_pend_ep] } {
                # Held by the previous rule version, which kept five variables.
                set ms_traffic_pend [list $ms_traffic_pend_ep \
                    [expr { [info exists ms_traffic_pend_hp] ? $ms_traffic_pend_hp : [list] }] \
                    $ms_traffic_pend_dp $ms_traffic_pend_src \
                    [expr { [info exists ms_traffic_pend_seen] ? $ms_traffic_pend_seen : "" }]]
                unset -nocomplain ms_traffic_pend_ep ms_traffic_pend_dp ms_traffic_pend_hp ms_traffic_pend_src ms_traffic_pend_seen
            }
            if { [info exists ms_traffic_pend] } {
                set ms_t_pend $ms_traffic_pend
                unset ms_traffic_pend
                call /__partition__/MIDEYE_SHIELD_TRAFFIC_LIB::REPORT_EVENT $ms_t_pend ""
            }

            # A full event is never counted, so a connection's first request is
            # reported. Each later one takes one from this second's count, the size
            # of the budget; past it no event is built.
            if { [info exists ms_traffic_reported] && $static::MIDEYE_SHIELD_tmm_ti(max) > 0 && [call /__partition__/MIDEYE_SHIELD_TRAFFIC_LIB::_TAKE_REQUEST_BUDGET $ms_t_ti_now] } {
                set ms_t_ti_skip 1
            }
        } ms_t_err] } {
            set ms_t_ti_skip 1
            call /__partition__/MIDEYE_SHIELD_TRAFFIC_LIB::_WARN_THROTTLED traffic_request_setup "traffic-intel: HTTP_REQUEST capture failed -> '$ms_t_err'"
        }

        if { $ms_t_ti_skip == 0 && [catch {
            set ms_t_ip [lindex [split [IP::client_addr] "%"] 0]
            set ms_t_now $ms_t_ti_now
            set ms_t_ts [clock format $ms_t_now -format {%Y-%m-%dT%H:%M:%S%z}]

            # The fingerprint and the header order cannot change within a
            # connection, so only the first request reports them. Later ones carry
            # the JA4, which joins them to it.
            set ms_t_full [expr { ![info exists ms_traffic_reported] }]

            # Nor across a client's connections, which a browser opens several of:
            # for five minutes after its full fingerprint, the JA4 names it too.
            # REPORT_EVENT marks the key; until then they all go in full.
            set ms_t_seen ""
            set ms_t_jkey ""
            if { $ms_t_full && [info exists ms_traffic_ja4] && $ms_traffic_ja4 ne "" } {
                # Its own catch, as each context has: a throw must not cost the event.
                # Read whole (the key must not change with a cap); the member reuses it, cut.
                catch { set ms_t_seen_ua [HTTP::header value "User-Agent"] }
                set ms_t_seen "$ms_t_ip $ms_traffic_ja4 [crc32 [expr { [info exists ms_t_seen_ua] ? $ms_t_seen_ua : "" }]]"
                if { [call /__partition__/MIDEYE_SHIELD_TRAFFIC_LIB::_FULL_SENT_RECENTLY $ms_t_seen] } {
                    set ms_t_full 0
                    set ms_t_jkey $ms_t_seen
                    set ms_t_seen ""
                    # No longer a full event, so it takes from the count as a later
                    # request does. Every HTTP/2 stream is a first request, because
                    # none finds ms_traffic_reported, so this is where they count.
                    if { $static::MIDEYE_SHIELD_tmm_ti(max) > 0 && [call /__partition__/MIDEYE_SHIELD_TRAFFIC_LIB::_TAKE_REQUEST_BUDGET $ms_t_ti_now] } {
                        set ms_t_ti_skip 1
                    }
                }
            }

            if { $ms_t_ti_skip == 0 } {
                # An API that rejected the new shape is sent the old one for a while.
                # A lookup that fails means the new shape. Each TMM reads the entry once
                # a second: a table lookup waits for the TMM that holds it. The second
                # is claimed before the lookup, so the requests that arrive while it
                # waits use the last copy, or the new shape when there is none.
                if { ![info exists static::MIDEYE_SHIELD_traffic_tmm_old_shape_second] || $static::MIDEYE_SHIELD_traffic_tmm_old_shape_second != $ms_t_now } {
                    set static::MIDEYE_SHIELD_traffic_tmm_old_shape_second $ms_t_now
                    set ms_t_old_shape 0
                    catch { set ms_t_old_shape [expr { [table lookup -notouch "MIDEYE_SHIELD_TRAFFIC_OLD_SHAPE"] eq "1" }] }
                    set static::MIDEYE_SHIELD_traffic_tmm_old_shape $ms_t_old_shape
                } elseif { [info exists static::MIDEYE_SHIELD_traffic_tmm_old_shape] } {
                    set ms_t_old_shape $static::MIDEYE_SHIELD_traffic_tmm_old_shape
                } else {
                    set ms_t_old_shape 0
                }

                # --- tlsContext (only when a TLS fingerprint was captured) ---
                set ms_t_tls ""
                if { [info exists ms_traffic_ja3] || [info exists ms_traffic_ja4] } {
                    set ms_t_tp [list]
                    if { [info exists ms_traffic_ja4] && $ms_traffic_ja4 ne "" } {
                        lappend ms_t_tp "\"ja4\":\"$ms_traffic_ja4\""
                    }
                    if { $ms_t_full } {
                        if { [info exists ms_traffic_tls_version] && $ms_traffic_tls_version ne "" } {
                            lappend ms_t_tp "\"version\":\"$ms_traffic_tls_version\""
                        }
                        if { [info exists ms_traffic_ja3] && $ms_traffic_ja3 ne "" } {
                            lappend ms_t_tp "\"ja3\":\"$ms_traffic_ja3\""
                        }
                        if { [info exists ms_traffic_alpn] && $ms_traffic_alpn ne "" } {
                            set ms_t_ae [call /__partition__/MIDEYE_SHIELD_COMMON::_JSON_ESCAPE [string range $ms_traffic_alpn 0 15]]
                            lappend ms_t_tp "\"alpn\":\"$ms_t_ae\""
                        }
                        # Own catch: a COMMON without the proc, or a throw, loses only the cipher.
                        if { ![catch { set ms_t_csm [call /__partition__/MIDEYE_SHIELD_COMMON::_CIPHER_SUITE_MEMBER] }] && $ms_t_csm ne "" } {
                            lappend ms_t_tp $ms_t_csm
                        }
                        # New shape only: the old shape keeps tlsContext, and an API from before it rejects the field.
                        if { !$ms_t_old_shape && [info exists ms_traffic_handshake_ms] } {
                            lappend ms_t_tp "\"handshakeMs\":$ms_traffic_handshake_ms"
                        }
                    }
                    if { [llength $ms_t_tp] > 0 } {
                        set ms_t_tls "\"tlsContext\":\{[join $ms_t_tp ,]\}"
                    }
                }

                # --- tcpContext (full event, new shape only: the old one may predate it) ---
                set ms_t_tcp ""
                if { $ms_t_full && !$ms_t_old_shape } {
                    set ms_t_tcpp [list]
                    set ms_t_ttl ""
                    catch { set ms_t_ttl [IP::ttl] }
                    # A decimal in range only: one bad value costs the API's whole batch.
                    if { [regexp {^[1-9][0-9]{0,2}$} $ms_t_ttl] && $ms_t_ttl <= 255 } {
                        lappend ms_t_tcpp "\"ttl\":$ms_t_ttl"
                    }
                    # TCP::rtt counts 1/32 ms. Only a plain integer from 1 to 60 s goes: 0 means unknown.
                    set ms_t_rtt ""
                    catch { set ms_t_rtt [TCP::rtt] }
                    if { [scan $ms_t_rtt %d ms_t_rtt32] == 1 && $ms_t_rtt32 eq $ms_t_rtt && $ms_t_rtt32 >= 1 && $ms_t_rtt32 <= 1920000 } {
                        set ms_t_rtt_ms [format %.1f [expr { $ms_t_rtt32 / 32.0 }]]
                        lappend ms_t_tcpp "\"rttMs\":$ms_t_rtt_ms"
                    }
                    if { [llength $ms_t_tcpp] > 0 } {
                        set ms_t_tcp "\"tcpContext\":\{[join $ms_t_tcpp ,]\}"
                    }
                }

                # --- httpContext (host, uri, method, User-Agent, ordered header names, version) ---
                # Each context has its own catch: an error loses the rest of that
                # context, not the event.
                set ms_t_hp [list]
                if { [catch {
                    if { !$ms_t_old_shape } {
                        # Read before the method, each in its own catch: a throw costs only that member.
                        set ms_t_host ""
                        catch { set ms_t_host [HTTP::host] }
                        if { $ms_t_host ne "" } {
                            set ms_t_he [call /__partition__/MIDEYE_SHIELD_COMMON::_JSON_ESCAPE [string range $ms_t_host 0 255]]
                            lappend ms_t_hp "\"host\":\"$ms_t_he\""
                        }
                        set ms_t_uri ""
                        # A throw while blanking leaves uri empty: the raw query is never sent. The cut bounds the loop.
                        # It is wider than the 959 kept below because blanking shortens the target: equal cuts would drop names that fit.
                        catch {
                            if { [info exists static::MIDEYE_SHIELD_traffic_blank_query_values] && $static::MIDEYE_SHIELD_traffic_blank_query_values == 1 } {
                                set ms_t_uri [call /__partition__/MIDEYE_SHIELD_TRAFFIC_LIB::_BLANK_QUERY_VALUES [string range [HTTP::uri] 0 2047]]
                            } else {
                                set ms_t_uri [HTTP::uri]
                            }
                        }
                        # Cut at 960: the slim event keeps room for the widest address, sensor id and Virtual Server name.
                        if { $ms_t_uri ne "" } {
                            set ms_t_ure [call /__partition__/MIDEYE_SHIELD_COMMON::_JSON_ESCAPE [string range $ms_t_uri 0 959]]
                            lappend ms_t_hp "\"uri\":\"$ms_t_ure\""
                        }
                    }
                    set ms_t_method [HTTP::method]
                    if { $ms_t_method ne "" } {
                        set ms_t_me [call /__partition__/MIDEYE_SHIELD_COMMON::_JSON_ESCAPE [string range $ms_t_method 0 15]]
                        lappend ms_t_hp "\"method\":\"$ms_t_me\""
                    }
                    if { $ms_t_full && [HTTP::header exists "User-Agent"] } {
                        if { ![info exists ms_t_seen_ua] } {
                            set ms_t_seen_ua [HTTP::header value "User-Agent"]
                        }
                        set ms_t_ua [string range $ms_t_seen_ua 0 4095]
                        if { $ms_t_ua ne "" } {
                            set ms_t_ue [call /__partition__/MIDEYE_SHIELD_COMMON::_JSON_ESCAPE $ms_t_ua]
                            if { $ms_t_old_shape } {
                                lappend ms_t_hp "\"userAgent\":\{\"rawValue\":\"$ms_t_ue\"\}"
                            } else {
                                lappend ms_t_hp "\"userAgent\":\"$ms_t_ue\""
                            }
                        }
                    }
                    if { $ms_t_full } {
                        set ms_t_hitems [list]
                        set ms_t_hcount 0
                        set ms_t_hbytes 0
                        foreach ms_t_name [HTTP::header names] {
                            # Two bounds: the count, and the bytes those names cost once
                            # escaped. Truncating keeps the leading order, which is where
                            # the fingerprint lives.
                            if { $ms_t_hcount >= 100 || $ms_t_hbytes >= $static::MIDEYE_SHIELD_traffic_max_headers } { break }
                            # Only an RFC 9110 token: the API reads a name from its Latin-1 form and rejects
                            # the whole batch for a forbidden one that form spells (U+212A lowercases to k).
                            if { ![regexp {^[-!#$%&'*+.^_`|~0-9A-Za-z]+$} $ms_t_name] } { continue }
                            if { [lsearch -exact $static::MIDEYE_SHIELD_traffic_forbidden_headers [string tolower $ms_t_name]] >= 0 } { continue }
                            set ms_t_ne [call /__partition__/MIDEYE_SHIELD_COMMON::_JSON_ESCAPE [string range $ms_t_name 0 255]]
                            set ms_t_hval ""
                            set ms_t_cap [call /__partition__/MIDEYE_SHIELD_TRAFFIC_LIB::_HEADER_VALUE_CAP $ms_t_name]
                            if { $ms_t_cap ne "" } {
                                set ms_t_hval [call /__partition__/MIDEYE_SHIELD_COMMON::_JSON_ESCAPE \
                                    [string range [HTTP::header value $ms_t_name] 0 $ms_t_cap]]
                            }
                            # The new shape leaves out a value it does not report.
                            if { $ms_t_old_shape || $ms_t_cap ne "" } {
                                set ms_t_hitem "\{\"name\":\"$ms_t_ne\",\"value\":\"$ms_t_hval\"\}"
                            } else {
                                set ms_t_hitem "\{\"name\":\"$ms_t_ne\"\}"
                            }
                            lappend ms_t_hitems $ms_t_hitem
                            incr ms_t_hbytes [string length $ms_t_hitem]
                            incr ms_t_hcount
                        }
                        if { [llength $ms_t_hitems] > 0 } {
                            lappend ms_t_hp "\"headers\":\[[join $ms_t_hitems ,]\]"
                        }
                        set ms_t_hv [call /__partition__/MIDEYE_SHIELD_TRAFFIC_LIB::_MAP_HTTP_VERSION [HTTP::version]]
                        if { $ms_t_hv ne "" } {
                            lappend ms_t_hp "\"httpVersion\":\"$ms_t_hv\""
                        }
                    }
                } ms_t_herr] } {
                    call /__partition__/MIDEYE_SHIELD_COMMON::LOG_DEBUG "traffic-intel: httpContext cut short -> '$ms_t_herr'"
                }
                # The old shape puts the status in destination, so its httpContext is complete here;
                # the new shape's gets the status in REPORT_EVENT.
                set ms_t_http ""
                if { $ms_t_old_shape && [llength $ms_t_hp] > 0 } {
                    set ms_t_http "\"httpContext\":\{[join $ms_t_hp ,]\}"
                    set ms_t_hp [list]
                }

                # --- destination: the Virtual Server names the service; the old shape adds the path (no query) ---
                set ms_t_dp [list]
                # Cut at 256, the API's limit.
                catch {
                    set ms_t_vs [virtual name]
                    if { $ms_t_vs ne "" } {
                        set ms_t_ve [call /__partition__/MIDEYE_SHIELD_COMMON::_JSON_ESCAPE [string range $ms_t_vs 0 255]]
                        lappend ms_t_dp "\"application\":\{\"id\":\"$ms_t_ve\"\}"
                    }
                }
                if { $ms_t_old_shape && [catch {
                    # A request-target that is not origin-form - "GET http://h/", "GET *",
                    # a scanner's junk - makes HTTP::path throw (F5 ID 1407885). The
                    # event then goes without a path.
                    set ms_t_path ""
                    catch { set ms_t_path [HTTP::path] }
                    if { $ms_t_path ne "" } {
                        set ms_t_pe [call /__partition__/MIDEYE_SHIELD_COMMON::_JSON_ESCAPE [string range $ms_t_path 0 1023]]
                        lappend ms_t_dp "\"resource\":\{\"id\":\"$ms_t_pe\"\}"
                    }
                } ms_t_derr] } {
                    call /__partition__/MIDEYE_SHIELD_COMMON::LOG_DEBUG "traffic-intel: destination cut short -> '$ms_t_derr'"
                }
                # --- source (which sensor observed this) ---
                # A BIG-IP is always an enforcement point, so the type is not a setting.
                set ms_t_src ""
                # Upstream 1.0.5's COMMON has no _SENSOR_ID: the event goes without source, unattributed.
                set ms_t_sid ""
                catch { set ms_t_sid [call /__partition__/MIDEYE_SHIELD_COMMON::_SENSOR_ID] }
                if { $ms_t_sid ne "" } {
                    set ms_t_sie [call /__partition__/MIDEYE_SHIELD_COMMON::_JSON_ESCAPE [string range $ms_t_sid 0 255]]
                    set ms_t_src "\"source\":\{\"id\":\"$ms_t_sie\",\"type\":\"enforcement_point\"\}"
                }

                # The Shield API requires at least one context, and source is not one.
                # An if, not a return: a return inside catch reads as an error below.
                if { $ms_t_tls ne "" || $ms_t_http ne "" || [llength $ms_t_hp] > 0 || [llength $ms_t_dp] > 0 } {
                    set ms_t_ep [list]
                    lappend ms_t_ep "\"ipAddress\":\"$ms_t_ip\""
                    lappend ms_t_ep "\"observedAt\":\"$ms_t_ts\""
                    if { $ms_t_tls  ne "" } { lappend ms_t_ep $ms_t_tls }
                    if { $ms_t_tcp ne "" } { lappend ms_t_ep $ms_t_tcp }
                    # Hashed only for an event the new shape sends. The cookie is a live credential: never kept, logged or sent.
                    if { !$ms_t_old_shape } {
                        catch {
                            set ms_t_mrh [HTTP::cookie value "MRHSession"]
                            # Hex only: APM's logout sets placeholders such as "deleted", which would give unrelated requests one key.
                            if { [string is xdigit -strict $ms_t_mrh] && [binary scan [sha256 $ms_t_mrh] H32 ms_t_sh] == 1 } {
                                lappend ms_t_ep "\"sessionHash\":\"$ms_t_sh\""
                            }
                        }
                    }
                    if { $ms_t_http ne "" } { lappend ms_t_ep $ms_t_http }

                    # Held for HTTP_RESPONSE to add the status. If no response comes,
                    # the next request or CLIENT_CLOSED reports it without one.
                    # HTTP/2 and later give each stream its own copy of the
                    # connection's variables, so nothing held here survives into the
                    # response, the close or the next stream: there it goes now,
                    # without a status. A version that cannot be read goes now too.
                    set ms_t_hold 0
                    catch { set ms_t_hold [string match "1.*" [HTTP::version]] }
                    set ms_t_pend [list $ms_t_ep $ms_t_hp $ms_t_dp $ms_t_src $ms_t_seen $ms_t_jkey]
                    if { $ms_t_hold } {
                        set ms_traffic_pend $ms_t_pend
                    } else {
                        call /__partition__/MIDEYE_SHIELD_TRAFFIC_LIB::REPORT_EVENT $ms_t_pend ""
                    }

                    # Set only once the event is built, so after an error the next
                    # request tries the full shape again. An event later dropped as
                    # oversized still counts: retrying it every request is what the
                    # bound prevents.
                    set ms_traffic_reported 1
                }
            }
        } ms_t_err] } {
            # The whole event is lost, so this is a warning.
            call /__partition__/MIDEYE_SHIELD_TRAFFIC_LIB::_WARN_THROTTLED traffic_request_capture "traffic-intel: HTTP_REQUEST capture failed -> '$ms_t_err'"
        }

        # Outside the catch, so an error cannot skip it. What the response needs
        # is held in ms_traffic_pend.
        unset -nocomplain ms_t_pend ms_t_ip ms_t_now ms_t_ts ms_t_full ms_t_seen ms_t_jkey ms_t_seen_ua ms_t_tls ms_t_tp ms_t_ae ms_t_csm ms_t_old_shape \
            ms_t_tcp ms_t_tcpp ms_t_ttl ms_t_rtt ms_t_rtt32 ms_t_rtt_ms ms_t_hp ms_t_method ms_t_me ms_t_ua ms_t_ue ms_t_hitems ms_t_hcount \
            ms_t_hbytes ms_t_name ms_t_ne ms_t_hval ms_t_cap ms_t_hitem ms_t_hv ms_t_herr ms_t_http ms_t_dp ms_t_host ms_t_he ms_t_vs ms_t_ve ms_t_uri ms_t_ure \
            ms_t_path ms_t_pe ms_t_derr ms_t_src ms_t_sid ms_t_sie ms_t_ep ms_t_mrh ms_t_sh ms_t_hold ms_t_err ms_t_ti_skip ms_t_ti_now
    }
    # Virtual patching runs after the capture, in its own catch: neither side's error reaches the other.
    # No ticked Virtual Server (or an older COMMON without the list): the check costs this one test.
    if { [info exists static::MIDEYE_SHIELD_vp_idx_until] && [array size static::MIDEYE_SHIELD_vpatch_vs] } {
        # An unticked Virtual Server stops at this test. A name that cannot be read goes on and counts as an error.
        if { [catch { set ms_vp_vs [virtual name] }] || [info exists static::MIDEYE_SHIELD_vpatch_vs($ms_vp_vs)] } {
            set ms_vp_refused 0
            # Another iRule already answered: TMOS 21.1 throws on every request read after that, and nothing can pass unchecked.
            set ms_vp_ans 0
            catch { set ms_vp_ans [HTTP::has_responded] }
            if { !$ms_vp_ans && [catch {
                if { ![info exists ms_vp_vs] } { error "virtual name unreadable" }
                set ms_vp_now [clock seconds]
                if { $ms_vp_now < $static::MIDEYE_SHIELD_vp_idx_until || [call /__partition__/MIDEYE_SHIELD_VPATCH::REBUILD_FILTER_INDEX $ms_vp_now] } {
                    # Tcl 8.4's incr does not create the counter.
                    if { [catch { incr static::MIDEYE_SHIELD_vp_rep_evaluated }] } { set static::MIDEYE_SHIELD_vp_rep_evaluated 1 }
                    if { [info exists static::MIDEYE_SHIELD_vp_idx_blocks] && [catch {
                        # The network of a connection cannot change, so it is worked out once. A connection that began under an
                        # older rule version has no variable: it is worked out here, as the next request would.
                        if { [info exists ms_vpatch_net] } {
                            set ms_vp_seen $ms_vpatch_net
                        } else {
                            set ms_vp_seen "$ms_vp_vs [IP::client_addr]"
                            regexp {^[^ ]+ (?:[0-9]+\.[0-9]+\.[0-9]+\.|[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}:)} $ms_vp_seen ms_vp_seen
                            set ms_vpatch_net $ms_vp_seen
                        }
                        if { $ms_vp_now - $ms_vp_now % 900 != $static::MIDEYE_SHIELD_vp_brk_window \
                            || (![info exists static::MIDEYE_SHIELD_vp_brk_seen($ms_vp_seen)] \
                                && $static::MIDEYE_SHIELD_vp_brk_seen_n < $static::MIDEYE_SHIELD_vpatch_breaker_cap) } {
                            call /__partition__/MIDEYE_SHIELD_FILTER::COUNT_EVALUATED_NETWORK $ms_vp_now $ms_vp_seen
                        }
                    }] } {
                        catch { call /__partition__/MIDEYE_SHIELD_VPATCH::_COUNT_VPATCH stat_vp_breaker_errors }
                        catch { call /__partition__/MIDEYE_SHIELD_COMMON::_LOG_THROTTLED vp_breaker_count_error warning "virtual patching: a request was not counted for the breaker after an error" }
                    }
                    set ms_vp_uri [HTTP::uri]
                    # The fast path tests the part before the first ?, for a path that needs no decoding. The header names go
                    # unfolded: -nocase can only send a request down the slow path that the fold would have kept on this one.
                    set ms_vp_q [string first "?" $ms_vp_uri]
                    if { $ms_vp_q < 0 } { set ms_vp_path $ms_vp_uri } else { set ms_vp_path [string range $ms_vp_uri 0 [expr { $ms_vp_q - 1 }]] }
                    if { ![regexp {^(?:[^/]|$)|//|/\.|[^\x21-\x24\x26-\x3a\x3c-\x5b\x5d-\x7e]} $ms_vp_path] \
                        && ![regexp -nocase {x[-._ ](original|rewrite)[-._ ]url} [HTTP::header names]] } {
                        # The path passed the 0x21-0x7e class, so this is the ASCII fold.
                        set ms_vp_path [string tolower $ms_vp_path]
                        if { [llength [call /__partition__/MIDEYE_SHIELD_FILTER::_FIND_CANDIDATE_RULES [list $ms_vp_path] {}]] } {
                            set ms_vp_uri [call /__partition__/MIDEYE_SHIELD_FILTER::_BUILD_BYTE_STRING $ms_vp_uri]
                            if { [call /__partition__/MIDEYE_SHIELD_FILTER::_UPPER_CASE [HTTP::method]] ne "CONNECT" } {
                                set ms_vp_refused [call /__partition__/MIDEYE_SHIELD_FILTER::APPLY_MATCHES $ms_vp_now \
                                    [call /__partition__/MIDEYE_SHIELD_FILTER::READ_AND_EVALUATE_REQUEST $ms_vp_now $ms_vp_uri [list $ms_vp_path] {}]]
                            } else {
                                set ms_vp_refused [call /__partition__/MIDEYE_SHIELD_FILTER::DECODE_EVALUATE_AND_APPLY $ms_vp_now $ms_vp_uri]
                            }
                        }
                    } else {
                        set ms_vp_uri [call /__partition__/MIDEYE_SHIELD_FILTER::_BUILD_BYTE_STRING $ms_vp_uri]
                        set ms_vp_refused [call /__partition__/MIDEYE_SHIELD_FILTER::DECODE_EVALUATE_AND_APPLY $ms_vp_now $ms_vp_uri]
                    }
                }
            } ms_vp_err] } {
                catch { call /__partition__/MIDEYE_SHIELD_VPATCH::_COUNT_VPATCH stat_vp_eval_errors }
                catch { call /__partition__/MIDEYE_SHIELD_COMMON::_LOG_THROTTLED vp_filter_error warning "virtual patching: a request passed unchecked after an error" }
            }
            if { $ms_vp_refused } {
                # Same condition as the capture: a held event left by an earlier request is not a refusal of this one.
                catch {
                    if { $static::MIDEYE_SHIELD_traffic_enabled == 1 && ![info exists ms_traffic_shed] && [info exists ms_traffic_pend] } {
                        set ms_vp_pend $ms_traffic_pend
                        unset ms_traffic_pend
                        call /__partition__/MIDEYE_SHIELD_TRAFFIC_LIB::REPORT_EVENT $ms_vp_pend 403
                    }
                }
            }
            # Only a checked request set the rest; ms_vp_now is the first of them.
            if { [info exists ms_vp_now] } {
                unset -nocomplain ms_vp_now ms_vp_uri ms_vp_q ms_vp_path ms_vp_seen ms_vp_pend
            }
            unset -nocomplain ms_vp_err ms_vp_refused ms_vp_ans
        }
        unset -nocomplain ms_vp_vs
    }
}

when HTTP_RESPONSE {
    if { $static::MIDEYE_SHIELD_traffic_enabled != 1 || [info exists ms_traffic_shed] } {
        return
    }

    if { [catch {
        # Only a response from the origin fires this, and over HTTP/1.x it
        # answers the request held. Nothing held: that request was reported
        # already, or this iRule never saw it.
        if { [info exists ms_traffic_pend_ep] } {
            # Held by the previous rule version, which kept five variables.
            set ms_traffic_pend [list $ms_traffic_pend_ep \
                [expr { [info exists ms_traffic_pend_hp] ? $ms_traffic_pend_hp : [list] }] \
                $ms_traffic_pend_dp $ms_traffic_pend_src \
                [expr { [info exists ms_traffic_pend_seen] ? $ms_traffic_pend_seen : "" }]]
            unset -nocomplain ms_traffic_pend_ep ms_traffic_pend_dp ms_traffic_pend_hp ms_traffic_pend_src ms_traffic_pend_seen
        }
        if { [info exists ms_traffic_pend] } {
            set ms_t_pend $ms_traffic_pend
            unset ms_traffic_pend

            # An error here loses only the status. Exactly three digits: the
            # API rejects the batch for a value that is not JSON (0x1F4, +404).
            set ms_t_status ""
            catch { set ms_t_status [HTTP::status] }
            if { ![regexp {^[1-5][0-9][0-9]$} $ms_t_status] } {
                set ms_t_status ""
            }
            call /__partition__/MIDEYE_SHIELD_TRAFFIC_LIB::REPORT_EVENT $ms_t_pend $ms_t_status
        }
    } ms_t_err] } {
        call /__partition__/MIDEYE_SHIELD_TRAFFIC_LIB::_WARN_THROTTLED traffic_response_capture "traffic-intel: HTTP_RESPONSE capture failed -> '$ms_t_err'"
    }
    unset -nocomplain ms_t_pend ms_t_status ms_t_err
}

when CLIENT_CLOSED {
    if { [catch {
        set ms_vp_now [clock seconds]
        if { ![info exists static::MIDEYE_SHIELD_vp_next_due] || $ms_vp_now >= $static::MIDEYE_SHIELD_vp_next_due \
            || $static::MIDEYE_SHIELD_vp_next_due - $ms_vp_now > $static::MIDEYE_SHIELD_vpatch_poll_interval + $static::MIDEYE_SHIELD_vpatch_poll_jitter } {
            call /__partition__/MIDEYE_SHIELD_VPATCH::REFRESH_RULE_SET
        } elseif { $static::MIDEYE_SHIELD_vpatch_in_use == 1 } {
            if { ![info exists static::MIDEYE_SHIELD_tmm_second] || $ms_vp_now != $static::MIDEYE_SHIELD_tmm_second } {
                if { [catch { call /__partition__/MIDEYE_SHIELD_COMMON::_HOUSEKEEP $ms_vp_now }] } {
                    catch { call /__partition__/MIDEYE_SHIELD_COMMON::_LOG_THROTTLED vp_filter_housekeeping warning "virtual patching: the close housekeeping failed" }
                }
            }
            # 3930 is above the longest wait the claim sets (3600 s): a larger one means the clock stepped back.
            if { ![info exists static::MIDEYE_SHIELD_vp_rep_due] || $ms_vp_now >= $static::MIDEYE_SHIELD_vp_rep_due \
                || $static::MIDEYE_SHIELD_vp_rep_due - $ms_vp_now > 3930 } {
                if { [catch { call /__partition__/MIDEYE_SHIELD_VPATCH::CLAIM_AND_SEND_DUE_REPORT $ms_vp_now }] } {
                    catch { call /__partition__/MIDEYE_SHIELD_COMMON::_LOG_THROTTLED vp_filter_close warning "virtual patching: the close check failed" }
                }
            }
        }
    } ms_vp_err] } {
        call /__partition__/MIDEYE_SHIELD_COMMON::LOG_DEBUG "virtual patching: refresh failed -> '$ms_vp_err'"
    }
    unset -nocomplain ms_vp_err ms_vp_now

    if { $static::MIDEYE_SHIELD_traffic_enabled != 1 || [info exists ms_traffic_shed] } {
        return
    }

    # A request abandoned before its response is reported without a status.
    if { [info exists ms_traffic_pend_ep] } {
        # Held by the previous rule version, which kept five variables.
        set ms_traffic_pend [list $ms_traffic_pend_ep \
            [expr { [info exists ms_traffic_pend_hp] ? $ms_traffic_pend_hp : [list] }] \
            $ms_traffic_pend_dp $ms_traffic_pend_src \
            [expr { [info exists ms_traffic_pend_seen] ? $ms_traffic_pend_seen : "" }]]
        unset -nocomplain ms_traffic_pend_ep ms_traffic_pend_dp ms_traffic_pend_hp ms_traffic_pend_src ms_traffic_pend_seen
    }
    if { [info exists ms_traffic_pend] } {
        set ms_t_pend $ms_traffic_pend
        unset ms_traffic_pend
        if { [catch {
            call /__partition__/MIDEYE_SHIELD_TRAFFIC_LIB::REPORT_EVENT $ms_t_pend ""
        } ms_t_err] } {
            call /__partition__/MIDEYE_SHIELD_TRAFFIC_LIB::_WARN_THROTTLED traffic_close_report "traffic-intel: CLIENT_CLOSED report failed -> '$ms_t_err'"
        }
    }

    # The batch is normally sent here: the sideband call is synchronous, and
    # nothing waits on a closing connection. Every close checks, so the last
    # partial batch goes out once traffic quiets down.
    if { [catch {
        set ms_t_sent [call /__partition__/MIDEYE_SHIELD_EVENT_BUFFER::_FLUSH_IF_DUE "MIDEYE_SHIELD_TRAFFIC" \
            $static::MIDEYE_SHIELD_traffic_batch_size \
            $static::MIDEYE_SHIELD_traffic_flush_interval \
            $static::MIDEYE_SHIELD_traffic_max_buffer]
        if { $ms_t_sent ne "" } {
            call /__partition__/MIDEYE_SHIELD_TRAFFIC_LIB::_FLUSHED $ms_t_sent
            if { [lindex $ms_t_sent 0] == 1 } {
                call /__partition__/MIDEYE_SHIELD_TRAFFIC_LIB::_DRAIN_SHARED_BUFFER
            }
        }
    } ms_t_err] } {
        call /__partition__/MIDEYE_SHIELD_COMMON::LOG_DEBUG "traffic-intel: deferred flush failed -> '$ms_t_err'"
    }
    unset -nocomplain ms_t_pend ms_t_sent ms_t_err
}
