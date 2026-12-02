# =============================================================================
# iRule   : MIDEYE_SHIELD_COMMON
# Version : 0.9.39
# Author  : Magnus Sandin, Valitron AB
# Date    : 2026-11-26
#
# Purpose
# -------
# The shared library for the Mideye Shield iRules: scoring, caching, the API
# client, event buffering and logging. The other Shield iRules reach it with
#   call /__partition__/MIDEYE_SHIELD_COMMON::<PROCNAME> <args>
# It handles no traffic events itself and is not attached to any Virtual
# Server.
#
# Every path that ends without a verdict - the API down, slow or rejecting,
# a full wait queue, an error - allows the connection. Shield fails open.
#
# The notes on configuration, scoring, locks, the session table and per-TMM
# state follow RULE_INIT in the source.
# =============================================================================

when RULE_INIT {
    # All Mideye Shield configuration settings are defined here as TCL static
    # variables in the "static::" namespace, with prefix "MIDEYE_SHIELD_" to
    # avoid collisions with any other iApp / iRule on the system.
    #
    # The __PLACEHOLDER__ tokens below are substituted by the Mideye Shield
    # iApp implementation block at deployment time with values entered by the
    # administrator in the iApp presentation form.
    #
    # NOTE: The iApp template generator script scans this block to discover
    # which settings exist. Every variable declared here MUST have a matching
    # entry in the iApp settings json (variables/labels/presentation) or the
    # generator will emit a warning.

    # Debug
    set static::MIDEYE_SHIELD_log_debug              "__log__debug__"

    # API Settings
    set static::MIDEYE_SHIELD_api_base_url           "__api__base_url__"
    set static::MIDEYE_SHIELD_api_client_id          "__api__client_id__"
    set static::MIDEYE_SHIELD_api_client_secret      "__api__client_secret__"
    set static::MIDEYE_SHIELD_api_scope              "__api__scope__"
    set static::MIDEYE_SHIELD_api_token_url          "__api__token_url__"
    set static::MIDEYE_SHIELD_api_timeout            "__api__timeout__"
    set static::MIDEYE_SHIELD_api_token_safeguard    "__api__token_safeguard__"
    set static::MIDEYE_SHIELD_api_down_cache_time    "__api__down_cache_time__"
    set static::MIDEYE_SHIELD_api_retry_after        "__api__retry_after__"

    # Behaviour flags
    set static::MIDEYE_SHIELD_disabled               "__behaviour__disabled__"
    set static::MIDEYE_SHIELD_dry_run                "__behaviour__dry_run__"
    set static::MIDEYE_SHIELD_vpatch_off             "__vpatch__off__"
    set static::MIDEYE_SHIELD_vpatch_monitor_only    "__vpatch__monitor_only__"
    set static::MIDEYE_SHIELD_vpatch_virtual_servers "__vpatch__virtual_servers__"

    # Score thresholds and cache TTLs
    set static::MIDEYE_SHIELD_score_hard_deny        "__score__hard_deny__"
    set static::MIDEYE_SHIELD_score_warn             "__score__warn__"
    set static::MIDEYE_SHIELD_score_cache_time       "__score__cache_time__"
    set static::MIDEYE_SHIELD_login_score_cache_time "__score__login_cache_time__"
    set static::MIDEYE_SHIELD_score_deny_cache_time  "__score__deny_cache_time__"

    # Pending queue and polling
    set static::MIDEYE_SHIELD_pending_max            "__pending__max__"
    set static::MIDEYE_SHIELD_pending_poll_interval  "__pending__poll_interval__"

    # Infrastructure
    set static::MIDEYE_SHIELD_dns                    "__infra__dns__"
    set static::MIDEYE_SHIELD_hssr_helper_vs         "__hssr_helper_vs__"

    # Hashing
    set static::MIDEYE_SHIELD_username_salt          "__hash__username_salt__"

    # Blocked-event reporting
    set static::MIDEYE_SHIELD_block_enabled          "__block__enabled__"
    set static::MIDEYE_SHIELD_block_batch_size       "__block__batch_size__"
    set static::MIDEYE_SHIELD_block_flush_interval   "__block__flush_interval__"
    set static::MIDEYE_SHIELD_block_max_buffer       "__block__max_buffer__"

    # Byte bound on one POST body, shared by both buffers. The batch settings
    # count events, never their size, so a full batch of large events reaches
    # 7.8 MB. Sized to clear the 1 MB body limit an ingress commonly defaults
    # to, which answers 413 without the batch surviving to be retried.
    set static::MIDEYE_SHIELD_max_batch_bytes        921600

    # Set means REPORT_AUTH_RESULT takes the client context: MIDEYE_SHIELD_APM checks it.
    set static::MIDEYE_SHIELD_signin_context         1

    # Client-fingerprint reporting
    set static::MIDEYE_SHIELD_traffic_enabled            "__traffic__enabled__"
    set static::MIDEYE_SHIELD_traffic_blank_query_values "__traffic__blank_query_values__"
    set static::MIDEYE_SHIELD_traffic_batch_size         "__traffic__batch_size__"
    set static::MIDEYE_SHIELD_traffic_flush_interval     "__traffic__flush_interval__"
    set static::MIDEYE_SHIELD_traffic_max_buffer         "__traffic__max_buffer__"
    set static::MIDEYE_SHIELD_traffic_sensor_id          "__traffic__sensor_id__"
    set static::MIDEYE_SHIELD_traffic_max_rate           "__traffic__max_rate__"
    # Not a form field; the iApp resolves it at deploy time.
    set static::MIDEYE_SHIELD_traffic_device_hostname "__device_hostname__"

    # The template version, stamped by the generator. Sent as the User-Agent
    # of every call to the API, so the version that runs on a device is known
    # without asking the device.
    set static::MIDEYE_SHIELD_iapp_version           "__iapp_version__"

    # The platform, also sent in the User-Agent: the TMOS version, build and
    # provisioned modules the iApp read when it was configured, and the TMOS
    # version that runs now. RULE_INIT runs again when TMM starts, so after an
    # upgrade the last is the new version before any reconfigure. osVersion,
    # because tmmVersion is the build alone on 21.1.
    set static::MIDEYE_SHIELD_platform_version       "__platform_version__"
    set static::MIDEYE_SHIELD_platform_build         "__platform_build__"
    set static::MIDEYE_SHIELD_platform_modules       "__platform_modules__"
    set static::MIDEYE_SHIELD_platform_running       {}
    catch {
        upvar #0 tcl_platform static::tcl_platform
        set static::MIDEYE_SHIELD_platform_running $static::tcl_platform(osVersion)
    }

    # Escape map for JSON string values. Every byte outside printable ASCII
    # is escaped because one byte of invalid UTF-8 makes an entire batch
    # POST unparseable. The generator's cross-check ignores this static.
    set static::MIDEYE_SHIELD_json_map [list \\ \\\\ \" \\\" \n \\n \r \\r \t \\t \b \\b \f \\f]
    for { set c 0 } { $c < 256 } { incr c } {
        if { $c >= 0x20 && $c < 0x7f } { continue }
        if { $c == 8 || $c == 9 || $c == 10 || $c == 12 || $c == 13 } { continue }
        lappend static::MIDEYE_SHIELD_json_map \
            [format %c $c] [format {\u%04x} $c]
    }

    # Numeric answers are free text. One that is not a whole number at or above
    # its minimum falls back to the form default here, once, so no comparison
    # later turns into a string comparison and no division can throw. After
    # every setting, and caught: an error here must not leave any static above
    # unset.
    catch {
        foreach {name default minimum} {
            api_timeout             2500  1
            api_token_safeguard     30    0
            api_down_cache_time     5     1
            api_retry_after         30    1
            score_hard_deny         70    0
            score_warn              40    0
            score_cache_time        300   1
            login_score_cache_time  10    1
            score_deny_cache_time   3600  1
            pending_max             10    1
            pending_poll_interval   100   1
            traffic_max_rate        30    0
        } {
            set value [set static::MIDEYE_SHIELD_$name]
            if { ![string is integer -strict $value] || $value < $minimum } {
                set static::MIDEYE_SHIELD_$name $default
            }
        }
    }

    # Statics survive a rule reload, and RULE_INIT resets only what it sets.
    # Score copies and allows taken under the old settings go. With no
    # housekeeping second the next check runs housekeeping, which recreates
    # every count and notes the blacklist and due reports afresh. The counts
    # stay: a check suspended across the reload still adds to them.
    catch { unset static::MIDEYE_SHIELD_tmm_score }
    catch { unset static::MIDEYE_SHIELD_tmm_second }
    catch { unset static::MIDEYE_SHIELD_tmm_allow_until }

    # An index held under the old switches is built again at the next request.
    if { [info exists static::MIDEYE_SHIELD_vp_applied] } {
        set static::MIDEYE_SHIELD_vp_idx_until 0
    }

    # Rebuilt on each load, so a Virtual Server unticked at a reconfigure is dropped.
    catch { unset static::MIDEYE_SHIELD_vpatch_vs }
    set static::MIDEYE_SHIELD_vpatch_in_use 0
    catch {
        foreach vs $static::MIDEYE_SHIELD_vpatch_virtual_servers {
            if { [string index $vs 0] eq "/" } {
                set static::MIDEYE_SHIELD_vpatch_vs($vs) 1
                set static::MIDEYE_SHIELD_vpatch_in_use 1
            }
        }
    }
}

# ===========================================================================
# N O T E S
# ===========================================================================
# The deployed copy keeps the file header and drops these notes: tmsh limits
# a rule's size.
#
#
# Configuration
# -------------
# Settings are static:: variables with a "MIDEYE_SHIELD_" prefix, set in
# RULE_INIT above from __PLACEHOLDER__ tokens the iApp substitutes at deploy
# time. The settings are read-only after RULE_INIT; the per-TMM state listed
# under "Per-TMM state" below is written at runtime.
#
#
# Scoring
# -------
# VALIDATE_CONNECTION and VALIDATE_LOGIN check, in order: the disabled flag,
# the blacklist, the whitelist, then the score. A cached score is used while
# it is young enough for the caller (score_cache_time, login_score_cache_time)
# - or, if it will be denied, for as long as score_deny_cache_time keeps it.
#
# When several connections from one IP miss the cache at once, the first
# fetches the score and up to pending_max others wait for it, polling every
# pending_poll_interval ms for at most api_timeout. Any beyond pending_max
# wait too, each poll twice as long as the last. A connection that gets no
# score in that time is allowed unscored.
#
#
# Locks
# -----
# The token fetch is serialised with a ticket lock: claim a unique number
# with "table incr", "table add" it as the lock, and hold the lock only if the
# lock reads back as that number. "table add" alone is not enough, because
# what it returns when the key exists is not documented. An event flush holds
# a lock of its own TMM's: the second it ends.
#
#
# Access policy variables (MIDEYE_SHIELD_APM)
# -------------------------------------------
# session.custom.shield.allow   - Set by the MIDEYE_SHIELD-VALIDATE_IP event:
#                                 1 allow, 0 deny, unset (iRule not attached)
#                                 allow. Branch on
#                                 expr {[mcget session.custom.shield.allow] != 0}
#
# session.custom.shield.reason  - Set by the policy before it raises
#                                 MIDEYE_SHIELD-REPORT_AUTH_RESULT. One of:
#                                   success
#                                   failed_second_factor
#                                   invalid_password
#                                   user_not_found
#                                 Nothing is reported while it is empty.
#
# session.custom.shield.method  - How the user authenticated, reported with a
#                                 success. One of:
#                                   password_only
#                                   password_sms_otp
#                                   password_totp
#                                   password_push
#                                   password_hardware_key
#                                   password_email_otp
#                                   password_eid
#                                   client_certificate
#                                   passwordless_eid
#                                   passwordless_fido2
#                                   passwordless_magic_link
#                                   sso_saml
#                                   sso_oidc
#                                   other
#                                 Anything else is refused by the API. Unset
#                                 reports unknown, in Shield's lowest trust tier.
#
# session.logon.last.username   - Reported as usernameHash: sha512 of the salt
#                                 and the username with its ASCII letters
#                                 lowercased, so John and john are one user.
#
#
# Public procedures
# -----------------
#   VALIDATE_CONNECTION client_ip   1 to allow, 0 to reject. In dry run
#                                   always 1, logging what it would deny.
#   VALIDATE_LOGIN client_ip        As VALIDATE_CONNECTION, with the login
#                                   cache age.
#   REPORT_AUTH_RESULT client_ip ?reported_by?
#                                   Report the access policy's outcome.
#   LOG_FAIL_OPEN where err         Throttled error log for a caller whose
#                                   check threw and which allowed.
#   LOG_DEBUG | LOG_INFO | LOG_WARNING | LOG_ERROR | LOG_ALERT msg
#                                   Log to local0 (debug only when enabled).
#   GET_STATS                       Flat {key value ...} list of the counters.
#   RESET_STATS                     Set every counter to zero.
#
#
# Dependencies
# ------------
#   MIDEYE_SHIELD_BLACKLIST, MIDEYE_SHIELD_WHITELIST
#       Address data groups in the partition, created by the iApp. A match
#       on the blacklist denies, on the whitelist allows, without scoring.
#
#   HSSR (HTTP Super Sideband Requester)
#       call __hssr_irule__::http_req -uri <url> -virt <helper> [options]
#       returns the HTTP status; -rbody names a variable for the response
#       body. -virt is the helper Virtual Server that holds the TLS profile.
#       COMMON builds the options as one list (_BUILD_HSSR_ARGS) and passes it
#       as one word: call __hssr_irule__::http_req $ARGS
#
#
# Session table
# -------------
# Subtable "MIDEYE_SHIELD":
#
#   score_<ip>            "<score> <epoch fetched>" (IPv6 colons as _)
#   pending_<ip>          Connections waiting for this IP's score, fetcher
#                         included; gone once the fetcher is done
#   api_down              Present while the API is treated as down
#   token                 Cached API access token
#   token_ticket          Ticket counter for the token lock
#   token_fetching        Ticket of the context fetching a token
#   logged_<key>          Present while _LOG_THROTTLED holds back <key>
#   stat_requests         Connections checked
#   stat_blacklisted      Blacklist matches
#   stat_whitelisted      Whitelist matches
#   stat_cache_hits       Scores served from the cache
#   stat_cache_misses     Scores the cache could not serve
#   stat_api_success      Scores fetched from the API
#   stat_api_fail         Score fetches that failed, or skipped as API down
#   stat_allowed_apifail  Connections allowed without a score
#   stat_allowed_queue_full  Connections past pending_max allowed unscored
#   stat_allowed_score    Connections allowed on their score
#   stat_blocked          Connections denied on their score
#   stat_vp_fetch_200     Rule-set answers accepted
#   stat_vp_fetch_304     Rule-set answers that said the held set is current
#   stat_vp_fetch_failed  Rule-set fetches that failed
#   stat_vp_set_rejected  Rule sets the device refused
#   stat_vp_refused       Requests answered 403
#   stat_vp_monitor_matched  Requests that matched one or more rules in Monitor
#   stat_vp_eval_errors   Requests that passed unchecked after an error
#   stat_vp_path_overflow  Requests with more waypoints than the check keeps
#   stat_vp_rate_lost     One for each evaluation of a source past the 1,000 cap
#   stat_traffic_shed_conns     Connections Traffic Intelligence did not fingerprint
#   stat_traffic_shed_requests  Requests it did not report
#   stat_traffic_hello_refused  ClientHellos it would not fingerprint (malformed or over a bound)
#   stat_traffic_orphans_dropped  JA4-only events dropped from the buffer because the API refused
#                         the full event of their client (_DROP_BUFFERED)
#   stat_vp_breaker_trips  Breaker trips, one for each trip on the device
#   stat_vp_breaker_errors  Breaker steps skipped after an error; the request was still checked
#   stat_signin_reports_skipped  Sign-in reports not sent: this TMM's pause held
#
# The event buffers - "MIDEYE_SHIELD_BLOCKS" and "MIDEYE_SHIELD_TRAFFIC" -
# are per-TMM state, below. A COMMON before 0.9.26 kept them in subtables of
# those names, which MIDEYE_SHIELD_TRAFFIC empties after an upgrade.
#
# The default table (no subtable) holds two keys:
#
#   MIDEYE_SHIELD_TRAFFIC_OLD_SHAPE  1, set after a 422 on the traffic buffer;
#                         events then use the old shape. A 422 whose body has
#                         "type":"extra_forbidden" (the API named an unknown
#                         field) sets it for 24 hours; a 422 with no readable
#                         body, for one hour; any other 422 does not set it
#   MIDEYE_SHIELD_SIGNIN_CONTEXT_REJECTED  1, with a one-hour lifetime, set after
#                         a 422 on a sign-in event with client context that the
#                         event without it got through; sign-in events then
#                         go without that context
#
# The session table is shared by every TMM, and each subtable lives on one.
# The stat_ counters receive each TMM's counts once a second, so GET_STATS is
# up to a second behind while traffic flows, and a TMM's last second of counts
# waits for that TMM's next connection. MIDEYE_SHIELD_TRAFFIC adds the two
# stat_traffic_ counters itself, so they count with no score check on the TMM.
#
#
# Per-TMM state
# -------------
# static:: variables the check writes at runtime. Each TMM has its own copy,
# so reading one never waits for another TMM. They survive a rule reload:
# RULE_INIT empties the score copies, the allows and the housekeeping second,
# and keeps the counts and the event buffers.
#
#   MIDEYE_SHIELD_tmm_second       Second of this TMM's last housekeeping
#   MIDEYE_SHIELD_tmm_n(<stat>)    Counts not yet added to the stat_ counters
#   MIDEYE_SHIELD_tmm_score(<ip>)  "<score> <epoch fetched> <epoch copied>"
#   MIDEYE_SHIELD_tmm_allow_until(<ip>)
#                                  Last second VALIDATE_CONNECTION allows <ip>,
#                                  as the connection gives it, without the
#                                  full check
#   MIDEYE_SHIELD_tmm_fast_allows  Those allows, not yet added to the counters
#   MIDEYE_SHIELD_tmm_bl_empty     1 while the blacklist was empty at housekeeping
#   MIDEYE_SHIELD_tmm_verdict_logs Verdict lines logged since housekeeping
#   MIDEYE_SHIELD_tmm_verdict_held Verdict lines held back since housekeeping
#   MIDEYE_SHIELD_tmm_close_due    1 when housekeeping found block reports due;
#                                  housekeeping sets it, and the close that
#                                  reads it clears it
#   MIDEYE_SHIELD_tmm_buf(<buffer>,<field>)
#                                  An event buffer: seq, cursor, first, last,
#                                  lock, backoff, dropped: see the buffer procs;
#                                  (signin,pause) is the second the sign-in report pause ends
#   MIDEYE_SHIELD_tmm_evt(<buffer>,<n>)  Buffered event <n>; "" once _DROP_BUFFERED dropped it
#   MIDEYE_SHIELD_tmm_lim(<settings>)    This TMM's share of the settings

# ===========================================================================
# P R I V A T E   P R O C E D U R E S
# ===========================================================================

# ---------------------------------------------------------------------------
# proc: _JSON_ESCAPE
#
# Escape a string for use in a JSON double-quoted value. The result is always
# printable ASCII, so one odd value cannot make a whole batch unparseable.
#
# Printable ASCII needs only backslash and double quote escaped, so it takes
# a two-pair map: string map costs O(length x pairs) and this runs on every
# request. Anything else takes the map built in RULE_INIT, which covers every
# byte value. test_json_escape.tcl pins the two as equal.
#
# A character above U+00FF can still arrive, depending on how TMM hands a
# value over, and how the sideband would then encode it is not something to
# rely on. It leaves as \uXXXX too.
# ---------------------------------------------------------------------------
proc _JSON_ESCAPE { value } {
    if { ![regexp {[^ -~]} $value] } {
        return [string map {\\ \\\\ \" \\\"} $value]
    }
    set value [string map $static::MIDEYE_SHIELD_json_map $value]

    if { [regexp {[^ -~]} $value] } {
        set out ""
        foreach c [split $value ""] {
            scan $c %c code
            if { $code <= 0x7e } {
                append out $c
            } elseif { $code <= 0xffff && ($code < 0xd800 || $code > 0xdfff) } {
                append out [format {\u%04x} $code]
            } else {
                # Beyond one \uXXXX, or a lone surrogate the API cannot read: the replacement character.
                append out [format {\u%04x} 0xfffd]
            }
        }
        set value $out
    }
    return $value
}

# ---------------------------------------------------------------------------
# proc: _LIMITS
#
# "<batch> <interval> <cap>" for this TMM. batch_size and max_buffer are the
# box's, shared out over its TMMs and rounded up, so the box as a whole
# buffers what one shared buffer did. The sizes come from free-text iApp
# fields: each falls back to its default rather than let Tcl compare
# non-numbers as strings. Worked out once per TMM and setting.
# ---------------------------------------------------------------------------
proc _LIMITS { batch_size flush_interval max_buffer } {
    set K [list $batch_size $flush_interval $max_buffer]
    if { [info exists static::MIDEYE_SHIELD_tmm_lim($K)] } { return $static::MIDEYE_SHIELD_tmm_lim($K) }

    # TMM::cmp_count is a whole number from 1; without it, the box's figures.
    set C 1
    catch { set C [TMM::cmp_count] }
    set L [list]
    foreach V $K D {1000 10 5000} S [list $C 1 $C] {
        if { ![string is integer -strict $V] || $V < 1 } { set V $D }
        lappend L [expr { ($V + $S - 1) / $S }]
    }

    # A batch size above the buffer cap could never be reached.
    if { [lindex $L 0] > [lindex $L 2] } { set L [lreplace $L 0 0 [lindex $L 2]] }
    return [set static::MIDEYE_SHIELD_tmm_lim($K) $L]
}

# ---------------------------------------------------------------------------
# proc: _HELD
#
# Whether this TMM's flush lock or backoff ("key") for buffer "sub", or the
# sign-in report pause ("signin" "pause"), still holds. Each is the second it
# ends, at most ttl seconds ahead: one further ahead was set before the clock
# stepped back, and counts as expired.
# ---------------------------------------------------------------------------
proc _HELD { sub key ttl } {
    if { ![info exists static::MIDEYE_SHIELD_tmm_buf($sub,$key)] } { return 0 }
    set LEFT [expr { $static::MIDEYE_SHIELD_tmm_buf($sub,$key) - [clock seconds] }]
    return [expr { $LEFT > 0 && $LEFT <= $ttl }]
}

# ---------------------------------------------------------------------------
# proc: _BUFFER_EVENT
#
# Append one event (a JSON object string) to this TMM's buffer "sub". When
# the buffer is full the event is dropped and counted. Sizing comes as
# arguments so each caller owns its own buffer.
#
# The buffer is static:: variables, one copy per TMM, so buffering waits for
# no other TMM. Nothing can suspend this event between numbering an event and
# storing it, so the buffer has no gaps.
#
# Returns "<number> <due>": the event's number, 0 when it was dropped, and 1
# when a deferring caller must stop deferring. Call through _ENQUEUE_EVENT or
# _ENQUEUE_EVENT_DEFERRED; TRAFFIC's _DRAIN_SHARED_BUFFER also calls it
# directly and reads that "<number> <due>" result: keep its shape.
# ---------------------------------------------------------------------------
proc _BUFFER_EVENT { sub event_json batch_size flush_interval max_buffer } {
    scan [call /__partition__/MIDEYE_SHIELD_COMMON::_LIMITS $batch_size $flush_interval $max_buffer] \
        "%d %d %d" N T MAXBUF
    set NOW [clock seconds]

    # Tcl 8.4's incr does not create a variable.
    if { ![info exists static::MIDEYE_SHIELD_tmm_buf($sub,seq)] } {
        set static::MIDEYE_SHIELD_tmm_buf($sub,seq)     0
        set static::MIDEYE_SHIELD_tmm_buf($sub,cursor)  0
        set static::MIDEYE_SHIELD_tmm_buf($sub,dropped) 0
    }
    set SEQ      $static::MIDEYE_SHIELD_tmm_buf($sub,seq)
    set BUFFERED [expr { $SEQ - $static::MIDEYE_SHIELD_tmm_buf($sub,cursor) }]

    # Drop the event but still fall through to the flush trigger. Returning
    # early would leave a full buffer nothing can ever drain.
    if { $BUFFERED >= $MAXBUF } {
        incr static::MIDEYE_SHIELD_tmm_buf($sub,dropped)
        set SEQ 0
    } else {
        set static::MIDEYE_SHIELD_tmm_buf($sub,seq) [incr SEQ]
        set static::MIDEYE_SHIELD_tmm_evt($sub,$SEQ) $event_json
        incr BUFFERED
        # When the oldest buffered event arrived.
        if { ![info exists static::MIDEYE_SHIELD_tmm_buf($sub,first)] } {
            set static::MIDEYE_SHIELD_tmm_buf($sub,first) $NOW
        }
    }

    # Stop deferring on a backlog: twice the batch size, leaving a deferring
    # caller room to pass it and wait for a close, and never past half the cap,
    # which a raised cap would put out of reach. A close takes the buffer
    # within T of the last flush. An event still here at 2T has no close
    # coming (keep-alive, websocket, HTTP/2), so flush inline, as for one the
    # clock has since stepped back past.
    set BACKSTOP [expr { $N * 2 }]
    if { $BACKSTOP > $MAXBUF / 2 } { set BACKSTOP [expr { $MAXBUF / 2 }] }
    set DUE [expr { $BUFFERED >= $BACKSTOP || ![info exists static::MIDEYE_SHIELD_tmm_buf($sub,first)]
        || $NOW - $static::MIDEYE_SHIELD_tmm_buf($sub,first) >= $T * 2
        || $static::MIDEYE_SHIELD_tmm_buf($sub,first) > $NOW }]

    # Nothing is due while nothing can be sent. Without this every request of
    # an outage would walk into the flush to be turned away at its gate.
    if { $DUE && [call /__partition__/MIDEYE_SHIELD_COMMON::_HELD $sub "backoff" 60] } { set DUE 0 }
    return "$SEQ $DUE"
}

# ---------------------------------------------------------------------------
# proc: _DROP_BUFFERED
#
# Drop event number "seq" from this TMM's buffer "sub" if it is still
# buffered, and count it in stat_traffic_orphans_dropped. Returns 1 when it
# dropped one, else 0. The slot keeps its number and holds "", which
# _FLUSH_EVENTS skips: the numbers, the cursor and what _IS_DUE counts stay as
# they were. Nothing here can suspend the event.
# ---------------------------------------------------------------------------
proc _DROP_BUFFERED { sub seq } {
    if { ![string is integer -strict $seq] || ![info exists static::MIDEYE_SHIELD_tmm_buf($sub,cursor)] } { return 0 }
    if { $seq <= $static::MIDEYE_SHIELD_tmm_buf($sub,cursor) } { return 0 }
    if { ![info exists static::MIDEYE_SHIELD_tmm_evt($sub,$seq)] || $static::MIDEYE_SHIELD_tmm_evt($sub,$seq) eq "" } { return 0 }
    set static::MIDEYE_SHIELD_tmm_evt($sub,$seq) ""
    if { [info exists static::MIDEYE_SHIELD_tmm_n(stat_traffic_orphans_dropped)] } {
        incr static::MIDEYE_SHIELD_tmm_n(stat_traffic_orphans_dropped)
    } else {
        set static::MIDEYE_SHIELD_tmm_n(stat_traffic_orphans_dropped) 1
    }
    return 1
}

# ---------------------------------------------------------------------------
# proc: _ENQUEUE_EVENT
#
# Buffer one event and POST the batch if it is due. There is no timer, so the
# time trigger fires on the next event rather than on its own.
# ---------------------------------------------------------------------------
proc _ENQUEUE_EVENT { sub event_json batch_size flush_interval max_buffer } {
    call /__partition__/MIDEYE_SHIELD_COMMON::_BUFFER_EVENT $sub $event_json \
        $batch_size $flush_interval $max_buffer

    call /__partition__/MIDEYE_SHIELD_COMMON::_FLUSH_IF_DUE $sub \
        $batch_size $flush_interval $max_buffer
}

# ---------------------------------------------------------------------------
# proc: _ENQUEUE_EVENT_DEFERRED
#
# Buffer one event and leave the POST to the caller's CLIENT_CLOSED, which
# keeps the synchronous sideband wait off a request. Deferring stops when the
# close path falls behind - see the two triggers in _BUFFER_EVENT - and that
# costs what _ENQUEUE_EVENT has always cost.
#
# Returns the event's number from _BUFFER_EVENT, and what _FLUSH_IF_DUE
# returned if this flushed. A COMMON before 0.9.26 returns "".
# ---------------------------------------------------------------------------
proc _ENQUEUE_EVENT_DEFERRED { sub event_json batch_size flush_interval max_buffer } {
    set R [call /__partition__/MIDEYE_SHIELD_COMMON::_BUFFER_EVENT $sub $event_json \
        $batch_size $flush_interval $max_buffer]
    list [lindex $R 0] [if { [lindex $R 1] } {
        call /__partition__/MIDEYE_SHIELD_COMMON::_FLUSH_IF_DUE $sub $batch_size $flush_interval $max_buffer
    }]
}

# ---------------------------------------------------------------------------
# proc: _IS_DUE
#
# Whether this TMM's buffer "sub" has reached batch_size events, or its last
# flush was flush_interval ago. Timed from the last flush, not the oldest
# event: no timer runs between connections, so an event that waited for
# a later close would be lost when none came. A lone event after a quiet spell
# leaves with its own close, and flushes stay at most one per interval.
#
# The only definition of "due", so the inline and deferred paths cannot drift
# apart.
# ---------------------------------------------------------------------------
proc _IS_DUE { sub batch_size flush_interval max_buffer } {
    # The common case for a closing connection that reported nothing, so leave
    # before doing any more work.
    if { ![info exists static::MIDEYE_SHIELD_tmm_buf($sub,seq)] } { return 0 }
    set BUFFERED [expr { $static::MIDEYE_SHIELD_tmm_buf($sub,seq) - $static::MIDEYE_SHIELD_tmm_buf($sub,cursor) }]
    if { $BUFFERED < 1 } { return 0 }

    # No clock but events: a flush left a remainder (byte cap, or no token).
    # A last flush in the future means the clock has stepped back since.
    if { ![info exists static::MIDEYE_SHIELD_tmm_buf($sub,first)] || ![info exists static::MIDEYE_SHIELD_tmm_buf($sub,last)] } {
        return 1
    }
    scan [call /__partition__/MIDEYE_SHIELD_COMMON::_LIMITS $batch_size $flush_interval $max_buffer] \
        "%d %d %d" N T MAXBUF
    set LAST $static::MIDEYE_SHIELD_tmm_buf($sub,last)
    set NOW  [clock seconds]
    return [expr { $BUFFERED >= $N || $NOW - $LAST >= $T || $LAST > $NOW }]
}

# ---------------------------------------------------------------------------
# proc: _FLUSH_IF_DUE
#
# Flush this TMM's buffer "sub" when _IS_DUE says so. Returns what
# _FLUSH_EVENTS returned, or "".
# ---------------------------------------------------------------------------
proc _FLUSH_IF_DUE { sub batch_size flush_interval max_buffer } {
    if { [call /__partition__/MIDEYE_SHIELD_COMMON::_IS_DUE $sub $batch_size $flush_interval $max_buffer] } {
        call /__partition__/MIDEYE_SHIELD_COMMON::_FLUSH_EVENTS $sub
    }
}

# ---------------------------------------------------------------------------
# proc: _RELEASE_FLUSH_LOCK
#
# Release the flush lock only if we still hold it. A flusher that overran
# its lock TTL has already been replaced and must not free the new holder's
# lock.
# ---------------------------------------------------------------------------
proc _RELEASE_FLUSH_LOCK { sub ticket } {
    if { [info exists static::MIDEYE_SHIELD_tmm_buf($sub,lock)] && $static::MIDEYE_SHIELD_tmm_buf($sub,lock) == $ticket } {
        unset static::MIDEYE_SHIELD_tmm_buf($sub,lock)
    }
}

# ---------------------------------------------------------------------------
# proc: _BACK_OFF
#
# Pause flushing for api_retry_after seconds, at most 60, and return that
# number. Not _MARK_API_DOWN: a reporting failure must never stop scoring.
# ---------------------------------------------------------------------------
proc _BACK_OFF { sub } {
    set RETRY $static::MIDEYE_SHIELD_api_retry_after
    if { ![string is integer -strict $RETRY] || $RETRY < 1 } { set RETRY 30 }
    if { $RETRY > 60 } { set RETRY 60 }
    set static::MIDEYE_SHIELD_tmm_buf($sub,backoff) [expr { [clock seconds] + $RETRY }]
    return $RETRY
}

# ---------------------------------------------------------------------------
# proc: _FLUSH_EVENTS
#
# Collect this TMM's buffered events into one {"events":[...]} body and POST
# it once over HSSR, stopping at 1000 events (the Shield API per request cap)
# or max_batch_bytes, whichever comes first. The POST suspends this event and
# other closes on the TMM run meanwhile, so a lock keeps one flush at a time,
# and batches leave in order.
#
# Fire and forget: a failed POST drops the batch, logs a warning and backs
# off. A missing API token backs off too, but keeps the batch.
#
# Returns "<accepted> <first> <last>": the numbers of the events it took, and
# 1 when the API accepted them. "" when it took none.
# ---------------------------------------------------------------------------
proc _FLUSH_EVENTS { sub } {
    # Without this gate an outage would cost one doomed attempt per due caller,
    # each stalling up to api_timeout.
    if { [call /__partition__/MIDEYE_SHIELD_COMMON::_HELD $sub "backoff" 60] } { return "" }

    # The token wait and the POST each take up to api_timeout.
    set LOCK_TTL [expr { int($static::MIDEYE_SHIELD_api_timeout * 2 / 1000) + 5 }]
    if { [call /__partition__/MIDEYE_SHIELD_COMMON::_HELD $sub "lock" $LOCK_TTL] } { return "" }

    # The lock is the second it ends: one that ended can only be taken later,
    # so a successor's never equals it.
    set NOW    [clock seconds]
    set TICKET [expr { $NOW + $LOCK_TTL }]
    set static::MIDEYE_SHIELD_tmm_buf($sub,lock) $TICKET

    # Restart the clock; whatever this flush leaves behind reads as overdue.
    unset -nocomplain static::MIDEYE_SHIELD_tmm_buf($sub,first)
    set static::MIDEYE_SHIELD_tmm_buf($sub,last) $NOW

    # Everything below destroys the events, so with no token give up here
    # and leave the buffer intact for the next flush.
    set TOKEN ""
    if { [catch { set TOKEN [call /__partition__/MIDEYE_SHIELD_COMMON::_GET_VALID_TOKEN] } ERR] } {
        call /__partition__/MIDEYE_SHIELD_COMMON::LOG_WARNING "$sub: token lookup failed -> $ERR"
        set TOKEN ""
    }

    if { $TOKEN eq "" } {
        set RETRY [call /__partition__/MIDEYE_SHIELD_COMMON::_BACK_OFF $sub]
        call /__partition__/MIDEYE_SHIELD_COMMON::LOG_WARNING "$sub: no valid API token, keeping buffered event(s) and backing off ${RETRY}s"
        call /__partition__/MIDEYE_SHIELD_COMMON::_RELEASE_FLUSH_LOCK $sub $TICKET
        return ""
    }

    set CURSOR $static::MIDEYE_SHIELD_tmm_buf($sub,cursor)
    set END    $static::MIDEYE_SHIELD_tmm_buf($sub,seq)
    if { $END - $CURSOR > 1000 } {
        set END [expr { $CURSOR + 1000 }]
    }

    set MAXBYTES $static::MIDEYE_SHIELD_max_batch_bytes

    # A non-numeric value would throw below and abort the caller's event.
    if { ![string is integer -strict $MAXBYTES] || $MAXBYTES < 1 } { set MAXBYTES 921600 }

    # Stop early once the body would outgrow MAXBYTES. What is left keeps its
    # place for the next flush, so the cursor tracks what was taken rather than
    # what was offered.
    set EVENTS [list]
    set BYTES  0
    set EMPTY  0
    for { set I [expr { $CURSOR + 1 }] } { $I <= $END } { incr I } {
        if { [info exists static::MIDEYE_SHIELD_tmm_evt($sub,$I)] && $static::MIDEYE_SHIELD_tmm_evt($sub,$I) eq "" } {
            # Dropped by _DROP_BUFFERED: nothing to send; it keeps its number.
            unset static::MIDEYE_SHIELD_tmm_evt($sub,$I)
        } elseif { [info exists static::MIDEYE_SHIELD_tmm_evt($sub,$I)] } {
            set EVENT $static::MIDEYE_SHIELD_tmm_evt($sub,$I)
            # This event plus the comma the join puts before it.
            set SIZE [expr { [string length $EVENT] + 1 }]

            # One event over the cap on its own still goes, or it would block
            # the cursor behind it for as long as it lives.
            if { [llength $EVENTS] > 0 && $BYTES + $SIZE > $MAXBYTES } { break }

            lappend EVENTS $EVENT
            incr BYTES $SIZE
            unset static::MIDEYE_SHIELD_tmm_evt($sub,$I)
        } else {
            # Every number is stored as it is taken, so this is not expected:
            # counted all the same, so a gap cannot pass for no loss.
            incr EMPTY
        }
        set static::MIDEYE_SHIELD_tmm_buf($sub,cursor) $I
    }

    # An event buffered while the token wait suspended this flush set the clock again.
    unset -nocomplain static::MIDEYE_SHIELD_tmm_buf($sub,first)

    # Report drops here so the warning is rate limited to once per flush. The
    # log line names the TMM.
    set DROPPED $static::MIDEYE_SHIELD_tmm_buf($sub,dropped)
    if { $DROPPED > 0 } {
        set static::MIDEYE_SHIELD_tmm_buf($sub,dropped) 0
        call /__partition__/MIDEYE_SHIELD_COMMON::LOG_WARNING "$sub: buffer full, dropped $DROPPED event(s) since the last flush"
    }
    if { $EMPTY > 0 } {
        call /__partition__/MIDEYE_SHIELD_COMMON::LOG_WARNING "$sub: $EMPTY event slot(s) empty at flush"
    }

    if { [llength $EVENTS] == 0 } {
        call /__partition__/MIDEYE_SHIELD_COMMON::_RELEASE_FLUSH_LOCK $sub $TICKET
        return ""
    }

    # Read it now: a flush that runs during the POST moves the cursor on.
    set LAST $static::MIDEYE_SHIELD_tmm_buf($sub,cursor)

    # The response body only tells a 422 for an unknown field from other 422s; empty means not known.
    set RESP_BODY ""
    # The batch is already consumed, so a failure can only be logged. Silence
    # here would make a rejecting API look like an iApp seeing no traffic.
    set FAILURE ""
    # A throw before the assignment must leave the failure branch a value to read.
    set STATUS ""
    if { [catch {
        set BODY "\{\"events\":\[[join $EVENTS ,]\]\}"
        call /__partition__/MIDEYE_SHIELD_COMMON::LOG_DEBUG "$sub: flushing [llength $EVENTS] event(s) to /ips/events"

        set BASE_URL $static::MIDEYE_SHIELD_api_base_url
        # The API drops a batch whose content it has seen: this key, from this TMM's clock, a random number and the batch's numbers, keeps equal batches apart.
        set EXTRA [list]
        catch {
            set UNIT ""
            # The command name is in a variable, so an unknown command cannot refuse the rule at attach time.
            set CMD TMM::cmp_unit
            catch { set UNIT [$CMD] }
            binary scan [sha256 "$sub $UNIT [call /__partition__/MIDEYE_SHIELD_COMMON::_SENSOR_ID] [clock clicks] [expr { int(rand() * 1000000000) }] [expr { $CURSOR + 1 }] $LAST"] H32 KH
            set EXTRA [list Idempotency-Key "events-$KH"]
        }
        call /__partition__/MIDEYE_SHIELD_COMMON::_BUILD_HSSR_ARGS ARGS "POST" "${BASE_URL}/ips/events" $TOKEN $EXTRA
        lappend ARGS \
            -body    $BODY \
            -type    "application/json" \
            -rbody   RESP_BODY
        set STATUS [call __hssr_irule__::http_req $ARGS]
        call /__partition__/MIDEYE_SHIELD_COMMON::_FORGET_TOKEN_ON_401 $STATUS
        if { ![string match "2*" $STATUS] } {
            set FAILURE "status '$STATUS'"
        }
    } ERR] } {
        set FAILURE $ERR
    }

    if { $FAILURE ne "" } {
        # The blocks buffer has no old shape. -excl: a later 422 must not extend the lifetime.
        if { $STATUS eq "422" && $sub eq "MIDEYE_SHIELD_TRAFFIC" } {
            if { [regexp {"type"\s*:\s*"extra_forbidden"} $RESP_BODY] } {
                table set -excl "MIDEYE_SHIELD_TRAFFIC_OLD_SHAPE" 1 indefinite 86400
                call /__partition__/MIDEYE_SHIELD_COMMON::LOG_WARNING "$sub: the API named an unknown field; old event shape for 24 hours from the first 422; buffered events can fail too"
            } elseif { $RESP_BODY eq "" } {
                # No body to read: not known, so the hour of the earlier behaviour.
                table set -excl "MIDEYE_SHIELD_TRAFFIC_OLD_SHAPE" 1 indefinite 3600
                call /__partition__/MIDEYE_SHIELD_COMMON::LOG_WARNING "$sub: the 422 had no readable body; old event shape for an hour from the first 422; buffered events can fail too"
            } else {
                call /__partition__/MIDEYE_SHIELD_COMMON::LOG_WARNING "$sub: the 422 names no unknown field; the event shape stays -> '[string range $RESP_BODY 0 199]'"
            }
        }
        set PAUSE [call /__partition__/MIDEYE_SHIELD_COMMON::_BACK_OFF $sub]
        call /__partition__/MIDEYE_SHIELD_COMMON::LOG_WARNING "$sub: dropped [llength $EVENTS] event(s) -> $FAILURE; backing off ${PAUSE}s"
    }

    call /__partition__/MIDEYE_SHIELD_COMMON::_RELEASE_FLUSH_LOCK $sub $TICKET
    return "[expr { $FAILURE eq "" }] [expr { $CURSOR + 1 }] $LAST"
}

# ---------------------------------------------------------------------------
# proc:_LOG_COMMON
#
# DO NOT USE, this is an INTERNAL PROCEDURE
#
#  level: debug, info, warning, error, alert
#    msg: Log message
# noname: true | false (if true, don't log iRule name)
#
# Returns void
# ---------------------------------------------------------------------------
proc _LOG_COMMON {level msg {noname false}} {
    set chunk_size 750

    if {$noname} {
        set prefix "MIDEYE_SHIELD: "
    } else {
        set prefix ""
    }

    set id ""

    catch {
        set sid [ACCESS::session data get session.user.display_sessionid]
        if {$sid != ""} {
            set id "${sid}: "
        }
    }

    if {$id == ""} {
        catch { set id "<[IP::client_addr]:[TCP::client_port]>: " } ERR
    }

    append prefix $id

    # Get the total length of the input string
    set len [string length $msg]

    # If the string is empty, do nothing
    if {$len == 0} {
        return
    }

    # Start position
    set start 0

    while {$start < $len} {
        # Calculate end position for this chunk
        set end [expr {$start + $chunk_size}]

        # Make sure we don't go beyond the string length
        if {$end > $len} {
            set end $len
        }

        # Extract the substring for this chunk
        set chunk [string range $msg $start [expr {$end - 1}]]

        if {$start == 0} {
            set msgtolog "$prefix$chunk"
        } else {
            set msgtolog "$chunk"
        }

        # Print the chunk
        # Possibility to add conditional debugging
        if {$noname} {
            log -noname local0.$level "$msgtolog"
        } else {
            log local0.$level "$msgtolog"
        }

        if {$prefix != ""} {
            catch {ACCESS::log accesscontrol.$level $chunk}
        }

        # Move to the next chunk
        set start $end
    }
}

# ---------------------------------------------------------------------------
# proc: _COUNT_LOST_COUNTERS
#
# Adds n to this TMM's count of window counters it could not keep. Tcl 8.4
# incr does not create.
# ---------------------------------------------------------------------------
proc _COUNT_LOST_COUNTERS { n } {
    if { [info exists static::MIDEYE_SHIELD_vp_rep_n(lost)] } {
        incr static::MIDEYE_SHIELD_vp_rep_n(lost) $n
    } else {
        set static::MIDEYE_SHIELD_vp_rep_n(lost) $n
    }
}

# ---------------------------------------------------------------------------
# proc: _LOG_THROTTLED
#
# Log a warning (or, with level "error", an error) at most once per 10
# seconds per key, for a condition that repeats on every connection once it
# occurs. The entry's lifetime, not its idle timeout, sets the window, so
# lookups cannot keep it alive.
# ---------------------------------------------------------------------------
proc _LOG_THROTTLED { key level msg } {
    if { [table lookup -notouch -subtable "MIDEYE_SHIELD" "logged_$key"] ne "" } {
        return
    }
    table set -subtable "MIDEYE_SHIELD" "logged_$key" 1 10 10
    if { $level eq "error" } {
        call /__partition__/MIDEYE_SHIELD_COMMON::LOG_ERROR $msg
    } else {
        call /__partition__/MIDEYE_SHIELD_COMMON::LOG_WARNING $msg
    }
}

# ---------------------------------------------------------------------------
# proc: _LOG_VERDICT
#
# Log a line about one connection's verdict (a deny, a dry-run deny or a
# warn-band score) at level info or warning, at most 10 a second per TMM: a
# client that reconnects fast must not flood the log. _HOUSEKEEP zeroes the
# count each second and logs how many lines were held back.
# ---------------------------------------------------------------------------
proc _LOG_VERDICT { level msg } {
    if { ![info exists static::MIDEYE_SHIELD_tmm_verdict_logs] } {
        set static::MIDEYE_SHIELD_tmm_verdict_logs 0
        set static::MIDEYE_SHIELD_tmm_verdict_held 0
    }
    if { $static::MIDEYE_SHIELD_tmm_verdict_logs >= 10 } {
        incr static::MIDEYE_SHIELD_tmm_verdict_held
        return
    }
    incr static::MIDEYE_SHIELD_tmm_verdict_logs
    if { $level eq "info" } {
        call /__partition__/MIDEYE_SHIELD_COMMON::LOG_INFO $msg
    } else {
        call /__partition__/MIDEYE_SHIELD_COMMON::LOG_WARNING $msg
    }
}

# ---------------------------------------------------------------------------
# proc: _TBL_GET
#
# Read a value from the Shield subtable.
#
# Returns empty string if the key does not exist.
# ---------------------------------------------------------------------------
proc _TBL_GET { key } {
    return [table lookup -subtable "MIDEYE_SHIELD" $key]
}

# ---------------------------------------------------------------------------
# proc: _TBL_SET
#
# Write a value to the Shield subtable with a lifetime and idle timeout.
# Both lifetime and idle_timeout are in seconds.
#
# Pass "indefinite" for either argument to mean never expire.
# ---------------------------------------------------------------------------
proc _TBL_SET { key value lifetime idle_timeout } {
    table set -subtable "MIDEYE_SHIELD" $key $value $lifetime $idle_timeout
}

# ---------------------------------------------------------------------------
# proc: _TBL_DEL
#
# Delete a key from the Shield subtable.
# ---------------------------------------------------------------------------
proc _TBL_DEL { key } {
    table delete -subtable "MIDEYE_SHIELD" $key
}

# ---------------------------------------------------------------------------
# proc: _STAT_KEYS
#
# Every counter GET_STATS reports.
# ---------------------------------------------------------------------------
proc _STAT_KEYS {} {
    return {
        stat_requests
        stat_blacklisted
        stat_whitelisted
        stat_cache_hits
        stat_cache_misses
        stat_api_success
        stat_api_fail
        stat_allowed_apifail
        stat_allowed_queue_full
        stat_allowed_score
        stat_blocked
        stat_vp_fetch_200
        stat_vp_fetch_304
        stat_vp_fetch_failed
        stat_vp_set_rejected
        stat_vp_refused
        stat_vp_monitor_matched
        stat_vp_eval_errors
        stat_vp_path_overflow
        stat_vp_rate_lost
        stat_vp_breaker_trips
        stat_vp_breaker_errors
        stat_traffic_shed_conns
        stat_traffic_shed_requests
        stat_traffic_hello_refused
        stat_traffic_orphans_dropped
        stat_signin_reports_skipped
    }
}

# ---------------------------------------------------------------------------
# proc: _HOUSEKEEP
#
# Runs once a second per TMM, on the first check of that second. It adds this
# TMM's counts to the session table and writes the hit report window when one
# has ended. Its state is this TMM's own: static:: variables written at
# runtime, one copy per TMM, so a check reads them without waiting for another
# TMM. They survive a rule reload. RULE_INIT clears the second, so the first
# check after a reconfigure runs this, and keeps the counts, so none is lost.
# ---------------------------------------------------------------------------
proc _HOUSEKEEP { now } {
    # A score copy's age is measured on the clock, so a clock stepped back would
    # keep copies and allows in use past their windows: empty them, as the cap
    # does.
    if { [info exists static::MIDEYE_SHIELD_tmm_second] && $now < $static::MIDEYE_SHIELD_tmm_second } {
        catch { unset static::MIDEYE_SHIELD_tmm_score }
        catch { unset static::MIDEYE_SHIELD_tmm_allow_until }
    }

    set static::MIDEYE_SHIELD_tmm_second $now

    # A missing data group throws; the check then matches it and fails open,
    # as it always has. This runs before table work so it is set even if a
    # table command fails: the blacklist is never off when the table is down.
    set EMPTY 0
    catch { set EMPTY [expr { [class size /__base_partition__/MIDEYE_SHIELD_BLACKLIST] == 0 }] }
    set static::MIDEYE_SHIELD_tmm_bl_empty $EMPTY

    # Age is checked on every read, so a stale copy is never used; emptying at
    # the cap bounds memory without sweeping 10000 entries every second.
    if { [array exists static::MIDEYE_SHIELD_tmm_score] && [array size static::MIDEYE_SHIELD_tmm_score] >= 10000 } {
        unset static::MIDEYE_SHIELD_tmm_score
    }
    if { [array exists static::MIDEYE_SHIELD_tmm_allow_until] && [array size static::MIDEYE_SHIELD_tmm_allow_until] >= 10000 } {
        unset static::MIDEYE_SHIELD_tmm_allow_until
    }

    # Taken and zeroed before any table command: a table command can suspend
    # this event, and other connections on the TMM then count into the zeroed
    # variables. A failure below loses these counts; it never adds them twice.
    set COUNTS [array get static::MIDEYE_SHIELD_tmm_n]
    set FAST 0
    catch { set FAST $static::MIDEYE_SHIELD_tmm_fast_allows }

    # Tcl 8.4's incr does not create a variable, so every count exists from here.
    set static::MIDEYE_SHIELD_tmm_fast_allows 0
    foreach KEY [call /__partition__/MIDEYE_SHIELD_COMMON::_STAT_KEYS] {
        set static::MIDEYE_SHIELD_tmm_n($KEY) 0
    }

    set HELD 0
    catch { set HELD $static::MIDEYE_SHIELD_tmm_verdict_held }
    set static::MIDEYE_SHIELD_tmm_verdict_logs 0
    set static::MIDEYE_SHIELD_tmm_verdict_held 0
    if { $HELD > 0 } {
        call /__partition__/MIDEYE_SHIELD_COMMON::LOG_WARNING "$HELD log lines about denied or warn-band connections were held back: a TMM logs at most 10 a second"
    }

    # A fast allow counts as the full check it repeats would have.
    if { $FAST > 0 } {
        lappend COUNTS stat_requests $FAST stat_cache_hits $FAST stat_allowed_score $FAST
    }

    # Caught: a throw would end the check before its blacklist test, and the
    # callers allow on an error.
    catch {
        foreach { KEY N } $COUNTS {
            if { $N > 0 } {
                # Seeded with "table add": a "table set" on a live counter can
                # lose what another TMM adds at the same moment.
                table add -subtable "MIDEYE_SHIELD" $KEY 0 indefinite indefinite
                table incr -subtable "MIDEYE_SHIELD" $KEY $N
            }
        }
    }

    # Last, with the other table work. It reads only this TMM's buffer.
    set static::MIDEYE_SHIELD_tmm_close_due [call /__partition__/MIDEYE_SHIELD_COMMON::_IS_DUE "MIDEYE_SHIELD_BLOCKS" \
        $static::MIDEYE_SHIELD_block_batch_size \
        $static::MIDEYE_SHIELD_block_flush_interval \
        $static::MIDEYE_SHIELD_block_max_buffer]

    # Last: it can reach the session table many times, and its failure costs
    # only its own window.
    catch { call /__partition__/MIDEYE_SHIELD_COMMON::_WRITE_OR_CARRY_REPORT_WINDOW $now }
}

# ---------------------------------------------------------------------------
# proc: _BUILD_RATE_SOURCE
#
# The rate source of a client address: a.b.c.d/32 for IPv4 and for IPv4-mapped
# IPv6, else the first four hextets as h1:h2:h3:h4::/64. A %n suffix is
# dropped. Throws when the address is not readable.
# ---------------------------------------------------------------------------
proc _BUILD_RATE_SOURCE { address } {
    regsub {%.*$} $address "" address
    set octet {(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])}
    if { [regexp "^$octet\\.$octet\\.$octet\\.$octet\$" $address -> a b c d] } {
        return $a.$b.$c.$d/32
    }
    if { [regexp "^(.*:)$octet\\.$octet\\.$octet\\.$octet\$" $address -> head a b c d] } {
        set address [format "%s%x:%x" $head [expr { $a * 256 + $b }] [expr { $c * 256 + $d }]]
    }
    if { ![regexp {^[0-9A-Fa-f:]+$} $address] } {
        error "the client address is not readable"
    }
    set halves [split [string map [list :: "|"] $address] |]
    if { [llength $halves] > 2 } {
        error "the client address is not readable"
    }
    set groups [list]
    foreach half $halves {
        set part [list]
        if { $half ne "" } {
            set part [split $half :]
        }
        lappend groups $part
    }
    if { [llength $groups] == 1 } {
        set hextets [lindex $groups 0]
        if { [llength $hextets] != 8 } {
            error "the client address is not readable"
        }
    } else {
        set left [lindex $groups 0]
        set right [lindex $groups 1]
        set gap [expr { 8 - [llength $left] - [llength $right] }]
        if { $gap < 1 } {
            error "the client address is not readable"
        }
        set hextets $left
        for { set i 0 } { $i < $gap } { incr i } {
            lappend hextets 0
        }
        set hextets [concat $hextets $right]
    }
    set numbers [list]
    foreach hextet $hextets {
        if { ![regexp {^[0-9A-Fa-f]{1,4}$} $hextet] } {
            error "the client address is not readable"
        }
        scan $hextet %x number
        lappend numbers $number
    }
    if { [lrange $numbers 0 4] eq {0 0 0 0 0} && [lindex $numbers 5] == 65535 } {
        set high [lindex $numbers 6]
        set low [lindex $numbers 7]
        return [format "%d.%d.%d.%d/32" [expr { $high >> 8 }] [expr { $high & 255 }] [expr { $low >> 8 }] [expr { $low & 255 }]]
    }
    return [format "%x:%x:%x:%x::/64" [lindex $numbers 0] [lindex $numbers 1] [lindex $numbers 2] [lindex $numbers 3]]
}

# ---------------------------------------------------------------------------
# proc: _BUILD_REPORT_SOURCE
#
# The source of a client address in the hit report: a.b.c.d for IPv4 and for
# IPv4-mapped IPv6, else h1:h2:h3:h4::/64. A %n suffix is dropped. Throws when
# the address is not readable.
# ---------------------------------------------------------------------------
proc _BUILD_REPORT_SOURCE { address } {
    set source [call /__partition__/MIDEYE_SHIELD_COMMON::_BUILD_RATE_SOURCE $address]
    regsub {/32$} $source "" source
    return $source
}

# ---------------------------------------------------------------------------
# proc: _WRITE_OR_CARRY_REPORT_WINDOW
#
# Writes this TMM's ended 300 s window of virtual-patching report counts to
# the session table, once. A window not written within 20 s of its end is
# carried into the current one. A clock stepped back keeps counting into the
# open window. An add that throws, or reads back another value, counts every
# held match and trip as lost and puts the loss counts back. A quiet TMM's
# counts go under a later window, at most an hour late, and count as lost after
# that (static vp_rep_held_since: the oldest window held). After a write
# that stood, a merge that already listed the window and skipped the entry
# (see _TAKE_LATE_REPORT_ENTRY) makes it put every count back, lost nothing.
# ---------------------------------------------------------------------------
proc _WRITE_OR_CARRY_REPORT_WINDOW { now } {
    if { ![info exists static::MIDEYE_SHIELD_vp_rep_evaluated] } {
        return
    }
    set CUR [expr { $now - $now % 300 }]
    if { ![info exists static::MIDEYE_SHIELD_vp_rep_window] } {
        set static::MIDEYE_SHIELD_vp_rep_window $CUR
        return
    }
    set WINDOW $static::MIDEYE_SHIELD_vp_rep_window
    if { $now < $WINDOW + 300 } {
        return
    }
    # A write after W+320 is carried, never written: the claim reads the window at
    # W+330, and the 10 s between them covers the table calls of a write that began in time.
    set LATE 0
    if { $now >= $WINDOW + 320 } {
        if { ![info exists static::MIDEYE_SHIELD_vp_rep_n] && ![info exists static::MIDEYE_SHIELD_vp_rep_hits] \
            && ![info exists static::MIDEYE_SHIELD_vp_rep_over] && ![info exists static::MIDEYE_SHIELD_vp_rep_trips] \
            && $static::MIDEYE_SHIELD_vp_rep_evaluated == 0 } {
            set static::MIDEYE_SHIELD_vp_rep_window $CUR
            return
        }
        if { ![info exists static::MIDEYE_SHIELD_vp_rep_held_since] || $static::MIDEYE_SHIELD_vp_rep_held_since eq "" } {
            set static::MIDEYE_SHIELD_vp_rep_held_since $WINDOW
        }
        if { $CUR - $static::MIDEYE_SHIELD_vp_rep_held_since <= 3600 } {
            set static::MIDEYE_SHIELD_vp_rep_window $CUR
            return
        }
        set LATE 1
    }

    # Taken and cleared before any table command: a table command can suspend
    # this event, and counts taken meanwhile belong to the next window.
    set EVALUATED $static::MIDEYE_SHIELD_vp_rep_evaluated
    array set N [list errors 0 rate_lost 0 paths_lost 0 lost 0]
    array set N [array get static::MIDEYE_SHIELD_vp_rep_n]
    set HITS [array get static::MIDEYE_SHIELD_vp_rep_hits]
    set OVER [array get static::MIDEYE_SHIELD_vp_rep_over]
    set TRIPS [list]
    catch { set TRIPS $static::MIDEYE_SHIELD_vp_rep_trips }
    set static::MIDEYE_SHIELD_vp_rep_evaluated 0
    foreach NAME { n hits over addresses trips hits_size over_size addresses_size } {
        catch { unset static::MIDEYE_SHIELD_vp_rep_$NAME }
    }
    set static::MIDEYE_SHIELD_vp_rep_window $CUR
    set static::MIDEYE_SHIELD_vp_rep_held_since ""

    set HELD 0
    foreach { KEY COUNT } $HITS {
        incr HELD $COUNT
    }
    foreach { KEY COUNT } $OVER {
        incr HELD $COUNT
    }
    incr HELD $N(lost)
    if { $EVALUATED == 0 && $HELD == 0 && $N(errors) == 0 && $N(rate_lost) == 0 && $N(paths_lost) == 0 && [llength $TRIPS] == 0 } {
        return
    }

    array set OVER_COUNT $OVER
    foreach { KEY COUNT } $HITS {
        set ADDRESS [lindex $KEY 2]
        if { ![info exists SOURCE_OF($ADDRESS)] && ![info exists UNREADABLE($ADDRESS)] } {
            if { [catch { call /__partition__/MIDEYE_SHIELD_COMMON::_BUILD_REPORT_SOURCE $ADDRESS } SOURCE] } {
                set UNREADABLE($ADDRESS) 1
            } else {
                set SOURCE_OF($ADDRESS) $SOURCE
            }
        }
        if { [info exists UNREADABLE($ADDRESS)] } {
            set ENTRY [lrange $KEY 0 1]
            if { [info exists OVER_COUNT($ENTRY)] } {
                incr OVER_COUNT($ENTRY) $COUNT
            } else {
                set OVER_COUNT($ENTRY) $COUNT
            }
            continue
        }
        set CONVERTED [list [lindex $KEY 0] [lindex $KEY 1] $SOURCE_OF($ADDRESS)]
        if { [info exists SOURCE_COUNT($CONVERTED)] } {
            incr SOURCE_COUNT($CONVERTED) $COUNT
        } else {
            set SOURCE_COUNT($CONVERTED) $COUNT
        }
    }
    set VALUE [list evaluated $EVALUATED errors $N(errors) rate_lost $N(rate_lost) paths_lost $N(paths_lost) lost $N(lost) \
        hits [array get SOURCE_COUNT] over [array get OVER_COUNT] trips $TRIPS]

    set SUBTABLE "MIDEYE_SHIELD_vp_rep_$WINDOW"
    set KEY "[clock clicks] [expr { int(rand() * 1000000000) }]"
    set WRITTEN 0
    if { !$LATE && ![catch { table add -subtable $SUBTABLE $KEY $VALUE 7200 7200 }] } {
        # An add that succeeded counts as written when the read-back throws.
        set WRITTEN 1
        if { ![catch { table lookup -notouch -subtable $SUBTABLE $KEY } READ] && $READ ne $VALUE } {
            set WRITTEN 0
        }
    }
    if { !$WRITTEN } {
        # The evaluated count is not put back: it would add this window's requests to the next window's total.
        foreach NAME { errors rate_lost paths_lost } {
            if { $N($NAME) > 0 } {
                if { [info exists static::MIDEYE_SHIELD_vp_rep_n($NAME)] } {
                    incr static::MIDEYE_SHIELD_vp_rep_n($NAME) $N($NAME)
                } else {
                    set static::MIDEYE_SHIELD_vp_rep_n($NAME) $N($NAME)
                }
            }
        }
        call /__partition__/MIDEYE_SHIELD_COMMON::_COUNT_LOST_COUNTERS [expr { $HELD + [llength $TRIPS] }]
    } else {
        set TAKEN [call /__partition__/MIDEYE_SHIELD_COMMON::_TAKE_LATE_REPORT_ENTRY $WINDOW $KEY]
        if { $TAKEN == 1 } {
            # The merge skipped the entry: the counts go back whole, and none is lost.
            call /__partition__/MIDEYE_SHIELD_COMMON::_RESTORE_REPORT_COUNTS $EVALUATED [array get N] $HITS $OVER $TRIPS
            set static::MIDEYE_SHIELD_vp_rep_held_since $WINDOW
        } elseif { $TAKEN == 2 } {
            # Who holds the mark is unknown: counted as lost, nothing put back.
            call /__partition__/MIDEYE_SHIELD_COMMON::_COUNT_LOST_COUNTERS [expr { $HELD + [llength $TRIPS] }]
        }
    }
}

# ---------------------------------------------------------------------------
# proc: _TAKE_LATE_REPORT_ENTRY
#
# 1 when the merge of window skipped the entry stored under key: the caller
# puts its counts back. 0 when it did not, and when the flag is unset or its
# read throws: no marks_on means the merge has not listed yet, or is an older
# one that reads without marks. 2 when the mark's holder cannot be known: the
# caller counts the entry as lost. Only the merge's holder sets marks_on, after
# it moved the pointer, so the flag alone shows the window is claimed.
# ---------------------------------------------------------------------------
proc _TAKE_LATE_REPORT_ENTRY { window key } {
    set MARKS "MIDEYE_SHIELD_vp_rep_taken_$window"
    if { [catch { table lookup -notouch -subtable $MARKS marks_on } FLAG] || $FLAG eq "" } {
        return 0
    }
    set TOKEN "w [clock clicks] [expr { int(rand() * 1000000000) }]"
    set HOLDER ""
    if { [catch {
        table add -subtable $MARKS $key $TOKEN 7200 7200
        set HOLDER [table lookup -notouch -subtable $MARKS $key]
    }] || $HOLDER eq "" } {
        # Read the mark once more: the add may have landed.
        if { [catch { table lookup -notouch -subtable $MARKS $key } HOLDER] || $HOLDER eq "" } {
            return 2
        }
    }
    return [expr { $HOLDER eq $TOKEN }]
}

# ---------------------------------------------------------------------------
# proc: _RESTORE_REPORT_COUNTS
#
# Adds a window's held counts to the open window: every count, evaluated and
# the hits included. counts is {name count ...} of errors, rate_lost, paths_lost
# and lost. The caps are not applied: the window may hold a few more keys than
# they allow, and the report builder cuts the report. Tcl 8.4 incr does not
# create.
# ---------------------------------------------------------------------------
proc _RESTORE_REPORT_COUNTS { evaluated counts hits over trips } {
    if { [info exists static::MIDEYE_SHIELD_vp_rep_evaluated] } {
        incr static::MIDEYE_SHIELD_vp_rep_evaluated $evaluated
    } else {
        set static::MIDEYE_SHIELD_vp_rep_evaluated $evaluated
    }
    foreach { NAME COUNT } $counts {
        if { $COUNT > 0 } {
            if { [info exists static::MIDEYE_SHIELD_vp_rep_n($NAME)] } {
                incr static::MIDEYE_SHIELD_vp_rep_n($NAME) $COUNT
            } else {
                set static::MIDEYE_SHIELD_vp_rep_n($NAME) $COUNT
            }
        }
    }
    if { ![info exists static::MIDEYE_SHIELD_vp_rep_hits_size] } {
        set static::MIDEYE_SHIELD_vp_rep_hits_size 0
        set static::MIDEYE_SHIELD_vp_rep_addresses_size 0
        set static::MIDEYE_SHIELD_vp_rep_over_size 0
    }
    foreach { ENTRY COUNT } $over {
        if { [info exists static::MIDEYE_SHIELD_vp_rep_over($ENTRY)] } {
            incr static::MIDEYE_SHIELD_vp_rep_over($ENTRY) $COUNT
        } else {
            set static::MIDEYE_SHIELD_vp_rep_over($ENTRY) $COUNT
            incr static::MIDEYE_SHIELD_vp_rep_over_size
        }
    }
    foreach { KEY COUNT } $hits {
        set ENTRY [lrange $KEY 0 1]
        set ADDRESS [lindex $KEY 2]
        if { ![info exists static::MIDEYE_SHIELD_vp_rep_over($ENTRY)] } {
            set static::MIDEYE_SHIELD_vp_rep_over($ENTRY) 0
            incr static::MIDEYE_SHIELD_vp_rep_over_size
        }
        if { [info exists static::MIDEYE_SHIELD_vp_rep_hits($KEY)] } {
            incr static::MIDEYE_SHIELD_vp_rep_hits($KEY) $COUNT
        } else {
            if { ![info exists static::MIDEYE_SHIELD_vp_rep_addresses($ADDRESS)] } {
                set static::MIDEYE_SHIELD_vp_rep_addresses($ADDRESS) 1
                incr static::MIDEYE_SHIELD_vp_rep_addresses_size
            }
            set static::MIDEYE_SHIELD_vp_rep_hits($KEY) $COUNT
            incr static::MIDEYE_SHIELD_vp_rep_hits_size
        }
    }
    foreach TRIP $trips {
        if { ![info exists static::MIDEYE_SHIELD_vp_rep_trips] } {
            set static::MIDEYE_SHIELD_vp_rep_trips [list]
        }
        lappend static::MIDEYE_SHIELD_vp_rep_trips $TRIP
    }
}

# ---------------------------------------------------------------------------
# proc: _PARSE_JWT_EXP
#
# Extract the expiry (exp) claim from a JWT token.
# JWT payload is base64url encoded. TCL base64 does not handle base64url so
# we translate the alphabet before decoding. Padding is added as needed since
# JWT omits it. The exp field is extracted with a regex.
#
# The pattern uses double-quote delimited strings to avoid TCL interpreting
# the JSON quotes as brace delimiters.
#
# Returns 0 on any parse failure so the caller treats the token as expired.
# ---------------------------------------------------------------------------
proc _PARSE_JWT_EXP { token } {
    # Split on dots and take the payload (second segment).
    set PARTS [split $token "."]

    if { [llength $PARTS] != 3 } {
        return 0
    }

    set PAYLOAD_B64URL [lindex $PARTS 1]

    # Translate base64url alphabet to standard base64.
    set PAYLOAD_B64 [string map {- + _ /} $PAYLOAD_B64URL]

    # Add missing base64 padding - JWT omits trailing = characters.
    set PAD [expr { (4 - ([string length $PAYLOAD_B64] % 4)) % 4 }]
    append PAYLOAD_B64 [string repeat "=" $PAD]

    # Decode - wrap in catch because malformed input will throw.
    if { [catch { set DECODED [b64decode $PAYLOAD_B64] } ERR] } {
        return 0
    }

    # Extract the exp integer from the decoded JSON payload.
    # Pattern: "exp" followed by optional whitespace, colon, whitespace,
    # then one or more digits captured in group 1.
    if { [regexp {"exp"\s*:\s*(\d+)} $DECODED -> EXP_VAL] } {
        return $EXP_VAL
    }

    return 0
}

# ---------------------------------------------------------------------------
# proc: _BUILD_HSSR_ARGS
#
# Build a base HSSR argument list in the caller's context via upvar.
# If the named variable already exists it is appended to, not cleared.
# Adds -method, -uri, -timeout, -wait, -virt, -headers and optionally -ns
# (when the dns setting is non-empty).
#
# api_timeout bounds both halves of a call. HSSR's -timeout covers only the
# connect, which with -virt is to the local helper and never slow; the wait
# for the API's answer is -wait, in seconds, and defaults to 10. It goes in
# rounded up to whole seconds: HSSR passes -wait times 1000 to send -timeout,
# and a fraction would make that 2500.0 rather than an integer.
#
# HSSR takes one -headers list, the last one given, so every header goes in
# here: the User-Agent that names the template version and the sensor, and the
# bearer token when the caller has one, then any extra_headers.
#
# HSSR reads at most -maxbody bytes of an answer, 1 MiB by default; here 16 KiB.
# A caller that needs more appends its own -maxbody: HSSR uses the last one.
#
# Arguments:
#   var_name  - Name of the list variable in the caller's scope
#   method    - HTTP method (GET or POST)
#   uri       - Full URL including path and query string
#   token     - Bearer token, or empty for an unauthenticated call
#   extra_headers - Flat name/value list appended to the headers, after the
#               Authorization header; empty by default
# ---------------------------------------------------------------------------
proc _BUILD_HSSR_ARGS { var_name method uri {token ""} {extra_headers {}} } {
    upvar 1 $var_name ARGS

    set TIMEOUT $static::MIDEYE_SHIELD_api_timeout
    set HELPER  $static::MIDEYE_SHIELD_hssr_helper_vs
    set DNS     $static::MIDEYE_SHIELD_dns

    set HEADERS [list "User-Agent" [call /__partition__/MIDEYE_SHIELD_COMMON::_USER_AGENT]]
    if { $token ne "" } {
        lappend HEADERS "Authorization" "Bearer ${token}"
    }
    foreach { NAME VALUE } $extra_headers {
        lappend HEADERS $NAME $VALUE
    }

    lappend ARGS \
        -method  $method \
        -uri     $uri \
        -timeout $TIMEOUT \
        -wait    [expr { ($TIMEOUT + 999) / 1000 }] \
        -virt    $HELPER \
        -headers $HEADERS \
        -maxbody 16384

    if { $DNS != "" } {
        lappend ARGS -ns $DNS
    }
}

# ---------------------------------------------------------------------------
# proc: _SENSOR_ID
#
# The identity this device reports under: the sensor id setting, else the
# hostname the iApp resolved at deploy time, else the runtime hostname. Empty
# only when all three are.
# ---------------------------------------------------------------------------
proc _SENSOR_ID {} {
    set sid $static::MIDEYE_SHIELD_traffic_sensor_id
    if { $sid eq "" } {
        set sid $static::MIDEYE_SHIELD_traffic_device_hostname
    }
    if { $sid eq "" } {
        # The iApp's deploy-time hostname lookup can come up empty.
        catch { set sid [info hostname] }
    }
    return $sid
}

# ---------------------------------------------------------------------------
# proc: _PLATFORM_VERSION
#
# The TMOS version for the User-Agent, with the build after a dash when it is
# known: "17.1.1.3-0.0.5". The iApp read both when it was configured, point
# release included; TMM reports the version that runs now, and may leave the
# point release out. The configured version stands unless the running one
# contradicts it. Then the box was upgraded since, so the running version
# stands, and its build is not known. Empty when neither is a version.
# ---------------------------------------------------------------------------
proc _PLATFORM_VERSION { configured build running } {
    set VERSION {^[0-9]{1,4}(\.[0-9]{1,6}){1,3}$}
    if { [regexp $VERSION $running] && $running ne $configured
         && [string first "${running}." $configured] != 0 } {
        return $running
    }
    if { ![regexp $VERSION $configured] } {
        return ""
    }
    if { [regexp {^[0-9]{1,6}(\.[0-9]{1,6}){0,3}$} $build] } {
        return "${configured}-${build}"
    }
    return $configured
}

# ---------------------------------------------------------------------------
# proc: _USER_AGENT
#
# "MideyeShield-iApp/<version> (<sensor id>) BIG-IP/<TMOS version> (<modules>)".
# The sensor id is a free-text setting, so it is reduced to header-safe
# characters and bounded; its parenthesis is left out when nothing survives.
# The TMOS version's slash is left out when it is not known, and the modules'
# parenthesis when none was read or the header would pass the 256 characters
# Shield keeps.
# ---------------------------------------------------------------------------
proc _USER_AGENT {} {
    set UA "MideyeShield-iApp/$static::MIDEYE_SHIELD_iapp_version"
    set SID [string range [call /__partition__/MIDEYE_SHIELD_COMMON::_SENSOR_ID] 0 127]
    regsub -all {[^A-Za-z0-9._:@/ -]} $SID "" SID
    set SID [string trim $SID]
    if { $SID ne "" } {
        append UA " ($SID)"
    }
    append UA " BIG-IP"
    set VERSION [call /__partition__/MIDEYE_SHIELD_COMMON::_PLATFORM_VERSION \
        $static::MIDEYE_SHIELD_platform_version \
        $static::MIDEYE_SHIELD_platform_build \
        $static::MIDEYE_SHIELD_platform_running]
    if { $VERSION ne "" } {
        append UA "/$VERSION"
    }
    set MODULES [join $static::MIDEYE_SHIELD_platform_modules "; "]
    if { $MODULES ne "" && [string length $UA] + [string length $MODULES] + 3 <= 256 } {
        append UA " ($MODULES)"
    }
    return $UA
}

# ---------------------------------------------------------------------------
# proc: _MARK_API_DOWN
#
# Record that the API is currently unreachable and set the cache TTL based
# on the api_down_cache_time setting.
# ---------------------------------------------------------------------------
proc _MARK_API_DOWN {} {
    set DOWN_TIME $static::MIDEYE_SHIELD_api_down_cache_time
    call /__partition__/MIDEYE_SHIELD_COMMON::_TBL_SET "api_down" 1 $DOWN_TIME $DOWN_TIME
}

# ---------------------------------------------------------------------------
# proc: _IS_API_DOWN
#
# Returns 1 if the API is currently marked as down in the cache, 0 otherwise.
# ---------------------------------------------------------------------------
proc _IS_API_DOWN {} {
    set STATE [call /__partition__/MIDEYE_SHIELD_COMMON::_TBL_GET "api_down"]

    if { $STATE eq "1" } {
        return 1
    }

    return 0
}

# ---------------------------------------------------------------------------
# proc: _FORM_ENCODE
#
# Percent-encode a value for an application/x-www-form-urlencoded body, so a
# secret containing + & = or % arrives as typed. Non-ASCII characters are
# sent as their UTF-8 bytes.
# ---------------------------------------------------------------------------
proc _FORM_ENCODE { value } {
    set out ""
    foreach c [split $value ""] {
        if { [regexp {^[A-Za-z0-9._~-]$} $c] } {
            append out $c
            continue
        }
        scan $c %c code
        if { $code < 0x80 } {
            set bytes [list $code]
        } elseif { $code < 0x800 } {
            set bytes [list [expr { 0xC0 | ($code >> 6) }] [expr { 0x80 | ($code & 0x3F) }]]
        } else {
            set bytes [list [expr { 0xE0 | ($code >> 12) }] \
                [expr { 0x80 | (($code >> 6) & 0x3F) }] [expr { 0x80 | ($code & 0x3F) }]]
        }
        foreach b $bytes { append out [format %%%02X $b] }
    }
    return $out
}

# ---------------------------------------------------------------------------
# proc: _FORGET_TOKEN_ON_401
#
# A 401 means the API no longer accepts the cached token: the iApp now points
# at another API or client, or the signing key rotated. Dropping it makes the
# next call fetch a new one instead of failing until the old one expires.
# ---------------------------------------------------------------------------
proc _FORGET_TOKEN_ON_401 { status } {
    if { $status eq "401" } {
        call /__partition__/MIDEYE_SHIELD_COMMON::_TBL_DEL "token"
        call /__partition__/MIDEYE_SHIELD_COMMON::LOG_WARNING "The API answered 401, so the cached token is dropped"
    }
}

# ---------------------------------------------------------------------------
# proc: _GET_VALID_TOKEN
#
# Return the cached API token, or fetch a new one. Returns "" on failure.
#
# One context fetches while the others wait for the token it stores. The lock
# is a ticket lock (see Locks): what a declined "table add" returns is not
# documented, so the holder is whoever reads its own ticket back.
# ---------------------------------------------------------------------------
proc _GET_VALID_TOKEN {} {
    set TOKEN [call /__partition__/MIDEYE_SHIELD_COMMON::_TBL_GET "token"]
    if { $TOKEN ne "" } {
        return $TOKEN
    }

    set TIMEOUT  $static::MIDEYE_SHIELD_api_timeout
    set LOCK_TTL [expr { $TIMEOUT / 1000 + 5 }]

    # Starts at 1000: upstream 1.0.5 stores 1 as its lock flag, so no ticket may be 1.
    table add -subtable "MIDEYE_SHIELD" "token_ticket" 1000 indefinite indefinite
    set TICKET [table incr -subtable "MIDEYE_SHIELD" "token_ticket"]
    table add -subtable "MIDEYE_SHIELD" "token_fetching" $TICKET $LOCK_TTL $LOCK_TTL

    if { [call /__partition__/MIDEYE_SHIELD_COMMON::_TBL_GET "token_fetching"] ne $TICKET } {
        # Someone else is fetching. Wait for its token, or for it to give up.
        set POLL  $static::MIDEYE_SHIELD_pending_poll_interval
        set POLLS [expr { $TIMEOUT / $POLL + 1 }]
        for { set I 0 } { $I < $POLLS } { incr I } {
            after $POLL
            set TOKEN [call /__partition__/MIDEYE_SHIELD_COMMON::_TBL_GET "token"]
            if { $TOKEN ne "" } {
                return $TOKEN
            }
            if { [call /__partition__/MIDEYE_SHIELD_COMMON::_TBL_GET "token_fetching"] eq "" } {
                # The fetcher stores the token before it releases the lock.
                return [call /__partition__/MIDEYE_SHIELD_COMMON::_TBL_GET "token"]
            }
        }
        call /__partition__/MIDEYE_SHIELD_COMMON::LOG_WARNING "Timed out waiting for another connection to fetch the API token"
        return ""
    }

    set TOKEN [call /__partition__/MIDEYE_SHIELD_COMMON::_FETCH_TOKEN]

    if { [call /__partition__/MIDEYE_SHIELD_COMMON::_TBL_GET "token_fetching"] eq $TICKET } {
        call /__partition__/MIDEYE_SHIELD_COMMON::_TBL_DEL "token_fetching"
    }
    return $TOKEN
}

# ---------------------------------------------------------------------------
# proc: _FETCH_TOKEN
#
# Request a token with the client credentials grant and cache it until
# api_token_safeguard seconds before its exp claim. Returns "" on failure,
# which is logged here. Call through _GET_VALID_TOKEN, which holds the lock.
# ---------------------------------------------------------------------------
proc _FETCH_TOKEN {} {
    set BODY "grant_type=client_credentials"
    append BODY "&client_id=[call /__partition__/MIDEYE_SHIELD_COMMON::_FORM_ENCODE $static::MIDEYE_SHIELD_api_client_id]"
    append BODY "&client_secret=[call /__partition__/MIDEYE_SHIELD_COMMON::_FORM_ENCODE $static::MIDEYE_SHIELD_api_client_secret]"
    append BODY "&scope=[call /__partition__/MIDEYE_SHIELD_COMMON::_FORM_ENCODE $static::MIDEYE_SHIELD_api_scope]"

    set RESP_BODY ""
    call /__partition__/MIDEYE_SHIELD_COMMON::_BUILD_HSSR_ARGS ARGS "POST" $static::MIDEYE_SHIELD_api_token_url
    lappend ARGS \
        -body  $BODY \
        -type  "application/x-www-form-urlencoded" \
        -rbody RESP_BODY

    if { [catch { set STATUS [call __hssr_irule__::http_req $ARGS] } ERR] } {
        call /__partition__/MIDEYE_SHIELD_COMMON::LOG_WARNING "Token request failed -> '$ERR'"
        return ""
    }
    if { $STATUS ne "200" } {
        call /__partition__/MIDEYE_SHIELD_COMMON::LOG_WARNING "Token request answered '$STATUS' -> '[string range $RESP_BODY 0 199]'"
        return ""
    }
    # The trailing quote balances this line for tmsh's import parser.
    if { ![regexp {"access_token"\s*:\s*"([^"]+)"} $RESP_BODY -> TOKEN] } { ;# "
        call /__partition__/MIDEYE_SHIELD_COMMON::LOG_WARNING "Token response has no access_token"
        return ""
    }
    # The token goes raw into a header of every call: a CR or LF in it would
    # add headers. Only a bearer token's characters (RFC 6750), up to 8 KiB.
    if { [string length $TOKEN] > 8192 || ![regexp {^[A-Za-z0-9._~+/-]+=*$} $TOKEN] } {
        call /__partition__/MIDEYE_SHIELD_COMMON::LOG_WARNING "Token response has an access_token that is not a bearer token of at most 8 KiB, so it is not used"
        return ""
    }

    set NOW [clock seconds]
    set EXP [call /__partition__/MIDEYE_SHIELD_COMMON::_PARSE_JWT_EXP $TOKEN]
    if { $EXP == 0 } {
        # No readable exp claim: assume five minutes.
        set EXP [expr { $NOW + 300 }]
    }

    # At least one second: a lifetime of 0 or less would not expire as meant.
    set TTL [expr { $EXP - $NOW - $static::MIDEYE_SHIELD_api_token_safeguard }]
    if { $TTL < 1 } {
        set TTL 1
    }

    call /__partition__/MIDEYE_SHIELD_COMMON::_TBL_SET "token" $TOKEN $TTL $TTL
    call /__partition__/MIDEYE_SHIELD_COMMON::LOG_DEBUG "Fetched a new API token, cached for ${TTL}s"
    return $TOKEN
}

# ---------------------------------------------------------------------------
# proc: _SCORE_FROM_API
#
# One GET /ips/<ip>. Returns riskScore.overall from the response, or "" on
# any failure, which is logged here.
#
# The API returns: {"ipAddress":"...","riskScore":{"overall":N,...}}
# ---------------------------------------------------------------------------
proc _SCORE_FROM_API { client_ip } {
    set TOKEN [call /__partition__/MIDEYE_SHIELD_COMMON::_GET_VALID_TOKEN]
    if { $TOKEN eq "" } {
        call /__partition__/MIDEYE_SHIELD_COMMON::LOG_WARNING "No API token, so '$client_ip' is not scored"
        return ""
    }

    set RESP_BODY ""
    call /__partition__/MIDEYE_SHIELD_COMMON::_BUILD_HSSR_ARGS ARGS "GET" "${static::MIDEYE_SHIELD_api_base_url}/ips/${client_ip}" $TOKEN
    lappend ARGS \
        -rbody   RESP_BODY

    if { [catch { set STATUS [call __hssr_irule__::http_req $ARGS] } ERR] } {
        call /__partition__/MIDEYE_SHIELD_COMMON::LOG_WARNING "Score request for '$client_ip' failed -> '$ERR'"
        return ""
    }
    call /__partition__/MIDEYE_SHIELD_COMMON::_FORGET_TOKEN_ON_401 $STATUS
    if { $STATUS ne "200" } {
        call /__partition__/MIDEYE_SHIELD_COMMON::LOG_WARNING "Score request for '$client_ip' answered '$STATUS' -> '[string range $RESP_BODY 0 199]'"
        return ""
    }
    if { ![regexp {"overall"\s*:\s*(\d+)} $RESP_BODY -> SCORE] } {
        call /__partition__/MIDEYE_SHIELD_COMMON::LOG_WARNING "Score response for '$client_ip' has no riskScore.overall -> '[string range $RESP_BODY 0 199]'"
        return ""
    }
    return $SCORE
}

# ---------------------------------------------------------------------------
# proc: _FRESH_SCORE
#
# The score cached under key if it was fetched at or after epoch "since",
# else "". A cached score is stored as "<score> <epoch fetched>".
# ---------------------------------------------------------------------------
proc _FRESH_SCORE { key since } {
    set CACHED [call /__partition__/MIDEYE_SHIELD_COMMON::_TBL_GET $key]
    if { [llength $CACHED] == 2 && [lindex $CACHED 1] >= $since } {
        return [lindex $CACHED 0]
    }
    return ""
}

# ---------------------------------------------------------------------------
# proc: _FETCH_IP_SCORE
#
# Return the risk score for client_ip: from the cache if it is at most
# max_age seconds old, otherwise from the API. A score at or above the hard
# deny threshold is used from the cache whatever its age, for as long as
# score_deny_cache_time keeps it there.
#
# When several connections from one IP need a score at once, the first (the
# fetcher) calls the API and the others wait for its result. pending_<ip>
# counts them. Past pending_max a connection polls less often.
#
# Returns:
#   0-100  the score
#   -2     no score: the API failed, is marked down, or the wait timed out
#   -3     no score: as -2, for a connection past pending_max
# ---------------------------------------------------------------------------
proc _FETCH_IP_SCORE { client_ip max_age {now ""} } {
    # This runs on every connection, and each command costs: a caller that has
    # read the clock passes it.
    if { $now eq "" } { set now [clock seconds] }

    # This TMM's own copy, as the table holds it plus when it was copied. Every
    # copy, a denying one too, is read again after login_score_cache_time, so a
    # fresher score a login fetched, or a lowered hard deny, reaches this check
    # within that time. Until then a copy is judged as its table entry is: a
    # denying score while the entry lives, any other while at most max_age old.
    if { [info exists static::MIDEYE_SHIELD_tmm_score($client_ip)] } {
        foreach { SCORE FETCHED COPIED } $static::MIDEYE_SHIELD_tmm_score($client_ip) break
        if { $now - $COPIED < $static::MIDEYE_SHIELD_login_score_cache_time
             && ($SCORE >= $static::MIDEYE_SHIELD_score_hard_deny
                 ? $now - $FETCHED < $static::MIDEYE_SHIELD_score_deny_cache_time
                 : $now - $FETCHED <= $max_age) } {
            incr static::MIDEYE_SHIELD_tmm_n(stat_cache_hits)
            if { $static::MIDEYE_SHIELD_log_debug == 1 } {
                call /__partition__/MIDEYE_SHIELD_COMMON::LOG_DEBUG "Cached score '$SCORE' for '$client_ip' is [expr { $now - $FETCHED }]s old, using it"
            }
            return $SCORE
        }
    }

    set SAFE_IP   [string map {: _} $client_ip]
    set SCORE_KEY "score_${SAFE_IP}"
    set PEND_KEY  "pending_${SAFE_IP}"

    set CACHED [table lookup -subtable "MIDEYE_SHIELD" $SCORE_KEY]
    if { [llength $CACHED] == 2 } {
        set SCORE [lindex $CACHED 0]
        set AGE   [expr { $now - [lindex $CACHED 1] }]
        if { $AGE <= $max_age || $SCORE >= $static::MIDEYE_SHIELD_score_hard_deny } {
            set static::MIDEYE_SHIELD_tmm_score($client_ip) "$CACHED $now"
            incr static::MIDEYE_SHIELD_tmm_n(stat_cache_hits)
            if { $static::MIDEYE_SHIELD_log_debug == 1 } {
                call /__partition__/MIDEYE_SHIELD_COMMON::LOG_DEBUG "Cached score '$SCORE' for '$client_ip' is ${AGE}s old, using it"
            }
            return $SCORE
        }
    }
    incr static::MIDEYE_SHIELD_tmm_n(stat_cache_misses)

    if { [call /__partition__/MIDEYE_SHIELD_COMMON::_IS_API_DOWN] } {
        incr static::MIDEYE_SHIELD_tmm_n(stat_api_fail)
        return -2
    }

    set PENDING [table incr -subtable "MIDEYE_SHIELD" $PEND_KEY]
    if { $PENDING == 1 } {
        return [call /__partition__/MIDEYE_SHIELD_COMMON::_FETCH_AS_FIRST $client_ip $SCORE_KEY $PEND_KEY]
    }
    # Not let through at once: a burst from one address would then pass
    # unscored while its score is fetched, and live on.
    if { $PENDING > $static::MIDEYE_SHIELD_pending_max } {
        set SCORE [call /__partition__/MIDEYE_SHIELD_COMMON::_WAIT_FOR_FETCH $SCORE_KEY $PEND_KEY 1]
        if { $SCORE == -2 } {
            return -3
        }
        return $SCORE
    }
    return [call /__partition__/MIDEYE_SHIELD_COMMON::_WAIT_FOR_FETCH $SCORE_KEY $PEND_KEY]
}

# ---------------------------------------------------------------------------
# proc: _FETCH_AS_FIRST
#
# The fetcher's half of _FETCH_IP_SCORE: call the API, cache the result and
# release the waiters by deleting pending_<ip>.
# ---------------------------------------------------------------------------
proc _FETCH_AS_FIRST { client_ip score_key pend_key } {
    # Bound the claim by the longest a fetch can take (a token request, then
    # the score request), so a connection torn down mid-fetch cannot leave
    # every later one from this IP queueing behind it.
    set CLAIM [expr { 2 * $static::MIDEYE_SHIELD_api_timeout / 1000 + 1 }]
    table set -subtable "MIDEYE_SHIELD" $pend_key 1 $CLAIM $CLAIM

    call /__partition__/MIDEYE_SHIELD_COMMON::LOG_DEBUG "Fetching a score for '$client_ip'"
    set SCORE [call /__partition__/MIDEYE_SHIELD_COMMON::_SCORE_FROM_API $client_ip]

    if { $SCORE eq "" } {
        call /__partition__/MIDEYE_SHIELD_COMMON::_TBL_DEL $pend_key
        call /__partition__/MIDEYE_SHIELD_COMMON::_MARK_API_DOWN
        incr static::MIDEYE_SHIELD_tmm_n(stat_api_fail)
        return -2
    }

    # Kept as long as any caller accepts it; each caller applies its own
    # max_age on the way out. A score that will be denied is not re-checked
    # every few seconds.
    set TTL $static::MIDEYE_SHIELD_score_cache_time
    if { $static::MIDEYE_SHIELD_login_score_cache_time > $TTL } {
        set TTL $static::MIDEYE_SHIELD_login_score_cache_time
    }
    if { $SCORE >= $static::MIDEYE_SHIELD_score_hard_deny } {
        set TTL $static::MIDEYE_SHIELD_score_deny_cache_time
    }

    # The score goes in before the claim comes out: a waiter that finds the
    # claim gone reads the score once more before calling it a failure.
    call /__partition__/MIDEYE_SHIELD_COMMON::_TBL_SET $score_key "$SCORE [clock seconds]" $TTL $TTL
    call /__partition__/MIDEYE_SHIELD_COMMON::_TBL_DEL $pend_key

    incr static::MIDEYE_SHIELD_tmm_n(stat_api_success)
    call /__partition__/MIDEYE_SHIELD_COMMON::LOG_DEBUG "Score for '$client_ip' is '$SCORE', cached for ${TTL}s"
    return $SCORE
}

# ---------------------------------------------------------------------------
# proc: _WAIT_FOR_FETCH
#
# A waiter's half of _FETCH_IP_SCORE: poll for the fetcher's result for at
# most api_timeout. Returns the score, or -2 when the fetcher failed or the
# wait ran out. With grow 1, each poll is twice as long as the last, so a
# burst costs a few table reads per connection.
#
# No TCP::collect here. The suspended event holds the connection, the way the
# fetcher's API call does, so nothing reaches the application before the
# verdict. A collect's release would hand the ClientHello to the SSL layer
# before MIDEYE_SHIELD_TRAFFIC's CLIENT_DATA could read it: every waiter lost
# its fingerprint that way.
# ---------------------------------------------------------------------------
proc _WAIT_FOR_FETCH { score_key pend_key {grow 0} } {
    set STARTED [clock seconds]
    set POLL    $static::MIDEYE_SHIELD_pending_poll_interval
    set LEFT    $static::MIDEYE_SHIELD_api_timeout

    set RESULT -2
    while { $LEFT > 0 } {
        if { $POLL > $LEFT } {
            set POLL $LEFT
        }
        after $POLL
        set LEFT [expr { $LEFT - $POLL }]
        if { $grow } {
            set POLL [expr { 2 * $POLL }]
        }

        set SCORE [call /__partition__/MIDEYE_SHIELD_COMMON::_FRESH_SCORE $score_key $STARTED]
        if { $SCORE ne "" } {
            set RESULT $SCORE
            break
        }

        if { [call /__partition__/MIDEYE_SHIELD_COMMON::_TBL_GET $pend_key] eq "" } {
            # The fetcher is done. It stored any score before releasing.
            set SCORE [call /__partition__/MIDEYE_SHIELD_COMMON::_FRESH_SCORE $score_key $STARTED]
            if { $SCORE ne "" } {
                set RESULT $SCORE
            }
            break
        }
    }

    if { $RESULT == -2 } {
        call /__partition__/MIDEYE_SHIELD_COMMON::LOG_DEBUG "No score arrived while waiting for '$score_key'"
    }
    return $RESULT
}

# ---------------------------------------------------------------------------
# proc: _REPORT_BLOCK
#
# Buffer one "blocked" event for an IP this device refused. Fire and forget.
# Called only after the dry run check, so an event always reflects a real
# block. enforced_name is score_hard_deny or blacklist.
# ---------------------------------------------------------------------------
proc _REPORT_BLOCK { client_ip enforced_name } {
    # Compared against "0" so a hand-installed iRule with the placeholder
    # unsubstituted still reports.
    if { $static::MIDEYE_SHIELD_block_enabled == "0" } { return }

    # An uncaught throw here would abort the caller's iRule event. Reporting
    # must never change what happens to the connection.
    if { [catch {
        set VS ""
        catch { set VS [virtual name] }

        # enforcedBy.id is required and non-empty in the API schema. An
        # empty id would fail validation for the whole batch.
        if { $VS eq "" } { set VS "mideye_shield" }

        set TS [clock format [clock seconds] -format {%Y-%m-%dT%H:%M:%S%z}]

        set J "\{\"ipAddress\":\"[call /__partition__/MIDEYE_SHIELD_COMMON::_JSON_ESCAPE $client_ip]\""
        append J ",\"observedAt\":\"$TS\""
        append J ",\"authentication\":\{\"outcome\":\"blocked\""
        append J ",\"enforcedBy\":\{\"id\":\"[call /__partition__/MIDEYE_SHIELD_COMMON::_JSON_ESCAPE $VS]\""
        append J ",\"name\":\"[call /__partition__/MIDEYE_SHIELD_COMMON::_JSON_ESCAPE $enforced_name]\""
        append J ",\"type\":\"irule\",\"provider\":\"f5_bigip\"\}\}\}"

        call /__partition__/MIDEYE_SHIELD_COMMON::_ENQUEUE_EVENT "MIDEYE_SHIELD_BLOCKS" $J \
            $static::MIDEYE_SHIELD_block_batch_size \
            $static::MIDEYE_SHIELD_block_flush_interval \
            $static::MIDEYE_SHIELD_block_max_buffer
    } ERR] } {
        call /__partition__/MIDEYE_SHIELD_COMMON::LOG_WARNING "Unable to report block for '$client_ip' -> '$ERR'"
    }
}

# ---------------------------------------------------------------------------
# proc: _VALIDATE
#
# Shared by VALIDATE_CONNECTION and VALIDATE_LOGIN, which differ in how old a
# cached score they accept (max_age, seconds). VALIDATE_CONNECTION also passes
# fast_key, the address as the connection gives it: an allow on a score below
# the warn band is then kept under it, for VALIDATE_CONNECTION to repeat.
#
# Returns 1 to allow, 0 to reject. Every path without a verdict allows:
# Shield fails open.
# ---------------------------------------------------------------------------
proc _VALIDATE { client_ip max_age {fast_key ""} } {
    # "!=", not ">": a clock stepped back must not stop housekeeping.
    set NOW [clock seconds]
    if { ![info exists static::MIDEYE_SHIELD_tmm_second] || $NOW != $static::MIDEYE_SHIELD_tmm_second } {
        call /__partition__/MIDEYE_SHIELD_COMMON::_HOUSEKEEP $NOW
    }
    incr static::MIDEYE_SHIELD_tmm_n(stat_requests)

    if { $static::MIDEYE_SHIELD_disabled == "1" } {
        return 1
    }

    set DRY_RUN $static::MIDEYE_SHIELD_dry_run

    # Strip a route domain suffix (10.0.0.1%2).
    set client_ip [lindex [split $client_ip "%"] 0]

    # The blacklist wins over the whitelist.
    if { !$static::MIDEYE_SHIELD_tmm_bl_empty && [class match $client_ip equals /__base_partition__/MIDEYE_SHIELD_BLACKLIST] } {
        incr static::MIDEYE_SHIELD_tmm_n(stat_blacklisted)
        if { $DRY_RUN == "1" } {
            call /__partition__/MIDEYE_SHIELD_COMMON::_LOG_VERDICT warning "DRY RUN - Would have denied '$client_ip' due to blacklist match"
            return 1
        }
        call /__partition__/MIDEYE_SHIELD_COMMON::_LOG_VERDICT info "IP '$client_ip' DENIED due to blacklist match"
        call /__partition__/MIDEYE_SHIELD_COMMON::_REPORT_BLOCK $client_ip "blacklist"
        return 0
    }

    if { [class match $client_ip equals /__base_partition__/MIDEYE_SHIELD_WHITELIST] } {
        incr static::MIDEYE_SHIELD_tmm_n(stat_whitelisted)
        return 1
    }

    set SCORE [call /__partition__/MIDEYE_SHIELD_COMMON::_FETCH_IP_SCORE $client_ip $max_age $NOW]

    # A score is 0-100; only the answers without one are negative.
    if { $SCORE < 0 } {
        # More than pending_max connections from this IP waited for its score,
        # and none came. That says nothing about the IP - a NAT gateway opens
        # many at once - so it is allowed like any other missing score.
        if { $SCORE == -3 } {
            incr static::MIDEYE_SHIELD_tmm_n(stat_allowed_queue_full)
            call /__partition__/MIDEYE_SHIELD_COMMON::_LOG_THROTTLED "queue_full" warning \
                "More than pending_max connections from '$client_ip' waited for its score, and none came; allowing them unscored"
            return 1
        }

        if { $SCORE == -2 } {
            incr static::MIDEYE_SHIELD_tmm_n(stat_allowed_apifail)
            call /__partition__/MIDEYE_SHIELD_COMMON::LOG_DEBUG "No score for '$client_ip', allowing"
            return 1
        }
    }

    # A login on this TMM can copy a fresher score while the address has an
    # allow: a deny or a warning ends it, so every check after this one sees it.
    if { $SCORE >= $static::MIDEYE_SHIELD_score_hard_deny } {
        catch { unset static::MIDEYE_SHIELD_tmm_allow_until($fast_key) }
        incr static::MIDEYE_SHIELD_tmm_n(stat_blocked)
        if { $DRY_RUN == "1" } {
            call /__partition__/MIDEYE_SHIELD_COMMON::_LOG_VERDICT warning "DRY RUN - Would have denied '$client_ip' due to high score of '$SCORE'"
            return 1
        }
        call /__partition__/MIDEYE_SHIELD_COMMON::_LOG_VERDICT info "DENY '$client_ip' due to too high score '$SCORE'"
        call /__partition__/MIDEYE_SHIELD_COMMON::_REPORT_BLOCK $client_ip "score_hard_deny"
        return 0
    }

    incr static::MIDEYE_SHIELD_tmm_n(stat_allowed_score)
    if { $SCORE >= $static::MIDEYE_SHIELD_score_warn } {
        catch { unset static::MIDEYE_SHIELD_tmm_allow_until($fast_key) }
        call /__partition__/MIDEYE_SHIELD_COMMON::_LOG_VERDICT warning "WARNING '$client_ip' score '$SCORE' is inside the warn band"
    } elseif { $fast_key ne "" && [info exists static::MIDEYE_SHIELD_tmm_score($client_ip)] } {
        # Until the copy would be read again, as _FETCH_IP_SCORE judges it: this
        # check gives the same verdict until then. A score the API just answered
        # has no copy yet; the next check makes one.
        foreach { CACHED FETCHED COPIED } $static::MIDEYE_SHIELD_tmm_score($client_ip) break
        set UNTIL [expr { $COPIED + $static::MIDEYE_SHIELD_login_score_cache_time - 1 }]
        if { $FETCHED + $max_age < $UNTIL } {
            set UNTIL [expr { $FETCHED + $max_age }]
        }
        set static::MIDEYE_SHIELD_tmm_allow_until($fast_key) $UNTIL
    }
    return 1
}

# ===========================================================================
# P U B L I C   P R O C E D U R E S
# ===========================================================================

# ---------------------------------------------------------------------------
# proc: LOG_ALERT
#
# Sends log message to the ALERT log
#
# Returns void
# ---------------------------------------------------------------------------
proc LOG_ALERT {msg {noname false}} {
    call /__partition__/MIDEYE_SHIELD_COMMON::_LOG_COMMON alert $msg $noname
}

# ---------------------------------------------------------------------------
# proc: LOG_ERROR
#
# Sends log message to the ERROR log
#
# Returns void
# ---------------------------------------------------------------------------
proc LOG_ERROR {msg {noname false}} {
    call /__partition__/MIDEYE_SHIELD_COMMON::_LOG_COMMON error $msg $noname
}

# ---------------------------------------------------------------------------
# proc: LOG_WARNING
#
# Sends log message to the WARN log
#
# Returns void
# ---------------------------------------------------------------------------
proc LOG_WARNING {msg {noname false}} {
    call /__partition__/MIDEYE_SHIELD_COMMON::_LOG_COMMON warning $msg $noname
}

# ---------------------------------------------------------------------------
# proc: LOG_INFO
#
# Sends log message to the INFO log
#
# Returns void
# ---------------------------------------------------------------------------
proc LOG_INFO {msg {noname false}} {
    call /__partition__/MIDEYE_SHIELD_COMMON::_LOG_COMMON info $msg $noname
}

# ---------------------------------------------------------------------------
# proc: LOG_DEBUG
#
# Sends log message to the DEBUG log if debug has been enabled in settings
#
# Returns void
# ---------------------------------------------------------------------------
proc LOG_DEBUG {msg {noname false}} {
    if {$static::MIDEYE_SHIELD_log_debug == 1} {
        call /__partition__/MIDEYE_SHIELD_COMMON::_LOG_COMMON debug $msg $noname
    }
}

# ---------------------------------------------------------------------------
# proc: LOG_FAIL_OPEN
#
# For a caller whose Shield check threw: log the error at most once per 10
# seconds for that caller, since it will throw again on every connection.
# The caller allows the connection.
# ---------------------------------------------------------------------------
proc LOG_FAIL_OPEN { where err } {
    call /__partition__/MIDEYE_SHIELD_COMMON::_LOG_THROTTLED "fail_open_$where" error "$where failed, so the connection is allowed -> '$err'"
}

# ---------------------------------------------------------------------------
# proc: VALIDATE_CONNECTION
#
# Validate an IP at the TCP connection level, accepting a cached score up to
# score_cache_time seconds old.
#
# The fast path repeats an allow _VALIDATE kept for this address, without the
# full check, until the allow's last second. Only in the second of this TMM's
# housekeeping, so that still runs once a second; only while the blacklist is
# empty; and only with debug logging off, which logs every check.
#
# Returns 1 to allow, 0 to reject. MIDEYE_SHIELD_CONNECTION shows the call,
# and the catch that keeps an error from refusing the connection.
# ---------------------------------------------------------------------------
proc VALIDATE_CONNECTION { client_ip } {
    set NOW [clock seconds]
    if { [info exists static::MIDEYE_SHIELD_tmm_allow_until($client_ip)]
         && $static::MIDEYE_SHIELD_tmm_allow_until($client_ip) >= $NOW
         && $NOW == $static::MIDEYE_SHIELD_tmm_second
         && $static::MIDEYE_SHIELD_tmm_bl_empty
         && $static::MIDEYE_SHIELD_log_debug != 1 } {
        incr static::MIDEYE_SHIELD_tmm_fast_allows
        return 1
    }
    return [call /__partition__/MIDEYE_SHIELD_COMMON::_VALIDATE $client_ip $static::MIDEYE_SHIELD_score_cache_time $client_ip]
}

# ---------------------------------------------------------------------------
# proc: VALIDATE_LOGIN
#
# Validate an IP before an access policy authenticates it, accepting a cached
# score up to login_score_cache_time seconds old - usually shorter than the
# connection check, so a login sees a fresher score.
#
# Returns 1 to allow, 0 to reject.
# ---------------------------------------------------------------------------
proc VALIDATE_LOGIN { client_ip } {
    return [call /__partition__/MIDEYE_SHIELD_COMMON::_VALIDATE $client_ip $static::MIDEYE_SHIELD_login_score_cache_time]
}

# ---------------------------------------------------------------------------
# proc: REPORT_AUTH_RESULT
#
# Report an access policy's authentication outcome for client_ip to the
# Shield API. Called from MIDEYE_SHIELD_APM when the policy raises the
# MIDEYE_SHIELD-REPORT_AUTH_RESULT iRule event; reads the outcome from
# session.custom.shield.reason and .method. Skipped when no reason is set.
#
# One synchronous POST, not buffered: the policy waits for it, for at most
# api_timeout (a whole second at least), or for two POSTs after a 422 on an
# event with client context.
# Not sent while this TMM's sign-in pause holds: the sign-in then waits for
# nothing. A report that gets no answer (no token, status 555) starts that pause.
# The scoring down mark does not stop it: a failed score lookup says nothing of the intake.
# Failures are logged, never raised, and never retried, with that one exception:
# the event goes once more without the context (see _SIGNIN_CONTEXT).
# Each call sends one Idempotency-Key, also on that resend (see the key below).
#
# client_tls: {ja4 ja3 version alpn} from the connection variables of
# MIDEYE_SHIELD_TRAFFIC, "" for each one that is not there. Optional: a caller
# from before the client context passes two arguments.
# ---------------------------------------------------------------------------
proc REPORT_AUTH_RESULT { client_ip { reported_by "" } { client_tls {} } } {
    if { [catch {
        # Strip a route domain suffix (10.0.0.1%2), as the other reports do.
        set client_ip [lindex [split $client_ip "%"] 0]

        set reason [string tolower [ACCESS::session data get session.custom.shield.reason]]
        set method [string tolower [ACCESS::session data get session.custom.shield.method]]
        set user   [ACCESS::session data get session.logon.last.username]

        if { $reason eq "" } {
            call /__partition__/MIDEYE_SHIELD_COMMON::LOG_INFO "session.custom.shield.reason is not set, so no result is reported for '$client_ip'"
        } elseif { [call /__partition__/MIDEYE_SHIELD_COMMON::_HELD "signin" "pause" $static::MIDEYE_SHIELD_api_down_cache_time] } {
            if { [info exists static::MIDEYE_SHIELD_tmm_n(stat_signin_reports_skipped)] } {
                incr static::MIDEYE_SHIELD_tmm_n(stat_signin_reports_skipped)
            } else {
                set static::MIDEYE_SHIELD_tmm_n(stat_signin_reports_skipped) 1
            }
            call /__partition__/MIDEYE_SHIELD_COMMON::_LOG_THROTTLED "signin_reports_skipped" warning \
                "Sign-in results are not reported for api_down_cache_time seconds after a report got no answer"
        } else {
            if { $method eq "" } {
                set method "unknown"
            }

            set hashed_user ""
            if { $user ne "" } {
                if { $static::MIDEYE_SHIELD_username_salt eq "" } {
                    call /__partition__/MIDEYE_SHIELD_COMMON::LOG_WARNING "username_salt is empty, consider setting a unique value in the Mideye Shield iApp"
                }
                # Lowercased, as the API asks, so John and john are one user.
                # ASCII letters only: TMM can hand UTF-8 over as raw bytes,
                # which string tolower would rewrite rather than lowercase.
                set user [string map {A a B b C c D d E e F f G g H h I i J j K k L l M m N n O o P p Q q R r S s T t U u V v W w X x Y y Z z} $user]
                binary scan [sha512 "${static::MIDEYE_SHIELD_username_salt}${user}"] H* hashed_user
            }

            set ip_json     [call /__partition__/MIDEYE_SHIELD_COMMON::_JSON_ESCAPE $client_ip]
            set reason_json [call /__partition__/MIDEYE_SHIELD_COMMON::_JSON_ESCAPE $reason]
            set BODY "\{\"events\":\[\{"
            append BODY "\"ipAddress\":\"$ip_json\""
            append BODY ",\"observedAt\":\"[clock format [clock seconds] -format {%Y-%m-%dT%H:%M:%S%z}]\""
            append BODY ",\"authentication\":\{\"outcome\":\"$reason_json\""
            if { $reported_by ne "" } {
                # The client's Host header: past the API's 256 characters, the sign-in would get a 422 and be lost.
                append BODY ",\"enforcedBy\":\{\"id\":\"[call /__partition__/MIDEYE_SHIELD_COMMON::_JSON_ESCAPE [string range $reported_by 0 255]]\"\}"
            }
            if { $hashed_user ne "" } {
                append BODY ",\"usernameHash\":\"$hashed_user\""
            }
            if { $reason eq "success" } {
                append BODY ",\"method\":\"[call /__partition__/MIDEYE_SHIELD_COMMON::_JSON_ESCAPE $method]\""
            }
            append BODY "\}"
            set CONTEXT ""
            catch { set CONTEXT [call /__partition__/MIDEYE_SHIELD_COMMON::_SIGNIN_CONTEXT $client_tls] }
            set TAIL "\}\]\}"
            set MINIMAL "$BODY$TAIL"
            set BODY "$BODY$CONTEXT$TAIL"

            set TOKEN [call /__partition__/MIDEYE_SHIELD_COMMON::_GET_VALID_TOKEN]
            if { $TOKEN eq "" } {
                set static::MIDEYE_SHIELD_tmm_buf(signin,pause) [expr { [clock seconds] + $static::MIDEYE_SHIELD_api_down_cache_time }]
                call /__partition__/MIDEYE_SHIELD_COMMON::LOG_WARNING "No API token, so the '$reason' result for '$client_ip' is not reported"
            } else {
                # The API drops a report whose content it has seen (observedAt has whole seconds): this key keeps two alike sign-ins apart.
                # Not tenant-scoped, so it mixes in the session ID (hashed, never sent) as the entropy rand() may lack.
                set KEY ""
                catch {
                    set SID ""
                    catch { set SID [ACCESS::session sid] }
                    if { ![string is xdigit -strict $SID] } {
                        set SID ""
                    }
                    binary scan [sha256 "$SID [clock clicks] [expr { int(rand() * 1000000000) }] $client_ip $reason"] H32 KH
                    set KEY "signin-$KH"
                }
                set STATUS [call /__partition__/MIDEYE_SHIELD_COMMON::_POST_EVENTS $BODY $TOKEN $KEY]
                # The context is the only new part: resend without it, so the outcome is never lost.
                if { $STATUS eq "422" && $CONTEXT ne "" } {
                    call /__partition__/MIDEYE_SHIELD_COMMON::LOG_WARNING "The API rejected the client context of the '$reason' result for '$client_ip' (status 422), so the result is sent without it"
                    set STATUS [call /__partition__/MIDEYE_SHIELD_COMMON::_POST_EVENTS $MINIMAL $TOKEN $KEY]
                    # -excl: a later 422 must not extend the hour. Only when the event without context got through: another cause is not the context's.
                    if { [string match "2*" $STATUS] } {
                        table set -excl "MIDEYE_SHIELD_SIGNIN_CONTEXT_REJECTED" 1 indefinite 3600
                        call /__partition__/MIDEYE_SHIELD_COMMON::LOG_WARNING "Sign-in events go without client context until an hour after the first 422"
                    }
                }
                # HSSR returns 555 for a timeout or a send or receive failure, and raises only for bad arguments: 555 is no answer.
                if { $STATUS eq "555" || ![string is integer -strict $STATUS] } {
                    set static::MIDEYE_SHIELD_tmm_buf(signin,pause) [expr { [clock seconds] + $static::MIDEYE_SHIELD_api_down_cache_time }]
                }
                if { [string match "2*" $STATUS] } {
                    call /__partition__/MIDEYE_SHIELD_COMMON::LOG_DEBUG "Reported '$reason' for '$client_ip', status $STATUS"
                } else {
                    call /__partition__/MIDEYE_SHIELD_COMMON::LOG_WARNING "The '$reason' result for '$client_ip' was not accepted, status '$STATUS'"
                }
            }
        }
    } ERR] } {
        call /__partition__/MIDEYE_SHIELD_COMMON::LOG_WARNING "Unable to report the result for '$client_ip' -> '$ERR'"
    }
}

# ---------------------------------------------------------------------------
# proc: _POST_EVENTS
#
# One synchronous POST of body to /ips/events with token. Returns the status;
# a sideband error is raised. A 401 drops the cached token. A key that is not ""
# goes as the Idempotency-Key header.
# ---------------------------------------------------------------------------
proc _POST_EVENTS { body token {key ""} } {
    set EXTRA [list]
    if { $key ne "" } {
        set EXTRA [list Idempotency-Key $key]
    }
    call /__partition__/MIDEYE_SHIELD_COMMON::_BUILD_HSSR_ARGS ARGS "POST" "${static::MIDEYE_SHIELD_api_base_url}/ips/events" $token $EXTRA
    lappend ARGS \
        -body    $body \
        -type    "application/json"
    set STATUS [call __hssr_irule__::http_req $ARGS]
    call /__partition__/MIDEYE_SHIELD_COMMON::_FORGET_TOKEN_ON_401 $STATUS
    return $STATUS
}

# ---------------------------------------------------------------------------
# proc: _CIPHER_SUITE_MEMBER
#
# The cipherSuite member of a tlsContext, or "" when SSL::cipher throws (no SSL
# context) or returns "".
# TMOS checks every proc a rule reaches when the rule is attached.
# It refuses a literal SSL:: command on a Virtual Server without an SSL profile.
# The command name is in a variable so the check passes (measured, TMOS 21.1).
# ---------------------------------------------------------------------------
proc _CIPHER_SUITE_MEMBER {} {
    set CMD SSL::cipher
    if { [catch { set CS [$CMD name] }] || $CS eq "" } {
        return ""
    }
    return "\"cipherSuite\":\"[call /__partition__/MIDEYE_SHIELD_COMMON::_JSON_ESCAPE [string range $CS 0 199]]\""
}

# ---------------------------------------------------------------------------
# proc: _SIGNIN_CONTEXT
#
# The client context of a sign-in event, as members to append to the event
# object (tlsContext, tcpContext, sessionHash, httpContext), or "" when nothing
# is known or the API rejected the context within the last hour. Values and
# formats are those of the traffic event: the TLS values come from
# MIDEYE_SHIELD_TRAFFIC's connection variables (client_tls = {ja4 ja3 version
# alpn}, "" where the variable is missing), the cipher from SSL::cipher, the TTL
# from IP::ttl (a decimal in range), the session key from a hash of the access
# session ID and the User-Agent from the access session,
# which Edge Client does not set (F5 bug ID936061). A value that is missing is
# left out, never faked. Each part has its own catch: an error loses that
# part, not the sign-in.
# ---------------------------------------------------------------------------
proc _SIGNIN_CONTEXT { client_tls } {
    set TLS ""
    set TCP ""
    set SESSION ""
    set HTTP ""
    catch {
        set TP [list]
        set JA4 [lindex $client_tls 0]
        set JA3 [lindex $client_tls 1]
        set VER [lindex $client_tls 2]
        set ALPN [lindex $client_tls 3]
        if { $JA4 ne "" } {
            lappend TP "\"ja4\":\"[call /__partition__/MIDEYE_SHIELD_COMMON::_JSON_ESCAPE $JA4]\""
        }
        if { $VER ne "" } {
            lappend TP "\"version\":\"[call /__partition__/MIDEYE_SHIELD_COMMON::_JSON_ESCAPE $VER]\""
        }
        if { $JA3 ne "" } {
            lappend TP "\"ja3\":\"[call /__partition__/MIDEYE_SHIELD_COMMON::_JSON_ESCAPE $JA3]\""
        }
        if { $ALPN ne "" } {
            lappend TP "\"alpn\":\"[call /__partition__/MIDEYE_SHIELD_COMMON::_JSON_ESCAPE [string range $ALPN 0 15]]\""
        }
        set CSM [call /__partition__/MIDEYE_SHIELD_COMMON::_CIPHER_SUITE_MEMBER]
        if { $CSM ne "" } {
            lappend TP $CSM
        }
        if { [llength $TP] > 0 } {
            set TLS ",\"tlsContext\":\{[join $TP ,]\}"
        }
    }
    catch {
        set TTL ""
        catch { set TTL [IP::ttl] }
        # A decimal in range only: one bad value costs the API's whole request.
        if { [regexp {^[1-9][0-9]{0,2}$} $TTL] && $TTL <= 255 } {
            set TCP ",\"tcpContext\":\{\"ttl\":$TTL\}"
        }
    }
    catch {
        # TRAFFIC's MRHSession hash, so the traffic of this session carries the same key. The sid is a live credential: never logged or sent.
        set SID [ACCESS::session sid]
        # Hex only: a placeholder such as "deleted" would give unrelated sign-ins one key.
        if { [string is xdigit -strict $SID] && [binary scan [sha256 $SID] H32 SH] == 1 } {
            set SESSION ",\"sessionHash\":\"$SH\""
        }
    }
    catch {
        set UA [string range [ACCESS::session data get session.user.agent] 0 4095]
        if { $UA ne "" } {
            set HTTP ",\"httpContext\":\{\"userAgent\":\"[call /__partition__/MIDEYE_SHIELD_COMMON::_JSON_ESCAPE $UA]\"\}"
        }
    }
    set CONTEXT "$TLS$TCP$SESSION$HTTP"
    if { $CONTEXT ne "" } {
        # An API that rejected the context gets the event without it for an hour. A failed lookup means with it.
        set REJECTED 0
        catch { set REJECTED [expr { [table lookup -notouch "MIDEYE_SHIELD_SIGNIN_CONTEXT_REJECTED"] eq "1" }] }
        if { $REJECTED } {
            set CONTEXT ""
        }
    }
    return $CONTEXT
}

# ---------------------------------------------------------------------------
# proc: GET_STATS
#
# Return a flat {key value key value ...} list of all statistics counters.
# Callers iterate it with:
#   foreach {K V} [call /__partition__/MIDEYE_SHIELD_COMMON::GET_STATS] { ... }
#
# Note: the snapshot is not atomic across all keys - use for monitoring only.
# Each TMM adds its counts once a second, so a figure is up to a second late,
# and a TMM's last second waits for that TMM's next connection.
# ---------------------------------------------------------------------------
proc GET_STATS {} {
    set RESULT {}

    foreach KEY [call /__partition__/MIDEYE_SHIELD_COMMON::_STAT_KEYS] {
        set VAL [call /__partition__/MIDEYE_SHIELD_COMMON::_TBL_GET $KEY]

        if { $VAL eq "" } {
            set VAL 0
        }

        lappend RESULT $KEY $VAL
    }

    return $RESULT
}

# ---------------------------------------------------------------------------
# proc: RESET_STATS
#
# Reset all statistics counters to zero.
# ---------------------------------------------------------------------------
proc RESET_STATS {} {
    foreach KEY [call /__partition__/MIDEYE_SHIELD_COMMON::_STAT_KEYS] {
        table set -subtable "MIDEYE_SHIELD" $KEY 0 indefinite indefinite
    }
}
