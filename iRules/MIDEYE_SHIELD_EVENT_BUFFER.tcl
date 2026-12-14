# =============================================================================
# iRule   : MIDEYE_SHIELD_EVENT_BUFFER
# Version : 0.1.0
# Author  : Mideye
# Date    : 2026-12-10
#
# Purpose
# -------
# Library rule for the Shield iRules: the procs that buffer events per TMM,
# decide when a batch is due and send it to the API with the back-off and
# flush lock. It holds procs only and is attached to no Virtual Server. It
# calls MIDEYE_SHIELD_COMMON for logging, the API token and the HSSR request.
# =============================================================================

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
    scan [call /__partition__/MIDEYE_SHIELD_EVENT_BUFFER::_LIMITS $batch_size $flush_interval $max_buffer] \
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
    if { $DUE && [call /__partition__/MIDEYE_SHIELD_EVENT_BUFFER::_HELD $sub "backoff" 60] } { set DUE 0 }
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
    call /__partition__/MIDEYE_SHIELD_EVENT_BUFFER::_BUFFER_EVENT $sub $event_json \
        $batch_size $flush_interval $max_buffer

    call /__partition__/MIDEYE_SHIELD_EVENT_BUFFER::_FLUSH_IF_DUE $sub \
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
    set R [call /__partition__/MIDEYE_SHIELD_EVENT_BUFFER::_BUFFER_EVENT $sub $event_json \
        $batch_size $flush_interval $max_buffer]
    list [lindex $R 0] [if { [lindex $R 1] } {
        call /__partition__/MIDEYE_SHIELD_EVENT_BUFFER::_FLUSH_IF_DUE $sub $batch_size $flush_interval $max_buffer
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
    scan [call /__partition__/MIDEYE_SHIELD_EVENT_BUFFER::_LIMITS $batch_size $flush_interval $max_buffer] \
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
    if { [call /__partition__/MIDEYE_SHIELD_EVENT_BUFFER::_IS_DUE $sub $batch_size $flush_interval $max_buffer] } {
        call /__partition__/MIDEYE_SHIELD_EVENT_BUFFER::_FLUSH_EVENTS $sub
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
    if { [call /__partition__/MIDEYE_SHIELD_EVENT_BUFFER::_HELD $sub "backoff" 60] } { return "" }

    # The token wait and the POST each take up to api_timeout.
    set LOCK_TTL [expr { int($static::MIDEYE_SHIELD_api_timeout * 2 / 1000) + 5 }]
    if { [call /__partition__/MIDEYE_SHIELD_EVENT_BUFFER::_HELD $sub "lock" $LOCK_TTL] } { return "" }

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
        set RETRY [call /__partition__/MIDEYE_SHIELD_EVENT_BUFFER::_BACK_OFF $sub]
        call /__partition__/MIDEYE_SHIELD_COMMON::LOG_WARNING "$sub: no valid API token, keeping buffered event(s) and backing off ${RETRY}s"
        call /__partition__/MIDEYE_SHIELD_EVENT_BUFFER::_RELEASE_FLUSH_LOCK $sub $TICKET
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
        call /__partition__/MIDEYE_SHIELD_EVENT_BUFFER::_RELEASE_FLUSH_LOCK $sub $TICKET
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
        set FAILURE [call /__partition__/MIDEYE_SHIELD_COMMON::_HSSR_FAILURE_TEXT $ERR]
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
        set PAUSE [call /__partition__/MIDEYE_SHIELD_EVENT_BUFFER::_BACK_OFF $sub]
        call /__partition__/MIDEYE_SHIELD_COMMON::LOG_WARNING "$sub: dropped [llength $EVENTS] event(s) -> $FAILURE; backing off ${PAUSE}s"
    }

    call /__partition__/MIDEYE_SHIELD_EVENT_BUFFER::_RELEASE_FLUSH_LOCK $sub $TICKET
    return "[expr { $FAILURE eq "" }] [expr { $CURSOR + 1 }] $LAST"
}
