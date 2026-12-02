# Drive the real _ENQUEUE_EVENT / _FLUSH_EVENTS against a modelled session
# table: batching, the two flush triggers, the overflow cap and the flush lock.
source [file join [file dirname [info script]] common_harness.tcl]

set SUB "MIDEYE_SHIELD_BLOCKS"

set ::POSTS       [list]
set ::LOGS        [list]
set ::TOKEN       "tok-123"
set ::POST_RESULT "200"
set ::STEAL_LOCK  0
set ::DURING_POST ""

set ::TOKEN_CALLS 0
set ::DURING_TOKEN ""
proc _GET_VALID_TOKEN {} {
    incr ::TOKEN_CALLS
    # The token lookup can suspend the flush: what other connections do meanwhile, once.
    if { $::DURING_TOKEN ne "" } {
        set during $::DURING_TOKEN
        set ::DURING_TOKEN ""
        uplevel #0 $during
    }
    return $::TOKEN
}
proc _BUILD_HSSR_ARGS {varname method uri {token ""} {extra {}}} {
    upvar 1 $varname a
    set a [list -method $method -uri $uri]
}
proc http_req {reqargs} {
    lappend ::POSTS $reqargs
    # The POST is the only point a flush yields, so it is where a lock TTL can
    # lapse and another flusher can take over. The successor draws a real
    # ticket; a placeholder would pass even with tickets that are not unique.
    if { $::STEAL_LOCK } {
        set ::STOLEN [expr { $::NOW + 6 }]
        set ::static::MIDEYE_SHIELD_tmm_buf($::SUB,lock) $::STOLEN
    }
    # What other connections on the TMM do while this flush waits, once.
    if { $::DURING_POST ne "" } {
        set during $::DURING_POST
        set ::DURING_POST ""
        uplevel #0 $during
    }
    if { $::POST_RESULT eq "throw" } { error "sideband unavailable" }
    return $::POST_RESULT
}
proc LOG_WARNING {args} { lappend ::LOGS "WARNING [join $args]" }
proc LOG_DEBUG   {args} {}
proc LOG_INFO    {args} {}

# Returns "" rather than throwing when the POST never happened, so a broken
# expectation reports as one failure instead of aborting the run.
proc post_body {i} {
    array set o [lindex $::POSTS $i]
    if { [info exists o(-body)] } { return $o(-body) }
    return ""
}
proc logged {pattern} {
    foreach l $::LOGS { if { [string match $pattern $l] } { return 1 } }
    return 0
}
# The buffer's own state, by the names its session table keys had.
proc tbl {key} {
    if { [string match "evt_*" $key] } {
        set v ::static::MIDEYE_SHIELD_tmm_evt($::SUB,[string range $key 4 end])
    } else {
        set v ::static::MIDEYE_SHIELD_tmm_buf($::SUB,[string map {flush_lock lock} $key])
    }
    if { [info exists $v] } { return [set $v] }
    return ""
}
# A lock another flush on this TMM holds: the second it ends, inside its TTL.
proc hold_lock {} { set ::static::MIDEYE_SHIELD_tmm_buf($::SUB,lock) [expr { $::NOW + 5 }] }
proc free_lock {} { unset -nocomplain ::static::MIDEYE_SHIELD_tmm_buf($::SUB,lock) }

set static::MIDEYE_SHIELD_api_timeout     5000
set static::MIDEYE_SHIELD_api_base_url    "https://shield.example.com/api"
set static::MIDEYE_SHIELD_api_retry_after 30
set static::MIDEYE_SHIELD_max_batch_bytes 921600

set ::N 200
set ::T 10
set ::MAXBUF 1000

proc reset {{n 200} {t 10} {maxbuf 1000}} {
    array unset ::TBL
    array unset ::TBL_EXP
    reset_tmm
    set ::POSTS       [list]
    set ::LOGS        [list]
    set ::POST_RESULT "200"
    set ::TOKEN       "tok-123"
    set ::STEAL_LOCK  0
    set ::DURING_POST ""
    set ::TOKEN_CALLS 0
    set ::N $n
    set ::T $t
    set ::MAXBUF $maxbuf
}
proc enq {json} {
    _ENQUEUE_EVENT $::SUB $json $::N $::T $::MAXBUF
}

# The traffic path: buffer here, POST from CLIENT_CLOSED instead.
proc enq_defer {json} {
    _ENQUEUE_EVENT_DEFERRED $::SUB $json $::N $::T $::MAXBUF
}

# What CLIENT_CLOSED calls.
proc closed {} {
    _FLUSH_IF_DUE $::SUB $::N $::T $::MAXBUF
}

# A send just happened, so the next is an interval away. The primer takes
# sequence number 1.
proc prime {} {
    enq_defer {{"p":0}}
    closed
    set ::POSTS [list]
}

# --- batching ---------------------------------------------------------------
reset 3 10 1000
prime
enq {{"a":1}}
enq {{"a":2}}
assert {[llength $::POSTS] == 0} "no POST before the batch is full"
enq {{"a":3}}
assert {[llength $::POSTS] == 1} "batch size triggers exactly one POST"
assert {[post_body 0] eq {{"events":[{"a":1},{"a":2},{"a":3}]}}} "batch body is one events array in order"
assert {[tbl "cursor"] == 4} "cursor advances to the flushed sequence"

# --- time trigger -----------------------------------------------------------
# At most one send per interval, measured from the last send: an event after a
# quiet spell goes at once, one inside the interval waits for the next trigger.
reset 1000 10 1000
enq {{"a":1}}
assert {[llength $::POSTS] == 1} "the first event after a quiet spell is sent at once"
enq {{"a":2}}
assert {[llength $::POSTS] == 1} "an event inside the interval since the last send is held"
advance 10
enq {{"a":3}}
assert {[llength $::POSTS] == 2} "an elapsed interval triggers a flush on the next event"
assert {[post_body 1] eq {{"events":[{"a":2},{"a":3}]}}} "with what arrived meanwhile"

# --- a quiet Virtual Server -------------------------------------------------
# Nothing runs between connections, so a close that finds nothing due leaves
# its events to a later one. A lone event after a quiet spell - one refused
# scanner - has no later one coming, and leaves with its own close.
reset 1000 10 1000
enq_defer {{"a":1}}
closed
assert {[llength $::POSTS] == 1} "a lone event after a quiet spell leaves with its own close"

# --- overflow ---------------------------------------------------------------
# The cursor only advances in _FLUSH_EVENTS, so a buffer can only grow past the
# cap while another flusher holds the lock. That is the only path to a drop.
reset 1000 10 3
hold_lock
enq {{"a":1}}
enq {{"a":2}}
enq {{"a":3}}
enq {{"a":4}}
enq {{"a":5}}
assert {[llength $::POSTS] == 0} "a held lock leaves the buffer to grow"
assert {[tbl "dropped"] ne "" && [tbl "dropped"] > 0} "events over the cap are dropped and counted"
free_lock
advance 10
enq {{"a":6}}
assert {[logged "*buffer full*"] == 1} "an overflowing buffer says so"

# --- per-request cap --------------------------------------------------------
# The Shield API takes at most 1000 events per request, so a backlog has to go
# out in slices rather than in one oversized POST.
reset 100000 10 5000
prime
for { set i 1 } { $i <= 1002 } { incr i } { enq [format {{"a":%d}} $i] }
assert {[llength $::POSTS] == 0} "a backlog under the batch size does not flush"
advance 10
enq [format {{"a":%d}} 1003]
assert {[llength $::POSTS] == 1} "the elapsed interval flushes the backlog"
assert {[tbl "cursor"] == 1001} "a flush sends at most 1000 events"

# --- an event outlives any lull ---------------------------------------------
# An event waits for the next trigger however long the Virtual Server stays
# quiet, so its TTL cannot be anything like a flush interval.
reset 1000 300 1000
prime
enq {{"a":1}}
advance 300
enq {{"a":2}}
assert {[llength $::POSTS] == 1} "a long flush interval still flushes"
assert {[post_body 0] eq {{"events":[{"a":1},{"a":2}]}}} "no event expired while waiting out a long interval"

reset 1000 10 1000
prime
enq_defer {{"a":1}}
closed
advance 86399
closed
assert {[post_body 0] eq {{"events":[{"a":1}]}}} "an event waits out a day's lull for the next close"

# --- misconfiguration cannot wedge the buffer -------------------------------
# A batch size above the cap could never be reached: events drop at the cap
# long before the batch fills.
reset 5000 10 3
prime
enq {{"a":1}}
enq {{"a":2}}
enq {{"a":3}}
assert {[llength $::POSTS] == 1} "a cap below the batch size still flushes"

# Sizes come from free-text iApp fields; a typo must fall back to the
# defaults rather than make every comparison a string comparison.
reset
set ::N "1,000"
set ::T "ten"
set ::MAXBUF ""
enq {{"a":1}}
assert {[post_body 0] eq {{"events":[{"a":1}]}}} "non-numeric settings fall back instead of reporting nothing"

# --- flush lock -------------------------------------------------------------
# The POST suspends the flush, and another close on the TMM can come in then.
reset 1 10 1000
hold_lock
enq {{"a":1}}
assert {[llength $::POSTS] == 0} "a held lock blocks a second flusher"

# A flush holds its lock through the POST, so a close that comes in meanwhile
# leaves its events for the next flush: batches leave one at a time, in order.
reset 1 10 1000
enq_defer {{"a":1}}
set ::DURING_POST { enq_defer {{"a":2}} ; closed }
closed
assert {[llength $::POSTS] == 1} "a close during a flush's POST does not start a second flush"
advance 10
closed
assert {[post_body 1] eq {{"events":[{"a":2}]}}} "and the next flush takes what it buffered"

# A flusher that overran its lock has been replaced. Releasing now would
# free the new holder's lock.
reset 1 10 1000
set ::STEAL_LOCK 1
enq {{"a":1}}
assert {[tbl "flush_lock"] eq $::STOLEN} "a flusher does not release a lock it no longer holds"

# The lock covers the token wait and the POST, each up to api_timeout.
reset 1 10 1000
set ::STARTED $::NOW
set ::DURING_POST { set ::LOCK_SEEN [tbl "flush_lock"] }
enq {{"a":1}}
assert {$::LOCK_SEEN == $::STARTED + 2 * 5000 / 1000 + 5} "the flush lock outlasts a token wait and a POST"

# A flush whose lock lapsed during its POST, and a second flush that ran then,
# return only the events the first took.
reset 1 10 1000
enq_defer {{"a":1}}
set ::DURING_POST { advance 20 ; enq_defer {{"a":2}} ; closed }
set ::FIRST [_FLUSH_IF_DUE $::SUB $::N $::T $::MAXBUF]
assert {[llength $::POSTS] == 2} "a second flush ran during the first one's POST"
assert {$::FIRST eq "1 1 1"} "a flush returns the events it took, not the cursor a later flush moved"

# --- failure is loud --------------------------------------------------------
reset 1 10 1000
set ::POST_RESULT "500"
enq {{"a":1}}
assert {[logged "*dropped 1 event*"] == 1} "a rejected POST is reported, not swallowed"

reset 1 10 1000
set ::POST_RESULT "throw"
enq {{"a":1}}
assert {[logged "*sideband unavailable*"] == 1} "a thrown sideband error is reported"

# Only a 2xx is a success, as for every other sideband call.
reset 1 10 1000
set ::POST_RESULT ""
enq {{"a":1}}
assert {[logged "*dropped 1 event*"] == 1} "a POST answered with no status is reported as a failure"

# A failed POST backs off as a missing token does. Without it the next due
# caller retries at once - on the traffic path, a request paying api_timeout.
reset 1 10 1000
set ::POST_RESULT "500"
enq {{"a":1}}
assert {[tbl "backoff"] ne ""} "a failed POST starts a backoff"
set ::POST_RESULT "200"
enq {{"a":2}}
assert {[llength $::POSTS] == 1} "nothing is attempted while backed off after a failure"
advance 31
enq {{"a":3}}
assert {[llength $::POSTS] == 2} "flushing resumes once the failure backoff expires"
assert {[post_body 1] eq {{"events":[{"a":2},{"a":3}]}}} "events held through the backoff go together"

# While backed off nothing can be sent, so nothing is due. Otherwise every
# request of an outage would walk into the flush to be turned away at its gate.
reset 1 10 1000
set ::TOKEN ""
enq {{"a":1}}
advance 10
assert {[lindex [_BUFFER_EVENT $::SUB {{"a":2}} 1 10 1000] 1] == 0} "a deferring caller is not due while backed off"
advance 31
assert {[lindex [_BUFFER_EVENT $::SUB {{"a":3}} 1 10 1000] 1] == 1} "and is due again once the backoff lifts"

# With no token there is no request to attempt, so the batch must survive
# the outage instead of being consumed for nothing.
reset 1 10 1000
set ::TOKEN ""
enq {{"a":1}}
assert {[logged "*no valid API token*"] == 1} "a missing token is reported"
assert {[llength $::POSTS] == 0} "no POST is attempted without a token"
assert {[tbl "cursor"] eq "" || [tbl "cursor"] == 0} "a missing token does not advance the cursor"
assert {[tbl "evt_1"] eq {{"a":1}}} "a missing token leaves the event buffered for the next flush"

# The token path keeps the buffer, so it stays due. The backoff is what keeps
# every further event from costing a token request.
set ::LOGS [list]
enq {{"a":2}}
enq {{"a":3}}
assert {[logged "*no valid API token*"] == 0} "a token outage is not re-reported on every event"
assert {[tbl "evt_3"] eq {{"a":3}}} "events still buffer while backed off"

# Recovery must be automatic. A backoff that never expires would look like
# reporting switched off.
set ::TOKEN "tok-123"
enq {{"a":4}}
assert {[llength $::POSTS] == 0} "the backoff still holds before it expires"
advance 31
enq {{"a":5}}
assert {[llength $::POSTS] == 1} "flushing resumes once the backoff expires"
assert {[post_body 0] eq {{"events":[{"a":1},{"a":2},{"a":3},{"a":4},{"a":5}]}}} "every event held during the outage is sent"

# An unusable retry_after must not disable reporting outright.
reset 1 10 1000
set static::MIDEYE_SHIELD_api_retry_after "not a number"
set ::TOKEN ""
enq {{"a":1}}
set static::MIDEYE_SHIELD_api_retry_after 30
set ::TOKEN "tok-123"
advance 31
enq {{"a":2}}
assert {[llength $::POSTS] == 1} "a non-numeric retry_after falls back to the default backoff"

# A retry_after past a minute is clamped: a backoff further ahead than that
# reads as one set before the clock stepped back.
reset 1 10 1000
set static::MIDEYE_SHIELD_api_retry_after 3600
set ::TOKEN ""
enq {{"a":1}}
set static::MIDEYE_SHIELD_api_retry_after 30
set ::TOKEN "tok-123"
advance 61
enq {{"a":2}}
assert {[llength $::POSTS] == 1} "a retry_after beyond a minute is clamped"
assert {[post_body 0] eq {{"events":[{"a":1},{"a":2}]}}} "the clamped backoff lifts after a minute"

# --- an empty slot -----------------------------------------------------------
# Nothing can suspend an event between numbering it and storing it, so a slot
# is never empty. Should one be, it is passed over and reported: not sent
# empty, and not left to block the cursor.
reset 3 10 1000
prime
enq {{"a":1}}
enq {{"a":2}}
unset ::static::MIDEYE_SHIELD_tmm_evt($::SUB,3)
enq {{"a":3}}
assert {[post_body 0] eq {{"events":[{"a":1},{"a":3}]}}} "an empty slot is passed over"
assert {[tbl "cursor"] == 4} "the cursor advances past it"
assert {[logged "*1 event slot(s) empty at flush*"] == 1} "and the lost event is reported"

# --- a lock or backoff from before the clock stepped back ---------------------
# Each is the second it ends. One further ahead than either is ever set was
# set before the clock stepped back, and holds nothing.
reset 1 10 1000
set ::POST_RESULT "500"
enq {{"a":1}}
set ::POST_RESULT "200"
advance -3600
enq {{"a":2}}
assert {[llength $::POSTS] == 2} "a backoff from before the clock stepped back does not hold"

reset 1 10 1000
set ::static::MIDEYE_SHIELD_tmm_buf($::SUB,lock) [expr { $::NOW + 3600 }]
enq {{"a":1}}
assert {[llength $::POSTS] == 1} "nor does a flush lock"

# --- deferring the POST off the request path --------------------------------
# The sideband is synchronous, so whichever event flushes waits for it. The
# traffic path buffers on the request and POSTs from CLIENT_CLOSED, where no
# client is waiting. These pin that the wait actually moves.
reset 3 10 1000
enq_defer {{"a":1}}
enq_defer {{"a":2}}
enq_defer {{"a":3}}
assert {[llength $::POSTS] == 0} "a full batch does not POST from the deferring caller"
closed
assert {[llength $::POSTS] == 1} "the close event POSTs the batch"
assert {[post_body 0] eq {{"events":[{"a":1},{"a":2},{"a":3}]}}} "the deferred batch is the same body the inline path would send"

# Below both triggers there is nothing to do, and most closing connections are
# in exactly that state. A flush at each would cost a POST per connection.
reset 1000 10 1000
prime
enq_defer {{"a":1}}
closed
assert {[llength $::POSTS] == 0} "a close with the batch unfilled inside the interval does not POST"

# Every connection checks, not only one that reported. That is what drains the
# last partial batch once traffic goes quiet.
advance 10
closed
assert {[llength $::POSTS] == 1} "a close after the interval drains a partial batch"

# The common case, run by every closing connection, so it has to leave before
# anything expensive. The interval is elapsed here on purpose: that is what
# would otherwise carry it into a flush and a token lookup.
reset 1000 10 1000
advance 10
closed
assert {[llength $::POSTS] == 0}  "a close with an empty buffer does no work"
assert {$::TOKEN_CALLS == 0}      "and does not reach for a token to send nothing"

# A buffer a flush has emptied is the same case.
prime
set ::TOKEN_CALLS 0
advance 10
closed
assert {$::TOKEN_CALLS == 0} "a close after a flush emptied the buffer does not reach for a token either"

# --- deferral adds no new way to lose an event ------------------------------
# Both paths are event-driven, with no timer behind them. The inline path also
# holds a partial batch until something else happens, so deferring does not
# introduce stranding - it adds connection closes as a second way to drain.
reset 1000 10 1000
prime
enq {{"a":1}}
advance 10
assert {[llength $::POSTS] == 0} "the inline path also holds a partial batch until the next trigger"
closed
assert {[llength $::POSTS] == 1} "and a close drains it there too"

# --- the backstop -----------------------------------------------------------
# If close-event flushes never land - a TMOS that aborts a suspended one, or a
# virtual server whose connections stay open - the buffer would fill and drop.
# From twice the batch size on, the deferring caller flushes inline instead.
reset 200 100000 1000
for { set i 1 } { $i <= 399 } { incr i } { enq_defer [format {{"a":%d}} $i] }
assert {[llength $::POSTS] == 0} "deferred events keep buffering while a close may still come"
enq_defer {{"a":400}}
assert {[llength $::POSTS] == 1} "the backstop flushes inline at twice the batch size"
assert {[tbl "dropped"] == 0} "the backstop engages before anything is dropped"

# It has to sit above the batch size, or a deferring caller would flush from
# the request at the same count a close would. At the defaults there is room.
reset 1000 10 5000
for { set i 1 } { $i <= 1000 } { incr i } { enq_defer [format {{"a":%d}} $i] }
assert {[llength $::POSTS] == 0} "at the shipped defaults a full batch still waits for a close"
closed
assert {[llength $::POSTS] == 1} "which the close then sends"

# A cap too small for twice the batch size pulls the backstop under it, where
# the batch trigger takes over - still ahead of the first drop.
reset 1000 100000 1000
prime
for { set i 1 } { $i <= 999 } { incr i } { enq_defer [format {{"a":%d}} $i] }
assert {[llength $::POSTS] == 0} "under the batch trigger nothing is sent"
enq_defer {{"a":1000}}
assert {[llength $::POSTS] == 1} "a cap below twice the batch size still flushes on the batch trigger"
assert {[tbl "dropped"] == 0} "and it flushes before anything is dropped"

# Raising the cap buys headroom, not a backstop that never fires: at half of a
# large cap this would sit at 50000 events, which is no backstop at all.
reset 200 100000 100000
for { set i 1 } { $i <= 399 } { incr i } { enq_defer [format {{"a":%d}} $i] }
assert {[llength $::POSTS] == 0} "a raised cap still lets events buffer for a close"
enq_defer {{"a":400}}
assert {[llength $::POSTS] == 1} "the backstop still fires at twice the batch size under a raised cap"

# --- the aged tail is the other backstop ------------------------------------
# The close path gets the first interval; a request flushes inline at two.
reset 1000 10 1000
enq_defer {{"a":1}}
assert {[llength $::POSTS] == 0} "inside the interval the caller still defers"
advance 10
enq_defer {{"a":2}}
assert {[llength $::POSTS] == 0} "the first interval belongs to the close path"
advance 10
enq_defer {{"a":3}}
assert {[llength $::POSTS] == 1} "at twice the interval the caller flushes inline, with no close involved"
assert {[post_body 0] eq {{"events":[{"a":1},{"a":2},{"a":3}]}}} "and takes the waiting events with it"

# A trickle on a connection nothing closes: every event has to leave.
reset 1000 10 1000
for { set i 1 } { $i <= 5 } { incr i } {
    enq_defer [format {{"a":%d}} $i]
    advance 60
}
closed
set sent ""
foreach p $::POSTS { array set o $p ; append sent $o(-body) }
for { set i 1 } { $i <= 5 } { incr i } {
    assert {[string match [format {*{"a":%d}*} $i] $sent]} \
        "event $i outlives a caller that never closes a connection"
}
assert {[llength $::POSTS] == 3} "one POST per gap past the backstop, and one for the close"

# A caller whose connections do close never flushes from the request path.
reset 1000 10 1000
set from_request 0
for { set i 1 } { $i <= 5 } { incr i } {
    set before [llength $::POSTS]
    enq_defer [format {{"a":%d}} $i]
    if { [llength $::POSTS] > $before } { incr from_request }
    advance 10
    closed
}
assert {$from_request == 0}       "closes keep the POST off the request path"
assert {[llength $::POSTS] == 5}  "and every event still leaves, one batch per close"

# Cold start: the first event is held, and the backstop bounds the hold.
reset 1000 10 1000
enq_defer {{"a":1}}
assert {[llength $::POSTS] == 0} "the first event after a restart waits for a close"
advance 20
enq_defer {{"a":2}}
assert {[llength $::POSTS] == 1} "and is not held past the backstop when none comes"

# --- a clock stepped back ---------------------------------------------------
# Correcting a clock that ran ahead leaves the last flush in the future, where
# an interval since it would not come round until the clock caught up.
reset 1000 10 1000
prime
advance -3600
enq_defer {{"a":1}}
closed
assert {[llength $::POSTS] == 1} "a close after the clock stepped back still sends"

# The request-path backstop reads the oldest event's time the same way.
reset 1000 10 1000
prime
enq_defer {{"a":1}}
advance -3600
enq_defer {{"a":2}}
assert {[llength $::POSTS] == 1} "a connection that never closes still sends after the clock stepped back"

# --- the tail of a burst ------------------------------------------------------
# Under the batch size, closing as it goes, then silence (1 of 20 left).
# On a lab BIG-IP the next close came 26 minutes later, after 17 of 20 expired.
reset 1000 10 5000
for { set i 1 } { $i <= 20 } { incr i } {
    enq_defer [format {{"a":%d}} $i]
    closed
}
assert {[llength $::POSTS] == 1} "a burst sends once, at its first close"
advance 3600
closed
assert {[llength $::POSTS] == 2} "the first close after the lull, however late, drains the rest"
set body "[post_body 0][post_body 1]"
set got 0
for { set i 1 } { $i <= 20 } { incr i } {
    if { [string match [format {*{"a":%d}*} $i] $body] } { incr got }
}
assert {$got == 20} "every event of the burst is sent ($got of 20)"

# A flush resets the clock, or every close after one would POST.
enq_defer {{"a":21}}
closed
assert {[llength $::POSTS] == 2} "an event buffered right after a flush is not due at the next close"
advance 10
closed
assert {[llength $::POSTS] == 3} "it is due one interval after the last send"

# The interval runs from the last send, so a trickle cannot keep pushing it away.
reset 1000 10 5000
for { set i 1 } { $i <= 5 } { incr i } {
    enq_defer [format {{"a":%d}} $i]
    closed
    advance 3
}
assert {[llength $::POSTS] == 2} "a trickle sends at most once per interval"

# A keep-alive connection can hold its close for the TCP idle timeout (300 s).
reset 1000 10 5000
enq_defer {{"a":1}}
advance 300
closed
assert {[llength $::POSTS] == 1}                  "a close after an idle timeout still finds the event"
assert {[post_body 0] eq {{"events":[{"a":1}]}}} "rather than an expired slot"

# --- _FLUSH_IF_DUE is the only definition of "due" --------------------------
# Both paths route their trigger check through it, so the deferred path cannot
# drift from the inline one. Its own inputs come from free-text iApp fields.
reset 1000 10 1000
set ::N "two hundred"
set ::T "ten"
enq_defer {{"a":1}}
closed
enq_defer {{"a":2}}
closed
assert {[llength $::POSTS] == 1} "non-numeric settings fall back to defaults, not to flushing every close"
advance 10
closed
assert {[llength $::POSTS] == 2} "the default interval still drains the buffer"

# --- the byte cap ------------------------------------------------------------
# 1000 events is the API's count limit, not a size limit, so a batch of large
# events reaches megabytes. A body an ingress refuses is lost outright: the
# buffer is consumed before the POST, so there is nothing left to retry.
proc ev {n} { return "\{\"e\":\"[string repeat x $n]\"\}" }

# What one event costs in the body: itself, plus the comma the join adds.
set ::EVCOST [expr { [string length [ev 100]] + 1 }]

proc cap {events} {
    set static::MIDEYE_SHIELD_max_batch_bytes [expr { $::EVCOST * $events }]
}

# A batch inside the cap is untouched by it.
cap 100
reset 1000 10 5000
for { set i 1 } { $i <= 5 } { incr i } { enq_defer [ev 100] }
_FLUSH_EVENTS $::SUB
assert {[tbl "cursor"] == 5} "a batch within the cap is taken whole"

# Over the cap, the flush takes what fits and leaves the rest where it is.
cap 3
reset 1000 10 5000
for { set i 1 } { $i <= 10 } { incr i } { enq_defer [ev 100] }
assert {[llength $::POSTS] == 0} "neither trigger is due, so all ten are still buffered"

_FLUSH_EVENTS $::SUB
assert {[llength $::POSTS] == 1}          "an oversized batch still POSTs"
assert {[tbl "cursor"] == 3}              "the cursor tracks what was taken, not what was offered"
assert {[string length [post_body 0]] <= [expr { $::EVCOST * 3 + 13 }]} \
    "the body holds three events and the {\"events\":\[\]} wrapper"
assert {[tbl "evt_3"] eq ""}              "what went is deleted"
assert {[tbl "evt_4"] ne ""}              "what did not fit is kept, not dropped"

# The remainder reads as overdue, so the next close takes the next slice.
closed
assert {[tbl "cursor"] == 6} "the next close resumes where the last flush stopped"
_FLUSH_EVENTS $::SUB
_FLUSH_EVENTS $::SUB
assert {[tbl "cursor"] == 10}         "every event leaves eventually"
assert {[llength $::POSTS] == 4}      "split across four bodies rather than one oversized body"

# An event buffered while the flush waits for its token sets the clock after
# the flush cleared it; the flush then takes that event too. A stale clock
# would make a fresh event after a quiet spell look old and flush inline.
reset 1000 10 5000
enq_defer [ev 1]
advance 11
set ::DURING_TOKEN { enq_defer [ev 2] }
closed
assert {[llength $::POSTS] == 1 && [tbl "seq"] == [tbl "cursor"]} "the flush took both events, the one buffered during its token lookup too"
assert {![info exists ::static::MIDEYE_SHIELD_tmm_buf($::SUB,first)]} "an empty buffer holds no clock for its oldest event"
advance 60
set r [enq_defer [ev 3]]
assert {[lindex $r 1] eq "" && [llength $::POSTS] == 1} "a fresh event after a quiet spell waits for its close"

# A remainder the byte cap left still reads as overdue.
cap 3
reset 1000 10 5000
for { set i 1 } { $i <= 10 } { incr i } { enq_defer [ev 100] }
set ::DURING_TOKEN { enq_defer [ev 100] }
_FLUSH_EVENTS $::SUB
assert {![info exists ::static::MIDEYE_SHIELD_tmm_buf($::SUB,first)]} "a remainder left by the byte cap holds no clock, so it reads as overdue"
assert {[_IS_DUE $::SUB $::N $::T $::MAXBUF]} "and is due at the next close"

# Without a token the flush keeps the batch, and the batch reads as overdue.
reset 1000 10 5000
enq_defer [ev 1]
set ::TOKEN ""
_FLUSH_EVENTS $::SUB
assert {[tbl "cursor"] == 0 && ![info exists ::static::MIDEYE_SHIELD_tmm_buf($::SUB,first)]} \
    "a flush that finds no token keeps the batch and clears its clock"

# An empty slot inside a capped batch is passed over with it. Stopping there
# would stall the cursor on an event that no longer exists.
cap 3
reset 1000 10 5000
for { set i 1 } { $i <= 6 } { incr i } { enq_defer [ev 100] }
unset ::static::MIDEYE_SHIELD_tmm_evt($::SUB,2)
_FLUSH_EVENTS $::SUB
assert {[tbl "cursor"] == 4} "an empty slot inside the cap is passed over, not left to block it"

# One event bigger than the whole cap still goes, or nothing behind it could.
# Not "cap 0": a cap below 1 is not believed, and falls back to the default.
set static::MIDEYE_SHIELD_max_batch_bytes 10
reset 1000 10 5000
enq_defer [ev 100]
_FLUSH_EVENTS $::SUB
assert {[llength $::POSTS] == 1} "an event larger than the cap is sent rather than held forever"
assert {[tbl "cursor"] == 1}     "and the cursor moves past it"

# The cap is a static, not a form field, but a hand-edited iRule can still
# break it and must not take the flush down with it.
set static::MIDEYE_SHIELD_max_batch_bytes "nine hundred kilobytes"
reset 1000 10 5000
enq_defer [ev 100]
_FLUSH_EVENTS $::SUB
assert {[llength $::POSTS] == 1} "a non-numeric cap falls back to the default instead of throwing"

set static::MIDEYE_SHIELD_max_batch_bytes 921600

# --- nothing expires ----------------------------------------------------------
# Statics have no TTL, so an event waits for as long as its TMM has no due
# close. The per-TMM cap bounds what that holds.
reset 1000 10 5000
enq_defer [ev 1]
enq_defer [ev 2]
advance 86401
enq_defer [ev 3]
assert {[post_body 0] eq "\{\"events\":\[[ev 1],[ev 2],[ev 3]\]\}"} "an event held past a day is still sent"
assert {[logged "*slot(s) empty at flush*"] == 0} "and nothing is reported lost"

# A flush that loses nothing must stay quiet, or the warning is noise.
reset 1000 10 5000
enq_defer [ev 10]
_FLUSH_EVENTS $::SUB
assert {[llength $::POSTS] == 1}                  "a clean flush still sends"
assert {[logged "*slot(s) empty at flush*"] == 0} "and says nothing about empty slots"

finish
