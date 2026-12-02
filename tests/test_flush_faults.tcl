# Make each call a flush makes throw in turn. Whichever one fails, every
# buffered event is either sent by a later flush or counted in a warning: a
# fault may cost a batch, but never silently. The warning itself is the one
# call left out, as it is how a loss is reported.
source [file join [file dirname [info script]] common_harness.tcl]

set SUB "MIDEYE_SHIELD_TRAFFIC"

set ::POSTED [list]
set ::LOGS   [list]
proc _GET_VALID_TOKEN {} { return "tok-123" }
proc _BUILD_HSSR_ARGS {varname method uri {token ""} {extra {}}} {
    upvar 1 $varname a
    set a [list -method $method -uri $uri]
}
proc http_req {reqargs} {
    array set o $reqargs
    lappend ::POSTED $o(-body)
    return 201
}
proc LOG_WARNING {args} { lappend ::LOGS [join $args] }
proc LOG_DEBUG   {args} {}

set static::MIDEYE_SHIELD_api_timeout     2500
set static::MIDEYE_SHIELD_api_base_url    "https://shield.example.com/api"
set static::MIDEYE_SHIELD_api_retry_after 30
set static::MIDEYE_SHIELD_max_batch_bytes 921600

set ::ARMED    0
set ::CALLS    0
set ::FAULT_AT 0
set WRAPPED {_HELD _GET_VALID_TOKEN _BUILD_HSSR_ARGS http_req _FORGET_TOKEN_ON_401 LOG_DEBUG _RELEASE_FLUSH_LOCK}
foreach cmd $WRAPPED {
    rename $cmd ${cmd}_real
    proc $cmd {args} [format {
        if { $::ARMED } {
            set ::HIT(%1$s) 1
            if { [incr ::CALLS] == $::FAULT_AT } { error "injected fault in %1$s" }
        }
        return [uplevel 1 [linsert $args 0 %1$s_real]]
    } $cmd]
}

proc sent {} {
    set n 0
    foreach b $::POSTED { incr n [regexp -all {"e":} $b] }
    return $n
}
proc reported {} {
    set n 0
    foreach l $::LOGS {
        if { [regexp {dropped (\d+) event\(s\) ->} $l -> k] } { incr n $k }
        if { [regexp {(\d+) event slot\(s\) empty} $l -> k] } { incr n $k }
    }
    return $n
}

# Five events, one flush with the fault armed, then one long after it: past
# the lock's TTL and any backoff the fault left.
proc flush_with_fault {at} {
    array unset ::TBL
    array unset ::TBL_EXP
    reset_tmm
    set ::POSTED [list]
    set ::LOGS   [list]
    for { set i 1 } { $i <= 5 } { incr i } {
        _ENQUEUE_EVENT_DEFERRED $::SUB "{\"e\":$i}" 1000 10 5000
    }
    set ::CALLS 0
    set ::FAULT_AT $at
    set ::ARMED 1
    catch { _FLUSH_IF_DUE $::SUB 1000 10 5000 }
    set ::ARMED 0
    advance 70
    _FLUSH_IF_DUE $::SUB 1000 10 5000
}

flush_with_fault 0
set TOTAL $::CALLS
assert {[sent] == 5 && [reported] == 0} "a clean flush sends all five and warns of nothing"
foreach cmd $WRAPPED {
    assert {[info exists ::HIT($cmd)]} "the clean flush calls $cmd, so a fault in it is tried"
}

for { set at 1 } { $at <= $TOTAL } { incr at } {
    flush_with_fault $at
    assert {[sent] + [reported] >= 5} \
        "a fault at call $at of $TOTAL: [sent] sent, [reported] reported lost"
}

finish
