# =============================================================================
# iRule   : MIDEYE_SHIELD_CONNECTION
# Version : 0.9.7
# Author  : Magnus Sandin, Valitron AB
# Date    : 2026-10-26
#
# Purpose
# -------
# Enforces Mideye Shield at the TCP connection level: every connection to the
# Virtual Server this is attached to is checked at CLIENT_ACCEPTED, before any
# application data is exchanged, and rejected there if Shield denies its IP.
#
# All policy - lists, scores, caching, dry run - lives in
# MIDEYE_SHIELD_COMMON::VALIDATE_CONNECTION. An error anywhere in the check
# allows the connection, as every other failure does: Shield fails open.
#
# CLIENT_CLOSED sends buffered blocked-connection reports once they are due,
# so a lone block does not wait for the next one. Housekeeping in COMMON notes
# once a second whether they are due; every other close skips the buffer.
#
#
# Dependencies - iRules (call targets)
# -------------------------------------
#   /__partition__/MIDEYE_SHIELD_COMMON
#       Must exist on the BIG-IP. It is a library reached by path and is not
#       attached to this Virtual Server.
#
#   /__partition__/MIDEYE_SHIELD_EVENT_BUFFER
#       Must exist on the BIG-IP too, for the same reason: _FLUSH_IF_DUE.
# =============================================================================

when CLIENT_ACCEPTED {
    # Only an explicit 0 rejects. On an error, ms_conn_allow holds its message.
    if { [catch { call /__partition__/MIDEYE_SHIELD_COMMON::VALIDATE_CONNECTION [IP::client_addr] } ms_conn_allow] } {
        catch { call /__partition__/MIDEYE_SHIELD_COMMON::LOG_FAIL_OPEN "VALIDATE_CONNECTION" $ms_conn_allow }
    } elseif { $ms_conn_allow eq "0" } {
        reject
    }
    # A variable lives until the connection closes.
    unset -nocomplain ms_conn_allow
}

when CLIENT_CLOSED {
    # Not "event CLIENT_CLOSED disable": that stops the event in every iRule on
    # the connection, Traffic Intel's and APM's included. A missing note, from a
    # COMMON without housekeeping, keeps the old check: only an explicit 0 skips.
    if { ![info exists static::MIDEYE_SHIELD_tmm_close_due] || $static::MIDEYE_SHIELD_tmm_close_due == 1 } {
        if { [info exists static::MIDEYE_SHIELD_tmm_close_due] } {
            set static::MIDEYE_SHIELD_tmm_close_due 0
        }
        catch {
            call /__partition__/MIDEYE_SHIELD_EVENT_BUFFER::_FLUSH_IF_DUE "MIDEYE_SHIELD_BLOCKS" \
                $static::MIDEYE_SHIELD_block_batch_size \
                $static::MIDEYE_SHIELD_block_flush_interval \
                $static::MIDEYE_SHIELD_block_max_buffer
        }
    }
}
