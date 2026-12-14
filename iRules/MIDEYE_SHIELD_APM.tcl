# =============================================================================
# iRule   : MIDEYE_SHIELD_APM
# Version : 0.9.13
# Author  : Magnus Sandin, Valitron AB
# Date    : 2026-11-30
#
# Purpose
# -------
# Integrates Mideye Shield with an APM access policy, at two points:
#
#   1. Before authentication, the policy raises the iRule event
#      MIDEYE_SHIELD-VALIDATE_IP. This sets session.custom.shield.allow to 1
#      (allow) or 0 (deny), so the policy can branch before credentials are
#      processed:
#          expr {[mcget session.custom.shield.allow] != 0}
#      An error in the check sets 1: Shield fails open. Use != 0, not == 1:
#      with this iRule not attached the variable is unset, which is not 0, so
#      the login proceeds.
#
#   2. After authentication, the policy sets session.custom.shield.reason
#      (and .method), then raises MIDEYE_SHIELD-REPORT_AUTH_RESULT. The
#      outcome is reported to the Shield API so it can refine future scoring.
#
# Event ids are matched case-insensitively. MIDEYE_SHIELD_COMMON lists the
# values the session variables take.
#
#
# Access policy configuration
# ---------------------------
# Add two iRule Event agents: one with ID MIDEYE_SHIELD-VALIDATE_IP before the
# logon page, with a branch on the expression above, and one with ID
# MIDEYE_SHIELD-REPORT_AUTH_RESULT after the authentication outcome is known
# and the variables are assigned.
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

when ACCESS_POLICY_AGENT_EVENT {
    set ms_apm_event [string toupper [ACCESS::policy agent_id]]

    if { $ms_apm_event eq "MIDEYE_SHIELD-VALIDATE_IP" } {
        if { [catch {
            set ms_apm_allow [call /__partition__/MIDEYE_SHIELD_COMMON::VALIDATE_LOGIN [IP::client_addr]]
        } ms_apm_err] } {
            set ms_apm_allow 1
            catch { call /__partition__/MIDEYE_SHIELD_COMMON::LOG_FAIL_OPEN "VALIDATE_LOGIN" $ms_apm_err }
        }

        # Only an explicit 0 denies.
        if { $ms_apm_allow ne "0" } {
            set ms_apm_allow 1
        }
        # An error here would reset the connection. Unset is not 0, so the login proceeds.
        if { [catch { ACCESS::session data set session.custom.shield.allow $ms_apm_allow } ms_apm_err] } {
            catch { call /__partition__/MIDEYE_SHIELD_COMMON::LOG_FAIL_OPEN "session.custom.shield.allow" $ms_apm_err }
        }
        catch { call /__partition__/MIDEYE_SHIELD_COMMON::LOG_DEBUG "Allow status set to '$ms_apm_allow'" }

    } elseif { $ms_apm_event eq "MIDEYE_SHIELD-REPORT_AUTH_RESULT" } {
        if { [catch {
            set ms_apm_client_ip   [ACCESS::session data get session.user.clientip]
            set ms_apm_reported_by [ACCESS::session data get session.server.network.name]
            # The connection variables of MIDEYE_SHIELD_TRAFFIC, "" for each one
            # that is not there: the template does not attach it for you.
            set ms_apm_client_tls [list]
            if { [info exists ms_traffic_ja4] } {
                lappend ms_apm_client_tls $ms_traffic_ja4
            } else {
                lappend ms_apm_client_tls ""
            }
            if { [info exists ms_traffic_ja3] } {
                lappend ms_apm_client_tls $ms_traffic_ja3
            } else {
                lappend ms_apm_client_tls ""
            }
            if { [info exists ms_traffic_tls_version] } {
                lappend ms_apm_client_tls $ms_traffic_tls_version
            } else {
                lappend ms_apm_client_tls ""
            }
            if { [info exists ms_traffic_alpn] } {
                lappend ms_apm_client_tls $ms_traffic_alpn
            } else {
                lappend ms_apm_client_tls ""
            }
            # A MIDEYE_SHIELD_COMMON from before the client context takes two arguments and sets no static.
            if { [info exists static::MIDEYE_SHIELD_signin_context] } {
                call /__partition__/MIDEYE_SHIELD_COMMON::REPORT_AUTH_RESULT $ms_apm_client_ip $ms_apm_reported_by $ms_apm_client_tls
            } else {
                call /__partition__/MIDEYE_SHIELD_COMMON::REPORT_AUTH_RESULT $ms_apm_client_ip $ms_apm_reported_by
            }
        } ms_apm_err] } {
            catch { call /__partition__/MIDEYE_SHIELD_COMMON::_LOG_THROTTLED "apm_report_failed" warning "Sign-in result not reported -> '$ms_apm_err'" }
        }
    }
    # A variable lives until the connection closes.
    unset -nocomplain ms_apm_event ms_apm_allow ms_apm_err ms_apm_client_ip ms_apm_reported_by ms_apm_client_tls
}

when CLIENT_CLOSED {
    catch {
        call /__partition__/MIDEYE_SHIELD_EVENT_BUFFER::_FLUSH_IF_DUE "MIDEYE_SHIELD_BLOCKS" \
            $static::MIDEYE_SHIELD_block_batch_size \
            $static::MIDEYE_SHIELD_block_flush_interval \
            $static::MIDEYE_SHIELD_block_max_buffer
    }
}
