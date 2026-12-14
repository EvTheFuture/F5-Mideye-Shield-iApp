# =============================================================================
# iRule   : MIDEYE_SHIELD_SETTINGS
# Version : 0.1.0
# Author  : Mideye
# Date    : 2026-12-10
#
# Purpose
# -------
# The settings of one Mideye Shield deployment: the iApp's form answers and the
# values it resolves at deploy time, as static:: variables. It holds no proc and
# is attached to no Virtual Server. It carries no build version in its name, so
# a Reconfigure that changes only a setting replaces only this rule.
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

    # Client-fingerprint reporting
    set static::MIDEYE_SHIELD_traffic_enabled            "__traffic__enabled__"
    set static::MIDEYE_SHIELD_traffic_blank_query_values "__traffic__blank_query_values__"
    set static::MIDEYE_SHIELD_traffic_batch_size         "__traffic__batch_size__"
    set static::MIDEYE_SHIELD_traffic_flush_interval     "__traffic__flush_interval__"
    set static::MIDEYE_SHIELD_traffic_max_buffer         "__traffic__max_buffer__"
    set static::MIDEYE_SHIELD_traffic_sensor_id          "__traffic__sensor_id__"
    set static::MIDEYE_SHIELD_traffic_max_rate           "__traffic__max_rate__"

    # The template version, stamped by the generator. Sent as the User-Agent
    # of every call to the API, so the version that runs on a device is known
    # without asking the device.
    set static::MIDEYE_SHIELD_iapp_version           "__iapp_version__"

    # The platform, also sent in the User-Agent: the TMOS version, build and
    # provisioned modules the iApp read when it was configured.
    set static::MIDEYE_SHIELD_platform_version       "__platform_version__"
    set static::MIDEYE_SHIELD_platform_build         "__platform_build__"
    set static::MIDEYE_SHIELD_platform_modules       "__platform_modules__"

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
