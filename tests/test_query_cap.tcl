# The query the request check reads is capped at 4096 bytes. A longer query is
# not parsed: it counts as matching each query condition of a candidate rule,
# and the rule's other conditions decide. It is counted in stat_vp_path_overflow.
source [file join [file dirname [info script]] filter_event_harness.tcl]

proc read_text {path} { set fh [open $path r]; set t [read $fh]; close $fh; return $t }
count_calls _PARSE_QUERY
proc refused_once {} { return [expr { $::RESPONDED eq {{403 content {} noserver}} }] }
proc let_through {} { return [expr { $::RESPONDED eq {} }] }
proc parsed {} { return [calls_of _PARSE_QUERY] }
proc q_of {len {prefix q=}} { return "$prefix[string repeat a [expr { $len - [string length $prefix] }]]" }
proc go {target {method GET} {headers {}}} {
    set ::CALLS [list]
    send_request $method $target $headers
}
proc c_method {args} { return "\{\"type\":\"method\",\"in\":\[\"[join $args {","}]\"\]\}" }
proc hold {mode conditions {monitor_only 0}} {
    fresh_tmm
    hold_json_rules [list [json_rule vp-0001 $mode $conditions]] $monitor_only
}

set value_cond [list [c_path exact /admin] [c_value query q exact x false]]
set name_cond  [list [c_path exact /admin] [c_name query tok]]

assert {[string length [q_of 4097]] == 4097 && [string length [q_of 4096]] == 4096} "test queries are 4097 and 4096 bytes"

# --- query.value, fast path -----------------------------------------------------
hold block $value_cond
go "/admin?[q_of 4097]"
assert {[refused_once] && [parsed] == 0} "value: 4097-byte query refused, not parsed"
assert {[tmm_count stat_vp_path_overflow] == 1} "value: overflow counted once"
go "/admin?[q_of 4096]"
assert {[let_through] && [parsed] > 0} "value: 4096-byte query failing the condition let through, parsed"
assert {[tmm_count stat_vp_path_overflow] == 1} "value: 4096 bytes not counted"
go "/admin?q=a"
assert {[let_through]} "value: short failing query let through"
go "/admin?q=x"
assert {[refused_once]} "value: short passing query refused"
assert {[tmm_count stat_vp_path_overflow] == 1} "value: short queries not counted"
go "/admin?[q_of 4096 q=x&z=]"
assert {[refused_once] && [parsed] > 0} "value: 4096-byte passing query refused as today"

# --- slow path (encoded path) ---------------------------------------------------
hold block $value_cond
go "/adm%69n?[q_of 4097]"
assert {[refused_once] && [parsed] == 0 && [tmm_count stat_vp_path_overflow] == 1} "value, slow path: 4097-byte query refused, not parsed"
go "/adm%69n?[q_of 4096]"
assert {[let_through] && [parsed] > 0} "value, slow path: 4096 bytes let through"

# --- query.name ------------------------------------------------------------------
hold block $name_cond
go "/admin?[q_of 4097]"
assert {[refused_once] && [parsed] == 0 && [tmm_count stat_vp_path_overflow] == 1} "name: 4097-byte query refused, not parsed"
go "/admin?[q_of 4096]"
assert {[let_through]} "name: 4096-byte query without the name let through"
go "/admin?tok=1"
assert {[refused_once]} "name: short query with the name refused"

# --- two query conditions: one count --------------------------------------------
hold block [list [c_path exact /admin] [c_name query tok] [c_value query q exact x false]]
go "/admin?[q_of 4097]"
assert {[refused_once] && [parsed] == 0 && [tmm_count stat_vp_path_overflow] == 1} "two query conditions: one count, no parse"

# --- other conditions still decide ----------------------------------------------
hold block [list [c_path exact /admin] [c_method POST] [c_value query q exact x false]]
go "/admin?[q_of 4097]" GET
assert {[refused_once] && [parsed] == 0} "method POST, request GET: over-cap query refused, the method is unknown, not parsed"
assert {[tmm_count stat_vp_path_overflow] == 1} "method and query condition together: one count"
go "/admin?[q_of 4097]" POST
assert {[refused_once]} "method holds: over-cap query refused"
go "/admin?q=a" GET
assert {[let_through]} "method POST, request GET, short query: let through as today"
hold block [list [c_path exact /admin] [c_name header x_token] [c_value query q exact x false]]
go "/admin?[q_of 4097]" GET {}
assert {[let_through]} "header fails: over-cap query let through"
go "/admin?[q_of 4097]" GET {X-Token 1}
assert {[refused_once]} "header holds: over-cap query refused"
hold block [list [c_path exact /other] [c_value query q exact x false]]
go "/admin?[q_of 4097]"
assert {[let_through] && [tmm_count stat_vp_path_overflow] == 0} "path fails: let through, nothing counted"

# --- Monitor ---------------------------------------------------------------------
hold monitor $value_cond
go "/admin?[q_of 4097]"
assert {[let_through] && [tmm_count stat_vp_monitor_matched] == 1 && [parsed] == 0} "Monitor rule: over-cap query is a Monitor match"
hold block $value_cond 1
go "/admin?[q_of 4097]"
assert {[let_through] && [tmm_count stat_vp_monitor_matched] == 1 && [tmm_count stat_vp_refused] == 0} "Monitor Only: over-cap query is a Monitor match"

# --- no query condition: as today ------------------------------------------------
hold block [list [c_path exact /admin]]
go "/admin?[q_of 4097]"
assert {[refused_once] && [parsed] == 0 && [tmm_count stat_vp_path_overflow] == 0} "no query condition: refused by the path, nothing counted"
hold block [list [c_path exact /admin] [c_method POST]]
go "/admin?[q_of 5000]" GET
assert {[refused_once] && [parsed] == 0 && [tmm_count stat_vp_path_overflow] == 1} "method rule, no query condition: over-cap query refused, the method is unknown, one count"
go "/admin?q=a" GET
assert {[let_through] && [tmm_count stat_vp_path_overflow] == 1} "method rule, short query: let through, not counted"

# --- padding cannot hide _method: an over-cap query leaves the method unknown --
hold block [list [c_path exact /admin] [c_method DELETE]]
go "/admin?_method=DELETE&[q_of 4097 z=]" POST
assert {[refused_once] && [parsed] == 0 && [tmm_count stat_vp_path_overflow] == 1} "POST, padded _method=DELETE, rule DELETE: refused, query not parsed, one count"
hold block [list [c_path exact /admin] [c_method GET]]
go "/admin?_method=DELETE&[q_of 4097 z=]" POST
assert {[refused_once] && [parsed] == 0} "POST, padded query, rule GET: refused too, because the method is unknown"
hold block [list [c_path exact /admin] [c_method DELETE]]
go "/admin?_method=DELETE" POST
assert {[refused_once] && [parsed] > 0 && [tmm_count stat_vp_path_overflow] == 0} "POST, short _method=DELETE: refused by the real override, as today"
go "/admin?[q_of 4096 z=]" POST
assert {[let_through]} "POST, 4096-byte query without _method, rule DELETE: let through as today"
hold block [list [c_path exact /admin] [c_method DELETE] [c_name header x_token]]
go "/admin?[q_of 4097 z=]" POST
assert {[let_through]} "method holds by the cap, header condition fails: let through"
hold monitor [list [c_path exact /admin] [c_method DELETE]]
go "/admin?[q_of 4097 z=]" POST
assert {[let_through] && [tmm_count stat_vp_monitor_matched] == 1 && [tmm_count stat_vp_path_overflow] == 1} "Monitor rule with a method condition: over-cap query is a Monitor match"

assert {[string first 4096 [read_text [file join $::TESTS_DIR .. iRules MIDEYE_SHIELD_FILTER.tcl]]] >= 0} "the cap is 4096"
finish
