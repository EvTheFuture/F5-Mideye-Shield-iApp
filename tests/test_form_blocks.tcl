# Runs every Tcl block of the form in a safe interpreter (no exec, file or open), as a
# BIG-IP does for a user without exec, with stub tmsh reads.
set here [file dirname [info script]]
source [file join $here assert.tcl]
source [file join $here tmsh_commands.tcl]

# Returns {name body} pairs for each choice/multichoice field that carries a tcl block.
proc form_blocks {text} {
    set blocks [list]
    set section ""
    set offset 0
    foreach line [split $text "\n"] {
        set lineEnd [expr { $offset + [string length $line] }]
        set next [expr { $lineEnd + 1 }]
        if { [regexp {^\s*section (\w+) \{} $line -> name] } {
            set section $name
        } elseif { [regexp {^\s*(choice|multichoice)\s+(\w+)\y.*\ytcl \{\s*$} $line -> kind field] } {
            set start $next
            set depth 1
            set i $start
            set len [string length $text]
            while { $i < $len } {
                set c [string index $text $i]
                if { $c eq "\\" } {
                    incr i 2
                    continue
                }
                if { $c eq "\{" } {
                    incr depth
                } elseif { $c eq "\}" } {
                    incr depth -1
                    if { $depth == 0 } { break }
                }
                incr i
            }
            lappend blocks [list "$section.$field" [string range $text $start [expr { $i - 1 }]]]
        }
        set offset $next
    }
    return $blocks
}

# Counts the lines that end in a tcl block, whichever field they belong to.
proc count_tcl_lines {text} {
    set total 0
    foreach line [split $text "\n"] {
        if { [regexp {\ytcl \{\s*$} $line] } { incr total }
    }
    return $total
}

proc form_box {objects} {
    set si [interp create -safe]
    $si eval [list set ::PWD /Common/MIDEYE_SHIELD.app]
    $si eval {namespace eval tmsh {}}
    $si eval {
        proc tmsh::pwd {} { return $::PWD }
        proc tmsh::cd {f} { set ::PWD $f }
    }
    $si eval [list proc tmsh::get_config {args} "return [list $objects]"]
    $si eval {
        proc tmsh::get_name {o} { return $o }
        proc tmsh::get_field_value {o f} { error "field not found: $f" }
    }
    return $si
}

proc run_block {body objects} {
    set si [form_box $objects]
    $si eval [list proc form_block {} $body]
    set code [catch {$si eval form_block} result]
    interp delete $si
    return [list $code $result]
}

set fh [open [file normalize [file join $here .. iApp MIDEYE_SHIELD.tmpl]] r]
set raw [read $fh]
close $fh
set raw [string map [list "\r" ""] $raw]
set lines [split $raw "\n"]
set idx -1
set n 0
foreach l $lines {
    if { [string trim $l] eq "presentation \{" } { set idx $n; break }
    incr n
}
if { $idx < 0 } { error "no presentation block in the template" }
set presentation [join [lrange $lines $idx end] "\n"]

set blocks [form_blocks $presentation]
assert {[llength $blocks] == [count_tcl_lines $presentation]} "every tcl block of the form is found ([llength $blocks] of [count_tcl_lines $presentation])"
assert {[llength $blocks] >= 2} "the form has at least two Tcl blocks ([llength $blocks] found)"

set two {/Common/profile_a /Common/vs_b}
set seenSsl 0
foreach b $blocks {
    lassign $b name body
    set unlisted [unlisted_tmsh $body [tmsh_commands form]]
    assert {$unlisted eq ""} "$name calls only tmsh commands the form interpreter has ($unlisted)"
    lassign [run_block $body {}] code result
    assert {$code == 0} "$name runs in a safe interpreter with nothing to list"
    lassign [run_block $body $two] code result
    assert {$code == 0} "$name runs in a safe interpreter with two objects"
    if { $name eq "hssr.ssl_profile" } {
        set seenSsl 1
        assert {[string first /Common/profile_a $result] >= 0} "the SSL profile list names the profiles tmsh returns"
    }
}

assert {$seenSsl} "the form has the SSL profile block"

set box [form_box {}]
set unlisted [unlisted_stubs $box [tmsh_commands form]]
interp delete $box
assert {$unlisted eq ""} "the form box stubs only tmsh commands the form interpreter has ($unlisted)"

set sample "presentation \{\n  section one \{\n    choice a display \"large\" tcl \{\n      set x \\{ \\}\n      set z \\}\n      if \{ 1 \} \{ set y nested \}\n    \} display \"xlarge\"\n    multichoice b tcl \{\n      return 1\n    \} display \"xlarge\"\n  \}\n\}\n"
set found [form_blocks $sample]
assert {[llength $found] == 2 && [lindex $found 0 0] eq "one.a" && [lindex $found 1 0] eq "one.b"} "a block whose closing brace shares its line is found"
assert {[string match "*nested \}\n    " [lindex $found 0 1]]} "a body with escaped and nested braces is extracted whole"

set skipped "presentation \{\n  section one \{\n    editchoice a display \"large\" tcl \{\n      return 1\n    \}\n  \}\n\}\n"
assert {[llength [form_blocks $skipped]] != [count_tcl_lines $skipped]} "a tcl block on an unread field line is counted as missed"

# --- the shared Virtual Server reader, the deploy reader and the attach fit check ---
# The generator's lines are read through Python: PYTHON names the interpreter (python3 by default).
proc gen_lines {name} {
    set py {
import importlib.util, sys
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("g", sys.argv[1])
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
print("\n".join(getattr(m, sys.argv[2])()))
}
    set python python3
    if { [info exists ::env(PYTHON)] } { set python $::env(PYTHON) }
    # sh finds the interpreter as the shell does: a Windows app alias cannot be exec'd directly.
    set out [exec sh -c {"$0" -I -c "$1" "$2" "$3"} $python $py [file normalize [file join $::here .. iApp builder generate_iapp.py]] $name]
    return [string map [list "\r" ""] $out]
}

# Stub reads that name objects as tmsh does: relative inside the folder read, absolute elsewhere.
set stubs {
    namespace eval tmsh {}
    proc rel {p} {
        set f $::PWD
        if { $f eq "/" } { return [string range $p 1 end] }
        if { [string first "$f/" $p] == 0 } { return [string range $p [expr { [string length $f] + 1 }] end] }
        return $p
    }
    proc under {p} {
        if { $::PWD eq "/" } { return 1 }
        return [expr { [string first "$::PWD/" $p] == 0 }]
    }
    proc tmsh::pwd {} { return $::PWD }
    proc tmsh::cd {f} { set ::PWD $f }
    proc tmsh::get_name {o} {
        if { [lindex $o 0] eq "part" } { return [lindex $o 1] }
        return [rel [lindex $o 1]]
    }
    proc tmsh::get_config {args} {
        set a [join $args " "]
        if { $a eq "/auth partition" } {
            set r {}
            foreach p $::PARTS { lappend r [list part $p] }
            return $r
        }
        if { [regexp {^/(ltm|apm) profile (\w+) recursive$} $a -> m k] } {
            if { [lsearch -exact $::FAILK $k] >= 0 } { error "stub: cannot list $k" }
            set r {}
            if { [info exists ::PROF($k)] } { foreach p $::PROF($k) { if { [under $p] } { lappend r [list obj $p] } } }
            return $r
        }
        if { $a eq "/ltm virtual recursive" } {
            set r {}
            foreach p $::VSS { if { [under $p] } { lappend r [list obj $p] } }
            return $r
        }
        if { [regexp {^ltm data-group internal (/\S+)$} $a -> p] } {
            if { [info exists ::RE($p)] } { error $::RE($p) }
            if { ![info exists ::F($p,records)] } { error "01020036:3: The requested value list ($p) was not found." }
            return [list [list obj $p]]
        }
        if { [regexp {^ltm virtual (/\S+)$} $a -> p] } {
            if { [info exists ::RE($p)] } { error $::RE($p) }
            if { [lsearch -exact $::VSS $p] < 0 } { error "01020036:3: The requested virtual server ($p) was not found." }
            return [list [list obj $p]]
        }
        error "stub: unexpected read $a"
    }
    proc tmsh::get_field_value {o f} {
        set p [lindex $o 1]
        if { [info exists ::F($p,$f)] } {
            set v $::F($p,$f)
            if { [string match ERR:* $v] } { error [string range $v 4 end] }
            set r {}
            if { $f eq "rules" } { foreach n $v { lappend r [rel $n] }; return $r }
            if { $f eq "profiles" } { foreach n $v { lappend r [list profiles [rel $n] {context all}] }; return $r }
            return $v
        }
        if { $f eq "ip-protocol" } { return tcp }
        if { $f eq "profiles" } { error "stub: no profiles" }
        if { $f eq "rules" || $f eq "app-service" } { error "field not present: \"$f\"" }
        error "stub: no field $f"
    }
}

proc make_box {pwd parts prof vss fields {failkinds {}} {readerr {}}} {
    set si [interp create -safe]
    $si eval $::stubs
    $si eval [list set ::PWD $pwd]
    $si eval [list set ::PARTS $parts]
    $si eval [list array set ::PROF $prof]
    $si eval [list set ::VSS $vss]
    $si eval [list array set ::F $fields]
    $si eval [list set ::FAILK $failkinds]
    $si eval [list array set ::RE $readerr]
    return $si
}

# The form reader is the one in the template, so a break there is seen here.
set readerLines ""
foreach b $blocks {
    set body [lindex $b 1]
    set cut [string first "set vr_lines \[list\]" $body]
    if { $cut >= 0 } { set readerLines [string range $body 0 [expr { $cut - 1 }]]; break }
}
assert {$readerLines ne "" && [string first "vr_facts" $readerLines] >= 0} "the template's Virtual Server list block holds the shared reader"
set pathsLines [gen_lines vs_read_paths_tcl]
set fitLines [gen_lines attach_fit_tcl]

# The form reader and the fit lines in a form-like box: pwd /Common, the service's folder unknown.
proc form_fit {parts prof vss fields {failkinds {}} {extra ""}} {
    set si [make_box /Common $parts $prof $vss $fields $failkinds]
    set code [catch {
        $si eval $::readerLines
        $si eval {set vr_own *.app}
        if { $extra ne "" } { $si eval $extra }
        $si eval $::fitLines
    } err]
    if { $code } { set fit "error: $err" } else { set fit [$si eval {array get vr_fit}] }
    set res [list $fit $si]
    return $res
}

proc codes {si irule paths} {
    set out {}
    foreach p $paths { lappend out [$si eval [list set vr_fit($irule,$p)]] }
    return $out
}

set prof [list http {/Common/http} tcp {/Common/tcp} fasthttp {/Common/fasthttp} fastl4 {/Common/fastl4} udp {/Common/udp} access {/Common/acc}]
set kinds {
    https {/Common/http /Common/tcp /Common/clientssl} tcp
    tls {/Common/tcp /Common/clientssl} tcp
    pass {/Common/tcp} tcp
    l4 {/Common/fastl4} tcp
    plain {/Common/http /Common/tcp} tcp
    fh {/Common/fasthttp} tcp
    udp {/Common/udp} udp
    apm {/Common/http /Common/tcp /Common/acc} tcp
}
set vss {}
set fields {}
foreach {k profs ipp} $kinds {
    lappend vss /Common/vs_$k
    lappend fields /Common/vs_$k,profiles $profs /Common/vs_$k,ip-protocol $ipp
}
lassign [form_fit {Common} $prof $vss $fields] fit si
set paths [lsort [$si eval {array names vr_facts}]]
assert {[llength $paths] == 8} "fit_matrix: the reader leaves vr_facts for each of the eight kinds ([llength $paths])"
# {CONNECTION TRAFFIC APM} for each kind, from the measured attaches (TMOS 21.1). The apm row is not
# measured: only an HTTPS Virtual Server with an access profile carrying all three iRules.
set expected {
    https {fits fits no_access}
    tls {fits no_http no_access}
    pass {fits no_http no_access}
    l4 {fits no_http no_access}
    plain {fits fits no_access}
    fh {fits no_http no_access}
    udp {not_tcp no_http no_access}
    apm {fits fits fits}
}
foreach {k want} $expected {
    set p /Common/vs_$k
    set got [list [$si eval [list set vr_fit(CONNECTION,$p)]] [$si eval [list set vr_fit(TRAFFIC,$p)]] [$si eval [list set vr_fit(APM,$p)]]]
    assert {$got eq $want} "fit_matrix: $k gives $want (got $got)"
}
interp delete $si

# Rule names: relative to the folder read, absolute elsewhere, all full paths in vr_facts.
set vss {/Common/web /Common/MIDEYE_APP.app/inner /P/own /P/shared}
set fields {
    /Common/web,rules {/Common/MIDEYE_APP.app/MIDEYE_SHIELD_CONNECTION /Common/MIDEYE_SHIELD_TRAFFIC}
    /Common/MIDEYE_APP.app/inner,rules {/Common/MIDEYE_APP.app/r1}
    /P/own,rules {/P/sub/r2}
    /P/shared,rules {/Common/r3 /P/r4}
}
foreach v $vss { lappend fields $v,profiles {/Common/http /Common/tcp} }
lassign [form_fit {Common P} $prof $vss $fields] fit si
set got [lindex [$si eval {set vr_facts(/Common/web)}] 0]
assert {$got eq {/Common/MIDEYE_APP.app/MIDEYE_SHIELD_CONNECTION /Common/MIDEYE_SHIELD_TRAFFIC}} "relative_rule_names_become_full_paths: a Common Virtual Server ($got)"
set got [lindex [$si eval {set vr_facts(/Common/MIDEYE_APP.app/inner)}] 0]
assert {$got eq {/Common/MIDEYE_APP.app/r1}} "relative_rule_names_become_full_paths: a Virtual Server in a subfolder ($got)"
set got [lindex [$si eval {set vr_facts(/P/own)}] 0]
assert {$got eq {/P/sub/r2}} "relative_rule_names_become_full_paths: a partition's own rule ($got)"
set got [lindex [$si eval {set vr_facts(/P/shared)}] 0]
assert {$got eq {/Common/r3 /P/r4}} "relative_rule_names_become_full_paths: a Common rule and an own rule in a partition ($got)"
assert {[$si eval {set vr_listed(/Common/web)}] == 1} "relative_rule_names_become_full_paths: the list still sees MIDEYE_SHIELD_TRAFFIC"
interp delete $si

# The deploy reads its rules from the service's folder.
set vss {/Common/web /tenant_a/pa}
set fields {
    /Common/web,rules {/Common/MIDEYE_APP.app/MIDEYE_SHIELD_TRAFFIC /Common/other}
    /Common/web,profiles {/Common/http /Common/tcp}
    /tenant_a/pa,profiles {/Common/tcp}
}
set si [make_box /Common/MIDEYE_APP.app {Common} $prof $vss $fields]
$si eval {set vr_paths {/Common/web /tenant_a/pa}}
$si eval $pathsLines
assert {[lindex [$si eval {set vr_facts(/Common/web)}] 0] eq {/Common/MIDEYE_APP.app/MIDEYE_SHIELD_TRAFFIC /Common/other}} "relative_rule_names_become_full_paths: the deploy names a rule from the service's folder"
assert {[$si eval {tmsh::pwd}] eq "/Common/MIDEYE_APP.app"} "deploy_reader_reads_each_path: the deploy reader returns to the service's folder"
assert {[lindex [$si eval {set vr_facts(/Common/web)}] 1] eq {http tcp}} "deploy_reader_reads_each_path: profile kinds come from the /Common lists ([$si eval {set vr_facts(/Common/web)}])"
assert {[$si eval {set vr_facts(/tenant_a/pa)}] eq {{} tcp tcp {}}} "deploy_reader_reads_each_path: a Virtual Server in another partition is read by its path ([$si eval {set vr_facts(/tenant_a/pa)}])"
assert {[$si eval {array size vr_gone}] == 0 && [$si eval {array size vr_unread}] == 0} "deploy_reader_reads_each_path: nothing is gone or unread"
assert {[$si eval {set vr_read}] == 2} "deploy_reader_reads_each_path: vr_read counts the reads"
interp delete $si

# deploy_reader_gone_and_unread
set vss {/Common/a /Common/b /Common/c /Common/d /Common/e /Common/f}
set fields {
    /Common/a,profiles {/Common/tcp}
    /Common/b,profiles {/Common/tcp} /Common/b,rules ERR:stub:\ other\ failure
    /Common/c,profiles {/Common/tcp} /Common/c,app-service ERR:stub:\ app\ failure
    /Common/d,profiles {/Other/tcp}
    /Common/e,profiles {/Common/tcp} /Common/e,ip-protocol ERR:stub:\ no\ protocol
}
set si [make_box /Common/MIDEYE_APP.app {Common} $prof $vss $fields {} {/Common/f {boom: cannot read}}]
$si eval {set vr_paths {/Common/a /Common/gone /Common/b /Common/c /Common/d /Common/e /Common/f}}
$si eval $pathsLines
assert {[lsort [$si eval {array names vr_gone}]] eq {/Common/gone}} "deploy_reader_gone_and_unread: only a was-not-found read is gone ([$si eval {array names vr_gone}])"
assert {[lsort [$si eval {array names vr_unread}]] eq {/Common/b /Common/c /Common/e /Common/f}} "deploy_reader_gone_and_unread: any other failure is unread ([$si eval {array names vr_unread}])"
assert {[lsort [$si eval {array names vr_facts}]] eq {/Common/a /Common/d}} "deploy_reader_gone_and_unread: an unread or gone Virtual Server has no facts ([$si eval {array names vr_facts}])"
assert {[$si eval {set vr_read}] == 2} "deploy_reader_gone_and_unread: vr_read counts the Virtual Servers read ([$si eval {set vr_read}])"
set err [$si eval {set vr_err}]
assert {$err ne "" && [string first "\n" $err] < 0} "deploy_reader_gone_and_unread: the first error is kept on one line ($err)"
interp delete $si

# A failing kind list leaves only the iRules that need it unread.
set si [make_box /Common/MIDEYE_APP.app {Common} $prof {/Common/a} {/Common/a,profiles {/Common/udp}} {tcp}]
$si eval {set vr_paths {/Common/a}}
$si eval $pathsLines
$si eval {set vr_own /Common/MIDEYE_APP.app}
$si eval $fitLines
assert {[$si eval {set vr_fit(TRAFFIC,/Common/a)}] eq "unread"} "deploy_reader_gone_and_unread: TRAFFIC is unread when the TCP list cannot be read"
assert {[$si eval {set vr_fit(CONNECTION,/Common/a)}] eq "fits"} "deploy_reader_gone_and_unread: CONNECTION does not need the TCP list"
interp delete $si

# The deploy cannot place a profile outside /Common: the Virtual Server is read, with unknown profiles.
set si [make_box /Common/MIDEYE_APP.app {Common} $prof {/Common/a} {/Common/a,profiles {/Common/tcp /P/own_tcp}}]
$si eval {set vr_paths {/Common/a}}
$si eval $pathsLines
assert {[$si eval {array names vr_unread}] eq "" && [$si eval {array names vr_punk}] eq "/Common/a"} "deploy_reader_gone_and_unread: a profile outside /Common leaves the Virtual Server read, with unknown profiles"
interp delete $si

# field_not_present_means_empty, other_error_is_unread (the form reader)
set vss {/Common/empty /Common/rules_err /Common/app_err /Common/ip_err /Common/prof_err}
set fields {
    /Common/empty,profiles {/Common/tcp}
    /Common/rules_err,profiles {/Common/tcp} /Common/rules_err,rules {ERR:permission denied}
    /Common/app_err,profiles {/Common/tcp} /Common/app_err,app-service {ERR:permission denied}
    /Common/ip_err,profiles {/Common/tcp} /Common/ip_err,ip-protocol {ERR:no such field}
    /Common/prof_err,profiles {ERR:permission denied}
}
lassign [form_fit {Common} $prof $vss $fields] fit si
assert {[$si eval {set vr_facts(/Common/empty)}] eq {{} tcp tcp {}}} "field_not_present_means_empty: no rules and no app-service read as empty ([$si eval {set vr_facts(/Common/empty)}])"
assert {[lsort [$si eval {array names vr_unread}]] eq {/Common/app_err /Common/ip_err /Common/rules_err}} "other_error_is_unread: any other error is unread ([$si eval {array names vr_unread}])"
assert {[lsearch -exact [$si eval {array names vr_facts}] /Common/rules_err] < 0} "other_error_is_unread: an unread Virtual Server has no vr_facts entry"
assert {[$si eval {set vr_fit(TRAFFIC,/Common/rules_err)}] eq "unread" && [$si eval {set vr_fit(APM,/Common/prof_err)}] eq "unread"} "other_error_is_unread: the fit check gives it unread"
assert {[$si eval {array names vr_punk}] eq "/Common/prof_err"} "other_error_is_unread: profiles that cannot be read leave the Virtual Server read, with unknown profiles"
interp delete $si

# fit_order: the first match wins.
set vss {
    /Common/ours /Common/copy /P/copy_p /Common/unread_owned /P/unread_p /Common/owned /P/owned_p /P/part_nohttp
    /P/same /Common/none_app /Common/own_other /Common/ours_owned /Common/copy_owned
}
set fields {
    /Common/ours,rules {/Common/MIDEYE_APP.app/MIDEYE_SHIELD_TRAFFIC}
    /Common/ours_owned,rules {/Common/MIDEYE_APP.app/MIDEYE_SHIELD_TRAFFIC} /Common/ours_owned,app-service /Common/other.app
    /Common/ours_owned,profiles {/Common/udp}
    /Common/copy_owned,rules {/Common/cust/MIDEYE_SHIELD_TRAFFIC} /Common/copy_owned,app-service /Common/other.app
    /Common/copy_owned,profiles {/Common/udp}
    /Common/ours,profiles {/Common/udp}
    /Common/copy,rules {/Common/cust/MIDEYE_SHIELD_TRAFFIC} /Common/copy,profiles {/Common/udp}
    /P/copy_p,rules {/Common/cust/MIDEYE_SHIELD_TRAFFIC} /P/copy_p,profiles {/Common/udp}
    /Common/unread_owned,rules {ERR:permission denied} /Common/unread_owned,app-service /Common/other.app /Common/unread_owned,profiles {/Common/tcp}
    /P/unread_p,rules {ERR:permission denied} /P/unread_p,profiles {/Common/tcp}
    /Common/owned,app-service /Common/other.app /Common/owned,profiles {/Common/udp}
    /P/owned_p,app-service /P/other.app /P/owned_p,profiles {/Common/udp}
    /P/part_nohttp,profiles {/Common/tcp}
    /P/same,profiles {/Common/http /Common/tcp}
    /Common/none_app,app-service none /Common/none_app,profiles {/Common/http /Common/tcp}
    /Common/own_other,rules {/Common/MIDEYE_APP.app/MIDEYE_SHIELD_CONNECTION /Common/cust/MIDEYE_SHIELD_CONNECTION} /Common/own_other,profiles {/Common/tcp}
}
# The service is in partition P: only a Virtual Server in P can fit (TMOS 01070726).
lassign [form_fit {Common P} $prof $vss $fields {} {set vr_spart P}] fit si
proc fit_is {si irule path want label} {
    set got [$si eval [list set vr_fit($irule,$path)]]
    assert {$got eq $want} "fit_order: $label ($irule $path is $got, want $want)"
}
fit_is $si TRAFFIC /Common/ours ours "ours beats partition"
fit_is $si TRAFFIC /Common/ours_owned owned "owned beats ours"
fit_is $si TRAFFIC /Common/copy_owned owned "owned beats copy"
fit_is $si TRAFFIC /P/copy_p copy "copy beats no_http"
fit_is $si TRAFFIC /Common/copy copy "copy beats partition"
fit_is $si TRAFFIC /Common/unread_owned unread "unread beats owned and partition"
fit_is $si TRAFFIC /P/unread_p unread "unread beats no_http"
fit_is $si TRAFFIC /Common/owned owned "owned beats partition"
fit_is $si TRAFFIC /P/owned_p owned "owned beats no_http"
fit_is $si TRAFFIC /P/part_nohttp no_http "in the service's partition: no_http"
fit_is $si CONNECTION /P/part_nohttp fits "in the service's partition: a fit"
fit_is $si APM /P/same no_access "in the service's partition: no_access"
fit_is $si CONNECTION /Common/none_app partition "partition beats a fit (an app-service of none is not owned)"
fit_is $si TRAFFIC /Common/none_app partition "a Common Virtual Server is outside the service's partition"
fit_is $si CONNECTION /Common/own_other ours "one copy and ours: ours"
fit_is $si APM /Common/own_other partition "partition beats no_access"
fit_is $si TRAFFIC /Common/own_other partition "partition beats no_http"
interp delete $si

# The service is in Common: the form's case, and a Virtual Server in any partition can fit.
lassign [form_fit {Common P tenant_a} $prof {/Common/c /P/same /tenant_a/v} {/Common/c,profiles {/Common/http /Common/tcp} /P/same,profiles {/Common/http /Common/tcp} /tenant_a/v,profiles {/Common/http /Common/tcp}}] fit si
fit_is $si CONNECTION /tenant_a/v fits "service in Common, Virtual Server in another partition"
fit_is $si TRAFFIC /P/same fits "service in Common, Virtual Server in another partition"
fit_is $si CONNECTION /Common/c fits "service in Common, Virtual Server in Common"
interp delete $si

# The service is in tenant_a.
lassign [form_fit {Common tenant_a tenant_b} $prof {/Common/c /tenant_a/v /tenant_b/w} {/Common/c,profiles {/Common/http /Common/tcp} /tenant_a/v,profiles {/Common/http /Common/tcp} /tenant_b/w,profiles {/Common/http /Common/tcp}} {} {set vr_spart tenant_a}] fit si
fit_is $si CONNECTION /tenant_b/w partition "service in tenant_a, Virtual Server in tenant_b"
fit_is $si CONNECTION /Common/c partition "service in tenant_a, Virtual Server in Common"
fit_is $si CONNECTION /tenant_a/v fits "service in tenant_a, Virtual Server in tenant_a"
interp delete $si

# ours_wins_over_copy_in_any_order: the whole rules list is scanned for ours before a copy counts.
set vss {/Common/copy_first /Common/ours_first}
set fields {
    /Common/copy_first,rules {/Common/cust/MIDEYE_SHIELD_CONNECTION /Common/MIDEYE_APP.app/MIDEYE_SHIELD_CONNECTION} /Common/copy_first,profiles {/Common/tcp}
    /Common/ours_first,rules {/Common/MIDEYE_APP.app/MIDEYE_SHIELD_CONNECTION /Common/cust/MIDEYE_SHIELD_CONNECTION} /Common/ours_first,profiles {/Common/tcp}
}
lassign [form_fit {Common} $prof $vss $fields] fit si
fit_is $si CONNECTION /Common/copy_first ours "ours_wins_over_copy_in_any_order: a copy before ours"
fit_is $si CONNECTION /Common/ours_first ours "ours_wins_over_copy_in_any_order: ours before a copy"
interp delete $si

# unknown_profile_leaves_connection_fit, unknown_profile_makes_traffic_and_apm_unread,
# unreadable_ip_protocol_is_unread_for_all (the form reader)
set vss {/Common/prof_err /Common/ip_err /Common/web_ok}
set fields {
    /Common/prof_err,profiles {ERR:permission denied}
    /Common/ip_err,profiles {/Common/http /Common/tcp /Common/acc} /Common/ip_err,ip-protocol {ERR:no such field}
    /Common/web_ok,profiles {/Common/http /Common/tcp}
}
lassign [form_fit {Common} $prof $vss $fields] fit si
fit_is $si CONNECTION /Common/prof_err fits "unknown_profile_leaves_connection_fit: profiles that cannot be read"
fit_is $si TRAFFIC /Common/prof_err unread "unknown_profile_makes_traffic_and_apm_unread: profiles that cannot be read"
fit_is $si APM /Common/prof_err unread "unknown_profile_makes_traffic_and_apm_unread: profiles that cannot be read"
foreach i {CONNECTION TRAFFIC APM} { fit_is $si $i /Common/ip_err unread "unreadable_ip_protocol_is_unread_for_all: $i" }
fit_is $si TRAFFIC /Common/web_ok fits "unknown_profile_leaves_connection_fit: a readable Virtual Server still fits"
interp delete $si

# The deploy's reader: a profile it cannot know is a per-path flag, and the same fit lines read it.
set vss {/Common/tenant /Common/mystery /Common/in_app /Common/ip_bad}
set fields {
    /Common/tenant,profiles {/Common/http /Common/tcp /P/clientssl}
    /Common/mystery,profiles {/Common/tcp /P/own_tcp}
    /Common/in_app,profiles {/Common/tcp /Common/x.app/p}
    /Common/ip_bad,profiles {/Common/http /Common/tcp} /Common/ip_bad,ip-protocol {ERR:no such field}
}
set si [make_box /Common/MIDEYE_APP.app {Common} $prof $vss $fields]
$si eval [list set vr_paths $vss]
$si eval $pathsLines
$si eval {set vr_own /Common/MIDEYE_APP.app}
$si eval $fitLines
fit_is $si CONNECTION /Common/mystery fits "unknown_profile_leaves_connection_fit: the deploy, a profile outside /Common"
fit_is $si CONNECTION /Common/in_app fits "unknown_profile_leaves_connection_fit: the deploy, a profile in an application folder"
fit_is $si TRAFFIC /Common/mystery unread "unknown_profile_makes_traffic_and_apm_unread: the deploy, TRAFFIC"
fit_is $si APM /Common/mystery unread "unknown_profile_makes_traffic_and_apm_unread: the deploy, APM"
fit_is $si TRAFFIC /Common/in_app unread "unknown_profile_makes_traffic_and_apm_unread: the deploy, a profile in an application folder"
fit_is $si TRAFFIC /Common/tenant fits "unknown_profile_leaves_connection_fit: the deploy, HTTP and TCP are known"
fit_is $si CONNECTION /Common/tenant fits "unknown_profile_leaves_connection_fit: the deploy, a tenant Virtual Server"
foreach i {CONNECTION TRAFFIC APM} { fit_is $si $i /Common/ip_bad unread "unreadable_ip_protocol_is_unread_for_all: the deploy, $i" }
assert {[lsort [$si eval {array names vr_unread}]] eq {/Common/ip_bad}} "unknown_profile_leaves_connection_fit: only the unreadable IP protocol makes a Virtual Server unread ([$si eval {array names vr_unread}])"
interp delete $si

# A failing kind list: only the iRules that need it are unread.
lassign [form_fit {Common} $prof {/Common/a} {/Common/a,profiles {/Common/udp}} {tcp}] fit si
fit_is $si TRAFFIC /Common/a unread "TRAFFIC is unread when the TCP list cannot be read"
fit_is $si APM /Common/a no_access "APM does not need the TCP list"
fit_is $si CONNECTION /Common/a fits "CONNECTION does not need the TCP list"
interp delete $si
lassign [form_fit {Common} $prof {/Common/a /Common/h} {/Common/a,profiles {/Common/udp} /Common/h,profiles {/Common/http /Common/tcp}} {access fastl4}] fit si
fit_is $si APM /Common/a unread "APM is unread when the access list cannot be read"
fit_is $si TRAFFIC /Common/a no_http "TRAFFIC does not need the access list"
fit_is $si TRAFFIC /Common/h fits "TRAFFIC fits when both kinds are found"
interp delete $si

# helper_vs_is_never_listed, vpatch_list_unchanged
set helper /Common/MIDEYE_APP.app/MIDEYE_SHIELD_HSSR_helper_vs
set vss [list /Common/web /Common/untrafficked /Common/no_profile $helper]
set fields [list \
    /Common/web,rules {/Common/MIDEYE_APP.app/MIDEYE_SHIELD_TRAFFIC} /Common/web,profiles {/Common/tcp} \
    /Common/untrafficked,profiles {/Common/http /Common/tcp} \
    /Common/no_profile,profiles {/Common/udp} \
    $helper,profiles {/Common/tcp} $helper,rules {/Common/MIDEYE_APP.app/MIDEYE_SHIELD_TRAFFIC}]
lassign [form_fit {Common} $prof $vss $fields] fit si
assert {[lsearch -exact [$si eval {array names vr_facts}] $helper] < 0 && [lsearch -exact [$si eval {array names vr_unread}] $helper] < 0} "helper_vs_is_never_listed: the helper has no vr_facts entry"
assert {[lsearch -exact $fit $helper] < 0 && ![string match "*MIDEYE_SHIELD_HSSR_helper_vs*" $fit]} "helper_vs_is_never_listed: the helper has no fit code"
set listed [lsort [$si eval {array get vr_listed}]]
assert {$listed eq [lsort {/Common/web 1 /Common/untrafficked 0}]} "vpatch_list_unchanged: vr_listed holds the iRule and the HTTP profile cases only ($listed)"
interp delete $si

# --- the attach section: one status line and one list for each iRule ---
foreach b $blocks { set blockBody([lindex $b 0]) [lindex $b 1] }
foreach irule {connection traffic apm} {
    assert {[info exists blockBody(attach.$irule)] && [info exists blockBody(attach.${irule}_status)]} "attach: $irule has a list and a status block"
}

# Runs one block in a form-like box (pwd /Common) and returns its result.
proc attach_run {name parts vss fields {failkinds {}} {pre ""}} {
    set si [make_box /Common $parts $::prof $vss $fields $failkinds]
    $si eval [list proc form_block {} "$pre
$::blockBody($name)"]
    set code [catch {$si eval form_block} result]
    interp delete $si
    if { $code } { return "error: $result" }
    return $result
}

set vss {/Common/web1 /Common/web2 /Common/hand /Common/dup /Common/svc /Common/bare /Common/bad /P/web3}
set fields {
    /Common/web1,profiles {/Common/http /Common/tcp}
    /Common/web2,profiles {/Common/http /Common/tcp}
    /Common/hand,rules {/Common/MIDEYE_APP.app/MIDEYE_SHIELD_TRAFFIC} /Common/hand,profiles {/Common/http /Common/tcp}
    /Common/dup,rules {/Common/cust/MIDEYE_SHIELD_TRAFFIC} /Common/dup,profiles {/Common/http /Common/tcp}
    /Common/svc,app-service /Common/other.app /Common/svc,profiles {/Common/http /Common/tcp}
    /Common/bare,profiles {/Common/tcp}
    /Common/bad,rules {ERR:permission denied} /Common/bad,profiles {/Common/tcp}
    /P/web3,profiles {/Common/http /Common/tcp}
}

# attach_lists_offer_only_fits
set got [attach_run attach.traffic {Common P} $vss $fields]
set want [join [list /Common/hand\ (attached\ by\ hand)\t/Common/hand /Common/web1 /Common/web2 /P/web3] "\n"]
set lines [lsort [split $got "\n"]]
assert {$lines eq [lsort [split $want "\n"]]} "attach_lists_offer_only_fits: TRAFFIC offers the fits and ours, not copy, owned, unread or no_http ($lines)"
set got [attach_run attach.connection {Common P} $vss $fields]
assert {[lsearch -exact [split $got "\n"] /Common/bare] >= 0} "attach_lists_offer_only_fits: CONNECTION offers a Virtual Server TRAFFIC left out as no_http"
assert {[lsearch -exact [split $got "\n"] /Common/svc] < 0 && [lsearch -exact [split $got "\n"] /Common/bad] < 0} "attach_lists_offer_only_fits: CONNECTION leaves out owned and unread"
set got [attach_run attach.apm {Common P} $vss $fields]
assert {$got eq ""} "attach_lists_offer_only_fits: APM offers nothing when no Virtual Server has an access profile ([list $got])"
assert {[attach_run attach.traffic {Common} {} {}] eq ""} "attach_lists_offer_only_fits: with nothing to list the list is empty"

# attached_by_hand_is_marked_and_unticked
set got [attach_run attach.traffic {Common P} $vss $fields]
assert {[lsearch -exact [split $got "\n"] "/Common/hand (attached by hand)\t/Common/hand"] >= 0} "attached_by_hand_is_marked_and_unticked: the option shows the note and stores the path"
foreach line [split $got "\n"] {
    set shown [lindex [split $line "\t"] 0]
    set note [string range $shown [string length [lindex [split $shown " "] 0]] end]
    assert {[string first / $note] < 0} "attached_by_hand_is_marked_and_unticked: no slash after the path in '$shown'"
}
foreach irule {connection traffic apm} {
    set head ""
    foreach l [split $presentation "\n"] { if { [regexp "^\\s*multichoice $irule\\y" $l] } { set head $l } }
    assert {$head ne "" && [string first default $head] < 0} "attached_by_hand_is_marked_and_unticked: the $irule list has no default"
}

# status_counts_each_reason
set got [attach_run attach.traffic_status {Common P} $vss $fields]
lassign [split $got "\t"] say codes
assert {[string match "4 offered, 1 with a copy, 1 unread, 1 owned, 1 no HTTP and TCP.*" $say]} "status_counts_each_reason: TRAFFIC counts ($say)"
assert {$codes eq "copy+unread+owned+no_http"} "status_counts_each_reason: TRAFFIC codes ($codes)"
assert {[string length [lindex [split $say .] 0]] <= 65} "status_counts_each_reason: the count line stays near 65 characters ([string length [lindex [split $say .] 0]])"
assert {[string match "*Owned by another service: Common:svc.*" $say] && [string match "*Has another copy: Common:dup.*" $say]} "status_counts_each_reason: the owned and copy Virtual Servers are named ($say)"
assert {[string match "*Attach CONNECTION to a Virtual Server without HTTP, and add no profile.*" $say]} "status_counts_each_reason: no_http tells the admin to attach CONNECTION and add no profile ($say)"
assert {[string first / $say] < 0} "status_counts_each_reason: no slash in the status text ($say)"
set got [attach_run attach.connection_status {Common P} $vss $fields]
lassign [split $got "\t"] say codes
assert {$say eq "6 offered, 1 unread, 1 owned. Owned by another service: Common:svc."} "status_counts_each_reason: CONNECTION counts ($say)"
assert {$codes eq "unread+owned"} "status_counts_each_reason: CONNECTION codes ($codes)"
assert {[string first "Attach CONNECTION" $say] < 0} "status_counts_each_reason: only TRAFFIC advises about no_http"
set got [attach_run attach.apm_status {Common P} $vss $fields]
lassign [split $got "\t"] say codes
assert {$say eq "0 offered, 1 unread, 1 owned, 6 no access profile. Owned by another service: Common:svc."} "status_counts_each_reason: APM counts ($say)"
assert {$codes eq "unread+owned+no_access"} "status_counts_each_reason: APM codes ($codes)"

# owned_with_our_irule_is_not_offered
set vss_o {/Common/web1 /Common/mine}
set fields_o {
    /Common/web1,profiles {/Common/http /Common/tcp}
    /Common/mine,rules {/Common/MIDEYE_APP.app/MIDEYE_SHIELD_TRAFFIC} /Common/mine,app-service /Common/other.app /Common/mine,profiles {/Common/http /Common/tcp}
}
set got [attach_run attach.traffic {Common} $vss_o $fields_o]
assert {$got eq "/Common/web1"} "owned_with_our_irule_is_not_offered: an owned Virtual Server with our iRule is not in the list ($got)"
set got [attach_run attach.traffic_status {Common} $vss_o $fields_o]
lassign [split $got "	"] say codes
assert {[string match "1 offered, 1 owned.*Owned by another service: Common:mine.*" $say] && $codes eq "owned"} "owned_with_our_irule_is_not_offered: the status names it as owned ($say, $codes)"
set got [attach_run attach.connection_status {Common} {/Common/a} {/Common/a,profiles {/Common/http /Common/tcp}}]
assert {$got eq "1 offered.\tok"} "status_counts_each_reason: everything fits ($got)"
set got [attach_run attach.traffic_status {Common} {} {}]
assert {$got eq "0 offered.\tok"} "status_counts_each_reason: nothing found ($got)"
set many {}
set manyf {}
for {set i 0} {$i < 8} {incr i} {
    lappend many /Common/o$i
    lappend manyf /Common/o$i,app-service /Common/x.app /Common/o$i,profiles {/Common/tcp}
}
set got [attach_run attach.connection_status {Common} $many $manyf]
assert {[string match "*Owned by another service: Common:o0, Common:o1, Common:o2, Common:o3, Common:o4 and 3 more.*" $got]} "status_counts_each_reason: a long list of names stops at five ($got)"
# A partition the user cannot read leaves the others listed and says so.
proc attach_run_unreadable {name} {
    set si [make_box /Common {Common P} $::prof {/Common/a} {/Common/a,profiles {/Common/http /Common/tcp}}]
    $si eval {
        rename tmsh::get_config tmsh::get_config_real
        proc tmsh::get_config {args} {
            if { [string match "*ltm virtual*" $args] && $::PWD eq "/P" } { error "stub: no access to P" }
            return [eval tmsh::get_config_real $args]
        }
    }
    $si eval [list proc form_block {} $::blockBody($name)]
    set code [catch {$si eval form_block} result]
    interp delete $si
    return $result
}
set got [attach_run_unreadable attach.connection_status]
assert {[string match "1 offered. Not read: P.*\tpartial" $got]} "status_counts_each_reason: an unread partition is named ($got)"

# embedded_fit_tracks_the_service: the form's lines are the fit check's, in its order, for a service in P too.
set vss {/Common/svc /P/httponly /P/web /Common/web}
set fields {
    /Common/svc,app-service /Common/other.app /Common/svc,profiles {/Common/http /Common/tcp}
    /P/httponly,profiles {/Common/http}
    /P/web,profiles {/Common/http /Common/tcp}
    /Common/web,profiles {/Common/http /Common/tcp}
}
set got [attach_run attach.traffic_status {Common P} $vss $fields {} {set vr_spart P}]
lassign [split $got "\t"] say codes
assert {$codes eq "owned+partition+no_http" && [string match "1 offered, 1 owned, 1 in another partition, 1 no HTTP and TCP.*" $say]} "embedded_fit_tracks_the_service: a service in P (owned beats partition, a Common Virtual Server is outside P) ($got)"
set got [attach_run attach.traffic {Common P} $vss $fields {} {set vr_spart P}]
assert {$got eq "/P/web"} "embedded_fit_tracks_the_service: only a Virtual Server in P is offered ($got)"
set got [attach_run attach.traffic_status {Common P} $vss $fields]
lassign [split $got "\t"] say codes
assert {$codes eq "owned+no_http"} "embedded_fit_tracks_the_service: the form takes the service as in Common ($got)"
assert {[attach_run attach.traffic {Common P} $vss $fields] eq "/Common/web\n/P/web"} "embedded_fit_tracks_the_service: a Virtual Server with HTTP but no TCP profile is not offered TRAFFIC"

# The records field as a BIG-IP returns it (measured, TMOS 21.1, 2026-12-11): a list with one element per key.
# One key: {records K {\n    data V\n}}. Several keys: {records K1 {...}} {records K2 {...}} ...
proc mrecs {args} {
    set out [list]
    foreach {key value} $args { lappend out "records $key \{\n    data $value\n\}" }
    return $out
}
# iapp_attached_is_not_marked_by_hand, hand_attached_is_marked, unreadable_record_marks_by_hand
set rec /Common/MIDEYE_SHIELD_ATTACHED
set vss {/Common/hand /Common/other}
set base {
    /Common/hand,rules {/Common/MIDEYE_APP.app/MIDEYE_SHIELD_TRAFFIC} /Common/hand,profiles {/Common/http /Common/tcp}
    /Common/other,profiles {/Common/http /Common/tcp}
}
set marked "/Common/hand (attached by hand)	/Common/hand"
set got [attach_run attach.traffic {Common} $vss [concat $base [list $rec,records [mrecs /Common/hand CONNECTION,TRAFFIC]]]]
assert {[lsearch -exact [split $got "
"] /Common/hand] >= 0 && [string first "attached by hand" $got] < 0} "iapp_attached_is_not_marked_by_hand: the record lists the iRule ($got)"
set got [attach_run attach.traffic {Common} $vss [concat $base [list $rec,records [mrecs /Common/vs1 TRAFFIC /Common/hand CONNECTION,TRAFFIC]]]]
assert {[lsearch -exact [split $got "
"] /Common/hand] >= 0 && [string first "attached by hand" $got] < 0} "iapp_attached_is_not_marked_by_hand: the record holds two keys, hand second ($got)"
set got [attach_run attach.traffic {Common} $vss $base]
assert {[lsearch -exact [split $got "
"] $marked] >= 0} "hand_attached_is_marked: no record"
set got [attach_run attach.traffic {Common} $vss [concat $base [list $rec,records [mrecs /Common/hand CONNECTION /Common/x TRAFFIC]]]]
assert {[lsearch -exact [split $got "
"] $marked] >= 0} "hand_attached_is_marked: the record lists another iRule or another path ($got)"
set got [attach_run attach.traffic {Common} $vss [concat $base [list $rec,records {}]]]
assert {[lsearch -exact [split $got "
"] $marked] >= 0} "hand_attached_is_marked: an empty record"
set si [make_box /Common {Common} $prof $vss [concat $base [list $rec,records [mrecs /Common/hand TRAFFIC]]] {} [list $rec {boom: cannot read}]]
$si eval [list proc form_block {} $blockBody(attach.traffic)]
set got [$si eval form_block]
interp delete $si
assert {[lsearch -exact [split $got "
"] $marked] >= 0} "unreadable_record_marks_by_hand: any other read error ($got)"

# record_parse_measured_shape, record_parse_records_none, record_parse_empty: the lines the form and the deploy share.
set parseLines [gen_lines attach_record_parse_tcl]
proc parse_record {raw} {
    set si [interp create -safe]
    $si eval [list set rp_raw $raw]
    $si eval $::parseLines
    set r [$si eval {set rp_list}]
    interp delete $si
    return $r
}
assert {[parse_record [mrecs /Common/vs1 CONNECTION,TRAFFIC]] eq {/Common/vs1 CONNECTION,TRAFFIC}} "record_parse_measured_shape: one key"
assert {[parse_record "\{records /Common/vs1 \{\n    data CONNECTION,TRAFFIC\n\} /Common/vs2 \{\n    data APM\n\}\}"] eq {/Common/vs1 CONNECTION,TRAFFIC /Common/vs2 APM}} "record_parse_flat_shape: several keys in one element"
assert {[parse_record "records /Common/vs1 \{\n    data TRAFFIC\n\} /Common/vs2 \{\n    data APM\n\}"] eq {/Common/vs1 TRAFFIC /Common/vs2 APM}} "record_parse_flat_shape: a bare records list of several keys"
assert {[parse_record [mrecs /Common/vs1 CONNECTION,TRAFFIC /Common/vs2 APM /Common/vs3 TRAFFIC]] eq {/Common/vs1 CONNECTION,TRAFFIC /Common/vs2 APM /Common/vs3 TRAFFIC}} "record_parse_measured_shape: several keys"
assert {[parse_record "records /Common/vs1 \{\n    data TRAFFIC\n\}"] eq {/Common/vs1 TRAFFIC}} "record_parse_measured_shape: a value that is not wrapped in a list"
assert {[parse_record "\{records /Common/vs1 \{\n    description x\n\}\}"] eq {/Common/vs1 {}}} "record_parse_measured_shape: a body without data has an empty value"
assert {[parse_record "\{records none\}"] eq {}} "record_parse_records_none: records none is empty"
assert {[parse_record "none"] eq {}} "record_parse_records_none: none alone is empty"
assert {[parse_record ""] eq {}} "record_parse_empty: an empty value"
assert {[parse_record "\{records\}"] eq {}} "record_parse_empty: records alone"

finish
