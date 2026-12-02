source [file join [file dirname [info script]] filter_harness.tcl]
set filter_events [list]
foreach key [array names ::EVENT_BODY MIDEYE_SHIELD_FILTER,*] { lappend filter_events [lindex [split $key ,] 1] }
assert {[lsort -unique $filter_events] eq {RULE_INIT}} "FILTER holds no traffic event, so an attached FILTER checks nothing twice"
assert {[info exists ::static::MIDEYE_SHIELD_fold_ascii_map] && [info exists ::static::MIDEYE_SHIELD_fold_name_map]} "FILTER's RULE_INIT set both fold maps"
assert {[info exists ::EVENT_BODY(MIDEYE_SHIELD_VPATCH,RULE_INIT)]} "VPATCH's RULE_INIT is kept under its rule"
set v [load_vectors]
assert {[llength [lindex [_GET_JSON_MEMBER $v decoding] 1]] == 62} "62 decoding vectors"
assert {[llength [lindex [_GET_JSON_MEMBER $v match] 1]] == 60} "60 match vectors"
assert {[vector_bytes [list o [list hex [list s 2f610062]]]] eq "/a\x00b"} "a hex value is its bytes"
set_request GET "/a?b=1" [list Cookie "a=1" X-Api-Key "k1" cookie "b=2"] 192.0.2.1
assert {[HTTP::header names] eq {Cookie X-Api-Key cookie}} "names in arrival order, repeats kept"
assert {[HTTP::header values COOKIE] eq {a=1 b=2}} "values of every instance, name caseless"
set ::THROWS {HTTP::uri}
assert {[catch {HTTP::uri}]} "a listed stub throws"
finish
