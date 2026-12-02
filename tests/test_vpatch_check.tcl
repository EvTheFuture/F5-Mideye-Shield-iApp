# Parse the rule set and run the section 9 checks.
source [file join [file dirname [info script]] vpatch_harness.tcl]

set ::NOW [expr { 1791763200 + 3600 }]
set ISSUED 1791763200

set rule1 {{"id":"vp-0007","mode":"monitor","action":"reject","expiresAt":"2027-01-10T00:00:00Z","requires":["method","path.suffix","query.name"],"conditions":[{"type":"method","in":["POST"]},{"type":"path","match":"suffix","value":"/upload.php"},{"type":"query.name","name":"filename"}]}}
set rule2 {{"id":"vp-0008","mode":"block","action":"reject","expiresAt":"2027-01-10T00:00:00Z","requires":["path.exact","query.value.length"],"conditions":[{"type":"path","match":"exact","value":"/a"},{"type":"query.value","name":"q","match":"longerThan","length":300},{"type":"header.value","name":"x","match":"prefix","value":"Y","caseless":true},{"type":"cookie.value","name":"c","match":"exact","value":"Z"},{"type":"rate","over":5,"seconds":60}]}}

proc rejects {text} {
    if { [catch { _PARSE_RULE_SET $text } err] } { return $err }
    return "accepted"
}
proc set_rejects {args} { return [rejects [make_set {*}$args]] }
proc check {version issued expires {held ""}} {
    return [_CHECK_RULE_SET $version $issued $expires $::NOW $held]
}

# --- a good set ---------------------------------------------------------------
set got [_PARSE_RULE_SET [make_set -rules "\[$rule1,$rule2\]"]]
assert {[lindex $got 0] == 1791763200} "version"
assert {[lindex $got 1] == 1791763200} "issuedAt"
assert {[lindex $got 2] == 1792368000} "expiresAt"
set rules [lindex $got 3]
assert {[llength $rules] == 2} "two rules"
set expires [_PARSE_UTC_TIME 2027-01-10T00:00:00Z]
assert {[lindex $rules 0] eq [list vp-0007 monitor reject $expires {method path.suffix query.name} \
    [list {type method in POST} {type path match suffix value /upload.php} {type query.name name filename}]]} "first rule record"
set conds [lindex [lindex $rules 1] 5]
assert {[lindex [lindex $rules 1] 2] eq "reject" && [lindex [lindex $rules 1] 1] eq "block"} "second rule fields"
assert {[lindex $conds 1] eq {type query.value match longerThan name q length 300}} "longerThan holds length"
assert {[lindex $conds 2] eq {type header.value match prefix name x value Y caseless 1}} "caseless true is 1"
assert {[lindex $conds 3] eq {type cookie.value match exact name c value Z caseless 0}} "absent caseless is 0"
assert {[lindex $conds 4] eq {type rate over 5 seconds 60}} "rate"

assert {[lindex [_PARSE_RULE_SET [make_set -rules {[]}]] 3] eq ""} "an empty rules list is valid"

# --- decoding -----------------------------------------------------------------
assert {[_DECODE_PAYLOAD [binary encode base64 {{"a":1}}]] eq {{"a":1}}} "decode returns the bytes"
rename b64decode real_b64decode
proc b64decode {text} { error "bad base64" }
assert {[catch { _DECODE_PAYLOAD x } e] && $e eq "the payload is not UTF-8 JSON"} "base64 failure"
rename b64decode ""
rename real_b64decode b64decode

# --- parse reasons -------------------------------------------------------------
assert {[rejects "not json"] eq "the payload is not UTF-8 JSON"} "not json"
assert {[rejects {[1]}] eq "the payload is not a JSON object"} "an array"
assert {[set_rejects -schema 2] eq "the schema is unknown"} "schema 2"
assert {[set_rejects -schema {"1"}] eq "the schema is unknown"} "schema as text"
assert {[set_rejects -schema 1.0] eq "the schema is unknown"} "schema 1.0"
assert {[set_rejects -schema none] eq "the schema is unknown"} "schema missing"
assert {[set_rejects -version 1.0] eq "version is not a whole number"} "version 1.0"
assert {[set_rejects -version true] eq "version is not a whole number"} "version true"
assert {[set_rejects -version -5] eq "version is not a whole number"} "negative version"
assert {[set_rejects -version 1234567890123456789] eq "version is not a whole number"} "version over 18 digits"
assert {[rejects {{"schema":1,"issuedAt":"2026-10-12T00:00:00Z"}}] eq "version is not a whole number"} "version missing"
assert {[rejects {{"schema":1,"version":1,"issuedAt":"2026-10-12","expiresAt":"2026-10-12T00:00:00Z","rules":[]}}] eq "issuedAt is not a UTC time"} "bad issuedAt"
assert {[rejects {{"schema":1,"version":1,"issuedAt":"2026-10-12T00:00:00Z","expiresAt":5,"rules":[]}}] eq "expiresAt is not a UTC time"} "bad expiresAt"
assert {[set_rejects -rules {{}}] eq "rules is not a list"} "rules not a list"
assert {[set_rejects -rules {[1]}] eq "a rule is not an object"} "rule not an object"
assert {[set_rejects -rules {[{"id":7}]}] eq "id is not text"} "numeric id"
assert {[set_rejects -rules {[{"id":"a","mode":"m","expiresAt":"x"}]}] eq "expiresAt is not a UTC time"} "rule expiresAt"
set head {"id":"a","mode":"m","expiresAt":"2027-01-10T00:00:00Z"}
assert {[set_rejects -rules "\[{$head,\"requires\":\[1\],\"conditions\":\[\]}\]"] eq "a capability is not text"} "requires item"
assert {[set_rejects -rules "\[{$head,\"conditions\":\[\]}\]"] eq "requires is not a list"} "requires missing"
assert {[set_rejects -rules "\[{$head,\"requires\":\[\]}\]"] eq "conditions is not a list"} "conditions missing"
set pre "\[{$head,\"requires\":\[\],\"conditions\":\["
assert {[set_rejects -rules "$pre\{\"match\":\"exact\"\}\]\}\]"] eq "a condition has no type"} "condition without type"
assert {[set_rejects -rules "${pre}1\]\}\]"] eq "a condition has no type"} "condition not an object"
assert {[set_rejects -rules "$pre\{\"type\":\"method\",\"in\":\[1\]\}\]\}\]"] eq "a method is not text"} "method item"
assert {[set_rejects -rules "$pre\{\"type\":\"method\"\}\]\}\]"] eq "in is not a list"} "method without in"
assert {[set_rejects -rules "$pre\{\"type\":\"rate\",\"over\":1.5,\"seconds\":10\}\]\}\]"] eq "over is not a whole number"} "rate over"
assert {[set_rejects -rules "$pre\{\"type\":\"rate\",\"over\":1,\"seconds\":true\}\]\}\]"] eq "seconds is not a whole number"} "rate seconds"
assert {[set_rejects -rules "$pre\{\"type\":\"path\",\"match\":\"exact\"\}\]\}\]"] eq "value is not text"} "path value"
assert {[set_rejects -rules "$pre\{\"type\":\"path\"\}\]\}\]"] eq "match is not text"} "path match"
assert {[set_rejects -rules "$pre\{\"type\":\"query.name\"\}\]\}\]"] eq "name is not text"} "name"
assert {[set_rejects -rules "$pre\{\"type\":\"query.value\",\"name\":\"n\",\"match\":\"exact\",\"value\":\"v\",\"caseless\":\"yes\"\}\]\}\]"] eq "caseless is not true or false"} "caseless yes"
assert {[set_rejects -rules "$pre\{\"type\":\"query.value\",\"name\":\"n\",\"match\":\"exact\",\"caseless\":false\}\]\}\]"] eq "value is not text"} "value missing"
assert {[set_rejects -rules "$pre\{\"type\":\"query.value\",\"name\":\"n\",\"match\":\"longerThan\",\"length\":\"3\"\}\]\}\]"] eq "length is not a whole number"} "length text"

# --- ignored and held as read ---------------------------------------------------
set loose "\[{$head,\"extra\":1,\"requires\":\[\"future.cap\"\],\"conditions\":\[\{\"type\":\"geo\",\"code\":\"SE\"\},\{\"type\":\"path\",\"match\":\"regex\",\"value\":\"x\",\"more\":0\},\{\"type\":\"query.value\",\"name\":\"n\",\"match\":\"matches\",\"value\":5\}\]\}\]"
set got [_PARSE_RULE_SET [make_set -rules $loose]]
set held [lindex [lindex $got 3] 0]
assert {[lindex $held 2] eq ""} "a missing action is empty"
assert {[lindex $held 5] eq {{type geo} {type path match regex} {type query.value match matches name n}}} "unknown type and match are held as read"
assert {[rejects [string map [list "\"schema\"" "\"unknown\":null,\"schema\""] [make_set]]] eq "accepted"} "unknown set member ignored"
assert {[set_rejects -rules "\[{$head,\"action\":5,\"requires\":\[\],\"conditions\":\[\]}\]"] eq "accepted"} "a non-text action is not judged"

# --- section 9 checks ----------------------------------------------------------------
set good_expires [expr { $ISSUED + 604800 }]
assert {[check $ISSUED $ISSUED $good_expires] eq ""} "a good set passes"
assert {[check [expr { $ISSUED + 1 }] $ISSUED $good_expires] eq "the version is not issuedAt in Unix seconds"} "version vs issuedAt"
set ahead [expr { $::NOW + 301 }]
assert {[check $ahead $ahead [expr { $ahead + 100 }]] eq "issuedAt is more than 5 minutes in the future"} "301 s ahead"
set ahead [expr { $::NOW + 300 }]
assert {[check $ahead $ahead [expr { $ahead + 100 }]] eq ""} "300 s ahead"
assert {[check $ISSUED $ISSUED [expr { $ISSUED + 604801 }]] eq "expiresAt is more than 7 days after issuedAt"} "lifetime 604801"
assert {[check $ISSUED $ISSUED [expr { $ISSUED + 604800 }]] eq ""} "lifetime 604800"
assert {[check $ISSUED $ISSUED $::NOW] eq "expiresAt has passed"} "expiresAt == now"
assert {[check $ISSUED $ISSUED [expr { $::NOW + 1 }]] eq ""} "expiresAt now + 1"
assert {[check $ISSUED $ISSUED $good_expires [expr { $ISSUED + 1 }]] eq "the version is lower than the one held"} "lower than held"
assert {[check $ISSUED $ISSUED $good_expires $ISSUED] eq ""} "equal to held"
assert {[check $ISSUED $ISSUED $good_expires [expr { $ISSUED - 1 }]] eq ""} "higher than held"
assert {[check [expr { $ISSUED + 1 }] $ISSUED [expr { $::NOW - 1 }] [expr { $ISSUED + 5 }]] eq "the version is not issuedAt in Unix seconds"} "bad version beats expired and older"
assert {[set_rejects -schema 2 -issued 5 -expires 1] eq "the schema is unknown"} "schema beats bad dates"

finish
