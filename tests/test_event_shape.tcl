# The two event shapes: the first request on a connection carries the full
# fingerprint, every later one only what can differ plus the JA4 that ties it
# back.
source [file join [file dirname [info script]] fp_harness.tcl]

# Capture what would be buffered. Batching and flushing have their own tests.
set ::ENQUEUED [list]
proc ENQUEUE_TRAFFIC {event_json} { lappend ::ENQUEUED $event_json }

# --- iRule command stubs ----------------------------------------------------
# Tcl 8.6 implements clock format on top of dict, which the harness removes;
# TMM's clock is native and unaffected. Fixing the time also keeps the event
# shape stable.
proc clock {sub args} {
    switch -- $sub {
        seconds { return 1786000000 }
        format  { return "2026-08-13T09:00:00+0200" }
    }
}

# 116: Windows' 128 after 12 hops.
set ::CONN_TTL  116
set ::TTL_READS 0
namespace eval IP  {
    proc client_addr {} { return "203.0.113.7%1" }
    proc ttl {} { incr ::TTL_READS; return $::CONN_TTL }
}
namespace eval SSL { proc cipher {args} { return "ECDHE-RSA-AES128-GCM-SHA256" } }
# The Virtual Server the request came through; THROW makes reading it throw.
set ::VIRTUAL_NAME "/Common/vs_portal"
proc virtual {args} {
    if { $::VIRTUAL_NAME eq "THROW" } { error "no virtual server" }
    return $::VIRTUAL_NAME
}
set ::HTTP_VERSION "1.1"
namespace eval HTTP {
    proc method  {} { return $::REQ(method) }
    proc version {} { return $::HTTP_VERSION }
    proc host    {} { return $::REQ(host) }
    proc path    {} { return $::REQ(path) }
    proc uri     {} { return $::REQ(uri) }
    proc status  {} { return 200 }
    proc header {args} {
        switch -- [lindex $args 0] {
            names   { return $::REQ(hdr_order) }
            exists  { return [expr { [lsearch -exact $::REQ(hdr_order) [lindex $args 1]] >= 0 }] }
            value   {
                # The fixture only stages the values a test cares about, so a
                # header with no value staged must not throw.
                set k "hdr_[string tolower [lindex $args 1]]"
                if { [info exists ::REQ($k)] } { return $::REQ($k) }
                return ""
            }
        }
    }
}

# Header names a test adds after the browser set; their values come from ::REQ(hdr_<name>).
set ::EXTRA_HDRS [list]

# A browser-shaped request: the header set is what makes the full event large.
proc fire_request {method host path {uri ""}} {
    if { $uri eq "" } { set uri $path }
    array set ::REQ [list method $method host $host path $path uri $uri]
    set ::REQ(hdr_order) [concat [list Host User-Agent Accept Accept-Language \
        Accept-Encoding Connection Upgrade-Insecure-Requests Sec-Fetch-Dest \
        Sec-Fetch-Mode Sec-Fetch-Site Sec-Fetch-User Cache-Control \
        Cookie Authorization] $::EXTRA_HDRS]
    set ::REQ(hdr_host) $host
    uplevel #0 $::EVENT_BODY(HTTP_REQUEST)
    uplevel #0 $::EVENT_BODY(HTTP_RESPONSE)
    uplevel #0 $::EVENT_BODY(HTTP_RESPONSE)
}

# --- connection state, as CLIENT_DATA would have left it --------------------
set static::MIDEYE_SHIELD_traffic_enabled     1
set static::MIDEYE_SHIELD_traffic_sensor_id   "bigip-lab-1"
set static::MIDEYE_SHIELD_traffic_device_hostname ""

set ms_traffic_ja3         "cd08e31494f9531f560d64c695473da9"
set ms_traffic_ja4         "t13d1516h2_8daaf6152771_e5627efa2ab1"
set ms_traffic_tls_version "TLSv1.3"
set ms_traffic_alpn        "h2"
set ::REQ(hdr_user-agent) "Mozilla/5.0 (Windows NT 10.0; Win64; x64)\
 AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
set ::REQ(hdr_accept-language) "sv-SE,sv;q=0.9"
set ::REQ(hdr_cookie) "session=SECRETTOKEN"

# --- the old shape: what an API that rejects the new one is sent -----------------
table set MIDEYE_SHIELD_TRAFFIC_OLD_SHAPE 1
old_shape_reread
fire_request GET example.com /login
assert {[llength $::ENQUEUED] == 1} "first request enqueues one event"
set first [lindex $::ENQUEUED 0]

assert {[string match {*"ja3":"cd08e31494f9531f560d64c695473da9"*} $first]} "first carries ja3"
assert {[string match {*"ja4":"t13d1516h2_8daaf6152771_e5627efa2ab1"*} $first]} "first carries ja4"
assert {[string match {*"version":"TLSv1.3"*} $first]}      "first carries TLS version"
assert {[string match {*"cipherSuite":*} $first]}           "first carries negotiated cipher"
assert {[string match {*"userAgent":*} $first]}             "first carries User-Agent"
assert {[string match {*"headers":*} $first]}               "first carries header names"
assert {[string match {*"httpVersion":"HTTP/1.1"*} $first]} "first carries HTTP version"
assert {[string match {*"ipAddress":"203.0.113.7"*} $first]} "route domain stripped from address"
assert {[string match {*"application":\{"id":"/Common/vs_portal"\}*} $first]} "old shape names the Virtual Server"
assert {![string match {*"application":\{"id":"example.com"\}*} $first]} "old shape no longer sends the Host as the application"
assert {[string match {*"resource":\{"id":"/login"\}*} $first]} "first carries destination path"
assert {[string match {*"source":*} $first]}                "first carries the sensor source"

# Privacy: only Host and Accept-Language values travel. Cookie ships by name
# because its presence is the ingredient, and the denylisted headers not at all.
assert {[string match {*\{"name":"Host","value":"example.com"\}*} $first]} "Host value is sent"
assert {[string match {*\{"name":"User-Agent","value":""\}*} $first]} "other header values are empty"
assert {[string match {*\{"name":"Accept-Language","value":"sv-SE,sv;q=0.9"\}*} $first]} \
    "Accept-Language value is sent"
assert {[string match {*\{"name":"Cookie","value":""\}*} $first]} "Cookie name is reported, value empty"
assert {![string match {*SECRETTOKEN*} $first]}              "cookie value never appears in the event"
assert {![string match {*"name":"Authorization"*} $first]}  "Authorization is not reported"

# --- second request on the same connection: the slim event ------------------
set ::ENQUEUED [list]
fire_request POST example.com /admin
assert {[llength $::ENQUEUED] == 1} "second request enqueues one event"
set second [lindex $::ENQUEUED 0]

assert {[string match {*"ja4":"t13d1516h2_8daaf6152771_e5627efa2ab1"*} $second]} \
    "second keeps ja4 as the correlation key"
assert {![string match {*"ja3":*} $second]}         "second omits ja3"
assert {![string match {*"version":*} $second]}     "second omits TLS version"
assert {![string match {*"cipherSuite":*} $second]} "second omits negotiated cipher"
assert {![string match {*"userAgent":*} $second]}   "second omits User-Agent"
assert {![string match {*"headers":*} $second]}     "second omits header names"
assert {![string match {*"httpVersion":*} $second]} "second omits HTTP version"

# What varies per request must still be there - this is the point of the split.
assert {[string match {*"method":"POST"*} $second]} "second carries the method"
assert {[string match {*"resource":\{"id":"/admin"\}*} $second]} "second carries the new path"
assert {[string match {*"application":\{"id":"/Common/vs_portal"\}*} $second]} "second names the Virtual Server"
assert {[string match {*"source":*} $second]}       "second stays attributed to the sensor"

assert {[string length $second] * 3 < [string length $first]} \
    "slim event is under a third the size of the full one"
# The events the rule built before httpContext held the host and the target, with the
# Virtual Server in place of the Host as the application.
set old_first {{"ipAddress":"203.0.113.7","observedAt":"2026-08-13T09:00:00+0200","tlsContext":{"ja4":"t13d1516h2_8daaf6152771_e5627efa2ab1","version":"TLSv1.3","ja3":"cd08e31494f9531f560d64c695473da9","alpn":"h2","cipherSuite":"ECDHE-RSA-AES128-GCM-SHA256"},"httpContext":{"method":"GET","userAgent":{"rawValue":"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"},"headers":[{"name":"Host","value":"example.com"},{"name":"User-Agent","value":""},{"name":"Accept","value":""},{"name":"Accept-Language","value":"sv-SE,sv;q=0.9"},{"name":"Accept-Encoding","value":""},{"name":"Connection","value":""},{"name":"Upgrade-Insecure-Requests","value":""},{"name":"Sec-Fetch-Dest","value":""},{"name":"Sec-Fetch-Mode","value":""},{"name":"Sec-Fetch-Site","value":""},{"name":"Sec-Fetch-User","value":""},{"name":"Cache-Control","value":""},{"name":"Cookie","value":""}],"httpVersion":"HTTP/1.1"},"destination":{"application":{"id":"/Common/vs_portal"},"resource":{"id":"/login"},"statusCode":200},"source":{"id":"bigip-lab-1","type":"enforcement_point"}}}
set old_second {{"ipAddress":"203.0.113.7","observedAt":"2026-08-13T09:00:00+0200","tlsContext":{"ja4":"t13d1516h2_8daaf6152771_e5627efa2ab1"},"httpContext":{"method":"POST"},"destination":{"application":{"id":"/Common/vs_portal"},"resource":{"id":"/admin"},"statusCode":200},"source":{"id":"bigip-lab-1","type":"enforcement_point"}}}
assert {$first eq $old_first}   "the old shape: the full event is exactly what it was"
assert {$second eq $old_second} "the old shape: the slim event is exactly what it was"
assert {![string match {*"host":*} $first$second]} "the old shape sends no httpContext host"
assert {![string match {*"uri":*} $first$second]}  "the old shape sends no httpContext uri"
assert {[string match {*"userAgent":\{"rawValue":*} $first]} "the old shape sends userAgent as an object"
assert {![string match {*"tcpContext"*} $first$second] && $::TTL_READS == 0} \
    "the old shape sends no tcpContext and reads no TTL"

# --- the new shape: the exchange travels in httpContext --------------------------
table delete MIDEYE_SHIELD_TRAFFIC_OLD_SHAPE
old_shape_reread
array unset ::TBL
unset ms_traffic_reported
set ::ENQUEUED [list]
fire_request GET example.com /login /login?next=x
assert {[llength $::ENQUEUED] == 1} "new shape: first request enqueues one event"
set first [lindex $::ENQUEUED 0]
assert {[string match {*"httpContext":\{"host":"example.com","uri":"/login?next=x","method":"GET","userAgent":"Mozilla/5.0*} $first]} \
    "new shape: host, uri and the user agent as a string sit in httpContext"
assert {[string match {*\{"name":"Host","value":"example.com"\}*} $first]} "new shape: Host value is sent"
assert {[string match {*\{"name":"User-Agent"\}*} $first]} "new shape: a header without a value has none"
assert {[string match {*\{"name":"Cookie"\}*} $first]}     "new shape: Cookie is reported by name only"
assert {![string match {*"value":""*} $first]}              "new shape: no empty header value"
assert {[string match {*"destination":\{"application":\{"id":"/Common/vs_portal"\}\}*} $first]} \
    "new shape: the destination names the Virtual Server"
assert {![string match {*SECRETTOKEN*} $first]}             "new shape: cookie value never appears"
assert {[string match {*"tlsContext":\{*\},"tcpContext":\{"ttl":116\}*} $first]} \
    "new shape: the full event carries the TTL, after tlsContext"

set ::ENQUEUED [list]
fire_request POST example.com /admin /admin?id=7
set second [lindex $::ENQUEUED 0]
assert {[string match {*"host":"example.com"*} $second]}   "new shape: the slim event carries host"
assert {[string match {*"uri":"/admin?id=7"*} $second]}    "new shape: the slim event carries uri"
assert {[string match {*"method":"POST"*} $second]}        "new shape: the slim event carries the method"
assert {![string match {*"userAgent":*} $second]}          "new shape: the slim event omits userAgent"
assert {[string match {*"destination":\{"application":\{"id":"/Common/vs_portal"\}\}*} $second]} \
    "new shape: the slim event names the Virtual Server too"
assert {![string match {*"tcpContext"*} $second] && $::TTL_READS == 1} \
    "new shape: the slim event neither reads nor sends the TTL"

# --- client hint and Web Bot Auth header values --------------------------------
# Each is sent up to its cap (256 characters for the hints, 512 for the signature
# headers), in both shapes. A header outside the list still goes by name only.
set ::EXTRA_HDRS [list X-Other Sec-CH-UA Sec-CH-UA-Mobile Sec-CH-UA-Platform \
    Signature-Agent Signature-Input Signature]
set ::REQ(hdr_sec-ch-ua)          [string repeat a 300]
set ::REQ(hdr_sec-ch-ua-mobile)   [string repeat m 300]
set ::REQ(hdr_sec-ch-ua-platform) [string repeat p 300]
set ::REQ(hdr_signature-agent)    [string repeat g 600]
set ::REQ(hdr_signature-input)    {sig1=("@authority" "signature-agent");created=1;tag="web-bot-auth"}
set ::REQ(hdr_signature)          [string repeat s 600]
set ::REQ(hdr_x-other)            "must-not-travel"
foreach shape {new old} {
    if { $shape eq "old" } { table set MIDEYE_SHIELD_TRAFFIC_OLD_SHAPE 1 } else { table delete MIDEYE_SHIELD_TRAFFIC_OLD_SHAPE }
    old_shape_reread
    array unset ::TBL
    catch { unset ms_traffic_reported }
    set ::ENQUEUED [list]
    fire_request GET example.com /login
    set ev [lindex $::ENQUEUED 0]
    foreach {n c cap} {Sec-CH-UA a 256 Sec-CH-UA-Mobile m 256 Sec-CH-UA-Platform p 256
                       Signature-Agent g 512 Signature s 512} {
        set re "\"name\":\"$n\",\"value\":\"($c+)\"\\\}"
        assert {[regexp $re $ev -> v] && [string length $v] == $cap} \
            "$shape shape: $n is sent, cut at $cap characters"
    }
    assert {[string first {"name":"Signature-Input","value":"sig1=(\"@authority\" \"signature-agent\");created=1;tag=\"web-bot-auth\""} $ev] >= 0} \
        "$shape shape: Signature-Input is sent, its quotes escaped"
    assert {![string match {*must-not-travel*} $ev]} "$shape shape: another header's value is not sent"
    assert {[string match {*"name":"X-Other"*} $ev]}  "$shape shape: another header still goes by name"
}
table delete MIDEYE_SHIELD_TRAFFIC_OLD_SHAPE
old_shape_reread
set ::EXTRA_HDRS [list]
foreach k {sec-ch-ua sec-ch-ua-mobile sec-ch-ua-platform signature-agent signature-input signature x-other} { unset ::REQ(hdr_$k) }
array unset ::TBL
catch { unset ms_traffic_reported }

# --- the Virtual Server as the service id ----------------------------------------
# Its full path, cut at 256 characters and escaped, in both shapes. A name that
# cannot be read, or is empty, leaves the member out and the rest of the event as it was.
proc vs_event {shape} {
    # Cleared first: the table holds the old-shape flag too.
    array unset ::TBL
    if { $shape eq "old" } { table set MIDEYE_SHIELD_TRAFFIC_OLD_SHAPE 1 } else { table delete MIDEYE_SHIELD_TRAFFIC_OLD_SHAPE }
    old_shape_reread
    uplevel #0 { catch { unset ms_traffic_reported } }
    set ::ENQUEUED [list]
    fire_request GET example.com /login
    return [lindex $::ENQUEUED 0]
}
foreach shape {new old} {
    set ::VIRTUAL_NAME "/Common/[string repeat v 300]"
    set ev [vs_event $shape]
    assert {[regexp {"application":\{"id":"(/Common/v+)"\}} $ev -> id] && [string length $id] == 256} \
        "$shape shape: a long Virtual Server name is cut at 256 characters"

    set ::VIRTUAL_NAME {/Common/a"b\c}
    set ev [vs_event $shape]
    assert {[string first {"application":{"id":"/Common/a\"b\\c"}} $ev] >= 0} \
        "$shape shape: a quote and a backslash in the name are escaped"

    foreach unreadable {THROW ""} {
        set ::VIRTUAL_NAME $unreadable
        set ev [vs_event $shape]
        assert {[llength $::ENQUEUED] == 1 && ![string match {*"application"*} $ev]} \
            "$shape shape: a name that is '$unreadable' leaves the member out, the event still goes"
    }
    assert {[string match {*"httpContext":\{"host":"example.com"*} $ev] == ($shape eq "new")} \
        "$shape shape: the rest of the event is unchanged"
    if { $shape eq "old" } {
        assert {[string match {*"destination":\{"resource":\{"id":"/login"\},"statusCode":200\}*} $ev]} \
            "old shape: without a name, the destination keeps the path"
    } else {
        assert {![string match {*"destination"*} $ev]} "new shape: without a name, there is no destination"
    }

    set ::VIRTUAL_NAME "/Common/vs_portal"
    set ::HTTP_VERSION "2.0"
    set ev [vs_event $shape]
    assert {[string match {*"application":\{"id":"/Common/vs_portal"\}*} $ev]} \
        "$shape shape: an HTTP/2 request names the Virtual Server too"
    set ::HTTP_VERSION "1.1"
}
table delete MIDEYE_SHIELD_TRAFFIC_OLD_SHAPE
old_shape_reread
array unset ::TBL
catch { unset ms_traffic_reported }

# --- Blank query values: only the new shape's uri changes ---------------------------
foreach {setting blanked} {1 1 0 0 unset 0 __traffic__blank_query_values__ 0} {
    if { $setting eq "unset" } {
        unset -nocomplain static::MIDEYE_SHIELD_traffic_blank_query_values
    } else {
        set static::MIDEYE_SHIELD_traffic_blank_query_values $setting
    }
    array unset ::TBL
    catch { unset ms_traffic_reported }
    set ::ENQUEUED [list]
    fire_request GET example.com /reset /reset?id=9f2c&next=%2Fhome&flag
    set ev [lindex $::ENQUEUED 0]
    if { $blanked } {
        assert {[string match {*"uri":"/reset\?id=&next=&"*} $ev]} "option $setting: query values are blanked"
        assert {![string match {*9f2c*} $ev]} "option $setting: no query value leaves"
    } else {
        assert {[string match {*"uri":"/reset\?id=9f2c&next=%2Fhome&flag"*} $ev]} "option $setting: the uri is sent as received"
    }
}

# Bare query parts and path parameter values do not leave either.
set static::MIDEYE_SHIELD_traffic_blank_query_values 1
array unset ::TBL
catch { unset ms_traffic_reported }
set ::ENQUEUED [list]
fire_request GET example.com /app "/app;jsessionid=8F2A1C9E?7f3a9c&id=42&dG9rZW4="
set ev [lindex $::ENQUEUED 0]
assert {[string match {*"uri":"/app;jsessionid=?&id=&"*} $ev]} "bare parts and path parameters are blanked in the event uri"
assert {![string match {*8F2A1C9E*} $ev] && ![string match {*7f3a9c*} $ev] && ![string match {*dG9rZW4*} $ev]} "no bare part or path parameter value leaves"
set static::MIDEYE_SHIELD_traffic_blank_query_values 0

# A throw in the blanking drops the uri and never sends the raw query.
set static::MIDEYE_SHIELD_traffic_blank_query_values 1
rename _BLANK_QUERY_VALUES _blank_real
proc _BLANK_QUERY_VALUES {uri} { error "stub failure" }
array unset ::TBL
catch { unset ms_traffic_reported }
set ::ENQUEUED [list]
fire_request GET example.com /reset /reset?id=9f2c
assert {[llength $::ENQUEUED] == 1} "a failing blanking still sends the event"
assert {![string match {*"uri":*} [lindex $::ENQUEUED 0]]} "a failing blanking sends no uri"
assert {[string match {*"method":"GET"*} [lindex $::ENQUEUED 0]]} "a failing blanking costs only the uri"
assert {![string match {*9f2c*} [lindex $::ENQUEUED 0]]} "a failing blanking never sends the raw query"
rename _BLANK_QUERY_VALUES ""
rename _blank_real _BLANK_QUERY_VALUES
set static::MIDEYE_SHIELD_traffic_blank_query_values 0

# The blanking reads at most 2,048 characters of the target, so a client cannot make it costly.
set static::MIDEYE_SHIELD_traffic_blank_query_values 1
array unset ::TBL
catch { unset ms_traffic_reported }
set ::ENQUEUED [list]
fire_request GET example.com /p "/p?a=[string repeat v 3000]&b=2"
assert {[string match {*"uri":"/p?a="*} [lindex $::ENQUEUED 0]]} "a target past 2,048 characters is cut before the blanking"
assert {![string match {*"uri":"/p?a=&b=*} [lindex $::ENQUEUED 0]]} "a parameter beyond the first 2,048 characters is dropped"

array unset ::TBL
catch { unset ms_traffic_reported }
set ::ENQUEUED [list]
fire_request GET example.com /p "/p?[string repeat a=1& 8000]"
regexp {"uri":"([^"]*)"} [lindex $::ENQUEUED 0] -> big_uri
assert {[string length $big_uri] <= 960} "a 32 KB target sends a uri of at most 960 characters"
assert {![string match {*=1*} $big_uri]} "a 32 KB target sends no query value"
set static::MIDEYE_SHIELD_traffic_blank_query_values 0

# The old shape sends no query, so the option changes nothing there.
set old_events [list]
foreach setting {0 1} {
    set static::MIDEYE_SHIELD_traffic_blank_query_values $setting
    array unset ::TBL
    table set MIDEYE_SHIELD_TRAFFIC_OLD_SHAPE 1
    old_shape_reread
    catch { unset ms_traffic_reported }
    set ::ENQUEUED [list]
    fire_request GET example.com /reset /reset?id=9f2c
    lappend old_events [lindex $::ENQUEUED 0]
}
assert {[lindex $old_events 0] eq [lindex $old_events 1]} "old shape: the option changes nothing"
assert {![string match {*"uri":*} [lindex $old_events 0]]} "old shape: no uri either way"
table delete MIDEYE_SHIELD_TRAFFIC_OLD_SHAPE
old_shape_reread
set static::MIDEYE_SHIELD_traffic_blank_query_values 0

# host is cut at 256 characters and uri at 960, whatever the client sent
array unset ::TBL
unset ms_traffic_reported
set ::ENQUEUED [list]
fire_request GET [string repeat h 300] /x /[string repeat u 1500]?q=1
regexp {"httpContext":\{"host":"(h+)","uri":"(/u+)"} [lindex $::ENQUEUED 0] -> long_host long_uri
assert {[string length $long_host] == 256}  "new shape: a long host is cut at 256 characters"
assert {[string length $long_uri] == 960}  "new shape: a long uri is cut at 960 characters"

# An empty userAgent string is rejected by the API: it is left out.
array unset ::TBL
unset ms_traffic_reported
set ua_saved $::REQ(hdr_user-agent)
set ::REQ(hdr_user-agent) ""
set ::ENQUEUED [list]
fire_request GET example.com /login
set no_ua [lindex $::ENQUEUED 0]
set ::REQ(hdr_user-agent) $ua_saved
assert {[string match {*"headers":*} $no_ua]}      "new shape: a full event with an empty User-Agent is still sent"
assert {![string match {*"userAgent"*} $no_ua]}    "new shape: an empty User-Agent is left out, not sent as a string"

# --- sensor id resolution ---------------------------------------------------
# An explicit sensor id wins, then the hostname RULE_INIT read on this unit,
# then the runtime hostname. RULE_INIT's read can come up empty, and a default
# deployment must never ship unattributed.
set static::MIDEYE_SHIELD_traffic_sensor_id ""
set static::MIDEYE_SHIELD_traffic_device_hostname "bigip-unit-1.example.net"
unset ms_traffic_reported
set ::ENQUEUED [list]
fire_request GET example.com /login
assert {[string match {*"source":\{"id":"bigip-unit-1.example.net","type":"enforcement_point"\}*} \
    [lindex $::ENQUEUED 0]]} "an empty sensor id falls back to the unit's hostname"

set static::MIDEYE_SHIELD_traffic_device_hostname ""
unset ms_traffic_reported
set ::ENQUEUED [list]
# Stub info hostname; everything else info does is passed on.
rename ::info ::info_real
proc ::info {sub args} {
    if { $sub eq "hostname" } { return "bigip-runtime.example.net" }
    return [uplevel 1 [linsert $args 0 ::info_real $sub]]
}
fire_request GET example.com /login
rename ::info ""
rename ::info_real ::info
assert {[string match {*"source":\{"id":"bigip-runtime.example.net"*} [lindex $::ENQUEUED 0]]} \
    "an empty baked hostname still attributes via the runtime hostname"

# --- a plaintext virtual server ---------------------------------------------
# SSL::cipher throws where there is no SSL context. The catch in COMMON's
# _CIPHER_SUITE_MEMBER makes that cost the cipher suite and nothing else.
namespace eval SSL { proc cipher {args} { error "no SSL context" } }
unset ms_traffic_reported
# A client not seen before, so its first request carries the full fingerprint.
array unset ::TBL
catch { unset static::MIDEYE_SHIELD_tmm_seen }
set ::ENQUEUED [list]
fire_request GET example.com /login
set plain [lindex $::ENQUEUED 0]
assert {[llength $::ENQUEUED] == 1}                  "a throwing SSL::cipher still reports"
assert {![string match {*"cipherSuite":*} $plain]}   "no cipher suite when there is no SSL context"
assert {[string match {*"ja4":*} $plain]}            "the fingerprint survives SSL::cipher throwing"
assert {[string match {*"headers":*} $plain]}        "the rest of the full event survives too"

# A COMMON older than TRAFFIC has no _CIPHER_SUITE_MEMBER, and a proc may throw:
# the call has its own catch, so that costs the cipher suite and nothing else.
rename ::_CIPHER_SUITE_MEMBER ::_CIPHER_SUITE_MEMBER_real
proc ::_CIPHER_SUITE_MEMBER {} { error "proc failed" }
unset ms_traffic_reported
array unset ::TBL
catch { unset static::MIDEYE_SHIELD_tmm_seen }
set ::ENQUEUED [list]
fire_request GET example.com /login
rename ::_CIPHER_SUITE_MEMBER ""
rename ::_CIPHER_SUITE_MEMBER_real ::_CIPHER_SUITE_MEMBER
set broken [lindex $::ENQUEUED 0]
assert {[llength $::ENQUEUED] == 1}                  "a throwing _CIPHER_SUITE_MEMBER still reports"
assert {![string match {*"cipherSuite":*} $broken]}  "no cipher suite when the proc throws"
assert {[string match {*"ja4":*} $broken]}           "the fingerprint survives the proc throwing"
assert {[string match {*"headers":*} $broken]}       "the full event survives the proc throwing"

# --- CLIENT_ACCEPTED: the collect is the enable switch -------------------------
# Anything but 1 must not collect, an unsubstituted placeholder included.
set ::COLLECTS 0
namespace eval TCP { proc collect {args} { incr ::COLLECTS } }
proc accepted {} { set ::COLLECTS 0 ; new_connection ; uplevel #0 $::EVENT_BODY(CLIENT_ACCEPTED) }

set static::MIDEYE_SHIELD_traffic_enabled 1
accepted
assert {$::COLLECTS == 1}              "enabled, CLIENT_ACCEPTED starts collecting"
assert {$ms_traffic_ch_pending == 1}   "and marks the collect as this iRule's"

foreach off {0 "__traffic_enabled__" ""} {
    set static::MIDEYE_SHIELD_traffic_enabled $off
    accepted
    assert {$::COLLECTS == 0}             "disabled ('$off'), CLIENT_ACCEPTED does not collect"
    assert {$ms_traffic_ch_pending == 0}  "and leaves nothing pending for CLIENT_DATA"
}
set static::MIDEYE_SHIELD_traffic_enabled 1

# --- HTTP_REQUEST with the collect still outstanding ---------------------------
# Another iRule released it first: warn once per connection, still report.
set ::WARNINGS [list]
proc LOG_WARNING {args} { lappend ::WARNINGS [join $args] }
set ms_traffic_ch_pending 1
unset -nocomplain ms_traffic_ja3 ms_traffic_ja4 ms_traffic_tls_version ms_traffic_alpn ms_traffic_reported
set ::ENQUEUED [list]
fire_request GET example.com /login
assert {[llength $::WARNINGS] == 1}                        "an outstanding collect at the first request is warned about"
assert {[string match "*no ClientHello captured*" [lindex $::WARNINGS 0]]} "naming the cause"
assert {$ms_traffic_ch_pending == 0}                        "and the collect is marked handled"
assert {[llength $::ENQUEUED] == 1}                         "the request is still reported"
assert {![string match {*"ja4":*} [lindex $::ENQUEUED 0]]}  "without a fingerprint it does not have"
fire_request GET example.com /next
assert {[llength $::WARNINGS] == 1}                         "a later request on the connection does not repeat it"

finish
