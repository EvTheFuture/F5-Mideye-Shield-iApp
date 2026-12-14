# Traffic intelligence internals

This page is the detail behind [Traffic intelligence](traffic-intelligence.md),
for developers and for anyone who reads the events. That page lists what
leaves the device, where to attach the iRule and what you can switch. The
iRule itself is `iRules/MIDEYE_SHIELD_TRAFFIC.tcl`.

## What is reported

The TLS handshake happens once per connection, so the fingerprint and the
client's header ordering cannot change between requests on that connection.
They are reported on the first request only. Every later request reports what
can differ: the method, the host and the request target. It also carries the
JA4, which ties those requests back to the client that made them when several
clients share an address.

The same holds across a client's connections, which a browser opens several of
for one page. Once a client — an address, a JA4 and a User-Agent — has reported
the full shape, its requests on any connection report the slim one for five
minutes. The event count does not change, one per request within the budget; the bytes do.

The Shield API counts a JA4-only event on the client stored with that JA4, so
no JA4-only event may reach it before the client's full one. Each TMM buffers
its own events, so a client is marked twice:

- The TMM that queued the full event marks the client at once. Its later
  events on that TMM queue behind the full one.
- The other TMMs send the slim shape once the API has accepted the full event
  (`MIDEYE_SHIELD_TRAFFIC_SEEN`). Until then, up to one flush interval, they
  send the full shape too, as parallel connections before the first response
  already do.
- A batch the API does not accept clears the marks of its full events, so the
  client's next connection sends the full shape again.

| | A client's first request, then once per five minutes | Its other requests |
|---|---|---|
| `ipAddress`, `observedAt` | ✓ | ✓ |
| `tlsContext.ja4` | ✓ | ✓ |
| `tlsContext.ja3`, `.version`, `.alpn`, `.cipherSuite` | ✓ | |
| `tcpContext.ttl` (the IP TTL as the client's packets reach this device) | ✓ | |
| `tcpContext.rttMs` (the TCP round-trip time to the client) | ✓ | |
| `tlsContext.handshakeMs` (the ClientHello to the first HTTP request; HTTP/1.x and HTTP/2) | ✓ | |
| `sessionHash` (a hash of the APM session cookie) | ✓ | ✓ |
| `httpContext.method`, `.host`, `.uri` (the request target, query included) | ✓ | ✓ |
| `httpContext.statusCode` (the origin's answer; HTTP/1.x only) | ✓ | ✓ |
| `httpContext.userAgent`, `.headers`, `.httpVersion` | ✓ | |
| `destination.application.id` (the Virtual Server's full path, such as `/Common/vs_portal`) | ✓ | ✓ |
| `source` (sensor identity) | ✓ | ✓ |

The TCP values are those of the connection's peer, the same as `ipAddress`:
behind a proxy, they are the proxy's.

A slim event is about 43% the size of a full one (377 bytes against 873 for a
Chrome request, see [Size](#size)), which is what makes
reporting on all traffic affordable.

### Timing values and the session hash

Each of these values is left out when it is not known. The Shield API rejects a
whole batch for a value it cannot take, so the iRule never sends a null, an
empty string or a value clamped into range.

- **`tcpContext.rttMs`** is the round-trip time TMM keeps for the client's TCP
  connection, in milliseconds with one decimal. `TCP::rtt` counts in 1/32 ms.
  The iRule reads it for each full event. A value of 0 means unknown. A value
  that is not a plain integer, or is over 60 seconds, is left out.
- **`tlsContext.handshakeMs`** is the time in whole milliseconds from the
  ClientHello (`CLIENT_DATA`) to the connection's first HTTP request
  (`HTTP_REQUEST`). So it includes the client's first request flight, and the
  wait of a browser that opens a connection before it needs one. Later requests
  on the connection keep the first request's time. A time below 0 or over 60
  seconds is left out. Work done in `HTTP_REQUEST` before this iRule runs, such
  as an iRule at a higher priority, adds to the time.
  - A connection whose ClientHello the iRule did not capture has no time.
  - Nor has a connection where the first request this iRule sees is not
    request 1 (`HTTP::request_num`). APM's own URIs raise no `HTTP_REQUEST`
    here, so a keep-alive connection that served APM pages first would time
    across them.
  - On HTTP/2, `HTTP::request_num` counts the streams, so request 1 is the
    connection's first stream (measured on TMOS 21.1). A later stream carries
    that time only when it can read the first stream's variables. In the lab
    check every later stream could; one that cannot has no time.
  - An HTTP/3 request has no time.
  - The iRule uses no `CLIENTSSL_` event to time the handshake itself. TMOS
    checks an iRule's events against the Virtual Server's profiles when the
    iRule is attached, and such an event could refuse a Virtual Server the
    iRule runs on now.
- **`sessionHash`** is the first 16 bytes of SHA-256 over the value of the APM
  session cookie, `MRHSession`, as 32 lower-case hex characters. It links the
  requests of one APM session without sending the session's credential. Every
  event of a request with a non-empty `MRHSession` cookie carries it, full or
  slim. The iRule hashes the cookie only for an event it builds. The sign-in
  event carries the same key, a hash of the access session ID
  (`ACCESS::session sid`) that APM sets as that cookie. It has no `rttMs` or
  `handshakeMs`: APM's own URIs raise no `HTTP_REQUEST`, so the logon
  connection is never timed, and the traffic events of the same session carry
  both, linked by the key. The key is sent only for a cookie value, or a
  session ID, that is all hex digits: a placeholder such as `deleted`, which
  APM sets at logout, gives no key.

The handshake time stays on the connection (`ms_traffic_handshake_ms`), so
later requests do not time it again. The round trip is read for each full
event and not kept.

### When an event is reported

The event is built in `HTTP_REQUEST` and held until the response to it
arrives; `HTTP_RESPONSE` adds `httpContext.statusCode` and reports it. The
status is the one fact that tells a probe for a path from a request the
application serves: a 404 says the path is not there, a 200 says it is.

`HTTP_RESPONSE` fires only for a response from the origin, and that response
answers the request held: BIG-IP processes pipelined requests one at a time
(a queued request is not processed until the previous one has received its
response, per the HTTP profile reference). A response the box makes itself -
a redirect, an access-policy logon page, a block page - fires no
`HTTP_RESPONSE`; that request's event is reported when the next request
arrives, without a status, because absent claims nothing. A request the
client abandons before its response is reported at `CLIENT_CLOSED`, without
a status. `HTTP::status` is read once and never blocks; a throw there costs
the status, not the event.

Over HTTP/2 the event is reported from `HTTP_REQUEST` at once, without a
status. TMM gives every HTTP/2 stream its own copy of the connection's iRule
variables, so an event held by the request is not there for its response, the
connection's close or the next stream, and would be lost. A request whose HTTP
version cannot be read is reported the same way.

A request whose target is not origin-form (`GET http://h/`, `GET *`, a
scanner's junk) is reported with the target that `HTTP::uri` returns in
`httpContext.uri`. On TMOS 21.1 that is the target as the client sent it:
`https://h/.env?x=1` for an absolute-form target and `*` for `OPTIONS *`.
Only the old event shape (below) uses `HTTP::path`, which rejects such a
target (F5 ID 1407885) and leaves the path out.

### After the API rejects the event shape

If the Shield API answers a batch with a 422 whose body names an unknown field
(`"type":"extra_forbidden"`), the iRule sends its earlier event
shape for 24 hours: `destination` (`application` for the Virtual Server,
`resource` for the path without its query) and the status inside it, the
User-Agent as an object, no `httpContext.host` or `.uri`, no `tcpContext`, no
`tlsContext.handshakeMs` and no `sessionHash`. It sets the
session table key `MIDEYE_SHIELD_TRAFFIC_OLD_SHAPE` for that time. A 422 with
no readable body sets it for one hour. Any other 422 (a value that is too long,
a header the API forbids) does not set it; the iRule logs the first 200
characters of the body. A later 422 does not extend the time. Each TMM
reads the entry at most once a second, so the switch, and its end, reach every
TMM within a second; when the key is missing or cannot be read, the new shape
is sent. Other failures never change the shape, and the iRule does not resend
the batch the API rejected.

The same holds for any iRule command that throws while a context is being
built: the event ships with what was built before the throw, and the cut is
logged at debug level. Only a throw outside every context loses the event,
and that is logged as a warning (`HTTP_REQUEST capture failed`). A fault that
stands fails every request, so each place that logs such a warning does so at
most once in 10 seconds. `HTTP_REQUEST` has two such places, and both log the
same text.

### Privacy detail

[Traffic intelligence](traffic-intelligence.md#what-leaves-the-device) lists
everything that leaves the device in a traffic event. Some detail:

- **The TLS version** is the highest that the client offered, not the
  negotiated one. A client that offers 1.3 to a server that settles on 1.2 is
  reported as 1.3.
- **The IP TTL and the two times** hint at the operating system, the distance
  and the client's software, not at a person.
- **The header order** is the fingerprint. The Shield API stores a hash of it.
  `Cookie` is reported by name because its presence is a fingerprint
  ingredient.
- **The header loop** tests each name against `_HEADER_VALUE_CAP` before it
  fetches anything, so it never brings a `Cookie` value into Tcl. Only the
  session hash reads a cookie: `HTTP::cookie` returns the `MRHSession` value
  alone.
- **`Host`** is capped to the length of `httpContext.host`, so it cannot
  inflate an event.
- **The client hints** say no more than the User-Agent does. A mismatch with
  the User-Agent shows a forged browser.
- **The Web Bot Auth headers** (RFC 9421) name the operator that signed the
  request, and carry a signature over the host and a time. They hold no
  personal data. A value over 512 characters is cut, so Shield reports that
  signature as unverified.
- **Raw bytes:** if TMM hands a header over as raw bytes, a UTF-8 value
  arrives as its Latin-1 reading, one escape per byte. The receiver can undo
  it.
- **Header names that are not RFC 9110 tokens** (letters, digits and
  ``!#$%&'*+-.^_`|~`` only) are skipped. The Shield API reads a name in its
  Latin-1 form, and rejects the whole batch for a forbidden one.
- **Blank query values:** a failure while blanking drops the `uri` from that
  event, so the raw query is never sent. The setting has no effect while the
  iRule sends the earlier event shape, which carries no query.

#### Virtual patching hit reports

While at least one Virtual Server is selected in *Virtual Servers with Virtual Patching*, the device
also sends a hit report for each 5-minute window. *Turn Off Virtual Patching*
does not stop these reports. They are separate from the traffic events.

Sent:

- **The rule id and mode** (Monitor or Block) of each rule the device checks.
- **The rule-set version and ETag**, while a rule set is held.
- **The source address** of each matching client: the IPv4 address, or the IPv6 /64.
- **The window start**, and **a count** for each rule and source. Counts that did not fit the report
  go in an overflow count for the rule.
- **The device's sensor id**, as in [Sensor identity](#sensor-identity).
- **The number of requests evaluated** in the window.
- **Breaker trips**: the rule id and the time the trip ends.
- **Lost counters**: reports and counters the device could not send, and rate sources and candidate
  paths it could not track.
- **The number of evaluation errors.**
- **The last rule-set fetch failure**, while a rule set is held: its time and a reason of at most
  128 characters.

Never sent in a hit report: any header, query or cookie value, or any other part of a request.

### Sensor identity

Every event carries a `source` block naming the observer:

```
id    the iApp's sensor id, or this unit's hostname
type  always "enforcement_point"
```

Each unit of an HA pair reports under its own hostname: the sensor is the box
that saw the request, not the cluster. Config sync copies the iRule text to the
peer, so the text carries no hostname. Each unit reads its own when the iRule
loads, from TMM's `tcl_platform(machine)`. If that is empty, `[info hostname]`
is the last fallback. Without a hostname, a default deployment would send every
event unattributed.

The type is fixed rather than configurable: a BIG-IP is always an enforcement
point.

## What it does not do

This is a **context-only producer**. It never sends an `authentication` block,
so the Shield API routes these events to traffic-intelligence storage; they
never create scored IP documents and never affect an address's reputation. The
existing authentication path (`REPORT_AUTH_RESULT` in `MIDEYE_SHIELD_COMMON`)
keeps its own per-event sideband. It sends an `authentication` block, and
also the client's TLS, TCP and User-Agent values and the session key, in the
same formats. The TLS
values come from the traffic iRule's connection variables. Its
context and its fallback after a 422 are in
[Sign-in events](sign-in-events.md).

## Buffering and failure

Events go through the event buffer in `MIDEYE_SHIELD_EVENT_BUFFER`
(`_ENQUEUE_EVENT_DEFERRED`, which buffers and leaves the POST to `_FLUSH_IF_DUE`
on close), named `MIDEYE_SHIELD_TRAFFIC` so that it and the blocked-event
buffer stay apart. One sideband POST per request would not survive contact
with real traffic.

Each TMM keeps its own buffer, in `static::` variables, and flushes it from its
own closes. Buffering an event and checking whether a flush is due send no
message to another TMM. Traffic Intel's messages between TMMs are these:

- The seen mark. Each TMM looks a client up at most once every five minutes,
  and writes the mark when the API accepts that client's full event.
- One lookup for the shared buffer of iApp 1.0.5, after each flush the API
  accepts (see the upgrade note below).
- The old-shape check. When a TMM builds an event, it reads the
  `MIDEYE_SHIELD_TRAFFIC_OLD_SHAPE` entry in the default table, at most once a
  second. Events built in between use the last answer.
- The shed counters. A TMM that shed a connection or a request in a second
  adds the count to `stat_traffic_shed_conns` or `stat_traffic_shed_requests`
  in the session table, when its next second starts. A second that shed
  nothing writes nothing.

The buffer is bounded three ways, and every bound fails open. The batch size
and the cap are the box's, shared out over its TMMs and rounded up, so the box
as a whole buffers what one buffer would:

| Bound | Setting | On reaching it |
|---|---|---|
| Batch size | `traffic_batch_size`, divided by the TMM count | Flush |
| Flush interval | `traffic_flush_interval`, on each TMM | Flush from the first close on the TMM this long after its last flush; from a request once the oldest event has waited twice it, if no close has come. So the box sends up to one batch per TMM per interval |
| Hard cap | `traffic_max_buffer`, divided by the TMM count | Drop the event, count it, warn once per flush. The log line names the TMM |

**Upgrade from 1.0.5.** iApp 1.0.5 kept one buffer for every TMM in the
session table. After the upgrade, what it still holds is sent. Once the API
accepts a TMM's flush, `MIDEYE_SHIELD_TRAFFIC` moves those events into that
TMM's buffer, 1000 at a time, and they go with its next flush. The move
never flushes: it stops once the TMM's buffer is due or full, or while the TMM
backs off after a refused flush, and the next accepted flush continues from
there.

**Rollback to 1.0.5.** A rollback loses what each TMM still buffers, with no
warning: 1.0.5 does not read the per-TMM buffers. Block reports that the shared
buffer held at the upgrade are not sent either.

When the API refuses the batch with a client's full event, the client's JA4-only events queued behind it on the same TMM are dropped, so the API cannot count them against another client that has the same JA4. Those in the refused batch are lost with it; the others are removed from the buffer before the flush and counted in `stat_traffic_orphans_dropped`. The client's next connection sends its full fingerprint again.

## Size

Those three bound how *many* events are held, never how large one is — and size
is the client's to choose, since header names come from the request. Unbounded,
16 kB of header names (inside a default HTTP profile's own limits) inflates one
event past 16 kB, and the host, target and User-Agent, where every byte outside
printable ASCII escapes to six, add more.

So three more bounds are in bytes:

| Bound | Where | On reaching it |
|---|---|---|
| Header block | `traffic_max_headers` (2048) | Stop adding names; the leading order is kept, which is where the fingerprint is |
| Whole event | `traffic_max_event` (8192) | Drop the event — later requests still report the slim shape, which carries the JA4 |
| POST body | `max_batch_bytes` (921600) | Take what fits, leave the rest for the next flush. Clears the 1 MB body limit an ingress commonly defaults to |

The slim event stays within `traffic_max_event` with the widest values the
device adds: a 45-character address, a 256-character sensor id and a
256-character Virtual Server name. To keep that room, the request target is
cut at 960 characters. A sensor id outside printable ASCII is not covered:
each of its bytes escapes to six.

The buffer is priced by the same numbers: `traffic_max_buffer` events at up to
`traffic_max_event` bytes each, so the default 5000 reserves at most
5000 × 8192 bytes = **40.96 MB** across the box: 10.24 MB on each TMM of a box
with four (bound). Raising the cap to 100000 asks for up to 819.2 MB, 204.8 MB
on each of four TMMs (bound). It is deliberately not
clamped; what a device spends on telemetry is the operator's call.

Worst case is not typical. Counted with the real event builder, a Chrome
request costs 873 bytes on a client's first request and 377 on its others. So
four slim events to one full one average **476 bytes**: a 476 kB POST body at
the default batch size, and about 2.4 MB resident at the cap (counted).
`tclsh tests/test_event_bounds.tcl` builds these two events and prints their
lengths. They have the new event shape, with the round trip, the handshake
time and the session key each at its widest, and a 17-character Virtual Server name. The 8 kB ceiling is what an attacker
choosing their own header names can force, not what ordinary traffic costs.
`tests/test_event_bounds.tcl` measures the worst case as well as asserting the
caps.

Reaching any of these bounds never blocks a request, alters it, or fails a
deployment.

## When the batch is sent

The HSSR sideband call is **synchronous**: whichever iRule event flushes waits
for it. So the flush happens in `CLIENT_CLOSED`, on a connection that has already
finished, rather than on the request that filled the batch. Every closing
connection checks — that is what drains the last partial batch when traffic goes
quiet — and the check reads the TMM's own variables, and returns at once on an
empty buffer.

`_IS_DUE` in `MIDEYE_SHIELD_EVENT_BUFFER` is the only definition of *due*;
`_FLUSH_IF_DUE` asks it, and the inline path routes through `_FLUSH_IF_DUE`
too, so the two cannot drift apart. Block reporting flushes the same way:
inline from the event that refuses the connection, and from `CLIENT_CLOSED` in
`MIDEYE_SHIELD_CONNECTION` and `MIDEYE_SHIELD_APM`, so a lone block does not
wait for the next one. `MIDEYE_SHIELD_CONNECTION`'s `CLIENT_CLOSED` reads the
block buffer only once the connection check's housekeeping, which runs once a
second on each TMM, has noted reports due, and then only on the first close
after it. A lone block report can wait up to a second longer for that, or,
while no new connection reaches that TMM, until one does. Beside a
`MIDEYE_SHIELD_COMMON` without that housekeeping, it reads the buffer on every
close, as before.

*Due* is measured from the last flush, not from the oldest buffered event. No
timer runs between connections. Timed from the last flush, a lone event after
a quiet spell leaves with its own close. What a burst leaves behind waits for
the next close on its TMM, however late it comes.

What `CLIENT_CLOSED` needs lives in connection variables and the TMM's
`static::` variables, both of which outlive the flow; an iRule resuming into a flow that is
already gone is where TMM has known defects. `tests/test_deferred_flush.tcl`
asserts that against the iRule source.

On the API side, the events POST took up to 1,073 ms at the 99th percentile
over the lab runs (measured on the API side only; the time from the BIG-IP is
longer, and unknown). An API that does not answer costs about W, the **API
Timeout** rounded up to whole seconds (3 s), for each request (estimated). A
flush makes a token request when no token is cached, then the POST: about 6 s
(estimated), and up to 23 s (bound). [The API client](api-client.md#api-timeout)
explains both figures. After a
failure, that TMM's buffer pauses for `api_retry_after` seconds. On a busy
Virtual Server the cost lands on a finished connection. On a quiet one, the
triggers below can land it on a request. While the API is down, at most one
request per pause waits, on each TMM and for each buffer. Raising
`traffic_batch_size` makes flushes rarer, not shorter.

### When a response sends the batch

Deferring fails in two ways: the batch lands too slowly, or not at all. Each has
a trigger that makes the buffering caller send the batch during a response
instead. Both cost what sending during a response has always cost. On a busy
Virtual Server a close reaches the batch first, so neither normally fires;
neither fires at all while flushing is paused. Sizes are per TMM: the TMM's
share of the box's setting.

| Trigger | Fires when | Why |
|---|---|---|
| Too many events | The TMM holds twice its share of `traffic_batch_size`, or half its share of `traffic_max_buffer`, whichever is lower | Twice, so a deferring caller can pass the batch size and still wait for a close. Half the cap, so raising the cap cannot push the trigger out of reach |
| Old event | The oldest buffered event is twice `traffic_flush_interval` old | The close path takes the buffer at one interval, so an event still waiting at two has no close coming: keep-alives, websockets, one HTTP/2 connection carrying a session |

An event waits for the next close however quiet the Virtual Server is; the
TMM's share of `traffic_max_buffer` bounds what that holds. Nothing can suspend
an event between taking its number and being stored, so the buffer has no
gaps. `_FLUSH_EVENTS` still counts any empty slot it passes over and warns, so
silence means no loss rather than unmeasured loss.

The flush lock and the backoff are the second each ends. One further ahead
than either is ever set was set before the clock stepped back, and holds
nothing.

## Verifying on a BIG-IP

Silence in `/var/log/ltm` cannot tell "nothing was captured" from "nothing was
due", so check in this order, and take a positive signal at each step before
reading anything into the next.

1. **Did the request reach the event?** `tmsh show ltm rule
   <app>.app/MIDEYE_SHIELD_TRAFFIC field-fmt` counts executions per event. Send
   `GET /` on a new connection: `HTTP_REQUEST` must go up by one. A request for
   one of APM's own URIs (`/my.policy`, `/my.logout.php3`) never raises
   `HTTP_REQUEST` - APM answers it first - so drive with a path of your own, and
   build the path inside the script: some shells rewrite a bare `/` passed on
   the command line into a local file path, and the box then sees a
   request-target that is not a path at all.
2. **Was the event built?** With debug logging on, `CLIENT_DATA` logs the
   fingerprint and `HTTP_REQUEST` says nothing unless a context was cut
   (`httpContext cut short`, debug) or the event was lost (`HTTP_REQUEST capture
   failed`, a warning). Send `GET http://example.com/ HTTP/1.1` as well: `HTTP::path`
   rejects an absolute-form target, and the iRule sends the target that
   `HTTP::uri` returns in `httpContext.uri`, without either line.
3. **Was it sent?** Each TMM keeps its own buffer, and the first close on a TMM
   after a quiet spell sends at once; with debug logging on it logs
   `MIDEYE_SHIELD_TRAFFIC: flushing N event(s) to /ips/events`. Requests within
   `traffic_flush_interval` of that on the same TMM wait, so send one more at
   least that long after them. Connections spread over the TMMs, so expect up
   to one such line per TMM. What appears instead when it could not be sent:
   `no valid API token`, `dropped N event(s) -> ...; backing off`,
   `N event slot(s) empty at flush`, `buffer full`.
4. **Did it arrive?** The events show against the sensor identity in your Shield
   tenant. The box log is not the end of the pipeline.

The driver for 1 to 3 is a dozen lines in any language: open a TLS connection,
send `GET <path> HTTP/1.1` with `Host:` and `Connection: close`, read to EOF,
close; repeat after the interval. `tests/` cannot stand in for it - the harness
models what the iRule does with what TMM hands it, not TMM.

## Fingerprints

**JA3** (Salesforce) is `MD5(SSLVersion,Ciphers,Extensions,EllipticCurves,
ECPointFormats)`. The values are decimal, joined with `-`, GREASE removed,
original order preserved — JA3 does not sort. It keys on the legacy
`client_version` field.

**JA4** (FoxIO) is `ja4_a_ja4_b_ja4_c`, where `a` encodes transport, TLS
version, SNI presence, cipher and extension counts and the ALPN 2-character
code; `b` is a truncated SHA-256 of the sorted ciphers; and `c` is a truncated
SHA-256 of the sorted extensions (excluding SNI and ALPN) with the signature
algorithms in their original order. It takes its version from the
`supported_versions` extension when present.

The two therefore key on different fields, which is why the same ClientHello
offered with a TLS 1.0 legacy version moves its JA3 and leaves its JA4 alone.
GREASE values (RFC 8701) are stripped everywhere they can appear: cipher
suites, extension types, supported groups, signature algorithms and
supported versions.

`tests/test_parser_sanity.tcl` pins the JA4 against FoxIO's published vector for
a known ClientHello, which is what makes it a check of the spec rather than of
ourselves. No published JA3 exists for that hello, so the JA3 assertion is our
own recorded output: it catches drift, it cannot tell us the method was read
right. Both are labelled as such in the test. Hellos recorded from browsers
(`tests/hellos/`) are pinned to the JA4 that tls.browserleaks.com reported for
the same browser.

`tests/test_parser_equivalence.tcl` holds the parser to a frozen copy of the one
it replaced (`tests/ref_clienthello.tcl`): the same verdict, fields, JA3 and JA4
on every hello, damaged ones included. A fingerprint that moves would make a
known client look new in Shield.

### When a connection is parsed

Every TLS connection's ClientHello is parsed once, in `CLIENT_DATA`. A hello
split across TLS records, a known way to hide from a fingerprint, is put back
together first: the iRule joins up to 8 records of handshake type, within
`traffic_max_record`, and parses the one message. A hello it will not
fingerprint is counted in `stat_traffic_hello_refused`: more records or bytes
than that, another record type in the middle, a handshake that is not a
ClientHello, or a hello the parser refuses (for example 257 cipher suites, a
byte after the extensions, or one extension twice). Traffic that is not a
handshake record, such as plain HTTP, is not counted. The event still goes,
without a TLS fingerprint. A client that reconnects is parsed again on each
connection, because nothing cheaper than the parse names its JA4 exactly:

- a resumed session adds `pre_shared_key`, which changes the JA4's extension
  count and hash;
- tools built on one TLS library offer the same cipher suites with different
  extensions, so a key on the cipher suites would give one tool another's JA4
  behind a shared address.

In a distributed attack every connection is a new client anyway, so skipping a
repeat would save nothing where it matters most. Instead, each list in the
hello is read whole rather than entry by entry, which keeps the parse cheap.

### The budget

Parsing a ClientHello and building the events cost the most of this iRule. A
flood of connections, each from a new client, would make every TMM pay for all
of them. So each TMM fingerprints at most `traffic_max_rate` connections a
second. The default is 30; 0 means no limit. An invalid value is 30.

What is handled first:

- A connection is handled in full while the TMM has handled fewer than half the
  budget in that second.
- Past half, it is handled if the TMM has handled fewer than the whole budget and
  has not handled that address in the last 300 seconds.
- Otherwise it is shed: the iRule does not collect or parse its handshake, and
  builds no event for its requests. The virtual patching check still runs.
- A full event is never counted, so a handled connection's first request is
  reported. Every other request takes one from a second count of the same size
  as the budget, and past it is not reported. That covers a connection's later
  requests, each HTTP/2 stream after the first, and a first request that goes
  with the JA4 only because that client was seen in the last five minutes.

One address stands in for one client, so clients behind a NAT share it.

What an analyst sees when the budget is reached: fewer events from repeating
clients first, then from new ones. Shedding removes events and never moves one.
A shed connection marks no client, so that client's next handled connection
sends its full fingerprint.

The first connection or request of each second on a TMM adds what the second
before shed to two counters in `GET_STATS`: `stat_traffic_shed_conns` and
`stat_traffic_shed_requests`. It then logs one warning with the figures for that
TMM, at most one every 10 seconds for the box. A TMM with no new connection or
request keeps its counts until its next one. The counters work on a Virtual
Server with no score check.

The same second also adds the hellos the iRule would not fingerprint to
`stat_traffic_hello_refused`, with no warning. The counter stays on the box: no
event field carries it.

`stat_traffic_orphans_dropped` counts the JA4-only events dropped behind a refused full event
(see the buffer section above). It is in `GET_STATS` too.

### Licensing

The ClientHello parsing is adapted from
[f5devcentral/f5-ja4](https://github.com/f5devcentral/f5-ja4) and redistributed
under BSD 3-Clause; the notice is carried in the iRule itself, in its frozen
copy `tests/ref_clienthello.tcl`, and in
[THIRD-PARTY-NOTICES.md](../THIRD-PARTY-NOTICES.md). JA3 is reimplemented from
Salesforce's published method rather than copied. The JA4+ variants (JA4H,
JA4S, JA4L and the rest) are under the separate FoxIO License 1.1 and are not
implemented here.
