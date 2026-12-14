# Traffic intelligence

`MIDEYE_SHIELD_TRAFFIC` sends one event to the Shield API for each HTTP
request on the Virtual Servers you attach it to, within a budget. It reports
all traffic, not only sign-ins. Reporting is **on by default**, so attaching
the iRule starts it. Deploying the template attaches it nowhere.

Shield uses the events to see the client software behind an address: its TLS
fingerprint (JA3 and JA4), its header order and what it asks for. The events
never change an address's score or refuse a request.

![A request goes from the client through the Virtual Server to the traffic iRule. The iRule buffers one event per request. A closing connection flushes the batch through the HSSR helper to the Shield API.](images/traffic-event-flow.svg)

[Traffic intelligence internals](traffic-internals.md) has the detail: the
event shapes, the fingerprint methods, the budget and how to verify on a
BIG-IP.

## Where to attach it

- **Only where the client speaks first:** TLS, and HTTP over it. The iRule
  holds the server-side connection back until the client sends its
  ClientHello. On a protocol where the server greets first (SSH, SMTP, FTP,
  MySQL), the connection hangs until the TCP profile's idle timeout. So do not
  attach it to a general-purpose TCP Virtual Server.
- **To check a Virtual Server you inherited:** if it has an HTTP profile
  on a TCP profile, the client sends first, and the iRule is safe there. If it
  lacks either profile, TMOS refuses the iRule.
- **The Virtual Server needs an HTTP profile on a TCP profile.** Events are
  built in `HTTP_REQUEST`. On a TLS Virtual Server without an HTTP profile,
  TMOS 21.1 refuses the iRule: `HTTP_REQUEST event in rule
  (.../MIDEYE_SHIELD_TRAFFIC) requires an associated HTTP or FASTHTTP profile
  on the virtual-server`. The message names FASTHTTP, but the iRule also needs a
  TCP profile, so FastHTTP alone does not fit. Attach
  `MIDEYE_SHIELD_CONNECTION` to such a Virtual Server instead.
- **A plain-HTTP Virtual Server is fine.** Its events have no `tlsContext`.
- **The order beside `MIDEYE_SHIELD_CONNECTION` does not matter.** Only
  `MIDEYE_SHIELD_TRAFFIC` holds and releases the handshake. If another iRule on
  the Virtual Server releases it first, the events go without a TLS fingerprint,
  and the connection logs `no ClientHello captured` once.

`MIDEYE_SHIELD_TRAFFIC` records each request at priority 100, before any iRule
at the default priority answers it.

## What leaves the device

This is everything an event can carry:

- **The client address and the time** of the request (`ipAddress`,
  `observedAt`).
- **A summary of the TLS handshake:** JA3 and JA4, the highest TLS version
  that the client offered, the first ALPN protocol that it offered, and the
  cipher suite negotiated.
- **The client's IP TTL** (`tcpContext.ttl`).
- **Two times:** the TCP round-trip time (`tcpContext.rttMs`), and the time
  from the ClientHello to the first HTTP request (`tlsContext.handshakeMs`).
- **A hash of the APM session cookie** (`sessionHash`), never the cookie. The
  iRule reads the `MRHSession` cookie only to hash it.
- **Header names,** in the order the client sent them: the first 100, within
  2048 bytes. `Cookie` is reported by name only.
- **Header values** for these headers only:
  - `Host`, `Accept-Language`, and the client hints `Sec-CH-UA`,
    `Sec-CH-UA-Mobile` and `Sec-CH-UA-Platform`: up to 256 characters each.
  - `User-Agent`: up to 4096 characters.
  - The Web Bot Auth headers `Signature-Agent`, `Signature-Input` and
    `Signature`: up to 512 characters each.
- **The request method,** the HTTP version, the host (up to 256 characters)
  and **the request target, query string included** (up to 960 characters).
- **The response status** from the origin.
- **The Virtual Server's name:** its full path, such as `/Common/vs_portal`,
  up to 256 characters (`destination.application.id`). It names the service
  that the request reached.
- **The sensor id:** the iApp's *Sensor id* setting, else this device's
  hostname.

Never sent:

- the request or response body;
- any other header value;
- the session cookie itself;
- `Authorization`, `Set-Cookie`, `X-Api-Key`, `X-Auth-Token`,
  `Proxy-Authorization`, `X-Csrf-Token` and `X-Xsrf-Token`, not even by name;
- a header whose name is not an RFC 9110 token. The API would reject the whole
  batch for it.

Every character outside printable ASCII leaves as a `\uXXXX` escape.

**The query string is sent,** because its names and values often show what a
scanner probes for. An application that puts a secret in a query, such as a
password-reset link, reports that secret. *Blank query values* removes the
values ([below](#blank-query-values)). A secret in a path segment is reported
with or without that setting. Check your own URL shapes before you attach the
iRule.

Virtual patching sends separate hit reports.
[Virtual patching hit reports](traffic-internals.md#virtual-patching-hit-reports)
lists what they carry.

### What Shield keeps

This is the Shield service's policy, as Mideye states it. Nothing in this
repository shows or enforces it.

- Shield keeps, for 90 days, the requests that your application rejected and
  every request that matched a known attack pattern.
- Of those, it keeps the method, the path with identifiers masked, the query
  parameter names, the header names, the status, and the values of
  `User-Agent`, `Host` and `Accept-Language`. For a matched request, it also
  keeps the matched text, up to 256 characters, which can include a query
  value.
- Every other request is reduced to hashes and counters.
- On request, Mideye switches an installation to hashes only. Nothing in this
  template selects it.

## Full and slim events

A client's first request carries the full event. Its other requests, on any
connection, carry a slim event for five minutes. A client is an address, a JA4
and a User-Agent.

| | Full event | Slim event |
|---|---|---|
| Address, time, JA4, session hash, sensor id | ✓ | ✓ |
| Method, host, request target, status, Virtual Server | ✓ | ✓ |
| JA3, TLS version, ALPN, cipher suite | ✓ | |
| IP TTL, round-trip time, handshake time | ✓ | |
| User-Agent, header names, other header values, HTTP version | ✓ | |

A slim event is about 43% the size of a full one: 377 bytes against 873 for a
browser request (counted: `tclsh tests/test_event_bounds.tcl` prints both).

**The status** comes from the origin's response, over HTTP/1.x only:

- Over HTTP/2, the event is sent at once, without a status.
- A request that another iRule answers, such as a redirect, is reported
  without a status.
- A request that virtual patching refuses is reported with status 403 over
  HTTP/1.x, and without a status over HTTP/2.
- A request that the client abandons is reported without a status.

## The budget

Each TMM fingerprints at most *Connections a second each TMM fingerprints*
(default 30; 0 means no limit).

- Up to half the budget, any connection is handled.
- Past half, only an address that the TMM has not handled in the last 300 s
  is handled.
- Past the budget, a connection is shed: the iRule does not hold or parse its
  handshake, and builds no event for it. Virtual patching still checks its
  requests.
- A handled connection's first request is always reported. Each other request
  takes one from a second count of the same size. Past it, the request is not
  reported.

So under load, the events are a sample, with fewer from repeat clients first.
Scoring never reads the budget. The shed counts go to the counters
`stat_traffic_shed_conns` and `stat_traffic_shed_requests`, and to one warning
in the log at most every 10 seconds. [Scoring and
blocking](scoring.md#statistics) says how to read the counters.

## When it is sent

Events wait in a buffer on each TMM. A closing connection sends them in one
batch when the TMM holds its share of the batch size, or when the flush
interval has passed since its last batch. A busy keep-alive or HTTP/2
connection can make a request send the batch during its response.
[The event buffer](event-buffer.md) explains who waits and what happens on a
failure.

## What you can switch

Under *Traffic Intelligence (client fingerprinting)* in the iApp:

| Setting | Default |
|---|---|
| Report client fingerprints for all traffic | Yes |
| Blank query values | No |
| Flush after this many buffered events | 1000 |
| Seconds between batches, at least | 10 |
| Max buffered events before dropping | 5000 |
| Connections a second each TMM fingerprints, at most | 30 |
| Sensor id reported as the event source | This device's hostname |

**Turning it off:** set *Report client fingerprints for all traffic* to
**No**. The iRule then holds no handshake and builds no event. Virtual
patching still runs on the Virtual Servers selected for it, and a closing
connection still fetches the rule set. Detaching the iRule stops both.

## After a 422

When the Shield API rejects a batch with 422, the iRule drops that batch, and
reads the answer:

- The answer names an unknown field (`extra_forbidden`): the iRule sends its
  older event shape for 24 hours.
- The answer has no readable body: the older shape for one hour.
- Any other 422: the shape stays. The iRule logs the first 200 characters of
  the answer.

![The iRule posts a new-shape batch. The Shield API answers 422 because the batch names an unknown field. The iRule sends the old shape for 24 hours, then the new shape again.](images/traffic-old-shape.svg)

The older shape carries the Virtual Server and the path without its query, in
`destination`. It has no host, query, TCP values, handshake time or session
hash. A full event still sends the `Host` header value.

## Blank query values

*Blank query values* empties every value in the query and in path parameters
(`;name=value`). A part with no clear name and value, such as `7f3a9c` or a
token that ends in `=`, is sent empty. The `&` separators stay. So
`/app;jsessionid=8F2A?7f3a9c&id=42` leaves as `/app;jsessionid=?&id=`.

Events already buffered when you switch it on leave as the iRule built them.

## What it cannot tell you

- **`ipAddress` is the TCP peer.** Behind a CDN or a proxy, you fingerprint
  that intermediary. Neither this iRule nor scoring reads `X-Forwarded-For`.
- **APM answers some requests itself.** Its own URIs (`/my.policy`, the logon
  pages) raise no `HTTP_REQUEST`, so most of an APM sign-in is not reported as
  traffic. [Sign-in events](sign-in-events.md) covers the sign-in itself.
- **HTTP/2 events have no status,** and the header order under HTTP/2 comes
  from the client's HPACK encoder.
- **A restart or a failover** loses the events still buffered.
