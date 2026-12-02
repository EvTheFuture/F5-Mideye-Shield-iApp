# The event buffer

Two kinds of event go to Shield in batches:

- **Traffic events** from `MIDEYE_SHIELD_TRAFFIC`, one per reported request.
- **Block reports** from `MIDEYE_SHIELD_CONNECTION` and `MIDEYE_SHIELD_APM`,
  one per refused connection.

Each has its own buffer, and each TMM keeps its own copy of both, in
`static::` variables. A sign-in report does not go through a buffer: it is one
POST, see [Sign-in events](sign-in-events.md).

## Why batches leave from a closing connection

Each request adds its event to its TMM's buffer and goes on. A closing
connection sends the batch when it is due.

- **Why:** HSSR, the sideband that calls the API, is synchronous: the iRule
  event that sends waits for the answer. The iRules start no timer, so work
  runs only inside a connection's events. A closing connection has finished,
  so nobody waits for its call.
- **Who waits:** normally nobody. A connection that stays open (keep-alive,
  HTTP/2, a websocket) may not close for a long time. So a request sends the
  batch during its response when the TMM's buffer backs up (below). That one
  request waits for the call. A refused connection sends a due block batch
  before it is closed, and the refused client waits for it.
- **The worst case:** a token request, when no token is cached, then the
  POST: about 2 W = 6 s with the default *API Timeout* (estimated), and up to
  23 s (bound). With a cached token and an API that never answers: about
  W = 3 s (estimated). [The API client](api-client.md#api-timeout) explains
  the figures. In a lab run on a healthy API, a request that carried a batch
  of 103 events waited 186 ms. Over 3000 requests with one such flush, the
  slowest took 1062 ms (measured).
- **How often:** one flush at a time on each TMM and buffer. At the default
  traffic budget, a TMM makes at most 60 traffic events a second. So on 8 TMMs
  a request's count trigger (250 events) fires at most once every 4.2 s on a
  TMM (bound). How often it fires under real keep-alive load is unknown.
- **On failure:** the batch is dropped and logged, and that TMM's buffer pauses
  (below). A report never changes whether a client is served.
- **The alternative:** a POST with each request. It adds an API round trip to
  every request, and a slow API would slow every request. A timer would avoid
  the inline case, but an iRule cannot start one.

![Two timelines of three requests. With a POST for each request, the client waits after every request while its event goes to the Shield API. With the chosen design, each request buffers its event and goes on without waiting. After the connection closes, one POST sends the batch and nobody waits for it.](images/batch-on-close.svg)

W is *API Timeout* rounded up to whole seconds: 3 s with the default 2500 ms.

## When a batch is due

The batch size and the cap are for the whole BIG-IP. Each TMM takes its share,
rounded up. The interval is not divided: it applies on each TMM.

| Default setting | 4 TMMs | 8 TMMs |
|---|---|---|
| Batch size 1000 | 250 a TMM | 125 a TMM |
| Buffer cap 5000 | 1250 a TMM | 625 a TMM |
| Flush interval 10 s | 10 s on each TMM | 10 s on each TMM |

A buffer is **due** when it holds its share of the batch size, or when the
interval has passed since its last flush.

- **A closing connection** sends a due batch. Every close checks, so the last
  part of a batch goes out once traffic quiets down.
- **"Due" counts from the last flush,** not from the oldest event. A lone event
  after a quiet spell leaves with its own close. An event that arrives within
  the interval of a batch waits for the next close on its TMM, however late.
- **A request sends the batch during its response** when its TMM holds twice
  its share of the batch size (at most half its share of the cap), or when the
  oldest event is twice the interval old. With the defaults on 8 TMMs, that is
  at 250 events or at an event 20 s old.
- **A refused connection** sends the block batch when it is due, so a lone
  block does not wait for the next close.
- **`MIDEYE_SHIELD_CONNECTION`'s close** reads the block buffer only after the
  once-a-second housekeeping on its TMM has found it due. So a lone block report
  can wait up to a second longer, or until a new connection reaches that TMM.

No timer runs. A restart or a failover loses what the buffers hold. That is
telemetry: it never changes a verdict.

## Limits

- **One batch** is at most 1000 events and 921,600 bytes. The rest waits for
  the next flush.
- **At the cap,** a new event is dropped and counted. The next flush logs
  `buffer full, dropped N event(s) since the last flush`. No request is
  touched.
- **Memory:** a traffic event is at most 8192 bytes. So the default cap of
  5000 holds at most 5000 × 8192 bytes = 40.96 MB across the box. On 4 TMMs,
  a TMM's share of 1250 holds at most 10.24 MB (bound).
- **A typical size:** for a browser request, a full event is 816 bytes and a
  slim one 320 (counted: `tclsh tests/test_event_bounds.tcl` prints both).
  Four slim events to one full one average 419 bytes, so the cap holds about
  2.1 MB of them (counted).

## On failure

| What happens | Result |
|---|---|
| No API token | The batch stays. The buffer pauses. |
| The POST gets a status that is not 2xx, or no answer | The batch is dropped and logged (`dropped N event(s) -> ...; backing off`). The buffer pauses. A dropped batch is never sent again. |
| A 422 on traffic events that names an unknown field | As above, and the iRule sends its older event shape for 24 hours. A 422 with no readable body: for an hour. See [Traffic intelligence](traffic-intelligence.md#after-a-422). |

The pause lasts *Event Report Retry After* (default 30 s, at most 60 s). It
holds for one TMM and one buffer, and starts when the failed call returns. So
in an outage, each buffer on each TMM makes one call, waits for it (about
2 W, estimated), pauses for 30 s, and repeats. While it pauses, nothing is
due.

A reporting failure never marks the API down for scoring.

Each batch carries an `Idempotency-Key` header (`events-` and 32 hex
characters, new for every batch). So the API does not drop a second batch with
the same content in the same second.

## The settings

The form has the same three settings in two sections: *Blocked-connection
reporting* for the block buffer, and *Traffic Intelligence* for the traffic
buffer.

| Setting | Default | Applies |
|---|---|---|
| Flush after this many buffered events (N) | 1000 | For the whole box |
| Seconds between batches, at least (T) | 10 | On each TMM |
| Maximum buffered events before dropping | 5000 | For the whole box |

For each of them, 0, a value below 1 or a value that is not a whole number
means the default, not "no limit".

- *Report Blocked Connections to Shield* (default Yes) turns block reports on
  or off.
- *Event Report Retry After* (default 30 s) sets the pause after a failure,
  for both buffers. A value over 60 is used as 60.

## One buffer per TMM

Up to iApp 1.0.5, one buffer in the session table served the whole BIG-IP.
Now each TMM keeps its own.

- **Cost per event:** no session-table command. In 1.0.5, each event cost
  several, and each could wait for another TMM.
- **Order:** kept within a TMM, not across TMMs. A client's JA4-only events
  need its full event first. Other TMMs mark the client only after the API
  accepts that full event, so no order across TMMs is needed.
- **Upgrade:** after a traffic flush that the API accepts, a TMM moves part of
  the old shared traffic buffer into its own, up to 1000 events at a time. It
  stops when its own buffer is due, and never flushes.
- **Rollback:** iApp 1.0.5 does not read the per-TMM buffers, so what they
  hold is lost.

[Trade-offs](trade-offs.md) gives the measured cost of the buffering.
