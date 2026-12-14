# Trade-offs

Each design choice costs someone time, CPU or memory. Each entry below says:

- who waits or pays;
- the worst case;
- how often it happens;
- what happens on a failure;
- the alternative, and why it was not chosen;
- the evidence.

Every figure carries one of these labels:

| Label | Meaning |
|---|---|
| measured | Timed or counted on a BIG-IP in a lab run |
| counted | Counted from the code or from the test suite's events |
| bound | The most the code allows; not seen in a run |
| estimated | Worked out from outside figures; not measured |
| unknown | Not measured, and no bound is known |

W is *API Timeout* rounded up to whole seconds: 3 s with the default 2500 ms.
The defaults are used throughout. One request to the API waits about W in
practice (estimated), and up to about 11.5 s for a `POST`, or 8.5 s for a
`GET` (bound). [The API client](api-client.md#api-timeout) explains both
figures, and what lies outside them (a `Retry-After` pause).

## Fail open

- **Who pays:** you, in visibility. In an outage, with a wrong credential or
  with no path to the API, scoring stops. Nobody is refused for it. Only the
  log and the statistics counters show it.
- **Still refused in an outage:**
  - a blacklist match;
  - a cached denying score, kept up to 3600 s;
  - a virtual patching Block rule, when *Virtual Patching in Monitor Only* is
    No and the TMM still holds a rule set.
- **How often:** for every unscored client, for as long as the API fails.
- **Alternative:** fail closed. It would refuse every unscored client in an
  outage, every sign-in included.
- **Evidence:** counted from the code. Every path without a verdict allows: no
  score, the down mark, a timeout, a full queue and a script error.

## A score on a cache miss

- **Who waits:** the first connection from an address with no cached score.
  It fetches the score: a token call when no token is cached, then the lookup.
  Other connections from that address poll every 100 ms for up to 2.5 s, then
  go on unscored.
- **The worst case:** for the fetcher, a token request and the lookup: about
  2 W = 6 s (estimated), and up to 20 s (bound). 2.5 s for a poller (bound).
- **How often:** once for each address in 300 s, while the API answers. Each
  TMM keeps a copy, read again after 10 s, with no API call.
- **On failure:** the connection is allowed unscored, and the API is marked
  down for scoring for *API Down Cache Time* (5 s) on the whole box.
- **Alternative:** a call for every connection. Every connection would wait,
  and the API would take one call per connection.
- **Evidence:** on the API side, the score lookup took 1-15 ms at the median,
  2-897 ms at the 90th percentile and up to 903 ms at the 99th, over 9 lab runs
  (measured). These figures are the API's own time. The time from the BIG-IP,
  with DNS, TCP and TLS, is unknown.

## A new address in an API outage

This is the case where the API takes connections but never answers.

- **Who waits:** each new address, that is an address with no cached score,
  that arrives while a failed lookup is still waiting. The down mark is set
  only when that lookup returns. So every new address in that window makes
  its own lookup, and waits its own W from its arrival.
- **The worst case:** about W = 3 s for each new address (estimated), and up
  to 8.5 s (bound). About 6 s only when a slow token request answers and the
  lookup then hangs (estimated).
- **How often:** about 3 of every 8 s. The first lookup waits 3 s, then the
  down mark holds for 5 s. Lookups that start late in the window re-arm the
  mark when they return, so the cycle is 8-11 s. A new address waits in
  27-37.5% of the time (estimated). Addresses with a cached score never
  wait.
- **On failure:** after the wait, the connection is let in. Nothing is
  refused.
- **Alternatives rejected:**
  - *Skip the lookup while another is in flight,* and let new addresses in
    unscored. A connection torn down in the middle of a lookup can leave its
    mark behind for up to 6 s. So a client could switch off scoring for new
    addresses on a healthy API.
  - *A 1 s timeout while another lookup is in flight.* A network stall of over
    about 2 s would let new addresses in unscored on a healthy API. On a far
    deployment, a healthy lookup can take over 1 s. It also needed 2 more
    session-table commands for each new address.
- **What you can do:** set *API Timeout* from a measured lookup time. See
  [The API client](api-client.md#api-timeout).
- **Evidence:** a lab run with one address, one connection after another, and
  the lookup black-holed: 3 of 16 connections waited 3.0-3.1 s, the others
  16 ms at the median (measured). One address cannot show the concurrent case,
  so the 27-37.5% is estimated, not measured.

## Batches sent during a response

[The event buffer](event-buffer.md) explains why events leave in batches from a
closing connection.

- **Who waits:** normally nobody. A request waits when its response carries
  the flush. That happens when its TMM holds twice its share of the batch size
  (250 events on 8 TMMs, 500 on 4), or when the oldest event is 20 s old. A
  refused connection waits when the block batch is due.
- **The worst case:** about W = 3 s when the token is cached and the API does
  not answer, and about 2 W = 6 s with a slow token request (estimated). Up to
  23 s (bound).
- **How often:** at most once for each TMM and buffer per flush. In an outage,
  at most once for each TMM and buffer in each 30 s pause (bound). Under real
  keep-alive load: unknown.
- **On failure:** the batch is dropped and logged, and that TMM's buffer
  pauses. No client is refused.
- **Alternative:** a POST with each request would add an API call to every
  request. An iRule cannot start a timer to send in the background.
- **Evidence:** on a healthy API, a request that carried a batch of 103 events
  waited 186 ms. Over 3000 requests with one such flush, the slowest took
  1062 ms (measured). On the API side, the events POST took up to 1,073 ms at
  the 99th percentile (measured).

## The sign-in report pause

- **Who waits:** a user who signs in through an access policy with the
  Shield agents. The sign-in waits twice: for the score on a cache miss, and
  for the report of its outcome.
- **The worst case:** for the report, about W = 3 s in an outage, and about
  2 W = 6 s with a slow token request. About 3 W = 9 s only when a slow API
  answers 422 and the report goes again (estimated). Up to 34.5 s for the 3
  requests (bound). The score wait comes on top.
- **The pause:** a report that gets no answer (no token, or status 555 from
  HSSR) starts a pause on its TMM for *API Down Cache Time* (5 s). Reports on
  that TMM are not sent in the pause, and those sign-ins do not wait. So in an
  outage, the first report on each TMM waits once, then none for 5 s.
- **How often:** in an outage, a report on a TMM waits for about W of every
  W + 5 s (estimated). An answered report, with any status, starts no pause.
- **On failure:** the skipped reports are lost. `stat_signin_reports_skipped`
  counts them, and the log says so at most once every 10 seconds. A pause on a
  healthy API, after one failed report, loses that TMM's reports for 5 s.
- **Alternatives rejected:**
  - *Read the scoring down mark.* A failed score lookup says nothing of the
    event intake. Reading it would skip good reports, and an attacker who
    overloads scoring would hide their failed sign-ins. It would also save
    only each TMM's first wait.
  - *Buffer sign-in reports as batches are.* It needs a buffer, a flush and an
    ordering rule for a single-event report. The API's handling of a late
    `observedAt` is not measured.
- **Evidence:** the waits are estimated or bound, not measured. The pause
  adds one `call` to every reported sign-in and no session-table command
  (counted).

## The traffic budget

- **Who pays:** the BIG-IP's CPU, for each connection that traffic
  intelligence handles.
- **The cost:** 1.21 M CPU cycles more for each handled connection
  (0.83-1.98 M over the runs), and 149 k for a shed one (measured). At the
  default budget of 30 connections a second on each TMM, that is 1.48% of one
  core at 2,445 MHz (worked out from the measured figures). With the iApp, the
  lab BIG-IP handled 83.5% (79.2-87.2%) of the connections a second it handled
  without (measured).
- **How often:** for each handled connection. Past the budget, a connection is
  shed and costs only the 149 k.
- **On failure:** none. Under load, Shield receives fewer events, from repeat
  clients first.
- **Alternative:** without a budget, a flood of new clients would make every
  TMM parse every handshake. Scoring and virtual patching never read the
  budget, so a flood does not get through unscored.
- **Evidence:** as labelled above. The capacity figure comes from one lab
  BIG-IP; another platform can differ (unknown).

## Memory

- **Who pays:** TMM memory.
- **The event buffers:** a traffic event is at most 8192 bytes. So the default
  cap of 5000 holds at most 40.96 MB across the box, 10.24 MB a TMM on 4 TMMs
  (bound). A full browser event is 873 bytes and a slim one 377, and four
  slim events to one full one average 476 bytes. At that size, the cap holds
  about 2.4 MB (counted: `tclsh tests/test_event_bounds.tcl` prints the two
  sizes).
- **The caches on each TMM:** the score copies, the allow marks and the
  traffic intelligence marks are each emptied at 10,000 entries (counted from
  the code).
- **Each open connection:** 13.3-13.8 KB in total with the iApp, about 2-9 KB
  more than a plain Virtual Server (measured). The difference varied between
  runs.
- **The session table:** a score entry lasts 300 s, or 3600 s when it denies.
  The number of entries is not capped. Their memory in a flood of new
  addresses is unknown.
- **Alternative:** one buffer for the box in the session table, as in iApp
  1.0.5. It costs session-table commands for each event. See
  [The event buffer](event-buffer.md#one-buffer-per-tmm).

## Commands that reach other TMMs

- **Who pays:** the connection whose event runs a session-table command. Such a
  command can wait for another TMM.
- **How often:** none on the path that buffers an event. The once-a-second
  housekeeping on each TMM runs up to 60 of them for the counters (counted: 27 counters plus 3 for allows by the repeat-allow shortcut, each with a `table add` and a `table incr`), plus the
  hit-report window write. Others run once for each new client or network
  (counted).
- **The cost of one command:** unknown.

## The rule set and the hit reports

- **Who waits:** nobody. Each TMM fetches the rule set from a closing
  connection, after the client has gone. A hit report goes the same way.
- **The worst case:** a token request and the fetch or the report: about
  2 W = 6 s for that closing connection (estimated), and up to 20 s for the
  fetch or 23 s for the report (bound). A rule-set body is at most 655,360
  bytes (bound).
- **How often:** each TMM fetches every 300 s plus 0-60 s of jitter, with
  `If-None-Match`, so an unchanged set costs a 304. The API receives one fetch
  for each TMM. One TMM sends each 5-minute hit report.
- **On failure:** a TMM keeps the set it holds until it expires. TMMs can hold
  different versions for one interval.
- **Alternative:** one fetch for the box, shared through the session table.
  Every check would then pay a session-table lookup.
- **Evidence:** the CPU time to parse a large rule set is unknown.

## Open questions

- The new-address wait with many addresses at once in an outage is not
  measured. One address was.
- The time of a lookup from the BIG-IP, with DNS, TCP and TLS, is not measured.
  Only the API's own time is.
- From Australia, a round trip to the API is about 250-300 ms (estimated).
- How often a request carries a flush under real keep-alive load is unknown.
- The cost of one session-table command, and the CPU time to parse a large
  rule set, are unknown.
