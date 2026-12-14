# Architecture

The iApp puts Mideye Shield IP reputation in front of BIG-IP Virtual Servers.
This page shows the parts, what runs during a connection, and every call that
leaves the device. Each part has its own page; [Trade-offs](trade-offs.md)
gives the cost of each design choice.

## The parts

![The client connects to the Virtual Servers you protect, where you attach the CONNECTION, APM and TRAFFIC iRules. They call the COMMON, VPATCH and FILTER libraries, which keep per-TMM state in static:: variables and shared state in the session table. The libraries call HSSR, and the caller waits while a helper Virtual Server sends the call over HTTPS. The iApp attaches HSSR_helper and a Server SSL profile to the helper it installs, and CERT_CHECK when the certificate check is on. Mideye Shield answers through the Shield API (score, events, rule set, hit reports) and an OAuth2 token server.](images/architecture-parts.svg)

1. **Client.** It opens a TCP connection, then TLS and HTTP, or an APM sign-in.
2. **Virtual Servers you protect.** You attach three iRules:
   - `MIDEYE_SHIELD_CONNECTION` scores each connection:
     [Scoring and blocking](scoring.md).
   - `MIDEYE_SHIELD_APM` gates a sign-in and reports its outcome:
     [Sign-in events](sign-in-events.md).
   - `MIDEYE_SHIELD_TRAFFIC` reports client fingerprints:
     [Traffic intelligence](traffic-intelligence.md). On the Virtual Servers
     selected in the iApp, it also runs [virtual patching](virtual-patching.md).
3. **Libraries.** The other iRules reach them with `call`. You never attach
   them.
   - `MIDEYE_SHIELD_COMMON`: scoring, the score cache and the API token.
   - `MIDEYE_SHIELD_EVENT_BUFFER`: the event buffers.
   - `MIDEYE_SHIELD_VPATCH`: the rule set, the breaker and the hit reports.
   - `MIDEYE_SHIELD_FILTER`: the request check. Its only event is a
     `RULE_INIT`, so an attached copy does nothing.
   - `MIDEYE_SHIELD_TRAFFIC_LIB`: the ClientHello parsing, the fingerprints and
     the event building for `MIDEYE_SHIELD_TRAFFIC`.
   - `MIDEYE_SHIELD_CERT_CHECK_LIB`: the certificate name check for
     `MIDEYE_SHIELD_CERT_CHECK`.
   - **Names:** each library name ends in the version of the iApp, such as
     `MIDEYE_SHIELD_COMMON_1_0_8`. The names change with each version, so an
     upgrade never runs an old proc body.
   - `MIDEYE_SHIELD_SETTINGS` is not a library. It has no version in its name,
     no procs, and only a `RULE_INIT` that holds your settings.
   - State: a BIG-IP runs several TMMs (Traffic Management Microkernels), and
     each TMM handles its share of the connections. A `static::` variable is
     an iRule variable that each TMM holds its own copy of, so a read costs no
     lookup. The session table, which the `table` command reads and writes, is
     shared by every TMM, so a command on it can wait for another TMM.
4. **Sideband.** HSSR sends each API call through a helper Virtual Server,
   and the iRule event that calls waits for the answer. The certificate check,
   `MIDEYE_SHIELD_CERT_CHECK`, runs on the helper when the check is on:
   [The API client](api-client.md).
5. **Shield API.** Scores, events, the rule set and hit reports.
6. **Token server.** OAuth2 client credentials give the bearer token for the
   Shield API.

## A connection's life

| Event | What runs | Waits for Shield |
|---|---|---|
| `CLIENT_ACCEPTED` | `MIDEYE_SHIELD_CONNECTION` scores the address (`MIDEYE_SHIELD_COMMON::VALIDATE_CONNECTION`), and rejects it when the check answers 0. `MIDEYE_SHIELD_TRAFFIC` counts the connection against its budget. It then holds the handshake to read the ClientHello, or sheds the connection. | On a score cache miss. A refused connection also sends the block batch when it is due. |
| `CLIENT_DATA` | `MIDEYE_SHIELD_TRAFFIC` parses the ClientHello, computes JA3 and JA4, and releases the handshake. | No |
| `HTTP_REQUEST` | `MIDEYE_SHIELD_TRAFFIC` runs at priority 100, before any iRule at the default priority. It builds the event. On a selected Virtual Server it then checks the request against the rule set, and answers 403 to a Block match. It holds an HTTP/1.x event for the response, and buffers any other at once. | Only when a request sends the batch (below) |
| `ACCESS_POLICY_AGENT_EVENT` | `MIDEYE_SHIELD_APM`: the `MIDEYE_SHIELD-VALIDATE_IP` agent scores the address (`MIDEYE_SHIELD_COMMON::VALIDATE_LOGIN`). The `MIDEYE_SHIELD-REPORT_AUTH_RESULT` agent sends the outcome (`MIDEYE_SHIELD_COMMON::REPORT_AUTH_RESULT`). | Yes: a score on a cache miss, and the sign-in report (paused after a report that got no answer) |
| `HTTP_RESPONSE` | `MIDEYE_SHIELD_TRAFFIC` adds the status to the event it held, and buffers it. | Only when a request sends the batch |
| `CLIENT_CLOSED` | `MIDEYE_SHIELD_CONNECTION` and `MIDEYE_SHIELD_APM` send the block batch when it is due. `MIDEYE_SHIELD_TRAFFIC` sends its batch when due. It also fetches the rule set when due and, when a Virtual Server on the device is selected, sends a due hit report. These two run also with traffic reporting off. | Yes, but the client has gone |

So a live connection waits for Shield in these places:

- a score on a cache miss;
- the APM agents;
- a request whose response sends the traffic batch, because connections do
  not close often enough;
- a refused connection that finds the block batch due.

[The event buffer](event-buffer.md) says when a batch is sent during a
response. That request waits about 6 s at most in practice (estimated), and up
to 23 s (bound). [The API client](api-client.md#api-timeout) gives the
figures.

![A timeline of one connection. At CLIENT_ACCEPTED the client is held while the BIG-IP fetches a score, on a cache miss only, and a refused connection is held while it sends a due block batch. CLIENT_DATA and HTTP_REQUEST do not wait. At ACCESS_POLICY_AGENT_EVENT the APM iRule holds the client for a score and for the sign-in report, which is paused after a report that got no answer. HTTP_RESPONSE waits only when the batch is sent during the response because closes cannot keep up. After CLIENT_CLOSED, when the client has gone, the BIG-IP sends what is due: the block batch, the events batch, the rule-set fetch and the hit report.](images/connection-timeline.svg)

## What leaves the device

Every call goes through HSSR and the helper Virtual Server. Paths are relative
to the *API Base URL*. A call can first need a token request, and a sign-in
report can go twice. So a caller waits for up to 3 requests.
[The API client](api-client.md#api-timeout) gives each wait.

| Call | Request | Sent from | On failure |
|---|---|---|---|
| Token | `POST` to the *API OAuth2 Token URL*, client credentials | `MIDEYE_SHIELD_COMMON::_GET_VALID_TOKEN`, when no cached token is left. One caller fetches; the others wait for its token. | The caller goes on without a token, as the rows below say. A 401 on any call drops the cached token. |
| Score | `GET /ips/<address>` | `MIDEYE_SHIELD_COMMON::_FETCH_AS_FIRST`, on a cache miss | The connection or sign-in is allowed. The API is marked down for scoring for *API Down Cache Time*. |
| Events | `POST /ips/events`, one batch of block events or of traffic events | `MIDEYE_SHIELD_EVENT_BUFFER::_FLUSH_EVENTS`, when a buffer is due | The batch is dropped and logged, and that TMM's buffer pauses. Without a token the batch stays. See [The event buffer](event-buffer.md#on-failure). |
| Sign-in report | `POST /ips/events`, one event | `MIDEYE_SHIELD_COMMON::REPORT_AUTH_RESULT` | Logged, never retried. After a 422 it goes once more, without the client context. After a report that got no answer, that TMM sends none for *API Down Cache Time*. See [Sign-in events](sign-in-events.md#when-the-api-does-not-answer). |
| Rule set | `GET /virtual-patching/rule-set?sourceId=<sensor id>&capabilities=<list>`, with `If-None-Match` | `MIDEYE_SHIELD_VPATCH::REFRESH_RULE_SET`, when this TMM's fetch is due | The TMM keeps the set it holds until that set expires. |
| Hit report | `POST /virtual-patching/reports` | `MIDEYE_SHIELD_VPATCH::CLAIM_AND_SEND_DUE_REPORT`. One TMM claims each ended 5-minute window. | The window is counted as lost. A 403, 404 or 422 pauses reports for an hour. |

What the calls carry about this device and its clients:

- **Every call:** a `User-Agent` header with the template version, the sensor
  id, the BIG-IP version and the provisioned modules. See
  [The API client](api-client.md#the-user-agent-header).
- **A block event:** the client address, the time, the reason, and the name
  of the Virtual Server that refused the connection (`enforcedBy.id`). See
  [Scoring and blocking](scoring.md#block-reports).
- **A traffic event:** see
  [Traffic intelligence](traffic-intelligence.md#what-leaves-the-device).
- **A sign-in event:** see
  [Sign-in events](sign-in-events.md#what-the-event-carries).
- **The rule-set fetch:** the sensor id (`sourceId`) and the condition types
  that this iRule can check (`capabilities`). See
  [Virtual patching](virtual-patching.md#the-rule-set).
- **A hit report:** see [Virtual patching](virtual-patching.md#hit-reports).

A reporting failure never marks the API down for scoring.

## Design choices

| Choice | Instead of | Read more |
|---|---|---|
| Fail open: every path without a verdict allows | Refusing every unscored client in an outage | [Trade-offs](trade-offs.md#fail-open) |
| A score cache with one fetcher per address | A call for every connection | [Scoring and blocking](scoring.md#the-score-cache) |
| Events in batches, sent from a closing connection | A POST with each request | [The event buffer](event-buffer.md) |
| One event buffer per TMM | One buffer for the box in the session table (iApp 1.0.5) | [The event buffer](event-buffer.md#one-buffer-per-tmm) |
| Traffic intelligence sheds load; scoring never does | Parsing every handshake in a flood | [Traffic intelligence](traffic-intelligence.md#the-budget) |
| Each TMM fetches its own rule set; a breaker demotes a rule | One fetch for the box, read through the session table | [Virtual patching](virtual-patching.md) |
| Settings in `static::` variables | A data group or the session table, which costs a lookup per check | Below |

**Settings in `static::` variables.** The iApp writes your answers into the
`RULE_INIT` of `MIDEYE_SHIELD_SETTINGS`, one `static::MIDEYE_SHIELD_*` variable
each. Each TMM reads its own copy, with no lookup. The names are global on the
BIG-IP, so a second Application Service would overwrite the first one's
settings. The template refuses a second one.
