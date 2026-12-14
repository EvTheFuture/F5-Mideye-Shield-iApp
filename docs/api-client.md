# The API client

The iRules call the Shield API through HSSR (HTTP Super SIDEBAND Requester),
an iRule that sends HTTP requests from inside an iRule event.
[Architecture](architecture.md#what-leaves-the-device) lists every call.

## HSSR and the helper

- **Each call is synchronous.** The iRule event that makes the call waits for
  the answer.
- **A helper makes the connection.** The helper is a small internal Virtual
  Server. HSSR sends each call to it, and the helper makes the outgoing HTTPS
  connection to the API.
- **You choose the helper.** Choose *Install an HSSR helper for me*, or name an
  HSSR iRule and helper that this BIG-IP already runs. The installed objects
  (`MIDEYE_SHIELD_HSSR_<version>`, `MIDEYE_SHIELD_HSSR_helper` and
  `MIDEYE_SHIELD_HSSR_helper_vs`) belong to the Application Service. A
  reconfigure upgrades them, and deleting the service removes them. Do not
  point other applications at them.
- **Existing mode checks that they exist.** With *Use an existing HSSR
  helper*, the deploy stops when the HSSR iRule or the helper Virtual Server
  does not exist, and names the path. It also refuses a path inside this
  Application Service's own folder, because a reconfigure removes it. If the
  helper goes away after the deploy, the token request, the score request,
  the event flush, the sign-in report and the rule-set fetch log
  `the connect to HSSR helper Virtual Server <path> failed: check that it exists`.
- **The installed helper takes only sideband connections.** It is enabled on
  no VLAN, and it uses SNAT automap. Give it an IPv4 address, non-routable by
  preference (default `192.0.2.2`, port 9999). The form accepts any IP
  address, but the iApp creates the helper with the mask `255.255.255.255`.
  An IPv6 address is untested.
- **Use the helper that the iApp creates.** This repository documents and
  tests no requirement for a helper that you already run.
- **The helper uses TLS only for an `https://` URL.** Keep the *API Base URL*
  and the *API OAuth2 Token URL* on `https://`. With `http://`, the client
  secret and the token cross the network in clear.

## What a call costs

- **A new connection for each call.** The iApp keeps no connection open, so
  each call sets up TCP, then TLS, then sends the request: 3-4 round trips to
  the API (counted).
- **A DNS lookup for each call.** HSSR resolves the API's host name on every
  call, through the *DNS Server* setting or the BIG-IP's resolver. How long the
  lookup takes is unknown.
- **A token step before most calls.** The API needs a bearer token from the
  OAuth2 token server. The BIG-IP caches the token for its lifetime less
  *API Token Safeguard* (default 30 s). A token with no readable expiry counts
  as valid for 300 s, so the BIG-IP caches it for 270 s with the default
  safeguard (counted from the code). When no token is cached, one caller
  fetches it. The others poll for it for up to *API Timeout* plus one poll
  (2.6 s with the defaults, bound), then go on without a token. A 401 answer
  drops the cached token.
- **Redirects.** HSSR makes at most 7 requests for one call, so it follows at
  most 6 redirects (301, 302, 303 or 307). Each is a new request with its own
  timeouts. Whether the Shield API or a proxy on the way ever answers with a
  redirect is unknown.

## API Timeout

*API Timeout* (default 2500 ms) sets the timeouts of one HTTP request that
HSSR makes. W is *API Timeout* rounded up to whole seconds: 3 s with the
default.

| Part of one request | Timeout with the default |
|---|---|
| Connect to the helper | *API Timeout*: 2.5 s |
| Send the request headers | W: 3 s |
| Send the body (a `POST` only) | W: 3 s |
| Receive the answer | about W: 3 s |

- **The bound:** one request can wait up to about 11.5 s, or 8.5 s for a
  `GET` (bound).
- **In practice:** the connect and the sends go to the helper, a Virtual
  Server on the same BIG-IP, so they end at once. A request that the API does
  not answer waits about W = 3 s (estimated). In a lab run with the API not
  answering, a score call waited 3.0-3.1 s (measured).
- **Outside these timeouts:** the DNS lookup, each followed redirect, and the
  pause for a `Retry-After` header. HSSR pauses after a 503 answer, or a
  redirect, that carries the header. The first pause is at most 9 s with
  W = 3 s, and later ones are shorter. All of them together are at most 30 s
  (bound, from the code). Every bound in these pages assumes that no answer
  carries `Retry-After`. Whether the Shield API sends it is unknown.

The setting's label says "per HTTP request phase; sends and receive round up
to seconds", so it is not a limit for a whole call. A caller can wait for more
than one request:

| Caller | Requests | Bound | In practice (estimated) |
|---|---|---|---|
| A score lookup | a token request if none is cached, then the `GET` | 20 s | 2 W = 6 s |
| An events batch or a hit report | a token request if none is cached, then the `POST` | 23 s | 2 W = 6 s |
| A rule-set fetch | a token request if none is cached, then the `GET` | 20 s | 2 W = 6 s |
| A sign-in report | a token request if none is cached, the `POST`, and the resend without context after a 422 | 34.5 s | 3 W = 9 s |

With a cached token, the caller makes one request fewer:

- A score or rule-set fetch goes from 20 s to 8.5 s (bound).
- An events batch or a hit report goes from 23 s to 11.5 s (bound).
- A sign-in report goes from 34.5 s to 23 s (bound).
- In practice, each loses W = 3 s (estimated).

### Setting it for a far deployment

The Shield API is hosted in Sweden. A new connection for each call needs 3-4
round trips. From Australia, a round trip to Sweden is about 250-300 ms
(estimated). So a healthy score lookup can take 0.75-1.2 s from there,
before the API's own time (estimated).

1. Measure the lookup time from the BIG-IP, over a busy day. For example,
   time `curl -w '%{time_total}'` to the *API Base URL* from the BIG-IP's
   shell: like a call, it includes DNS, TCP and TLS. The counter
   `stat_api_fail` counts the lookups that got no score, and the lookups
   skipped while the API is marked down. [Scoring and
   blocking](scoring.md#statistics) says how to read it.
2. Set *API Timeout* well above the 99th percentile of that time. A lookup
   that runs out of time lets the connection in unscored, and marks the API
   down for *API Down Cache Time*.
3. Know the cost: a higher timeout lengthens the wait of a new address in an
   API outage. In a full outage a new address waits about W, for about W of
   every W + 5 s with the defaults (estimated). See
   [Scoring and blocking](scoring.md#in-an-api-outage).

## The certificate check

The helper checks the Shield API's certificate in two parts:

1. **The chain.** The installed helper's Server SSL profile,
   `MIDEYE_SHIELD_HSSR_serverssl`, verifies the chain against the BIG-IP CA
   bundle.
2. **The name.** `MIDEYE_SHIELD_CERT_CHECK`, on the helper, checks that the
   certificate names the host called: its DNS names, or its common name when it
   has none. On a mismatch it rejects the connection and logs an error, before
   any credential is sent. The caller then fails open.

The chain check alone accepts any publicly trusted certificate for any name,
and the token request carries the client secret. So both parts are needed.

- **The default:** *Check the Shield API certificate* is *Verify it against
  the BIG-IP CA bundle*. The iApp attaches `MIDEYE_SHIELD_CERT_CHECK` to the
  helper it installs.
- **Through a TLS-inspecting proxy:** turn the check off, and choose a Server
  SSL profile that verifies the proxy's certificate. With the check off, the
  iApp does not attach `MIDEYE_SHIELD_CERT_CHECK`. The default
  `/Common/serverssl` verifies neither the chain nor the name: the client
  secret would then go over an unverified connection.
- **With your own helper:** its own Server SSL profile decides, and the iApp
  attaches nothing to it. Attach `MIDEYE_SHIELD_CERT_CHECK` to that helper's
  Virtual Server yourself, after the helper iRule. Its Server SSL profile must
  verify the chain (`peer-cert-mode require` against a CA bundle). With a
  profile that requests no certificate, the check resets every call.

## The User-Agent header

Every call carries a `User-Agent` header that names the template version, the
sensor id and the platform, for example:

```
MideyeShield-iApp/1.0.6 (bigip1.example.com) BIG-IP/17.1.1.3-0.0.5 (apm; ltm)
```

Mideye sees which version runs where without asking the device.

- **Version and build** come from `tmsh show sys version` when the iApp is
  configured.
- **After an upgrade,** the iRule reads TMM's `osVersion` each time TMM starts.
  If it differs from the configured version, the header carries `osVersion`,
  with no build, until the next reconfigure. An `osVersion` that only leaves
  out the point release does not count as different.
- **Modules** are those provisioned at a level other than `none`, sorted and
  separated by `; `. A module provisioned later appears after the next
  reconfigure.

A part that cannot be read is left out. The modules are also left out when
they would take the header past 256 characters. In the header, the sensor id
keeps only letters, digits, spaces and `. _ : @ / -`, and at most 128
characters.
