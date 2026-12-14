# Sign-in events

`MIDEYE_SHIELD_APM` does two things in an access policy. It gates the sign-in
on the address's score, and it reports the sign-in outcome to Shield. Shield
uses the outcomes to improve its scores.

## The access policy

Add two iRule Event agents. The header of `iRules/MIDEYE_SHIELD_APM.tcl` shows
where they go.

1. **`MIDEYE_SHIELD-VALIDATE_IP`, before the logon page.** It sets
   `session.custom.shield.allow`: 1 allows, 0 denies, and an error sets 1.
   Branch on `!= 0`, as the [README](../README.md#installing) shows. An unset
   variable then proceeds, so a detached iRule never locks users out.
2. **A *Variable Assign* agent, after authentication.** It sets:
   - `session.custom.shield.reason`: one of `success`,
     `failed_second_factor`, `invalid_password` or `user_not_found`. Without a
     reason, the iRule reports nothing and logs an info message.
   - `session.custom.shield.method`, for a success: one of `password_only`,
     `password_sms_otp`, `password_totp`, `password_push`,
     `password_hardware_key`, `password_email_otp`, `password_eid`,
     `client_certificate`, `passwordless_eid`, `passwordless_fido2`,
     `passwordless_magic_link`, `sso_saml`, `sso_oidc` or `other`. The API
     refuses any other value. An unset method is reported as `unknown`.
3. **`MIDEYE_SHIELD-REPORT_AUTH_RESULT`, after the *Variable Assign* agent.**
   It sends the outcome.

The sign-in waits at both iRule agents: for a score on a cache miss, and for
the report. [Scoring and blocking](scoring.md#who-waits-for-a-score) gives the
score wait. The report wait is [below](#when-the-api-does-not-answer).

## What the event carries

- The outcome (`reason`), and the method on a `success` only.
- A salted hash of the username: SHA-512 over *Username Salt* and the
  username with its ASCII letters in lower case. The username itself never
  leaves the device. The salt stays the same across reconfigures. An upgrade
  from 1.0.6 or earlier makes a new salt once, unless the GUI shows **Keep it**
  for the earlier salt, or *Username Salt* is set in the form:
  [The Username Salt](deploying.md#the-username-salt).
- The enforcing server's name, as APM's `session.server.network.name` gives
  it, when it is set (`enforcedBy`).
- The client context below. Each value is left out when it is not known.

| Context | Values | Source |
|---|---|---|
| `tlsContext` | `ja4`, `ja3`, `version`, `alpn` | The connection variables of `MIDEYE_SHIELD_TRAFFIC`. Missing when that iRule is not on the Virtual Server, when traffic reporting is off, or when the traffic budget shed the connection. |
| `tlsContext` | `cipherSuite` | `SSL::cipher name` |
| `tcpContext` | `ttl` | `IP::ttl` |
| `httpContext` | `userAgent` | `session.user.agent`. Edge Client sets none (F5 bug ID936061), so its events have no `httpContext`. |
| `destination` | `application.id` | `virtual name`: the full path of the Virtual Server the sign-in came through, such as `/Common/vs_portal`, up to 256 characters. The traffic events of that Virtual Server carry the same id. `enforcedBy` still names the host the client used. |
| the event | `sessionHash` | The first 16 bytes of SHA-256 over `ACCESS::session sid`, as 32 lower-case hex characters. The traffic events of the same session carry the same key, from the `MRHSession` cookie. Missing when the session ID cannot be read or is not all hex digits. The session ID itself is never logged or sent. |

An access policy cannot read request headers, so the sign-in event has no
header names. Nor has it `tcpContext.rttMs` or `tlsContext.handshakeMs`:
APM's own URIs raise no `HTTP_REQUEST`, so the logon connection is never
timed. The traffic events of the same session carry both, linked by
`sessionHash`.

## After a 422

If the Shield API answers 422 to an event with client context, the iRule logs
a warning. It then sends the same sign-in once more, without the context,
`sessionHash` and `destination`.

- If the API accepts the resend, the iRule sends sign-in events without the
  context for the next hour.
- If the resend fails too, the hour does not start, and each later sign-in
  costs two POSTs.

A sign-in outcome is never lost because of the context.

## When the API does not answer

The report is one POST, sent while the sign-in waits, and a second POST after
a 422 (above). Each report carries an `Idempotency-Key` header (`signin-` and
32 hex characters), the same on the resend. A failed report is logged and
never retried.

A report waits for up to 3 requests: a token request when no token is cached,
the POST, and the resend after a 422. W is *API Timeout* rounded up to whole
seconds (3 s with the default). So a report waits about 3 W = 9 s at most
(estimated), and never more than 34.5 s (bound).
[The API client](api-client.md#api-timeout) explains the figures. In an
outage:

- A report that gets no answer starts a pause on its TMM. No answer means no
  token, status 555, which HSSR returns for a timeout or a send or receive
  failure, or a status that is not a number.
- For *API Down Cache Time* (default 5 s) after that, the TMM does not send
  sign-in reports. Those sign-ins wait for nothing, and are not reported.
  `stat_signin_reports_skipped` counts them, and the log says so at most once
  every 10 seconds.
- So in an outage the first report on each TMM still waits once before its
  pause starts.
- A report that the API answered, with any status, starts no pause.
- The scoring down mark does not stop sign-in reports: a failed score lookup
  says nothing of the event intake. A failed report never marks the API down
  for scoring.

[Trade-offs](trade-offs.md#the-sign-in-report-pause) gives the reasons and the
alternative.
