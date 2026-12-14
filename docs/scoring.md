# Scoring and blocking

`MIDEYE_SHIELD_CONNECTION` and `MIDEYE_SHIELD_APM` check each client address
against Shield. Both call the same check in `MIDEYE_SHIELD_COMMON`. The name
of the deployed rule ends in the version of the iApp, such as
`MIDEYE_SHIELD_COMMON_1_0_8`. `tmsh list ltm rule` shows it.

## Where the check runs

- **`MIDEYE_SHIELD_CONNECTION`** checks the address in `CLIENT_ACCEPTED`,
  before any application data is exchanged. It rejects the connection only
  when the check answers 0. An error in the check allows the connection.
- **`MIDEYE_SHIELD_APM`** checks the address when the access policy reaches
  the `MIDEYE_SHIELD-VALIDATE_IP` agent. It sets
  `session.custom.shield.allow` to 0 or 1, and to 1 on an error. Your policy
  branches on it: see [Sign-in events](sign-in-events.md#the-access-policy).

## The order of the check

1. *Bypass Scoring* is Yes: allow.
2. The address is in the `MIDEYE_SHIELD_BLACKLIST` data group: refuse. The
   blacklist wins over the whitelist.
3. The address is in the `MIDEYE_SHIELD_WHITELIST` data group: allow.
4. Get the score (below). No score: allow.
5. The score is at or above *Hard Deny Threshold*: refuse.
6. The score is at or above *Warn Threshold*: allow, and log a warning.
7. Otherwise: allow.

In *Dry Run Mode*, a refusal at step 2 or 5 is logged as
`DRY RUN - Would have denied`, and the address is allowed.

## The score cache

- The session table holds each score for the whole BIG-IP. A score lives for
  *Connection Score Cache Time* (default 300 s). A score at or above *Hard
  Deny Threshold* lives for *Deny Score Cache Time* (default 3600 s).
- Each TMM keeps a copy, and reads the table again after *Login Score Cache
  Time* (default 10 s). So a fresher score, or a lowered threshold, reaches
  every TMM within that time.
- An APM sign-in uses a score no older than *Login Score Cache Time*. An older
  one counts as a miss, and the BIG-IP asks Shield again. A denying score is
  used whatever its age.
- On a miss, one connection per address fetches the score for the whole
  BIG-IP. The other connections from that address wait for its answer.

## Who waits for a score

Only a cache miss waits. W below is *API Timeout* rounded up to whole seconds:
3 s with the default 2500 ms.

| Who | Waits | Evidence |
|---|---|---|
| The fetcher: the first connection from the address | For a token request, if no token is cached, and the score request. About 2 W = 6 s at most, and never more than 20 s. | Estimated; 20 s is a bound |
| The other connections from the address | They poll every *Pending Poll Interval* (100 ms) for at most *API Timeout* (2.5 s). Then they pass unscored. | Bound |
| Connections past *Max Connections per IP Polling for a Score* (10, the fetcher included) | They poll too, each poll twice as long as the last, for at most 2.5 s in all. | Bound |
| A healthy API | Answers a score request in 1-15 ms at the median and 2-897 ms at the 90th percentile, on the API side. The time from the BIG-IP is longer. | Measured on the API side only |

## In an API outage

- A fetch that gets no score marks the API down for the whole BIG-IP for *API
  Down Cache Time* (default 5 s). While the mark holds, a miss is allowed at
  once, without a call.
- The mark is set only when the failed call returns. In a full outage, where
  the API takes connections but never answers, a new address waits about W =
  3 s. This happens for about 3 of every 8 s: the first lookup's 3 s, then the
  5 s mark (estimated, not measured for many addresses). In a lab run with one
  address, 3 of 16 connections waited 3.0-3.1 s (measured).
- Each new address that arrives during those 3 s also fetches, and waits its
  own W. After the wait, the connection is allowed. Addresses with a cached
  score never wait.
- A blacklisted address and a cached denying score are still refused.

[Trade-offs](trade-offs.md#a-new-address-in-an-api-outage) explains why the
iApp does not shorten this wait. [The API client](api-client.md#api-timeout)
explains how to set *API Timeout* for a far deployment.

## Block reports

When *Report Blocked Connections to Shield* is Yes, each refused connection
adds one event to the block buffer. Nothing is reported in *Dry Run Mode*. The
event carries:

- the client address and the time;
- the reason: `score_hard_deny` or `blacklist`;
- the name of the Virtual Server that refused the connection
  (`enforcedBy.id`).

- The refusing connection sends the batch when it is due, and waits for that
  call. A closing connection on `MIDEYE_SHIELD_CONNECTION` or
  `MIDEYE_SHIELD_APM` sends it too.
- A report never changes whether a connection is refused.
- [The event buffer](event-buffer.md) explains when a batch is due and what
  happens on a failure.

## Statistics

`MIDEYE_SHIELD_COMMON::GET_STATS` returns the counters, for example the cache
hits and misses, the refusals, and the connections allowed because no score
came. The counters stay on the device.

No tool or page reads them for you. Call `GET_STATS` from an iRule of your
own. The path names the Application Service's folder, here `<service>` in
`/Common`. The rule name ends in the iApp version, with the dots written as
underscores, such as `MIDEYE_SHIELD_COMMON_1_0_8`. The name changes at every
upgrade. Remove the call before an upgrade, and add it back with the new name as
part of the upgrade. BIG-IP deletes the old rule even while your iRule still
calls it, and each connection that then reaches the call is reset.

```tcl
foreach { K V } [call /Common/<service>.app/MIDEYE_SHIELD_COMMON_<version>::GET_STATS] {
    log local0.info "$K $V"
}
```

The lines go to `/var/log/ltm`. Each TMM adds its counts once a second, so a
figure can be up to a second late. A TMM's last second waits for that TMM's
next connection.

- `stat_api_fail` counts the score requests that got no score, and the
  lookups skipped while the API is marked down.
- `stat_allowed_apifail` counts the connections allowed without a score.
