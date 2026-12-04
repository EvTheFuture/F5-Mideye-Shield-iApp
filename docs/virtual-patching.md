# Virtual patching

Virtual patching checks each HTTP request against a rule set that Shield
publishes. `MIDEYE_SHIELD_TRAFFIC` runs the check, on the Virtual Servers you
select. `MIDEYE_SHIELD_VPATCH` holds the rule set, and
`MIDEYE_SHIELD_FILTER` does the matching. You attach neither library.

By default the check only counts matches: *Virtual Patching in Monitor Only*
is Yes.

Virtual patching reduces exposure until the vendor's fix is applied. It does
not replace the fix. It is not a WAF: it matches a short list of rules and can
only refuse a request.

![The client sends a request to the BIG-IP Virtual Server, where MIDEYE_SHIELD_TRAFFIC checks it in HTTP_REQUEST. A request that matches a Block rule gets a 403; otherwise it passes to the application. Nothing is refused while Monitor Only is Yes. The BIG-IP fetches the rule set from the Shield API over TLS, every 300 s plus up to 60 s of jitter. A fetch starts when a connection closes and the set is due. The set has no signature in this version. The BIG-IP sends hit reports with counts per rule and source address, and no path, query, header or body.](images/virtual-patching.svg)

## Turning it on for a Virtual Server

1. In the Application Service, choose **Reconfigure**, or fill in the form when
   you deploy.
2. In the Virtual Patching section, select the Virtual Server under *Virtual
   Servers with Virtual Patching*. The list shows every Virtual Server with an
   HTTP profile, from each partition your account can read, grouped by folder.
   A Virtual Server marked *(TRAFFIC not attached)* does not have
   `MIDEYE_SHIELD_TRAFFIC` attached yet.
3. Choose **Finished**.
4. Attach `MIDEYE_SHIELD_TRAFFIC` to the Virtual Server, if it is not attached
   yet.

Virtual patching starts on a Virtual Server when it is selected and has
`MIDEYE_SHIELD_TRAFFIC` attached. The order does not matter, and no second
reconfigure is needed. The check runs on every request of the Virtual Server,
also on a connection that the traffic budget shed.

The line *Virtual Server list* above the list starts with the outcome: how
many Virtual Servers the list shows and how many have `MIDEYE_SHIELD_TRAFFIC`
attached, or why the list is short or empty. Open the line to read all of it.
It names:

- a partition that could not be read, with the error;
- a read that failed, with the error;
- no Virtual Server with an HTTP profile.

A Virtual Server selected earlier stays selected when the list no longer
shows it, for example when your account cannot read its partition.

| Field | Default |
|-------|---------|
| *Virtual Server list* | none: it only shows what the list below holds |
| *Virtual Servers with Virtual Patching* | none selected |
| *Virtual Patching in Monitor Only* | Yes: matches are counted, no request is refused |
| *Turn Off Virtual Patching* | No |

## Turning it off

Turning off traffic reporting does not stop virtual patching. To stop it,
deselect the Virtual Server, or set *Turn Off Virtual Patching* to **Yes**.

- *Dry Run Mode* keeps *Monitor Only* in force, so nothing is refused.
- Neither switch stops the rule-set fetch. It stops only when no Virtual
  Server has `MIDEYE_SHIELD_TRAFFIC` attached.
- *Turn Off Virtual Patching* does not stop hit reports. They stop when no
  Virtual Server is selected.

## Block and Monitor

A request is refused with an empty 403 only when all of these hold:

- The Virtual Server is selected and has `MIDEYE_SHIELD_TRAFFIC` attached.
- The request matches the rule, or the device cannot check it in full (see
  [Paths the check cannot fully read](#paths-the-check-cannot-fully-read)).
- The rule's mode is Block, and Shield's directives do not weaken it.
- *Virtual Patching in Monitor Only* is No.
- *Dry Run Mode* and *Turn Off Virtual Patching* are No.
- The breaker has not demoted the rule.

Otherwise the match is counted as a Monitor match, and the request passes.
When *Turn Off Virtual Patching* is Yes, the device checks no rule and counts no
match, and the hit report lists no rule.

`MIDEYE_SHIELD_TRAFFIC` checks in `HTTP_REQUEST` at priority 100, so a refusal
answers before any iRule at the default priority. Over HTTP/1.x, the 403
closes the connection (`Connection: close`), and later iRules' `HTTP_REQUEST`
does not run for it. Over HTTP/2, the connection stays open.

## The breaker

The breaker turns a Block rule into Monitor when it matches requests from
many different client networks. A network is an IPv4 /24 or an IPv6 /48. The
figures in this section are fixed in the code (counted).

- A Block rule is demoted when, on one Virtual Server in the current
  15-minute window, both of these hold:
  - it matched requests from 20 or more networks;
  - those are more than a fifth of the networks checked there.
- A demoted rule runs in Monitor on the whole BIG-IP for an hour, and an alert
  is logged.
- When one TMM has counted 4,096 matched networks in a window, the next new
  match demotes its rule too.

A broad attack can trip the breaker as well. The rule then only monitors for
an hour.

## Conditions the device supports

The limits in this section are fixed in the code (counted).

- `method`, `rate`
- `path`: exact, prefix, suffix, contains
- `query`, `header` and `cookie` names
- `query`, `header` and `cookie` values: exact, prefix, suffix, contains,
  longer than

The device checks a rule only through its path condition. The other conditions
narrow that match. A rule with no path condition matches nothing.

The device leaves out a rule that needs anything else, or that is past a
limit. It never weakens a rule.

- At most 100 rules apply, and at most 25 with a `contains` path.
- A rule has at most 8 conditions, and a method condition at most 4 methods.
- A path value has at most 256 bytes. Any other name or value has at most 128
  bytes.

## Paths the check cannot fully read

The limits in this section are fixed in the code (counted).

- **`..` segments.** A rule on a path also matches a request that walks
  through that path and back out with `..` segments. The check keeps at most
  six of those waypoints; a path that repeats a waypoint does not count again.
- **More than six waypoints.** The request is refused when a Block rule has a
  path condition, because the waypoint that matters may be one the check did
  not keep. It does not count towards any rule's breaker. When only Monitor
  rules have a path condition, or Monitor Only is Yes, the request passes and
  counts as a Monitor match.
- **A long path.** A path over 2048 bytes (the part before the first `?`) is
  handled the same way, and is not decoded. So is a path over 2048 bytes in an
  `X-Original-URL` or `X-Rewrite-URL` header.
- **A long query.** A query over 4096 bytes is not parsed. It counts as
  matching the rule's query and method conditions, so the rule's other
  conditions decide, and it is counted as an overflow.

## The rule set

- Each TMM fetches and holds its own copy. It fetches from a closing
  connection on `MIDEYE_SHIELD_TRAFFIC`, every 300 s plus 0-60 s of jitter
  (counted from the code). The fetch sends `If-None-Match`, so an unchanged
  set costs a 304.
- The fetch names this device and what its check can read: the sensor id
  (`sourceId`) and the condition types that the iRule supports
  (`capabilities`), in the query string.
- HSSR refuses a rule-set answer over 655,360 bytes, and the fetch fails
  (counted from the code).
- The fetch runs whether or not traffic reporting is on. No client waits for
  it: the connection has closed.
- On a failure, the TMM keeps the set it holds until that set expires. The
  log says why the set was not taken, at most once every 10 seconds (counted
  from the code).
- TMMs can hold different versions for one interval.
- The fetch needs the `Shield.Query` role on the API client.

## Hit reports

When at least one Virtual Server on the device is selected, a closing
connection on `MIDEYE_SHIELD_TRAFFIC` sends Shield the hit report for each
ended 5-minute window. One TMM claims each window. The figures in this section
are fixed in the code (counted).

- The report holds rule ids, modes, client addresses (IPv4, or the IPv6 /64)
  and counts. It never holds a path, header, query or cookie value.
- A TMM with no request in the 20 s after a window carries its counts into a
  later window, at most an hour late. After that, it counts them as lost.
- A 403, 404 or 422 answer pauses reports for an hour. Another failure counts
  the window as lost.

[Virtual patching hit reports](traffic-internals.md#virtual-patching-hit-reports)
lists every field.

## What fails open

A request passes unchecked when:

- No rule set is held: the first fetch since the iRules loaded has not
  succeeded, or the held set has expired.
- The check throws an error on that request.
- The breaker cannot count a Block match. The match passes as Monitor.

A rule set that the device refuses leaves the held set in force. For a
failed fetch, see [The rule set](#the-rule-set).
A request that another iRule has already answered is not checked, and does not
reach the application. A failed hit report affects no request.

## Trust

- A rule cannot change or redirect a request.
- The device fetches the rule set from the Shield API over TLS with its own
  credentials, as it fetches scores. The rule set carries no signature in this
  version.
- The device accepts a rule set only when its version is its issue time. The
  set must not be older than the one held.
- The set must expire within 7 days of issue.

## When the rule set is refused

The log names the reason, for example `Rule set not held: the payload is not
UTF-8 JSON`. That text covers three faults: a payload that is not valid
base64, a decoded payload that does not start with `{`, and a JSON syntax
error.
The iRule does not check the bytes as UTF-8. A schema, version, time or rule
fault has its own text.
