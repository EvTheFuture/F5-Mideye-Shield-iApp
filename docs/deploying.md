# Deploying

The install steps are in the [README](../README.md#installing). This page has
what to know before you deploy, the settings you choose, upgrades, and how to
back out.

## Before you deploy

- **Save a UCS archive first,** so that you can put the device back as it was.
- **Deploy one Application Service per BIG-IP.** The settings are iRule
  `static::` variables, which the whole device shares. A second Application
  Service of this template would overwrite the first one's settings each time
  either is deployed. So the template refuses a second one: the deploy stops
  with an error that names the other Application Service. To protect more
  Virtual Servers, attach the same iRules to them.
- **Know which address the BIG-IP sees.** Shield scores the TCP peer. Behind a
  CDN, a proxy or another load balancer, that is the intermediary. On a first
  deployment, the whitelist holds the RFC 1918 ranges. So behind a proxy that
  connects from a private address, every client matches the whitelist and is
  never scored. An upgrade leaves both lists as they are.
- **Know how to unblock an address.** A refused address stays refused on the
  device for *Deny Score Cache Time* (default one hour), without asking Shield
  again. To unblock an address at once, add it to the
  `MIDEYE_SHIELD_WHITELIST` data group, which the check reads before the
  cache. An address in `MIDEYE_SHIELD_BLACKLIST` stays refused, also when it
  is in the whitelist.
- **Expect a wait on a new address.** The first connection from an address
  without a cached score waits while the BIG-IP asks Shield.
  [Scoring and blocking](scoring.md#who-waits-for-a-score) says how long.
- **Treat the client secret as readable by anyone who can read iRules.** The
  form masks it, and the Application Service keeps it encrypted. But
  `MIDEYE_SHIELD_COMMON` holds it in clear, and so do `bigip.conf`,
  `tmsh list ltm rule`, a UCS archive and a QKView. Use credentials issued for
  this device alone. Ask Mideye to rotate them whenever a UCS or a QKView
  leaves your organisation.
- **Check the path to the API.** Through a TLS-inspecting proxy, turn the
  certificate check off and choose a Server SSL profile that verifies the
  proxy's certificate. [The API client](api-client.md#the-certificate-check)
  explains why.

## Settings you choose

A score runs from 0 to 100. A connection is refused when its score is at or
above *Hard Deny Threshold*.

You enter every setting in the iApp form, and a reconfigure writes it into
the iRules. Each number has a minimum: 0 for the two thresholds, *API Token
Safeguard* and the traffic budget, and 1 for the others. A value that is not a
whole number, or is below its minimum, becomes the default.

| Setting | Unit | Default | Raise it and ... | Lower it and ... |
|---|---|---|---|---|
| Hard Deny Threshold | score | 70 | fewer addresses are refused, and some risky ones pass. Above 100, no score refuses. | more addresses are refused, some of them not risky. At 0, every scored address is refused. |
| Warn Threshold | score | 40 | the log has fewer warnings. It refuses nothing. | the log has more warnings. |
| Connection Score Cache Time | seconds | 300 | the BIG-IP asks Shield less often, and a score that Shield changes arrives later. | the BIG-IP asks Shield more often, and a changed score arrives sooner. |
| Login Score Cache Time | seconds | 10 | an APM sign-in uses an older score, and asks Shield less often. | an APM sign-in uses a newer score, and asks Shield more often. |
| Deny Score Cache Time | seconds | 3600 | a refused address stays refused longer, also after Shield clears it. Known-bad addresses stay refused through a longer API outage. | Shield's clearing of an address takes effect sooner. Known-bad addresses are asked about again sooner. |

The other settings are on the page of the part they belong to:

- *API Timeout*, *API Down Cache Time* and the HSSR helper:
  [The API client](api-client.md).
- The batch size, flush interval and buffer cap of blocked-connection and
  traffic reporting, and *Event Report Retry After*:
  [The event buffer](event-buffer.md#the-settings).
- The traffic budget, the sensor id and *Blank query values*:
  [Traffic intelligence](traffic-intelligence.md#what-you-can-switch).
- The virtual-patching switches: [Virtual patching](virtual-patching.md).

## Backing out

Each step takes effect when you reconfigure the Application Service. You
detach nothing:

- **Stop refusing:** set *Dry Run Mode* to **Yes**. Scoring still runs, and the
  log says what would have been refused. Virtual patching runs in Monitor
  only.
- **Stop scoring:** set *Bypass Scoring* to **Yes**. Every connection and
  every sign-in check is allowed without asking Shield. Sign-in outcomes,
  traffic events and the rule-set fetch still go to Shield. Virtual-patching
  Block rules still answer 403 unless *Virtual Patching in Monitor Only* is
  Yes.
- **Stop reporting traffic:** set *Report client fingerprints for all traffic*
  to **No**. Virtual patching still runs.
- **Stop virtual patching:** set *Turn Off Virtual Patching* to **Yes**, or
  deselect the Virtual Server under *Virtual Servers with Virtual Patching*.

### Detaching the APM iRule

A policy that branches on `session.custom.shield.allow` with `!= 0` lets
every sign-in through once `MIDEYE_SHIELD_APM` is detached: the variable is
then unset, which is not `0`. A policy whose branch tests for the value 1
denies every sign-in then, because only that iRule sets the variable. So:

1. Change the branch to `!= 0`, and apply the policy.
2. Remove the two iRule Event agents.
3. Detach the iRule.

`MIDEYE_SHIELD_CONNECTION` and `MIDEYE_SHIELD_TRAFFIC` can be detached at any
time. To remove the template's objects, detach every iRule, then delete the
Application Service. A BIG-IP keeps an iRule that a Virtual Server still uses.

### Going back to an earlier version

Load the UCS archive that you saved before the import. It puts the whole
device back to that time, so changes made since are lost. Do not import the
older template file over the newer one: TMOS refuses a template that lacks a
Tcl procedure that the installed one has, and changes nothing.

In a build from before `MIDEYE_SHIELD_TRAFFIC` checked requests,
`MIDEYE_SHIELD_FILTER` does the check. If you go back to one, attach
`MIDEYE_SHIELD_FILTER` to each Virtual Server to protect.

## Upgrading from a version where you attached `MIDEYE_SHIELD_FILTER`

1. Attach `MIDEYE_SHIELD_TRAFFIC` to those Virtual Servers.
2. Reconfigure the Application Service. After the upgrade no Virtual Server is
   selected for virtual patching, as on a new install: select them.
3. Detach `MIDEYE_SHIELD_FILTER`. It is now a library, and checks no request.
