# Mideye Shield iApp for F5 BIG-IP

An iApp template that puts [Mideye Shield](https://www.mideye.com/) IP
reputation in front of BIG-IP Virtual Servers. You import one file,
[`iApp/MIDEYE_SHIELD.tmpl`](iApp/MIDEYE_SHIELD.tmpl), which is generated from
the iRule sources in this repository.

## What it does

- **Scores each client address** against the Shield API when a connection
  opens, and refuses an address whose score is at or above the hard deny
  threshold.
- **Gates an APM sign-in** on the same score, and reports the sign-in outcome
  back to Shield.
- **Reports client fingerprints** (JA3, JA4 and request metadata) for all
  HTTP traffic, not only for sign-ins.
- **Checks HTTP requests against a virtual-patching rule set** that Shield
  publishes. By default it only counts matches.

![The client connects to the Virtual Servers you protect, where you attach the CONNECTION, APM and TRAFFIC iRules. They call the COMMON, VPATCH and FILTER libraries, which keep per-TMM state in static:: variables and shared state in the session table. The libraries call HSSR, and the caller waits while a helper Virtual Server sends the call over HTTPS. The iApp attaches HSSR_helper and a Server SSL profile to the helper it installs, and CERT_CHECK when the certificate check is on. Mideye Shield answers through the Shield API (score, events, rule set, hit reports) and an OAuth2 token server.](docs/images/architecture-parts.svg)

## What to attach where

Deploying the template creates the iRules. It attaches none of them to your
Virtual Servers: you do that.

| iRule | Attach it to | What it does | Read more |
|---|---|---|---|
| `MIDEYE_SHIELD_CONNECTION` | each Virtual Server to protect | Scores the client address when the connection opens, and rejects a refused one. | [Scoring and blocking](docs/scoring.md) |
| `MIDEYE_SHIELD_APM` | an APM Virtual Server | Gates the access policy on the score, and reports the sign-in outcome. | [Sign-in events](docs/sign-in-events.md) |
| `MIDEYE_SHIELD_TRAFFIC` | an HTTP or HTTPS Virtual Server | Reports client fingerprints for each request, query strings and header names included. On the Virtual Servers that you also select under *Virtual Servers with Virtual Patching* in the iApp form, it runs virtual patching. | [Traffic intelligence](docs/traffic-intelligence.md), [Virtual patching](docs/virtual-patching.md) |
| `MIDEYE_SHIELD_CERT_CHECK` | the HSSR helper Virtual Server | Resets a call to the Shield API when the API's certificate does not name the host called. The iApp attaches it to the helper it installs, when the certificate check is on. | [API client](docs/api-client.md) |
| `MIDEYE_SHIELD_COMMON`, `MIDEYE_SHIELD_VPATCH`, `MIDEYE_SHIELD_FILTER` | nothing | Libraries that the other iRules call. | [Architecture](docs/architecture.md) |

- **Settings:** you enter them in the iApp form. A reconfigure writes them
  into the `RULE_INIT` of `MIDEYE_SHIELD_COMMON`; do not edit them there.
- **Data groups:** the iApp creates `MIDEYE_SHIELD_WHITELIST` and
  `MIDEYE_SHIELD_BLACKLIST` in the partition, when they are missing. The
  whitelist starts with the RFC 1918 ranges, so private addresses are never
  scored. [Before you deploy](docs/deploying.md#before-you-deploy) says why
  that matters behind a proxy. The iApp also creates
  `MIDEYE_SHIELD_USERNAME_SALT`, which holds the *Username Salt* and belongs
  to the Application Service: do not edit it
  ([upgrading](docs/deploying.md#upgrading-from-105-or-106)). On a new install, the Application Service owns
  the three default whitelist records (F5 bug ID983021). You can add records at
  any time. To remove a default record, use one of these:
  - Turn off Strict Updates for the Application Service.
  - Run `tmsh save sys config && tmsh load sys config`.
  - Reboot the BIG-IP.
- **The API path:** the iRules reach the Shield API through HSSR, a sideband
  iRule, and a small helper Virtual Server. Let the iApp install both.
- **The log:** the iRules log to `/var/log/ltm`.

## What can refuse a client

**Shield fails open.** A path that ends without a verdict allows the
connection: the API down, slow or rejecting the credentials, or an error in
the check itself. Only these refuse:

- `MIDEYE_SHIELD_CONNECTION` refuses a blacklisted address, or an address with
  a score at or above *Hard Deny Threshold*. In *Dry Run Mode* it refuses
  none.
- In your access policy, a branch on `session.custom.shield.allow` can deny a
  sign-in.
- A virtual-patching Block rule answers 403 to one request. *Virtual Patching
  in Monitor Only* is Yes by default, so no rule blocks until you change it.
  In *Dry Run Mode*, no rule blocks.

`MIDEYE_SHIELD_CERT_CHECK` refuses only the iApp's own calls to the API, never
a client.

## Requirements

- BIG-IP 17.1 or later.
- Shield API credentials (a client ID and secret) from Mideye. The rule-set
  fetch needs the `Shield.Query` role on that API client.
- Outbound HTTPS to the Shield API, and a DNS resolver that the BIG-IP can use.

## Installing

Before step 1, read [Before you deploy](docs/deploying.md#before-you-deploy):
save a UCS archive, and deploy one Application Service per BIG-IP.

1. Get the template: download `iApp/MIDEYE_SHIELD.tmpl` from this repository,
   or take the artifact from a run of the **Build iApp template** workflow.
2. On the BIG-IP: **iApps ›› Templates ›› Import**, and select the file.
3. **iApps ›› Application Services ›› Create**, choose the `MIDEYE_SHIELD`
   template, and fill in at least the API base URL, client ID and secret.
   Under *HSSR Helper*, choose *Install an HSSR helper for me* (the default
   is *Use an existing HSSR helper*). Set *Dry Run Mode* to **Yes** (the
   default is No) before you attach anything: nothing is refused, and
   `/var/log/ltm` says what would have been.
4. Attach `MIDEYE_SHIELD_CONNECTION` to the Virtual Servers to protect. Attach
   `MIDEYE_SHIELD_TRAFFIC` to the HTTP Virtual Servers to fingerprint or to
   protect with virtual patching. Read
   [Where to attach it](docs/traffic-intelligence.md#where-to-attach-it) first:
   reporting is on by default, so the iRule starts sending query strings and
   header names at once. For virtual patching, also select the Virtual Server
   under *Virtual Servers with Virtual Patching* when you deploy or reconfigure.
   The list shows every Virtual Server with an HTTP profile, so you can select
   it before or after you attach the iRule.
5. For an APM Virtual Server, attach `MIDEYE_SHIELD_APM` and add two iRule
   Event agents to the access policy:
   - Add `MIDEYE_SHIELD-VALIDATE_IP` before the logon page. Branch on
     `expr {[mcget session.custom.shield.allow] != 0}`: `1` proceeds, an
     explicit `0` denies, and an unset variable proceeds.
   - After authentication, add a *Variable Assign* agent that sets
     `session.custom.shield.reason`, and `session.custom.shield.method` for a
     success. Then add `MIDEYE_SHIELD-REPORT_AUTH_RESULT` after it.
     [Sign-in events](docs/sign-in-events.md#the-access-policy) lists the
     values.

   The header of `iRules/MIDEYE_SHIELD_APM.tcl` shows where the agents go.
6. Set *Dry Run Mode* to **No** once the log shows only the refusals you
   expect.

Installation is manual on purpose. Nothing in this repository deploys to a
BIG-IP, so the path it tests is the path that you follow.

[Deploying](docs/deploying.md) has the settings you choose, upgrades and the
full back-out steps. An upgrade from 1.0.5 or 1.0.6 in the GUI keeps the
*Username Salt*. Over iControl REST or tmsh the first reconfigure makes a new
salt, unless you enter the old one.

## Backing out

Each step takes effect when you reconfigure the Application Service. You
detach nothing:

- **Stop refusing:** set *Dry Run Mode* to **Yes**.
- **Stop scoring:** set *Bypass Scoring* to **Yes**.
- **Stop reporting traffic:** set *Report client fingerprints for all traffic*
  to **No**.
- **Stop virtual patching:** set *Turn Off Virtual Patching* to **Yes**.

Before you detach `MIDEYE_SHIELD_APM`, read
[Backing out](docs/deploying.md#backing-out): the access policy must branch on
`!= 0` first.

## Documentation

| Page | What it covers |
|---|---|
| [Architecture](docs/architecture.md) | The parts, a connection's life, what leaves the device, and the terms TMM, `static::` variable and session table |
| [Deploying](docs/deploying.md) | Before you deploy, the settings, upgrades and backing out |
| [Scoring and blocking](docs/scoring.md) | The score check, the cache, the lists and block reports |
| [Sign-in events](docs/sign-in-events.md) | The APM agents and what a sign-in event carries |
| [Traffic intelligence](docs/traffic-intelligence.md) | What the traffic events carry, and where to attach the iRule |
| [Traffic intelligence internals](docs/traffic-internals.md) | How the events are built, buffered and bounded, for a developer or a deep check |
| [Virtual patching](docs/virtual-patching.md) | The rule set, Block and Monitor, the breaker, hit reports, what it trusts and how it fails |
| [The event buffer](docs/event-buffer.md) | Why events go in batches from a closing connection |
| [The API client](docs/api-client.md) | HSSR, the helper, the certificate check and *API Timeout* |
| [Trade-offs](docs/trade-offs.md) | Who waits or pays for each design choice, with the evidence |
| [Developing](docs/developing.md) | Building the template, the tests and the repository layout |

## Building the template

`iApp/MIDEYE_SHIELD.tmpl` is generated and committed. Regenerate it whenever
an iRule or a setting changes:

```sh
make                    # prompts for the new version
make test               # the Tcl test suite
```

[Developing](docs/developing.md) has the version rule, the tools and the
other checks.

## Licensing

The JA4 client fingerprinting in `MIDEYE_SHIELD_TRAFFIC` is adapted from
third-party BSD 3-Clause code. See
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
