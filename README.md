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

Deploying the template creates the iRules. The form section *Attach the iRules*
attaches `MIDEYE_SHIELD_CONNECTION`, `MIDEYE_SHIELD_TRAFFIC` and
`MIDEYE_SHIELD_APM` to the Virtual Servers that you tick. You can attach them by
hand instead.

For each of the three iRules, the section shows a status line, *`<iRule>` list*,
and a list, *Attach `<iRule>` to*:

- **The list** offers each Virtual Server that the iRule fits, by the table
  below, in every partition, because the form does not know the service's
  partition. A service in `Common` attaches in every partition. A service in
  another partition attaches only to Virtual Servers in that partition: the
  deploy skips a Virtual Server in `Common` or in any other partition, and logs
  why.
- **The status line** counts the Virtual Servers that the list leaves out, and
  gives each reason. The list leaves out:
  - a Virtual Server that another Application Service owns, even when it
    already has the iRule;
  - a Virtual Server with another copy of the iRule;
  - a Virtual Server that the form could not read;
  - a Virtual Server that the iRule does not fit.
- **Nothing is ticked** on a new install or an upgrade. A reconfigure ticks
  what the service saved.
- ***Finished*** attaches the ticked iRules. Unticking an iRule removes it only
  where the iApp attached it. The iApp keeps that record in the data group
  `MIDEYE_SHIELD_ATTACHED`, in the service's partition.
- **Attaching by hand** stays supported, with the same fit rules. The list
  marks such a Virtual Server "(attached by hand)". If you leave it unticked,
  it stays attached. If you tick it, the iApp manages it from then on, and the
  deploy logs that.
- **Older answers:** a REST or tmsh reconfigure with answers from 1.0.7
  attaches and removes nothing.

The deploy writes a line to `/var/tmp/scriptd.out` for each change and each
skip, for example `Mideye Shield: attached TRAFFIC to /Common/vs_web.`

| iRule | Attach it to | What it does | Read more |
|---|---|---|---|
| `MIDEYE_SHIELD_CONNECTION` | each TCP Virtual Server to protect | Scores the client address when the connection opens, and rejects a refused one. | [Scoring and blocking](docs/scoring.md) |
| `MIDEYE_SHIELD_APM` | an APM Virtual Server | Gates the access policy on the score, and reports the sign-in outcome. | [Sign-in events](docs/sign-in-events.md) |
| `MIDEYE_SHIELD_TRAFFIC` | an HTTP or HTTPS Virtual Server | Reports client fingerprints for each request, query strings and header names included. On the Virtual Servers that you also select under *Virtual Servers with Virtual Patching* in the iApp form, it runs virtual patching. | [Traffic intelligence](docs/traffic-intelligence.md), [Virtual patching](docs/virtual-patching.md) |
| `MIDEYE_SHIELD_CERT_CHECK` | the HSSR helper Virtual Server | Resets a call to the Shield API when the API's certificate does not name the host called. The iApp attaches it to the helper it installs, when the certificate check is on. | [API client](docs/api-client.md) |
| `MIDEYE_SHIELD_COMMON`, `MIDEYE_SHIELD_VPATCH`, `MIDEYE_SHIELD_FILTER`, `MIDEYE_SHIELD_EVENT_BUFFER`, `MIDEYE_SHIELD_TRAFFIC_LIB`, `MIDEYE_SHIELD_CERT_CHECK_LIB` | nothing | Libraries that the other iRules call. Each name ends in the version of the iApp, such as `MIDEYE_SHIELD_COMMON_1_0_8`. | [Architecture](docs/architecture.md) |
| `MIDEYE_SHIELD_SETTINGS` | nothing | Holds your iApp settings in its `RULE_INIT`. Its name has no version. | [Architecture](docs/architecture.md) |

Which iRule fits which Virtual Server depends on its profiles. TMOS 21.1 checks
this when you attach the iRule, and refuses one that does not fit:

| Virtual Server | `MIDEYE_SHIELD_CONNECTION` | `MIDEYE_SHIELD_TRAFFIC` | `MIDEYE_SHIELD_APM` |
|---|---|---|---|
| HTTPS (TCP, Client SSL and HTTP profiles) | fits | fits | refused |
| TLS without an HTTP profile (TCP and Client SSL) | fits | refused | refused |
| TLS passthrough (TCP profile only) | fits | refused | refused |
| FastL4 | fits | refused | refused |
| Plain HTTP (TCP and HTTP profiles) | fits | fits | refused |
| FastHTTP (alone, as TMOS refuses it together with TCP) | fits | refused | refused |
| UDP | refused | refused | refused |
| HTTPS with an access profile | fits | fits | fits |

`MIDEYE_SHIELD_TRAFFIC` needs an HTTP profile on a TCP profile. FastHTTP alone
and FastL4 do not meet that. `MIDEYE_SHIELD_APM` needs an access profile.

A TCP Virtual Server without an HTTP profile gets `MIDEYE_SHIELD_CONNECTION`
only. Do not add an HTTP profile for Shield. An HTTP profile can change:

- the limits on header size;
- whether the Virtual Server refuses malformed requests;
- how the Virtual Server handles WebSocket and HTTP/2.

- **Settings:** you enter them in the iApp form. A reconfigure writes them
  into the `RULE_INIT` of `MIDEYE_SHIELD_SETTINGS`; do not edit them there.
- **Data groups:** the iApp creates `MIDEYE_SHIELD_WHITELIST` and
  `MIDEYE_SHIELD_BLACKLIST` in the partition, when they are missing. The
  whitelist starts with the RFC 1918 ranges, so private addresses are never
  scored. [Before you deploy](docs/deploying.md#before-you-deploy) says why
  that matters behind a proxy. The iApp also creates
  `MIDEYE_SHIELD_USERNAME_SALT`, which holds the *Username Salt* and belongs
  to the Application Service: do not edit it
  ([upgrading](docs/deploying.md#the-username-salt)). On a new install, the Application Service owns
  the three default whitelist records (F5 bug ID983021). You can add records at
  any time. To remove a default record, use one of these:
  - Turn off Strict Updates for the Application Service.
  - Run `tmsh save sys config && tmsh load sys config`.
  - Reboot the BIG-IP.
- **The API path:** the iRules reach the Shield API through HSSR, a sideband
  iRule, and a small helper Virtual Server. Let the iApp install both.
- **The log:** the iRules log to `/var/log/ltm`, and the APM agents write to
  the APM access log. Every line starts with `v<version> `, such as `v1.0.8 `.
  A SIEM or alert rule that matches the start of a line must allow for it.
  With debug logging on, each new connection also logs the score cache miss,
  the API answer and the reason it was allowed.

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
2. As an Administrator, open **iApps ›› Templates ›› Templates**, choose
   **Import...**, and select the file. A Resource Administrator, or a Manager
   of one partition, cannot import: on this page, **Import...** and
   **Create...** are greyed out. After the import, a Resource Administrator can
   create and reconfigure the Application Service.
3. Open **iApps ›› Application Services** and choose **Create...**. Give the
   Application Service a name of up to 29 characters, for example
   `mideye_shield`. In a partition other than `Common`, the partition name and
   the service name together can have up to 35 characters. A longer name can
   make an iRule too long for the BIG-IP, and the deploy then stops and says
   so. Choose the `MIDEYE_SHIELD` template, and fill in at least the API base
   URL, client ID and secret.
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

   To attach, tick the Virtual Servers under *Attach the iRules* in the form,
   or attach the iRules by hand ([What to attach where](#what-to-attach-where)).

   On a Virtual Server with other iRules, `MIDEYE_SHIELD_CONNECTION` goes
   first. The form puts it first when the form attaches it. If you attached it
   by hand, put it first yourself. TMOS runs the `CLIENT_ACCEPTED` of iRules at
   the same priority in list order
   ([priority](https://clouddocs.f5.com/api/irules/priority.html)). So a
   refused address is rejected before your iRules at the default priority act
   on the connection.
   `MIDEYE_SHIELD_TRAFFIC` and `MIDEYE_SHIELD_APM` can go anywhere in the
   list. `MIDEYE_SHIELD_TRAFFIC` checks each request at priority 100, before
   any iRule at the default priority. `MIDEYE_SHIELD_APM` acts only on its own
   iRule Event agents.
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

[Upgrading](docs/deploying.md#upgrading) has the upgrade steps.
[Deploying](docs/deploying.md) also has the settings you choose and the full
back-out steps.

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
