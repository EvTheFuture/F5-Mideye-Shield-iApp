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
  never scored. To score the clients behind such a proxy, remove the private
  ranges from the whitelist. On a new install, the Application Service owns
  the three default records (F5 bug ID983021), and Strict Updates refuses to
  remove them. Use one of these first:
  - Turn off Strict Updates for the Application Service.
  - Run `tmsh save sys config && tmsh load sys config`.
  - Reboot the BIG-IP.

  An upgrade leaves both lists as they are.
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
  `MIDEYE_SHIELD_SETTINGS` holds it in clear, and so do `bigip.conf`,
  `tmsh list ltm rule`, a UCS archive and a QKView. Use credentials issued for
  this device alone. Ask Mideye to rotate them whenever a UCS or a QKView
  leaves your organisation. The *Username Salt* is also in clear in
  `MIDEYE_SHIELD_SETTINGS`, in the data group `MIDEYE_SHIELD_USERNAME_SALT`, in
  the Application Service's answers, where the form keeps the earlier
  version's salt, and in the GUI's reconfigure page, which offers it.
- **Check the path to the API.** Through a TLS-inspecting proxy, turn the
  certificate check off and choose a Server SSL profile that verifies the
  proxy's certificate. [The API client](api-client.md#the-certificate-check)
  explains why.

## Settings you choose

A score runs from 0 to 100. A connection is refused when its score is at or
above *Hard Deny Threshold*.

You enter every setting in the iApp form, and a reconfigure writes it into
the iRules. A reconfigure that changes only settings, such as turning debug
logging on, changes only `MIDEYE_SHIELD_SETTINGS`. The rules that you attach keep their
names. Each number has a minimum: 0 for the two thresholds, *API Token
Safeguard* and the traffic budget, and 1 for the others. A value that is not a
whole number, or is below its minimum, becomes the default.

| Setting | Unit | Default | Raise it and ... | Lower it and ... |
|---|---|---|---|---|
| Hard Deny Threshold | score | 70 | fewer addresses are refused, and some risky ones pass. Above 100, no score refuses. | more addresses are refused, some of them not risky. At 0, every scored address is refused. |
| Warn Threshold | score | 40 | the log has fewer warnings. It refuses nothing. | the log has more warnings. |
| Connection Score Cache Time | seconds | 300 | the BIG-IP asks Shield less often, and a score that Shield changes arrives later. | the BIG-IP asks Shield more often, and a changed score arrives sooner. |
| Login Score Cache Time | seconds | 10 | an APM sign-in uses an older score, and asks Shield less often. | an APM sign-in uses a newer score, and asks Shield more often. |
| Deny Score Cache Time | seconds | 3600 | a refused address stays refused longer, also after Shield clears it. Known-bad addresses stay refused through a longer API outage. | Shield's clearing of an address takes effect sooner. Known-bad addresses are asked about again sooner. |

Changing the HSSR mode, between installing a helper and naming your own, puts
a new path to the HSSR iRule into the libraries. A library of the same name
can keep calling the old HSSR iRule until the BIG-IP restarts. This happens
only on TMOS 17.5.1.8 and later.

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
3. Untick the iRule in the form and reconfigure. If you attached it by hand,
   detach it by hand.

`MIDEYE_SHIELD_CONNECTION` and `MIDEYE_SHIELD_TRAFFIC` can be detached at any
time, in the same way.

To remove the template's objects, delete the Application Service. TMOS refuses
the delete while a Virtual Server still uses one of its iRules, and the service
stays. The error reads, with your own names:

```text
01070265:3: The rule (/Common/shield.app/MIDEYE_SHIELD_CONNECTION) cannot be deleted because it is in use by a virtual server (/Common/vs_web).
```

So delete in this order:

1. Untick every list under *Attach the iRules*, and reconfigure.
2. Read the log, and detach by hand each iRule that the reconfigure did not
   remove, and each iRule that you attached by hand.
3. Delete the Application Service.

The deploy logs each change and each skip to `/var/tmp/scriptd.out` on the
BIG-IP. Read it to see what the reconfigure did.

Up to three data groups stay after the delete: `MIDEYE_SHIELD_WHITELIST`,
`MIDEYE_SHIELD_BLACKLIST` and `MIDEYE_SHIELD_ATTACHED`. The last exists only
after the iApp has written a record. On a new install, you can delete
`MIDEYE_SHIELD_WHITELIST` only after `tmsh save sys config && tmsh load sys config`,
or a reboot.

### Going back to an earlier version

Load the UCS archive that you saved before the import. It puts the whole
device back to that time, so changes made since are lost. Do not import the
older template file over the newer one: TMOS refuses a template that lacks a
Tcl procedure that the installed one has, and changes nothing.

**On TMOS 17.5.1.8 to 17.5.1.11, restart TMM after the load:**
`tmsh restart sys service tmm`. The restart drops every connection, so plan
for it. On these versions, F5 bug ID2493485 can keep an older body of an iRule
running. The attached iRules have the same names in every version. So after
the load, TMM can run a body that calls a procedure that no longer exists.
Each connection that reaches such a call is reset.

The same holds when you delete the Application Service and create it again
under the same name. On TMOS 17.5.1.9, TMM then ran the attached iRule of an
earlier version, and reset connections until TMM restarted. To upgrade,
reconfigure the Application Service instead. From 1.0.8 on, an upgrade by
reconfigure is not affected.

## Upgrading

The steps are the same from every earlier version:

1. **Save a UCS archive.** To go back, you load it.
2. **Remove your own calls to Shield.** If an iRule of your own calls a Shield
   procedure, such as `GET_STATS`, remove the call. The reconfigure deletes
   the old library even while your iRule calls it. Each connection that then
   reaches the call is reset.
3. **Import the template as an Administrator.** Open **iApps ›› Templates ››
   Templates** and choose **Import...**. Tick **Overwrite Existing
   Templates**, select the file, and choose **Upload**. The Application
   Service runs the installed version until step 4.
4. **Reconfigure the Application Service.** Open **iApps ›› Application
   Services**, then the service, then its **Reconfigure** tab. The form shows
   the new version. It keeps your answers, the client secret included, and
   shows each new field with its default. Check the fields in
   [New fields and changed defaults](#new-fields-and-changed-defaults). From
   1.0.6 or earlier, also check [the Username Salt](#the-username-salt). Then
   choose **Finished**.
5. **Check the log.** In `/var/log/ltm`, each line that the iRules write starts
   with the new version, for example `v1.0.8`. A SIEM or alert rule that
   matches the start of a line must allow for it.
6. **Add your calls back** with the new library name
   ([Statistics](scoring.md#statistics)).

The iRules attached to Virtual Servers keep their names:
`MIDEYE_SHIELD_CONNECTION`, `MIDEYE_SHIELD_TRAFFIC`, `MIDEYE_SHIELD_APM`,
`MIDEYE_SHIELD_CERT_CHECK` and `MIDEYE_SHIELD_HSSR_helper`. They stay
attached, so you attach nothing again. Under *Attach the iRules*, nothing is
ticked, and the lists mark your Virtual Servers "(attached by hand)". Leave
them unticked, and they stay attached. Tick one, and the iApp manages it from
then on ([What to attach where](../README.md#what-to-attach-where)).

Each library has the version in its name, for example
`MIDEYE_SHIELD_COMMON_1_0_8`. The reconfigure creates the new libraries and
deletes the old ones. A new name protects the upgrade from F5 bug ID2493485.
On TMOS 17.5.1.8 to 17.5.1.11, that bug can keep running the old body of a
changed procedure for new connections. Before 1.0.8, an upgrade on these
versions could run old code, or log `wrong # args` and let a connection in
unscored.

**After a TMOS upgrade,** reconfigure the Application Service too. Until then,
Shield can see the old TMOS version
([The User-Agent header](api-client.md#the-user-agent-header)).

### New fields and changed defaults

A reconfigure keeps each answer that the Application Service has stored. A
field that your version did not have shows its default:

| Field | New in | Default |
|---|---|---|
| *Report client fingerprints for all traffic*, and the other *Traffic Intelligence* fields | 1.0.5 | Yes. It reports only from a Virtual Server with `MIDEYE_SHIELD_TRAFFIC`, which 1.0.4 did not have. |
| *Turn Off Virtual Patching* | 1.0.6 | No |
| *Virtual Patching in Monitor Only* | 1.0.6 | Yes |
| *Virtual Servers with Virtual Patching* | 1.0.6 | None selected |
| *Blank query values* | 1.0.6 | No |
| *Connections a second each TMM fingerprints, at most* | 1.0.6 | 30 |
| *Check the Shield API certificate* | 1.0.6 | Against the BIG-IP's CA bundle, for a helper that the iApp installs |
| *Username Salt of the earlier version* | 1.0.7 | [The Username Salt](#the-username-salt) |
| *Attach the iRules* | 1.0.8 | Nothing ticked |

Over iControl REST or `tmsh ... execute-action definition`, the deploy uses the
same defaults for the answers that the service lacks. To keep traffic
reporting off, send `traffic__enabled` as `0`.

These defaults changed. A service that has the old value keeps it. To use the
new default, enter it:

| Field | Old default | New default | Changed in |
|---|---|---|---|
| *Deny Score Cache Time* | 86400 s | 3600 s | 1.0.6 |
| Blocked events: *Flush after this many buffered blocked events* | 200 | 1000 | 1.0.5 |
| Blocked events: *Maximum buffered blocked events before dropping* | 1000 | 5000 | 1.0.5 |

### The Username Salt

Up to 1.0.6, the salt is only in the `MIDEYE_SHIELD_COMMON` iRule. From 1.0.7
on, the deploy does not use `exec`, so it cannot read the salt there. The form
reads it instead, when the GUI shows it.

- **You reconfigure in the GUI:** *Username Salt of the earlier version* shows
  **Keep it**. Reconfigure as it is, and the deploy keeps the old salt. It
  writes this line to `/var/tmp/scriptd.out` on the BIG-IP:
  `Mideye Shield: kept the Username Salt of the earlier version.`
  The field shows **None** in these cases:
  - The Application Service has a *Username Salt* in the form or a data group
    `MIDEYE_SHIELD_USERNAME_SALT`.
  - The BIG-IP has no Application Service of this template, or more than one.
  - The form could not read the old salt.
  - The old salt is not 32 letters and digits.
- **You reconfigure over iControl REST or `tmsh ... execute-action
  definition`:** no form runs, so the deploy makes a new salt once, unless
  you enter the old one in *Username Salt*. It writes this line to
  `/var/tmp/scriptd.out`:
  `Mideye Shield: a new Username Salt was made. Username hashes made before this deploy do not match the new ones.`
  The username hashes from before the upgrade do not match the hashes after it.
- **You entered a *Username Salt* in the form:** the deploy keeps it as it is.
  Nothing changes for you.

From 1.0.6 on, the hash also puts the username's ASCII letters in lower case.
So from 1.0.5 or earlier, the hash of a username with capitals changes, also
when the salt stays.

If the field shows **None**, or without the GUI:

1. Before the upgrade, read it with tmsh as an administrator:
   `tmsh list ltm rule /<partition>/<service>.app/MIDEYE_SHIELD_COMMON`. The
   salt is the quoted value on the line
   `set static::MIDEYE_SHIELD_username_salt "..."`.
2. Reconfigure the Application Service, and enter that value as
   *Username Salt*.

If the upgrade has already run, the `MIDEYE_SHIELD_COMMON` iRule in the UCS
archive that you saved before the upgrade holds the old value.

Every later reconfigure keeps the salt. It now lives in the data group
`MIDEYE_SHIELD_USERNAME_SALT`, which belongs to the Application Service: do
not edit or delete it. When *Username Salt* is set in the form, the deploy
removes that data group. If you clear the field later, the next reconfigure
makes a new salt and reports it. Over REST or tmsh, send
`hash__earlier_salt` empty when you clear it, or the deploy goes back to the
salt of the earlier version.
