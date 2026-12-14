# Developing

## Building the template

`iApp/MIDEYE_SHIELD.tmpl` is generated, and committed so that you can import
it without a build step. CI fails if it drifts from its sources. Regenerate
and commit it whenever an iRule or a setting changes:

```sh
make                    # prompts for the new version
make VERSION=1.2.0      # or stamp one non-interactively
make check-version      # the version rule below
```

**A pull request carries the next patch version.** The template's version is
one patch level above what `EvTheFuture/F5-Mideye-Shield-iApp` master has. It
stays the same for every commit until that pull request merges. CI checks it
on every pull request. On that repository itself, a pull request that does not
touch the template (a dependency bump, for example) may keep master's version.

The generator validates as it builds. The build fails, rather than the
deployment, for unbalanced braces, for statics with no matching form field
(`make` passes `--strict`), and for lines whose quoting would break tmsh's
parser on import.

The embedded copy of each iRule keeps its header and drops the other comments
and blank lines. tmsh refuses a rule body over 65535 characters, and
`MIDEYE_SHIELD_COMMON` and `MIDEYE_SHIELD_VPATCH` are past that with their
comments. Deployment replaces the path placeholders with the path of the
Application Service, which lengthens every body. The build measures each stripped body as deployed, with a
40-character path, and fails if it comes within 1000 characters of the limit.
At deploy time the iApp substitutes every body first and stops before it
creates the first iRule if one is over 65535 characters. Its message says how
many characters shorter the Application Service name must be.
`tests/test_deployed_bodies.tcl` checks that each stripped copy defines exactly
what its source does.

## Tools and checks

You need `make`, `bash`, Python 3.10 or later, `tclsh` 8.6, `openssl` (the
tests hash with it) and `curl` (for `make check-version`). On Windows, Git for
Windows gives bash, curl and openssl; `make` and `tclsh` come separately.

```sh
make test                  # lint, the deploy-code check, then the Tcl and Python tests
make mutate                # break one behaviour at a time, require a failure
bash tools/lint-irules.sh  # reject Tcl that TMM cannot run
tclint iRules/             # formatting (pip install tclint==0.9.0)
```

Before you change an iRule, know these four things:

- **TMM's Tcl is 8.4-era.** It has no `dict`, `lassign`, `{*}`, `try` or
  `puts`. A desktop `tclsh` is 8.6 and runs all of them. So neither the tests
  nor a review catches them: only the BIG-IP does, when it loads the iRule.
  `tools/lint-irules.sh` moves that failure into CI.
- **The deploy is tested too.** `tests/test_deploy_dry_run.tcl` runs the
  template's implementation block against stubbed `tmsh` commands. It checks
  that every iRule is created, that each body is under tmsh's limit after real
  substitution, that no placeholder survives, and that answers with quotes or
  backslashes reach their statics intact.
- **The deploy runs without `exec`, too.** The deploy test and every form
  block also run in a Tcl safe interpreter (no `exec`, `file`, `open`), as a
  BIG-IP runs a template for a user without `exec`. `tools/check-deploy-tcl.py`
  fails any `exec`. It also fails any `catch` in deploy or form code unless the
  catch uses its error, has `# Not known: ...` directly above it, or only
  writes output. `tests/known-failures.txt` lists today's failures. Each check
  fails when a listed line passes: the fix deletes the line. A new line there
  needs its reason in the PR.
  A BIG-IP runs this code in Tcl 8.4.6, so the same tool fails the Tcl 8.5+
  words, forms and `{*}` that `tools/lint-irules.sh` refuses in iRules, and it
  reads its list from that script. It differs in three ways: `puts` is
  allowed, `file` is refused, and `exec` stays with the `exec` check.
- **The tmsh command list is measured.** `tests/tmsh-commands.txt` lists the
  tmsh commands each BIG-IP interpreter has, as measured on a TMOS 21.1 lab
  BIG-IP. The dry-run test checks the template's `tmsh::` calls and its fake
  box's stubs against it. The form test checks the form blocks and its fake
  box the same way, against the form interpreter's measured list.
  A new tmsh command needs a lab measurement before it joins the list,
  because TMOS refuses a whole template that calls a command its interpreter
  lacks.
- **Mutation testing guards the tests.** A passing `make test` says nothing
  about assertions that cannot fail. `make mutate` breaks one behaviour at a
  time and requires the suite to notice. It also fails when a mutation's
  anchor text no longer matches, so a refactor cannot leave it checking
  nothing. Some anchors are in the documentation: `tests/test_allow_branch.tcl`
  and `tools/mutate-check.py` read the access-policy branch in `README.md`.

## Layout

```
iApp/MIDEYE_SHIELD.tmpl   the generated template - import this
iApp/builder/             generator, settings (the iApp form), base template
iRules/                   iRule sources, one file for each rule
HSSR/                     bundled sideband requester
tests/                    Tcl tests, run against the iRule sources
tools/                    lint and mutation checks
docs/                     documentation; docs/diagrams.py draws docs/images/
```

Each iRule in `iRules/` has one role:

- **Library:** it defines procs and has no event except `RULE_INIT`. The
  generator adds the version to its name, such as
  `MIDEYE_SHIELD_COMMON_1_0_8`, and to every call path. The sources keep the
  names without a version.
- **Attached:** it has events and you attach it to a Virtual Server. It keeps
  its name.
- **Settings:** `MIDEYE_SHIELD_SETTINGS` holds only a `RULE_INIT` with the
  form settings. It keeps its name.

The build stops when a rule fits none of these roles, or when a call names a
library that does not exist.

Deployment creates `MIDEYE_SHIELD_SETTINGS` first, then the libraries, then the
attached rules. In HSSR install mode, the HSSR library `MIDEYE_SHIELD_HSSR_<suffix>`
is created with the libraries, before the attached rules. The HSSR helper
objects come last. A call to a proc that does not exist resets the connection in
TMM, whatever `catch` says. So a library exists before any rule that calls it.
The iApp framework deletes the replaced libraries at the end of the run, after
the new rules exist.

```sh
python -I tools/mutate-check.py --check-anchors   # every mutation anchor still matches
```

Run it after you move or reword a line in an iRule. A moved anchor makes
`make mutate` fail.

The diagrams are generated: change `docs/diagrams.py` and run
`python docs/diagrams.py` from the repository root. Do not edit an SVG by
hand.
