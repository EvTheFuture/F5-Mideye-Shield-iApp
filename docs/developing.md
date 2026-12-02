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
`MIDEYE_SHIELD_COMMON` is past that with its comments. The build fails if a
stripped body comes within 2048 characters of the limit.
`tests/test_deployed_bodies.tcl` checks that each stripped copy defines exactly
what its source does.

## Tools and checks

You need `make`, `bash`, Python 3.10 or later, `tclsh` 8.6, `openssl` (the
tests hash with it) and `curl` (for `make check-version`). On Windows, Git for
Windows gives bash, curl and openssl; `make` and `tclsh` come separately.

```sh
make test                  # lint, then the Tcl tests and the Python tests
make mutate                # break one behaviour at a time, require a failure
bash tools/lint-irules.sh  # reject Tcl that TMM cannot run
tclint iRules/             # formatting (pip install tclint==0.9.0)
```

Before you change an iRule, know these three things:

- **TMM's Tcl is 8.4-era.** It has no `dict`, `lassign`, `{*}`, `try` or
  `puts`. A desktop `tclsh` is 8.6 and runs all of them. So neither the tests
  nor a review catches them: only the BIG-IP does, when it loads the iRule.
  `tools/lint-irules.sh` moves that failure into CI.
- **The deploy is tested too.** `tests/test_deploy_dry_run.tcl` runs the
  template's implementation block against stubbed `tmsh` commands. It checks
  that every iRule is created, that each body is under tmsh's limit after real
  substitution, that no placeholder survives, and that answers with quotes or
  backslashes reach their statics intact.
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
iRules/                   iRule sources
HSSR/                     bundled sideband requester
tests/                    Tcl tests, run against the iRule sources
tools/                    lint and mutation checks
docs/                     documentation; docs/diagrams.py draws docs/images/
```

The diagrams are generated: change `docs/diagrams.py` and run
`python docs/diagrams.py` from the repository root. Do not edit an SVG by
hand.
