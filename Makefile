# Build the iApp template. Pass VERSION to stamp a version non-interactively
# (e.g. `make VERSION=1.1.3`); with no VERSION the generator prompts for confirmation.
VERSION ?=

all:
	iApp/builder/generate_iapp.py --rules iRules --settings iApp/builder/iapp-settings.json --template iApp/builder/iapp-template.txt --bundled-rules HSSR --output iApp/MIDEYE_SHIELD.tmpl --strict $(if $(strip $(VERSION)),--version $(strip $(VERSION)))

lint:
	@tools/lint-irules.sh
	@command -v tclint >/dev/null 2>&1 || { echo "tclint is not installed: pip install tclint==0.9.0" >&2; exit 1; }
	@tclint iRules/

test: lint
	@set -e; for f in tests/test_*.tcl; do echo "== $$f"; tclsh $$f; done
	@set -e; for f in tests/test_*.py; do echo "== $$f"; python3 -I $$f; done
	@python3 -I tools/check-deploy-tcl.py

# Prove the tests can fail. Breaks one behaviour at a time and requires the
# suite to notice; a green `test` says nothing about assertions that cannot fail.
# SHARD=K/N checks every Nth mutation, starting with the Kth. Mutations edit
# the tree in place, so shards run in parallel need a checkout each.
SHARD ?=
mutate:
	tools/mutate-check.py $(if $(strip $(SHARD)),--shard $(strip $(SHARD)))

# The template must be one patch level above the upstream (public) master.
check-version:
	@tools/check-version.sh

.PHONY: all lint test mutate check-version
