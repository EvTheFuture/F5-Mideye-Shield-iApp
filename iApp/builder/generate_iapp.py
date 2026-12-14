#!/usr/bin/env python3
# =============================================================================
# generate_iapp.py
#
# Generate a BIG-IP iApp template (.tmpl) file from:
#   - An iApp shell file (iapp-template.txt) containing __IAPP_*__ markers
#   - A settings definition file (iapp-settings.json) describing every
#     configurable field shown in the iApp UI
#   - A directory of iRule .tcl files whose bodies are embedded in the
#     iApp implementation block
#
# The script also cross-checks the static:: variables declared in the
# RULE_INIT event of MIDEYE_SHIELD_SETTINGS against the settings definition,
# and warns if either side has an entry that the other lacks.
#
# Usage:
#   ./generate_iapp.py \
#       --template iapp-template.txt \
#       --settings iapp-settings.json \
#       --rules    iRules \
#       --output   MIDEYE_SHIELD.tmpl \
#       [--bundled-rules HSSR] [--version 1.2.3] [--strict]
#
# --bundled-rules: directory of iRules embedded verbatim (HSSR).
# --version:       version to stamp; without it the script prompts.
# --strict:        exit non-zero on any RULE_INIT / settings mismatch.
#
# Designed to be invoked from a Makefile.
# =============================================================================

import argparse
import datetime
import json
import os
import re
import sys


# Name of the settings iRule that owns the RULE_INIT static variable
# declarations. Only this iRule is scanned for settings.
SETTINGS_RULE_FILENAME = "MIDEYE_SHIELD_SETTINGS.tcl"

# Static variable prefix used in the settings iRule. The settings 'name' field
# in iapp-settings.json must match the suffix after this prefix.
STATIC_VAR_PREFIX = "static::MIDEYE_SHIELD_"


# Bundled iRules (e.g. HSSR) that the iApp can OPTIONALLY install when the
# administrator chooses "Install for me". These are embedded verbatim:
#   - NO __placeholder__ substitution is applied (they have none, and their
#     own static:: content must pass through untouched).
#   - They are EXCLUDED from the RULE_INIT settings cross-check (HSSR has its
#     own RULE_INIT with static::HSSR_* variables unrelated to Mideye).
#   - They are created only inside the "install" branch of the implementation.
#
# The names the install branch creates. The setup code and the create calls
# build from these; the template's help text still spells them out.
HSSR_RULE_NAME = "MIDEYE_SHIELD_HSSR"
HSSR_HELPER_RULE_NAME = "MIDEYE_SHIELD_HSSR_helper"
HSSR_HELPER_VS_NAME = "MIDEYE_SHIELD_HSSR_helper_vs"

# The mapping is filename (in the bundled-rules dir) -> the iApp object name
# the iRule is created as. The object lives inside the iApp app-folder and is
# owned by the iApp (mark-and-sweep), so re-deploys upgrade it cleanly.
BUNDLED_RULE_NAMES = {
    "HSSR.tcl":        HSSR_RULE_NAME,
    "HSSR-helper.tcl": HSSR_HELPER_RULE_NAME,
}

# The verifying Server SSL profile install mode creates for the helper VS,
# and the iRule (from iRules/) that checks the certificate's names.
HSSR_SSL_PROFILE_NAME = "MIDEYE_SHIELD_HSSR_serverssl"
CERT_CHECK_RULE_NAME = "MIDEYE_SHIELD_CERT_CHECK"


# Internal substitutions. These are placeholder tokens in the iRule source
# that are NOT user-form variables, but are computed at iApp deployment time
# inside the implementation block. Each entry has:
#
#   placeholder: the literal token that appears in iRule source files
#                (e.g. "__partition__") that the generator replaces.
#
#   tcl_var:     the name of a TCL variable that the generated implementation
#                block will define BEFORE the iRule substitution runs. The
#                _SUBST_MAP entry will read this variable's current value.
#
#   setup_code:  one or more lines of TCL code that compute the value of the
#                tcl_var. Emitted into the implementation block before the
#                iRule bodies are substituted. May be an empty list when the
#                variable is just an alias for a user-form setting that the
#                iApp framework already exposes (e.g. $::infra__hssr_irule).
#
# To add a new internal substitution, append an entry here. The generator
# will:
#   1. Emit the setup_code lines into the implementation block.
#   2. Add (placeholder -> $tcl_var) to the _SUBST_MAP.
#   3. Verify the placeholder is not also defined as a user setting.
#
# Order matters: setup_code is emitted in registry order, so later entries
# may reference TCL variables defined by earlier entries.
# Token in an internal substitution's setup code that the build replaces with
# the version being stamped. Upper-case so it can never match an iRule's
# __lower_case__ placeholder, which deployment resolves instead.
BUILD_VERSION_TOKEN = "__IAPP_BUILD_VERSION__"
# The same version as a rule-name suffix, such as _1_0_8. Library rule names
# carry it, so an upgrade never reuses a name (BIG-IP keeps the old proc body).
BUILD_VERSION_SUFFIX_TOKEN = "__IAPP_BUILD_VERSION_SUFFIX__"

INTERNAL_SUBSTITUTIONS = [
    {
        "placeholder": "__partition__",
        "tcl_var": "_partition",
        "setup_code": [
            "# Resolve the FULL iApp app-folder path so that fully-qualified",
            "# iRule call statements inside the deployed iRules can find the",
            "# procs at runtime. The iApp framework creates iRules inside the",
            "# app folder (e.g. /Common/MIDEYE_SHIELD.app), NOT directly in",
            "# the partition root. A bare partition prefix like /Common/ would",
            "# not resolve, so call statements would fail and the iRules could",
            "# not be attached to a virtual server.",
            "#",
            "# tmsh::pwd returns the app-folder path at deploy time, e.g.",
            "#   /Common/MIDEYE_SHIELD.app",
            "# We strip the leading slash so that callers can prefix it with",
            "# their own /, e.g.  call /__partition__/MIDEYE_SHIELD_COMMON_<version>::...",
            "# becomes  call /Common/MIDEYE_SHIELD.app/MIDEYE_SHIELD_COMMON_<version>::...",
            "set _partition [string trimleft [tmsh::pwd] \"/\"]",
        ],
    },
    {
        "placeholder": "__base_partition__",
        "tcl_var": "_base_partition",
        "setup_code": [
            "# Resolve just the PARTITION the app service is deployed into",
            "# (e.g. Common), as opposed to __partition__ which is the full",
            "# app-folder path (e.g. Common/MIDEYE_SHIELD.app). This is needed",
            "# for objects that live in the partition root rather than the iApp",
            "# app-folder - in particular the data groups, which are created",
            "# out-of-band at /<partition>/MIDEYE_SHIELD_WHITELIST. iRule class",
            "# match statements must reference them with this partition-qualified",
            "# path (e.g. class match ... /__base_partition__/MIDEYE_SHIELD_...)",
            "# because a bare data-group name can fail to resolve from an iRule",
            "# running inside the app-folder.",
            "#",
            "# tmsh::pwd returns e.g. /Common/MIDEYE_SHIELD.app; splitting on",
            "# / gives {\"\" Common MIDEYE_SHIELD.app} so index 1 is the partition.",
            "set _base_partition [lindex [split [tmsh::pwd] \"/\"] 1]",
            "if { $_base_partition eq \"\" } {",
            "    set _base_partition \"Common\"",
            "}",
        ],
    },
    {
        "placeholder": "__hssr_irule__",
        "tcl_var": "_hssr_irule",
        "setup_code": [
            "# Resolve the HSSR proc-library iRule path, depending on whether the",
            "# administrator chose to use an existing HSSR or have the iApp install",
            "# one. In install mode the bundled HSSR lives inside this iApp's",
            "# app-folder, so we prefix it with the app-folder path (_partition,",
            "# resolved above). In existing mode we use the admin-supplied path.",
            "# Optional iApp fields that are hidden do not exist as variables, so",
            "# every read is guarded with [info exists] (per F5 iApp guidance).",
            "if { [info exists ::hssr__mode] && $::hssr__mode eq \"install\" } {",
            '    set _hssr_irule "/${_partition}/' + HSSR_RULE_NAME + BUILD_VERSION_SUFFIX_TOKEN + '"',
            "} elseif { [info exists ::hssr__irule] } {",
            "    set _hssr_irule $::hssr__irule",
            "} else {",
            "    set _hssr_irule \"\"",
            "}",
            "# It lands unescaped in call statements, so it must be a plain path.",
            "if { ![regexp {^/[A-Za-z0-9_.~/-]+$} $_hssr_irule] } {",
            "    error \"MIDEYE_SHIELD: the HSSR iRule '$_hssr_irule' is not a full path such as /Common/HSSR\"",
            "}",
        ],
    },
    {
        "placeholder": "__hssr_helper_vs__",
        "tcl_var": "_hssr_helper_vs",
        "setup_code": [
            "# Resolve the HSSR helper virtual server path (passed as -virt to",
            "# HSSR::http_req). In install mode this is the bundled helper VS in",
            "# the app-folder; in existing mode it is the admin-supplied path.",
            "# Hidden optional fields do not exist as variables, so guard reads.",
            "if { [info exists ::hssr__mode] && $::hssr__mode eq \"install\" } {",
            '    set _hssr_helper_vs "/${_partition}/' + HSSR_HELPER_VS_NAME + '"',
            "} elseif { [info exists ::hssr__helper_vs] } {",
            "    set _hssr_helper_vs $::hssr__helper_vs",
            "} else {",
            "    set _hssr_helper_vs \"\"",
            "}",
            "if { ![regexp {^/[A-Za-z0-9_.~/-]+$} $_hssr_helper_vs] } {",
            "    error \"MIDEYE_SHIELD: the HSSR helper Virtual Server '$_hssr_helper_vs' is not a full path such as /Common/HSSR-helper-vs\"",
            "}",
            "# Existing mode: a missing HSSR iRule or helper stops the deploy; a read that fails otherwise is not known.",
            "if { !([info exists ::hssr__mode] && $::hssr__mode eq \"install\") } {",
            "    foreach {_hssr_kind _hssr_path _hssr_what} [list rule $_hssr_irule \"HSSR iRule\" virtual $_hssr_helper_vs \"HSSR helper Virtual Server\"] {",
            "        if { [string first \"/${_partition}/\" $_hssr_path] == 0 } {",
            "            error \"MIDEYE_SHIELD: the $_hssr_what $_hssr_path is one of this Application Service's own objects, and a reconfigure in existing mode removes it. Enter the path of an $_hssr_what outside this Application Service, or choose 'Install an HSSR helper for me'.\"",
            "        }",
            "        if { [catch { tmsh::get_config ltm $_hssr_kind $_hssr_path } _err] } {",
            "            if { [string match \"*01020036*was not found*\" $_err] } {",
            "                error \"MIDEYE_SHIELD: the $_hssr_what $_hssr_path does not exist on this BIG-IP. Enter the path of an $_hssr_what that does, or choose 'Install an HSSR helper for me'.\"",
            "            }",
            "            puts \"MIDEYE_SHIELD: could not check that the $_hssr_what $_hssr_path exists ($_err). The deploy continues.\"",
            "        }",
            "    }",
            "}",
        ],
    },
    {
        "placeholder": "__iapp_version__",
        "tcl_var": "_iapp_version",
        "setup_code": [
            "# The template version this deployment runs. Stamped by the generator",
            "# (the build replaces the token below), so it needs no tmsh lookup and",
            "# cannot disagree with the version the form shows.",
            f'set _iapp_version "{BUILD_VERSION_TOKEN}"',
        ],
    },
    {
        "placeholder": "__platform_version__",
        "tcl_var": "_platform_version",
        "setup_code": [
            "# The TMOS version and build for the User-Agent, point release",
            "# included: TMM's own report may leave that out. Guarded, because a",
            "# label must never fail a deployment.",
            'set _platform_version ""',
            'set _platform_build ""',
            "# Not known: an empty version and build.",
            "catch {",
            "    set _platform_show [tmsh::show /sys version]",
            "    regexp -line {^[[:space:]]*Version[[:space:]]+([0-9.]+)[[:space:]]*$} $_platform_show -> _platform_version",
            "    regexp -line {^[[:space:]]*Build[[:space:]]+([0-9.]+)[[:space:]]*$} $_platform_show -> _platform_build",
            "}",
        ],
    },
    {
        "placeholder": "__platform_build__",
        "tcl_var": "_platform_build",
        "setup_code": [
            "# _platform_build is read with the version, above.",
        ],
    },
    {
        "placeholder": "__platform_modules__",
        "tcl_var": "_platform_modules",
        "setup_code": [
            "# The provisioned modules for the User-Agent, sorted: each at a level",
            "# other than none. tmsh leaves out the level of a module at its",
            "# default, none. Read at each configuration, so a module provisioned",
            "# later shows after the next reconfigure. Guarded like the version.",
            "set _platform_modules [list]",
            "# Not known: an empty module list.",
            "catch {",
            "    foreach _platform_obj [tmsh::get_config /sys provision] {",
            "        set _platform_level none",
            "        # Not known: the level stays none, so the module is left out of the label.",
            "        catch { set _platform_level [tmsh::get_field_value $_platform_obj level] }",
            "        set _platform_name [tmsh::get_name $_platform_obj]",
            '        if { $_platform_level ne "none" && [regexp {^[a-z]+$} $_platform_name] } {',
            "            lappend _platform_modules $_platform_name",
            "        }",
            "    }",
            "}",
            "set _platform_modules [lsort -unique $_platform_modules]",
        ],
    },
]


# Character codes (backslash, quote, $, [, ], {, }) that _escape_answer escapes.
ESCAPED_CHAR_CODES = "92 34 36 91 93 123 125"


# Marker line written into the generated tmpl so the next run can read back
# the previous version. Kept as a TCL comment so tmsh ignores it but a
# simple regex can find it. Placed right after the #TMSH-VERSION header.
VERSION_MARKER_PREFIX = "# IAPP_VERSION:"


# Marker line written into the generated tmpl recording when the file was
# generated. Display-only, parallel to the version marker.
BUILD_DATE_MARKER_PREFIX = "# IAPP_BUILD_DATE:"


# Regex matching a valid version string. Accepts 1-, 2- or 3-component dotted
# numbers (e.g. "5", "1.2", "0.9.11"). Anything outside this shape is rejected
# so unintentional input like git hashes or release names does not slip in.
VERSION_PATTERN = re.compile(r"^\d+(\.\d+){0,2}$")


# Regex matching the "# Version : X.Y.Z" header line inside an iRule source
# file. Used to locate the header so a secondary "# iApp Version : <ver>"
# line can be injected directly after it - in the EMBEDDED copy inside the
# generated tmpl only. The source file on disk is never modified, and the
# iRule's own "# Version :" line is preserved as-is. group(1) is the line's
# leading "# " style prefix so the injected line matches its formatting.
IRULE_VERSION_LINE_PATTERN = re.compile(
    r"^(#\s*)Version\s*:\s*\S+\s*$",
    re.MULTILINE,
)


def read_previous_version(output_path):
    # Try to read the version that was embedded in a previous generation of
    # the output file. Returns the version string if found, or None if the
    # file does not exist, cannot be read, or contains no version marker.
    #
    # The previous file is treated as best-effort context, not as a hard
    # dependency, so any failure here returns None rather than raising.
    if not os.path.isfile(output_path):
        return None

    try:
        with open(output_path, "r", encoding="utf-8") as f:
            # Only scan the first ~40 lines. The marker is always near the
            # top, and bailing out early avoids parsing the whole file just
            # to discover that it has no marker.
            for i, line in enumerate(f):
                if i > 40:
                    break

                m = re.match(
                    r"^\s*" + re.escape(VERSION_MARKER_PREFIX) + r"\s*(\S+)",
                    line,
                )

                if m:
                    candidate = m.group(1)

                    if VERSION_PATTERN.match(candidate):
                        return candidate

                    # Marker exists but value is malformed: warn but treat
                    # as if no previous version was found, so the user is
                    # forced to supply one explicitly via --version.
                    sys.stderr.write(
                        f"WARNING: Found a {VERSION_MARKER_PREFIX} marker in "
                        f"{output_path} but its value '{candidate}' is not a "
                        f"valid version string. Ignoring it.\n"
                    )
                    return None
    except OSError as e:
        sys.stderr.write(
            f"WARNING: Could not read previous version from {output_path}: "
            f"{e}. Continuing as if no previous version exists.\n"
        )

    return None


def bump_version(previous):
    # Given a previous version string like "1.2.3" return the next version
    # by incrementing the last component. Components shorter than 3 are
    # extended (e.g. "1.2" -> "1.2.1", "5" -> "5.1"). Returns None if the
    # input is not parseable.
    if previous is None:
        return None

    if not VERSION_PATTERN.match(previous):
        return None

    parts = [int(p) for p in previous.split(".")]

    # Normalise to 3 components so the bump always touches the patch level.
    # A user starting with "1.2" gets "1.2.1", not "1.3".
    while len(parts) < 3:
        parts.append(0)

    parts[-1] += 1

    return ".".join(str(p) for p in parts)


def prompt_or_resolve_version(cli_version, output_path):
    # Determine the version string to embed in this build.
    #
    # Resolution order:
    #   1. If --version was passed on the command line, validate and use it.
    #      An invalid value exits the script (non-interactive context, so
    #      re-prompting would not make sense).
    #   2. Otherwise, prompt the user. If a previous version exists in the
    #      output file, the bumped version is offered as a default that the
    #      user accepts by pressing Enter. If no previous version exists,
    #      the user must type one.
    #   3. The prompt loops on any invalid entry until a valid version is
    #      given. EOF (Ctrl-D / closed stdin) exits the script.
    #
    # Returns the validated version string.
    if cli_version is not None:
        if not VERSION_PATTERN.match(cli_version):
            sys.stderr.write(
                f"ERROR: --version value '{cli_version}' is not a valid "
                f"version string. Expected something like '1.2.3'.\n"
            )
            sys.exit(7)

        return cli_version

    previous = read_previous_version(output_path)
    proposed = bump_version(previous)

    # Show the previous version on its own line as informational context.
    # This is printed once before entering the input loop.
    if previous is not None:
        sys.stderr.write(f"Previous version: {previous}\n")

    # Standard shell-style prompt: "Enter new version [<default>]: "
    # Only include the bracketed default when we have one to offer.
    if proposed is not None:
        prompt = f"Enter new version [{proposed}]: "
    else:
        prompt = "Enter new version: "

    # Loop until we get a valid version. Invalid input prints an error and
    # re-prompts; EOF exits the script.
    while True:
        sys.stderr.write(prompt)
        sys.stderr.flush()

        try:
            entered = input().strip()
        except EOFError:
            sys.stderr.write(
                "\nERROR: stdin closed without input. Either run "
                "interactively or pass --version on the command line.\n"
            )
            sys.exit(7)
        except KeyboardInterrupt:
            # Ctrl-C at the prompt: exit cleanly without a traceback.
            sys.stderr.write("\nAborted by user (no files were changed).\n")
            sys.exit(130)

        # Empty input: only valid when we have a proposed default to fall
        # back to. Without a default, treat it as an invalid entry and
        # re-prompt rather than silently picking something.
        if entered == "":
            if proposed is not None:
                return proposed

            sys.stderr.write(
                "ERROR: A version is required (no previous version was "
                "detected to bump from).\n"
            )
            continue

        if VERSION_PATTERN.match(entered):
            return entered

        sys.stderr.write(
            f"ERROR: '{entered}' is not a valid version string. Expected "
            f"something like '1.2.3'.\n"
        )


def parse_args():
    # Parse command line arguments using argparse
    parser = argparse.ArgumentParser(
        description="Generate a BIG-IP iApp template from iRules and a settings JSON"
    )

    parser.add_argument(
        "--template",
        required=True,
        help="Path to the iApp shell template file containing __IAPP_*__ markers"
    )

    parser.add_argument(
        "--settings",
        required=True,
        help="Path to the iApp settings JSON definition file"
    )

    parser.add_argument(
        "--rules",
        required=True,
        help="Path to the directory containing iRule .tcl files"
    )

    parser.add_argument(
        "--bundled-rules",
        default=None,
        help="Path to a directory of bundled iRules (e.g. HSSR) embedded "
             "verbatim and installed only when the administrator chooses "
             "'Install for me'. Excluded from placeholder substitution and "
             "the RULE_INIT settings cross-check."
    )

    parser.add_argument(
        "--output",
        required=True,
        help="Path to write the generated .tmpl file"
    )

    parser.add_argument(
        "--version",
        default=None,
        help="Version string to embed in the generated tmpl (e.g. 1.2.3). "
             "If omitted, the script reads the previous version from the "
             "existing output file, bumps the patch component, and asks "
             "interactively for confirmation."
    )

    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit non-zero on any mismatch warning between RULE_INIT and settings"
    )

    return parser.parse_args()


def read_file(path):
    # Read a file and return its contents as a string
    with open(path, "r", encoding="utf-8") as f:
        return f.read()


def load_settings(path):
    # Load the settings JSON.
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)

    if "sections" not in data:
        raise ValueError(f"Settings file {path} missing required 'sections' key")

    return data


def discover_irules(rules_dir):
    # Return a sorted list of .tcl files in the rules directory
    if not os.path.isdir(rules_dir):
        raise FileNotFoundError(f"iRules directory not found: {rules_dir}")

    files = []

    for entry in sorted(os.listdir(rules_dir)):
        if entry.endswith(".tcl"):
            files.append(os.path.join(rules_dir, entry))

    if not files:
        raise FileNotFoundError(f"No .tcl files found in {rules_dir}")

    return files


def extract_rule_init_statics(settings_rule_path):
    # Extract every static:: variable assignment from the RULE_INIT event
    # block of the settings iRule. Returns a list of (varname, value_string).
    content = read_file(settings_rule_path)

    # Find the RULE_INIT { ... } block
    # We need brace-aware matching because the block contains nested braces.
    match = re.search(r"when\s+RULE_INIT\s*\{", content)

    if match is None:
        raise ValueError(
            f"No RULE_INIT event found in {settings_rule_path}"
        )

    # Walk forward from match.end() counting braces until we reach depth 0
    start = match.end()
    depth = 1
    pos = start

    while pos < len(content) and depth > 0:
        ch = content[pos]

        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1

        pos += 1

    if depth != 0:
        raise ValueError(
            f"Unbalanced braces in RULE_INIT block of {settings_rule_path}"
        )

    # The block contents are from start to pos-1 (excluding closing brace)
    block = content[start:pos - 1]

    # Match: set static::MIDEYE_SHIELD_<name>  "<value>"
    # Accept any amount of whitespace between tokens.
    # The value may be a quoted string or a bare token; we only need the name
    # for cross-checking, but we capture the value for the warning output.
    pattern = re.compile(
        r'^\s*set\s+(' + re.escape(STATIC_VAR_PREFIX) + r'\w+)\s+"([^"]*)"',
        re.MULTILINE
    )

    statics = []

    for m in pattern.finditer(block):
        full_var = m.group(1)
        value = m.group(2)
        name = full_var[len(STATIC_VAR_PREFIX):]

        statics.append((name, value))

    return statics


def build_setting_entries(settings):
    # Flatten the sections->fields structure into one dict per setting, with
    # its section_id and field_id for placeholder construction.
    result = []

    for section in settings["sections"]:
        section_id = section["id"]

        for field in section["fields"]:
            entry = {
                "name": field["name"],
                "section_id": section_id,
                "field_id": field["field"],
                "label": field["label"],
                "type": field.get("type", "string"),
                "required": field.get("required", False),
                "display": field.get("display", "medium"),
                "default": field.get("default", ""),
                "choices": field.get("choices", []),
                "runtime": field.get("runtime", True),
                "default_when_absent": field.get("default_when_absent", False),
                "optional": field.get("optional", None),
                "validator": field.get("validator", None),
                "irule": field.get("irule", None),
            }

            result.append(entry)

    return result


def validate_internal_substitutions(setting_entries):
    # Check that no internal substitution placeholder collides with a
    # placeholder that would also be produced by a user setting. If both
    # were present, [string map] would still work (last write wins) but
    # the behaviour would be confusing and order-dependent.
    setting_placeholders = {
        f'__{e["section_id"]}__{e["field_id"]}__': e["name"]
        for e in setting_entries
    }

    for internal in INTERNAL_SUBSTITUTIONS:
        ph = internal["placeholder"]

        if ph in setting_placeholders:
            sys.stderr.write(
                f"ERROR: Internal substitution {ph} collides with user "
                f"setting '{setting_placeholders[ph]}'. Rename one of them.\n"
            )
            sys.exit(6)


def cross_check(statics, setting_entries, strict):
    # Compare the names declared in RULE_INIT against the names in settings.
    # Emit warnings to stderr for mismatches in either direction.
    #
    # Settings flagged with "runtime": false are deploy-time-substitution-only
    # values that are baked directly into the iRule source by the generator.
    # They do not need a RULE_INIT static and are excluded from this check.
    static_names = {name for name, _ in statics}

    # Some RULE_INIT statics are populated from an INTERNAL substitution
    # placeholder (e.g. set static::..._hssr_helper_vs "__hssr_helper_vs__")
    # rather than from a user form field. Those are filled by the generator's
    # internal-substitution machinery and must NOT be reported as "missing a
    # setting". Detect them by checking whether the static's VALUE is one of
    # the registered internal-substitution placeholders.
    internal_placeholders = {
        entry["placeholder"] for entry in INTERNAL_SUBSTITUTIONS
    }

    internal_backed_static_names = {
        name
        for name, value in statics
        if value in internal_placeholders
    }

    # Only settings that DO expect a RULE_INIT static participate in the
    # cross-check. By default every setting is treated as runtime=true.
    runtime_setting_names = {
        e["name"]
        for e in setting_entries
        if e.get("runtime", True)
    }

    # Statics backed by an internal substitution are covered by the generator,
    # so exclude them from the "declared in RULE_INIT but missing in settings"
    # direction.
    missing_in_settings = sorted(
        static_names - runtime_setting_names - internal_backed_static_names
    )
    missing_in_rule_init = sorted(runtime_setting_names - static_names)

    had_warnings = False

    for name in missing_in_settings:
        sys.stderr.write(
            f"WARNING: '{name}' is declared in RULE_INIT of "
            f"{SETTINGS_RULE_FILENAME} but has no entry in the iApp settings. "
            f"The iApp will not allow administrators to configure it.\n"
        )
        had_warnings = True

    for name in missing_in_rule_init:
        sys.stderr.write(
            f"WARNING: '{name}' is defined in the iApp settings but has no "
            f"matching 'set {STATIC_VAR_PREFIX}{name}' line in the "
            f"RULE_INIT event of {SETTINGS_RULE_FILENAME}. The iApp form value "
            f"will be silently ignored.\n"
        )
        had_warnings = True

    if had_warnings:
        sys.stderr.write(
            f"\n{len(missing_in_settings) + len(missing_in_rule_init)} "
            f"warning(s) emitted.\n"
        )

        if strict:
            sys.stderr.write("Strict mode is enabled, aborting.\n")
            sys.exit(2)
    else:
        sys.stderr.write(
            f"OK: All {len(static_names)} RULE_INIT statics are covered "
            f"by iApp settings.\n"
        )


# tmsh names an object from the folder it reads: inside it relative, from / without the leading slash.
def _indent(lines, n):
    return [" " * n + line for line in lines]


def _vs_full_tcl(var):
    return (f'if {{ [string index ${var} 0] ne "/" }} '
            f'{{ if {{ $vr_f eq "/" }} {{ set {var} /${var} }} else {{ set {var} $vr_f/${var} }} }}')


# The error text for the status line: one line, at most 200 characters, no closing full stop.
def _vs_clean_tcl(var):
    return (f'set {var} [string trimright [string range [string trim '
            f'[string map [list "\\t" " " "\\r" " " "\\n" " "] ${var}]] 0 199] ". "]')


ATTACH_IRULES = ("CONNECTION", "TRAFFIC", "APM")
_PROFILE_KINDS = ("http", "fasthttp", "tcp", "fastl4", "udp", "access")


# Starts the facts the two readers leave: vr_facts(path) = {rules profile_kinds ip_protocol app_service},
# vr_unread(path) for a Virtual Server they could not tell, vr_punk(path) for one with a profile they could not
# place, and vr_kfail for a profile kind they could not list.
def _vs_facts_init_tcl():
    return [
        "array unset vr_facts",
        "array set vr_facts {}",
        "array unset vr_punk",
        "array set vr_punk {}",
        "array unset vr_unread",
        "array set vr_unread {}",
        "set vr_kfail [list]",
        "array unset vr_fk",
        "array set vr_fk {}",
        "foreach vr_k {" + " ".join(_PROFILE_KINDS) + "} { set vr_fk($vr_k) [list] }",
    ]


# Lists the profiles of each kind in the folder the Tcl is in. A kind that cannot be listed goes to vr_kfail.
def _vs_kinds_read_tcl(kinds):
    full = _vs_full_tcl("vr_n")
    return [
        "foreach vr_k {" + " ".join(kinds) + "} {",
        "    set vr_mod ltm",
        '    if { $vr_k eq "access" } { set vr_mod apm }',
        "    # Not known: a kind that cannot be listed leaves the iRules that need it unread.",
        "    if { [catch {",
        "        foreach vr_o [tmsh::get_config /$vr_mod profile $vr_k recursive] {",
        "            set vr_n [tmsh::get_name $vr_o]",
        "            " + full,
        "            lappend vr_fk($vr_k) $vr_n",
        "        }",
        "    }] } { lappend vr_kfail $vr_k }",
        "}",
    ]


# Reads the rules, app-service and ip-protocol of $vr_o, with names made full paths from folder vr_f.
# Only "field not present" means empty: any other error leaves vr_bad set.
def _vs_fields_tcl():
    full = _vs_full_tcl("vr_n")
    return [
        "set vr_bad 0",
        "set vr_rules [list]",
        "if { [catch { set vr_rules [tmsh::get_field_value $vr_o rules] } vr_re] } {",
        "    set vr_rules [list]",
        '    if { ![string match "*field not present*" $vr_re] } { set vr_bad 1 }',
        "}",
        "set vr_rl [list]",
        "foreach vr_r $vr_rules {",
        "    set vr_n $vr_r",
        "    " + full,
        "    lappend vr_rl $vr_n",
        "}",
        'set vr_app ""',
        "if { [catch { set vr_app [tmsh::get_field_value $vr_o app-service] } vr_ae] } {",
        '    set vr_app ""',
        '    if { ![string match "*field not present*" $vr_ae] } { set vr_bad 1 }',
        "}",
        'set vr_ipp ""',
        "# Not known: without its IP protocol the Virtual Server is unread.",
        "if { [catch { set vr_ipp [tmsh::get_field_value $vr_o ip-protocol] }] } { set vr_bad 1 }",
    ]


# Turns a Virtual Server read into its fact: vr_v is {path rules profiles full_rules ip_protocol app_service unread
# profiles_unknown}.
def _vs_fact_tcl():
    return [
        "set vr_pk [list]",
        "foreach vr_k {" + " ".join(_PROFILE_KINDS) + "} {",
        "    foreach vr_o [lindex $vr_v 2] {",
        "        if { [lsearch -exact $vr_fk($vr_k) $vr_o] >= 0 } {",
        "            lappend vr_pk $vr_k",
        "            break",
        "        }",
        "    }",
        "}",
        "if { [lindex $vr_v 6] } {",
        "    set vr_unread($vr_n) 1",
        "} else {",
        "    set vr_facts($vr_n) [list [lindex $vr_v 3] $vr_pk [lindex $vr_v 4] [lindex $vr_v 5]]",
        "    if { [lindex $vr_v 7] } { set vr_punk($vr_n) 1 }",
        "}",
    ]


# The read both form blocks of the Virtual Server list run. Each partition is read in its own catch,
# so one the user cannot read leaves the others listed and names its error. Leaves vr_listed
# (full path -> 1 with MIDEYE_SHIELD_TRAFFIC, 0 without), vr_notread, vr_err and vr_read, and the
# facts of _vs_facts_init_tcl for the attach fit check.
# The blocks may share one interpreter: every variable is set afresh.
def vs_read_tcl():
    full = _vs_full_tcl("vr_n")
    return [
        'set vr_start ""',
        "# Not known: without the starting folder the Tcl stays in the folder it read last.",
        "catch { set vr_start [tmsh::pwd] }",
        "array unset vr_listed",
        "array set vr_listed {}",
        "set vr_notread [list]",
        'set vr_err ""',
        "set vr_read 0",
        "set vr_folders [list]",
        *_vs_facts_init_tcl(),
        "# Not known: without the partition list everything is read from /.",
        "catch { foreach vr_o [tmsh::get_config /auth partition] { lappend vr_folders /[tmsh::get_name $vr_o] } }",
        "if { [llength $vr_folders] == 0 } { set vr_folders [list /] }",
        "set vr_http [list]",
        "set vr_vs [list]",
        "foreach vr_f $vr_folders {",
        "    set vr_fh [list]",
        "    set vr_fv [list]",
        "    if { [catch {",
        "        tmsh::cd $vr_f",
        "        foreach vr_o [tmsh::get_config /ltm profile http recursive] {",
        "            set vr_n [tmsh::get_name $vr_o]",
        "            " + full,
        "            lappend vr_fh $vr_n",
        "        }",
        "        foreach vr_o [tmsh::get_config /ltm virtual recursive] {",
        "            set vr_n [tmsh::get_name $vr_o]",
        "            " + full,
        "            set vr_m $vr_n",
        "            set vr_d [string range $vr_m 0 [string last / $vr_m]]",
        "            set vr_profs [list]",
        "            set vr_pok 0",
        "            # Not known: a Virtual Server whose profiles cannot be read is listed only with the iRule, and its profiles are unknown.",
        "            catch {",
        "                foreach vr_p [tmsh::get_field_value $vr_o profiles] {",
        "                    set vr_n [lindex $vr_p 1]",
        "                    # Not measured: a profile in the folder of the Virtual Server may be named from that folder.",
        '                    if { [string index $vr_n 0] ne "/" } { lappend vr_profs $vr_d$vr_n }',
        "                    " + full,
        "                    lappend vr_profs $vr_n",
        "                }",
        "                set vr_pok 1",
        "            }",
        *_indent(_vs_fields_tcl(), 12),
        "            lappend vr_fv [list $vr_m $vr_rules $vr_profs $vr_rl $vr_ipp $vr_app $vr_bad [expr { !$vr_pok }]]",
        "        }",
        *_indent(_vs_kinds_read_tcl(_PROFILE_KINDS[1:]), 8),
        "    } vr_e] } {",
        "        lappend vr_notread $vr_f",
        '        if { $vr_err eq "" } { set vr_err $vr_e }',
        "    } else {",
        "        incr vr_read",
        "        foreach vr_o $vr_fh { lappend vr_http $vr_o }",
        "        foreach vr_o $vr_fv { lappend vr_vs $vr_o }",
        "    }",
        "}",
        'if { $vr_start ne "" } {',
        "    # Not known: a refused return leaves the Tcl in the folder it read last.",
        "    catch { tmsh::cd $vr_start }",
        "}",
        "set vr_fk(http) $vr_http",
        "foreach vr_v $vr_vs {",
        "    set vr_n [lindex $vr_v 0]",
        "    # One service of this template per device: a helper in an application folder is its own.",
        f"    if {{ [string match *.app/{HSSR_HELPER_VS_NAME} $vr_n] }} {{ continue }}",
        "    set vr_t 0",
        "    foreach vr_o [lindex $vr_v 1] {",
        '        if { [string match */MIDEYE_SHIELD_TRAFFIC $vr_o] || $vr_o eq "MIDEYE_SHIELD_TRAFFIC" } { set vr_t 1 }',
        "    }",
        "    set vr_h 0",
        "    foreach vr_o [lindex $vr_v 2] {",
        "        if { [lsearch -exact $vr_http $vr_o] >= 0 } { set vr_h 1 }",
        "    }",
        "    if { $vr_t || $vr_h } { set vr_listed($vr_n) $vr_t }",
        *_indent(_vs_fact_tcl(), 4),
        "}",
        _vs_clean_tcl("vr_err"),
    ]


# The deploy's reader. A listing in a deploy returns only the Common Virtual Servers outside application
# folders, so it reads each path of vr_paths directly. Leaves vr_facts, vr_unread, vr_kfail and vr_err as
# vs_read_tcl does, vr_gone(path) for a Virtual Server that no longer exists, and vr_read, the number read.
# A profile outside /Common, or in an application folder, is not in the kind lists: the Virtual Server has unknown
# profiles. A direct profile read is not measured.
def vs_read_paths_tcl():
    full = _vs_full_tcl("vr_n")
    return [
        'set vr_start ""',
        "# Not known: without the starting folder no rule name becomes a full path, and every Virtual Server is unread.",
        "catch { set vr_start [tmsh::pwd] }",
        *_vs_facts_init_tcl(),
        "array unset vr_gone",
        "array set vr_gone {}",
        "set vr_read 0",
        'set vr_err ""',
        "set vr_pl 0",
        "if { [catch {",
        "    tmsh::cd /Common",
        "    set vr_f /Common",
        *_indent(_vs_kinds_read_tcl(_PROFILE_KINDS), 4),
        "    set vr_pl 1",
        "} vr_e] } {",
        "    set vr_err $vr_e",
        "}",
        'if { $vr_start ne "" } {',
        "    # Not known: a refused return leaves the Tcl in the folder it read last.",
        "    catch { tmsh::cd $vr_start }",
        "}",
        "set vr_f $vr_start",
        "foreach vr_path $vr_paths {",
        '    if { $vr_start eq "" || !$vr_pl } {',
        "        set vr_unread($vr_path) 1",
        "        continue",
        "    }",
        '    set vr_o ""',
        "    if { [catch { set vr_o [lindex [tmsh::get_config ltm virtual $vr_path] 0] } vr_e] } {",
        '        if { [string match "*was not found*" $vr_e] } {',
        "            set vr_gone($vr_path) 1",
        "        } else {",
        "            set vr_unread($vr_path) 1",
        '            if { $vr_err eq "" } { set vr_err $vr_e }',
        "        }",
        "        continue",
        "    }",
        '    if { $vr_o eq "" } {',
        "        set vr_unread($vr_path) 1",
        "        continue",
        "    }",
        *_indent(_vs_fields_tcl(), 4),
        "    set vr_profs [list]",
        "    set vr_pok 0",
        "    set vr_pout 0",
        "    # Not known: a Virtual Server whose profiles cannot be read has unknown profiles.",
        "    catch {",
        "        foreach vr_p [tmsh::get_field_value $vr_o profiles] {",
        "            set vr_n [lindex $vr_p 1]",
        "            " + full,
        '            if { [string first /Common/ $vr_n] != 0 || [string match *.app/* $vr_n] } { set vr_pout 1 }',
        "            lappend vr_profs $vr_n",
        "        }",
        "        set vr_pok 1",
        "    }",
        "    set vr_v [list $vr_path $vr_rules $vr_profs $vr_rl $vr_ipp $vr_app $vr_bad [expr { !$vr_pok || $vr_pout }]]",
        "    set vr_n $vr_path",
        *_indent(_vs_fact_tcl(), 4),
        "    if { ![info exists vr_unread($vr_path)] } { incr vr_read }",
        "}",
        _vs_clean_tcl("vr_err"),
    ]


# Sets vr_fit(<iRule>,<path>) for each Virtual Server of the reader's facts, one code each, first match wins.
# A Virtual Server with profiles the reader could not place (vr_punk) leaves only the iRules that need a profile kind unread.
# vr_own is a glob for the service's folder (*.app in the form). vr_spart is the service's partition,
# Common when unset: the form runs in /Common and does not know the service.
def attach_fit_tcl():
    both = "[lsearch -exact $vr_pk http] >= 0 && [lsearch -exact $vr_pk tcp] >= 0"
    return [
        "array unset vr_fit",
        "array set vr_fit {}",
        "if { ![info exists vr_spart] } { set vr_spart Common }",
        "set vr_names [array names vr_facts]",
        "foreach vr_p [array names vr_unread] { lappend vr_names $vr_p }",
        "foreach vr_p $vr_names {",
        "    set vr_part [lindex [split $vr_p /] 1]",
        "    set vr_have [info exists vr_facts($vr_p)]",
        "    set vr_unk [info exists vr_punk($vr_p)]",
        "    set vr_rl [list]",
        "    set vr_pk [list]",
        '    set vr_ipp ""',
        '    set vr_app ""',
        "    if { $vr_have } {",
        "        set vr_rl [lindex $vr_facts($vr_p) 0]",
        "        set vr_pk [lindex $vr_facts($vr_p) 1]",
        "        set vr_ipp [lindex $vr_facts($vr_p) 2]",
        "        set vr_app [lindex $vr_facts($vr_p) 3]",
        "    }",
        "    foreach vr_i {" + " ".join(ATTACH_IRULES) + "} {",
        '        set vr_c ""',
        '        if { $vr_have && $vr_app ne "" && $vr_app ne "none" } { set vr_c owned }',
        "        set vr_ours 0",
        "        set vr_copy 0",
        "        foreach vr_r $vr_rl {",
        "            if { ![string match */MIDEYE_SHIELD_$vr_i $vr_r] } { continue }",
        "            if { [string match $vr_own [string range $vr_r 0 [expr { [string last / $vr_r] - 1 }]]] } {",
        "                set vr_ours 1",
        "            } else {",
        "                set vr_copy 1",
        "            }",
        "        }",
        '        if { $vr_c eq "" && $vr_ours } { set vr_c ours }',
        '        if { $vr_c eq "" && $vr_copy } { set vr_c copy }',
        '        if { $vr_c eq "" && !$vr_have } { set vr_c unread }',
        '        if { $vr_c eq "" && $vr_i eq "TRAFFIC" && !(' + both + ") } {",
        "            foreach vr_k {http tcp} {",
        "                if { [lsearch -exact $vr_kfail $vr_k] >= 0 } { set vr_c unread }",
        "            }",
        "            if { $vr_unk } { set vr_c unread }",
        "        }",
        '        if { $vr_c eq "" && $vr_i eq "APM" && [lsearch -exact $vr_pk access] < 0 && ([lsearch -exact $vr_kfail access] >= 0 || $vr_unk) } {',
        "            set vr_c unread",
        "        }",
        '        if { $vr_c eq "" && $vr_spart ne "Common" && $vr_part ne $vr_spart } { set vr_c partition }',
        '        if { $vr_c eq "" && $vr_i eq "TRAFFIC" && !(' + both + ") } { set vr_c no_http }",
        '        if { $vr_c eq "" && $vr_i eq "APM" && [lsearch -exact $vr_pk access] < 0 } { set vr_c no_access }',
        '        if { $vr_c eq "" && $vr_i eq "CONNECTION" && $vr_ipp ne "tcp" } { set vr_c not_tcp }',
        '        if { $vr_c eq "" } { set vr_c fits }',
        "        set vr_fit($vr_i,$vr_p) $vr_c",
        "    }",
        "}",
    ]


# The deploy's read of the Virtual Servers it may change, run from the service's folder. vr_own is that folder
# exactly, taken before the reader runs: the reader returns to vr_start.
def attach_deploy_read_tcl():
    return [
        "set vr_own [tmsh::pwd]",
        "set vr_spart $partition",
        *vs_read_paths_tcl(),
        *attach_fit_tcl(),
    ]


# A status line needs the Virtual Server list it reports on, in the same section.
def _require_vs_list(sid, entries):
    if not any(e["type"] == "vs_multichoice" for e in entries):
        sys.stderr.write(f"ERROR: section '{sid}' has a vs_status field but no vs_multichoice field.\n")
        sys.exit(2)


# Each attach status line needs the list of its iRule in the same section.
def _require_attach_list(sid, entry, entries):
    if not any(e["type"] == "attach_multichoice" and e["irule"] == entry["irule"] for e in entries):
        sys.stderr.write(
            f"ERROR: section '{sid}' has an attach_status field but no attach_multichoice field for {entry['irule']}.\n"
        )
        sys.exit(2)


# The form's Tcl for the earlier version's Username Salt. It runs as the GUI's user, who may hold
# a role limited to /Common: the reads start from / and the form returns to its folder.
# Regexp braces and quotes are \x7b \x7d \x22: how APL treats a backslash brace is not measured.
_EARLIER_SALT_TCL = [
    "set pwd [tmsh::pwd]",
    'set offer "None\\t-"',
    "set folders [list]",
    "set listed 0",
    "# Not known: the folder listing failed, so no earlier salt is offered.",
    "catch {",
    "    tmsh::cd /",
    "    foreach f [tmsh::get_config sys folder recursive] {",
    '        set svc ""',
    "        # Not known: a folder whose service cannot be read is not counted.",
    "        catch { set svc [tmsh::get_field_value $f app-service] }",
    '        if { $svc eq "" || $svc eq "none" } { continue }',
    '        set tmpl ""',
    "        # Not known: a service whose template cannot be read is not counted.",
    "        catch { set tmpl [tmsh::get_field_value [lindex [tmsh::get_config sys application service $svc] 0] template] }",
    "        set t [string trimleft $tmpl /]",
    '        if { $t eq "MIDEYE_SHIELD" || $t eq "Common/MIDEYE_SHIELD" } {',
    '            lappend folders [list "/[tmsh::get_name $f]" $svc]',
    "        }",
    "    }",
    "    set listed 1",
    "}",
    "if { $listed && [llength $folders] == 1 } {",
    "    set folder [lindex $folders 0 0]",
    "    set svc [lindex $folders 0 1]",
    '    set salt ""',
    '    set answer ""',
    "    set store_missing 0",
    "    # Not known: the iRule, the service or the store cannot be read, so no salt is offered.",
    "    catch {",
    "        set rule [tmsh::get_config ltm rule $folder/MIDEYE_SHIELD_COMMON]",
    r"        regexp {static::MIDEYE_SHIELD_username_salt\s+\x22([^\x22]*)\x22} $rule -> salt",
    "        set vars [tmsh::get_field_value [lindex [tmsh::get_config sys application service $svc] 0] variables]",
    r"        if { [regexp {hash__username_salt\s*\x7b([^\x7d]*)\x7d} $vars -> inner] } {",
    r"            regexp {value\s+(\S+)} $inner -> answer",
    "        }",
    "        set store /[lindex [split $folder /] 1]/MIDEYE_SHIELD_USERNAME_SALT",
    "        if { [catch { tmsh::get_config ltm data-group internal $store } err] } {",
    '            if { [string match "*01020036*was not found*" $err] } { set store_missing 1 }',
    "        }",
    "    }",
    r'    if { $store_missing && ($answer eq "" || $answer eq "none" || $answer eq "\x22\x22") && [regexp {^[A-Za-z0-9]{32}$} $salt] } {',
    '        set offer "Keep it\\t$salt"',
    "    }",
    "}",
    "# Not known: a refused return leaves the form in the folder it is in.",
    "catch { tmsh::cd $pwd }",
    "return $offer",
]


def build_presentation(setting_entries, meta):
    # Build the APL block that goes inside presentation { ... }.
    # Supported element types:
    #   string  -> "string field [required] display "<size>" default "<value>""
    #   choice  -> "choice field [required] display "<size>" default "<value>" {
    #                   "<label1>" => "<value1>",
    #                   "<label2>" => "<value2>"
    #               }"
    #   message -> "message field" (used here for read-only version/build date)
    #   vs_multichoice -> "multichoice field" with tcl choices and no default (the Virtual Server list)
    #   vs_status -> "choice field" whose one tcl option says what that list holds or why it is short
    #   attach_multichoice, attach_status -> the same two for one iRule's attach list (its "irule" key)
    # Reference for the choice syntax:
    #   https://clouddocs.f5.com/api/iapps/choice.html
    #
    # An auto-generated "about" section is prepended with two read-only
    # message fields showing the template version and build date. These come
    # from the meta dict and are NOT listed in iapp-settings.json on purpose,
    # so the generator owns them outright.
    lines = []

    # ----- Auto-generated "about" section (version, build date) -----
    # The message VALUE (right column) is the inline message text; the LABEL
    # (left column) is supplied via the text{} block below. Splitting them
    # this way puts "Version:" / "Build date:" in the left label column and
    # the actual values in the right column, instead of both landing together
    # in the right column.
    version_msg = meta["version"].replace('"', '\\"')
    build_msg   = meta["build_date"].replace('"', '\\"')

    lines.append("section about {")
    lines.append(f'    message version "{version_msg}"')
    lines.append(f'    message build_date "{build_msg}"')
    lines.append("}")

    # ----- User-defined sections from iapp-settings.json -----
    # Group entries back into sections in the original order
    seen_sections = []
    section_map = {}

    for entry in setting_entries:
        sid = entry["section_id"]

        if sid not in section_map:
            section_map[sid] = []
            seen_sections.append(sid)

        section_map[sid].append(entry)

    # Emit one "section { ... }" block per section
    for sid in seen_sections:
        lines.append(f"section {sid} {{")

        for entry in section_map[sid]:
            etype = entry["type"]

            # Render the element itself into its own list of lines.
            if etype == "choice":
                elem_lines = _render_choice(entry)
            elif etype == "ssl_profile_choice":
                elem_lines = _render_ssl_profile_choice(entry)
            elif etype == "vs_multichoice":
                elem_lines = _render_vs_multichoice(entry)
            elif etype == "earlier_salt_choice":
                elem_lines = _render_earlier_salt_choice(entry)
            elif etype == "vs_status":
                _require_vs_list(sid, section_map[sid])
                elem_lines = _render_vs_status(entry)
            elif etype == "attach_multichoice":
                elem_lines = _render_attach_multichoice(entry)
            elif etype == "attach_status":
                _require_attach_list(sid, entry, section_map[sid])
                elem_lines = _render_attach_status(entry)
            elif etype == "string":
                elem_lines = [_render_string(entry)]
            elif etype == "password":
                elem_lines = [_render_password(entry)]
            else:
                sys.stderr.write(
                    f"WARNING: Unknown type '{etype}' for setting "
                    f"'{entry['name']}', falling back to 'string'.\n"
                )
                elem_lines = [_render_string(entry)]

            # Wrap in an "optional ( <condition> ) { ... }" block if the
            # field declares an optional condition, so it only appears in the
            # form when the condition holds (e.g. hssr.mode == "install").
            cond = entry.get("optional")

            if cond:
                lines.append(f"    optional ( {cond} ) {{")

                # Indent the element lines one extra level for readability.
                for el in elem_lines:
                    lines.append("    " + el)

                lines.append("    }")
            else:
                lines.extend(elem_lines)

        lines.append("}")

    return "\n".join(lines)


def _render_string(entry):
    # Render a single "string" APL element as one line.
    parts = ["    string ", entry["field_id"]]

    if entry["required"]:
        parts.append(" required")

    parts.append(f' display "{entry["display"]}"')

    # Escape any double quote in the default value
    default_escaped = entry["default"].replace('"', '\\"')
    parts.append(f' default "{default_escaped}"')

    # Append an APL validator (e.g. IpAddress, PortNumber) when declared.
    validator = entry.get("validator")

    if validator:
        parts.append(f' validator "{validator}"')

    return "".join(parts)


def _render_password(entry):
    # A masked text field. APL keeps its value encrypted in the application
    # service; the implementation still reads it in clear. No default.
    parts = ["    password ", entry["field_id"]]

    if entry["required"]:
        parts.append(" required")

    parts.append(f' display "{entry["display"]}"')
    return "".join(parts)


def _render_ssl_profile_choice(entry):
    # Render a "choice" element whose options are the existing Server SSL
    # profiles on the box, enumerated at presentation time with a self-
    # contained tcl { } block (no dependency on the f5.iapp.cli include).
    #
    # The APL is:
    #   choice <field> display "<size>" default "<value>" tcl {
    #       set objs [tmsh::get_config /ltm profile server-ssl]
    #       foreach obj $objs {
    #           append results [tmsh::get_name $obj]
    #           append results "\n"
    #       }
    #       return $results
    #   }
    #
    # The default (e.g. /Common/serverssl) is preselected; the admin can pick
    # any other serverssl profile from the populated list.
    field = entry["field_id"]
    default = entry["default"]

    header = ["    choice ", field, f' display "{entry["display"]}"']

    if default:
        default_escaped = default.replace('"', '\\"')
        header.append(f' default "{default_escaped}"')

    header.append(" tcl {")

    lines = ["".join(header)]
    lines.append("        set results \"\"")
    lines.append("        set objs [tmsh::get_config /ltm profile server-ssl]")
    lines.append("        foreach obj $objs {")
    lines.append("            append results [tmsh::get_name $obj]")
    lines.append("            append results \"\\n\"")
    lines.append("        }")
    lines.append("        return $results")
    lines.append("    }")

    return lines


def _render_vs_multichoice(entry):
    # Every Virtual Server with an HTTP profile or with MIDEYE_SHIELD_TRAFFIC, marked when the iRule
    # is missing. No default: a new install starts with nothing ticked, and on a reconfigure the GUI
    # ticks what was saved, also a value the list no longer offers. The GUI groups the options under
    # the label text before its last slash, so the note holds no slash.
    lines = [f'    multichoice {entry["field_id"]} display "{entry["display"]}" tcl {{']
    lines.extend("        " + line for line in vs_read_tcl())
    lines.extend("        " + line for line in [
        "set vr_lines [list]",
        "foreach vr_n [lsort [array names vr_listed]] {",
        "    if { $vr_listed($vr_n) } {",
        "        lappend vr_lines $vr_n",
        "    } else {",
        '        lappend vr_lines "$vr_n (TRAFFIC not attached)\\t$vr_n"',
        "    }",
        "}",
        'return [join $vr_lines "\\n"]',
    ])
    lines.append("    }")

    return lines


def _render_vs_status(entry):
    # One option: the outcome first, as the closed list shows about 65 characters, then a code.
    lines = [f'    choice {entry["field_id"]} display "{entry["display"]}" tcl {{']
    lines.extend("        " + line for line in vs_read_tcl())
    lines.extend("        " + line for line in [
        "set vr_all [array names vr_listed]",
        "set vr_with 0",
        "foreach vr_n $vr_all { incr vr_with $vr_listed($vr_n) }",
        "set vr_say [list]",
        "set vr_code [list]",
        "if { $vr_read == 0 } {",
        '    lappend vr_say "Read failed; selected Virtual Servers stay selected: $vr_err."',
        "    lappend vr_code read_failed",
        "} else {",
        "    if { [llength $vr_notread] } {",
        '        lappend vr_say "Not read: [join $vr_notread {, }]."',
        "        lappend vr_code partial",
        "    }",
        "    if { [llength $vr_all] == 0 } {",
        '        lappend vr_say "No Virtual Server with an HTTP profile found."',
        "        lappend vr_code none",
        "    } elseif { $vr_with == 0 } {",
        '        lappend vr_say "None has MIDEYE_SHIELD_TRAFFIC attached ([llength $vr_all] listed). Virtual patching starts on a selected Virtual Server once MIDEYE_SHIELD_TRAFFIC is attached to it."',
        "        lappend vr_code no_traffic",
        "    } else {",
        '        lappend vr_say "[llength $vr_all] listed, $vr_with with MIDEYE_SHIELD_TRAFFIC attached."',
        "        lappend vr_code ok",
        "    }",
        '    if { [llength $vr_notread] } { lappend vr_say "Error: $vr_err." }',
        "}",
        'return "[join $vr_say { }]\\t[join $vr_code +]"',
    ])
    lines.append("    }")

    return lines


# Reads the records field of the attach record, as the deploy and the form get it, into key and value pairs (${p}list).
# Measured (TMOS 21.1): one list element per key, "records KEY {BODY}", BODY being "data VALUE". "records K {B} ..." is read too.
# "none", an empty value and "records none" are an empty record; a body without data has an empty value.
def attach_record_parse_tcl(p="rp_"):
    raw, out, e, k, b, v = (p + x for x in ("raw", "list", "e", "k", "b", "v"))
    return [
        f'if {{ [lindex ${raw} 0] eq "records" }} {{ set {raw} [list ${raw}] }}',
        f"set {out} [list]",
        f"foreach {e} ${raw} {{",
        f'    if {{ [lindex ${e} 0] eq "records" }} {{ set {e} [lrange ${e} 1 end] }}',
        f'    if {{ ${e} eq "none" }} {{ continue }}',
        f"    foreach {{{k} {b}}} ${e} {{",
        f'        set {v} ""',
        f'        if {{ [lindex ${b} 0] eq "data" }} {{ set {v} [lindex ${b} 1] }}',
        f"        lappend {out} ${k} ${v}",
        "    }",
        "}",
    ]


# The form's read and fit check. The service's folder is unknown to the form: *.app is any service's.
def _attach_read_tcl():
    return [*vs_read_tcl(), "set vr_own *.app", *attach_fit_tcl()]


def _render_attach_multichoice(entry):
    # The Virtual Servers one iRule fits, and those it is attached to by hand, marked and not ticked.
    # No default: the GUI ticks what was saved. The GUI groups options by the label text before its
    # last slash, so the note holds no slash.
    irule = entry["irule"]
    lines = [f'    multichoice {entry["field_id"]} display "{entry["display"]}" tcl {{']
    lines.extend("        " + line for line in _attach_read_tcl())
    lines.extend("        " + line for line in [
        "array unset av_att",
        "array set av_att {}",
        "# The form takes the service's partition as Common, so it reads that record only.",
        "# Not known: an unreadable or missing record is empty, so the label says more than is known.",
        "catch {",
        "    set av_dg [lindex [tmsh::get_config ltm data-group internal /Common/MIDEYE_SHIELD_ATTACHED] 0]",
        "    set av_rec_raw [tmsh::get_field_value $av_dg records]",
        *_indent(attach_record_parse_tcl("av_rec_"), 4),
        "    foreach {av_rk av_rv} $av_rec_list { set av_att($av_rk) $av_rv }",
        "}",
        "set av_lines [list]",
        "foreach av_p [lsort $vr_names] {",
        f"    set av_c $vr_fit({irule},$av_p)",
        f"    set av_mine [expr {{ [info exists av_att($av_p)] && [lsearch -exact [split $av_att($av_p) ,] {irule}] >= 0 }}]",
        '    if { $av_c eq "fits" || ($av_c eq "ours" && $av_mine) } {',
        "        lappend av_lines $av_p",
        '    } elseif { $av_c eq "ours" } {',
        '        lappend av_lines "$av_p (attached by hand)\\t$av_p"',
        "    }",
        "}",
        'return [join $av_lines "\\n"]',
    ])
    lines.append("    }")

    return lines


# One option: "<n> offered" and each reason with its count, then the names left out as owned or as a copy.
# The code after the tab joins what left a Virtual Server out. The text holds no slash (the GUI groups on it).
def _render_attach_status(entry):
    # The form never shows "partition": it takes the service's partition as Common. The deploy uses the code.
    irule = entry["irule"]
    lines = [f'    choice {entry["field_id"]} display "{entry["display"]}" tcl {{']
    lines.extend("        " + line for line in _attach_read_tcl())
    body = [
        f"set av_i {irule}",
        "set av_offer 0",
        "foreach av_c {copy unread owned partition no_http no_access not_tcp} {",
        "    set av_cnt($av_c) 0",
        "    set av_who($av_c) [list]",
        "}",
        "foreach av_p $vr_names {",
        "    set av_c $vr_fit($av_i,$av_p)",
        '    if { $av_c eq "fits" || $av_c eq "ours" } {',
        "        incr av_offer",
        "    } else {",
        "        incr av_cnt($av_c)",
        "        lappend av_who($av_c) $av_p",
        "    }",
        "}",
        "array set av_word {copy {with a copy} unread unread owned owned partition {in another partition}"
        " no_http {no HTTP and TCP} no_access {no access profile} not_tcp {not TCP}}",
        'set av_parts [list "$av_offer offered"]',
        "set av_code [list]",
        "foreach av_c {copy unread owned partition no_http no_access not_tcp} {",
        "    if { $av_cnt($av_c) } {",
        '        lappend av_parts "$av_cnt($av_c) $av_word($av_c)"',
        "        lappend av_code $av_c",
        "    }",
        "}",
        'set av_say "[join $av_parts {, }]."',
        "foreach {av_c av_label} {owned {Owned by another service} copy {Has another copy}} {",
        "    if { $av_cnt($av_c) == 0 } { continue }",
        "    set av_names [list]",
        "    foreach av_p [lsort $av_who($av_c)] {",
        "        if { [llength $av_names] == 5 } { break }",
        "        lappend av_names [string map {/ :} [string trimleft $av_p /]]",
        "    }",
        "    set av_list [join $av_names {, }]",
        "    set av_more [expr { $av_cnt($av_c) - [llength $av_names] }]",
        '    if { $av_more > 0 } { append av_list " and $av_more more" }',
        '    append av_say " $av_label: $av_list."',
        "}",
    ]
    if irule == "TRAFFIC":
        body.append(
            'if { $av_cnt(no_http) } { append av_say " Attach CONNECTION to a Virtual Server without HTTP, and add no profile." }'
        )
    body.extend([
        "if { $vr_read == 0 } {",
        '    set av_say "Read failed; selected Virtual Servers stay selected: [string map {/ :} $vr_err]."',
        "    set av_code [list read_failed]",
        "} elseif { [llength $vr_notread] } {",
        "    set av_names [list]",
        "    foreach av_p $vr_notread { lappend av_names [string map {/ :} [string trimleft $av_p /]] }",
        '    append av_say " Not read: [join $av_names {, }]."',
        "    set av_code [linsert $av_code 0 partial]",
        "}",
        "if { [llength $av_code] == 0 } { set av_code [list ok] }",
        'return "$av_say\\t[join $av_code +]"',
    ])
    lines.extend("        " + line for line in body)
    lines.append("    }")

    return lines


def _render_earlier_salt_choice(entry):
    # A choice with one item, "Keep it<TAB><salt>" or "None<TAB>-" (never an empty value).
    # The GUI runs the Tcl each time it shows the form and submits the item's value.
    # A REST or tmsh reconfigure runs no form.
    lines = [f'    choice {entry["field_id"]} display "{entry["display"]}" tcl {{']
    lines.extend("        " + line for line in _EARLIER_SALT_TCL)
    lines.append("    }")

    return lines


def _render_choice(entry):
    # Render a "choice" APL element. Spans multiple lines for readability.
    # The default value (right-hand side) must reference one of the choice
    # values, not a label.
    choices = entry["choices"]

    # Sanity check: a choice must have at least one entry
    if not choices:
        sys.stderr.write(
            f"WARNING: Setting '{entry['name']}' has type 'choice' but no "
            f"'choices' array. The iApp will render an empty dropdown.\n"
        )

    # Sanity check: the default must match a value in the choices list
    default = entry["default"]
    choice_values = {c["value"] for c in choices}

    if default and default not in choice_values:
        sys.stderr.write(
            f"WARNING: Setting '{entry['name']}' has default '{default}' "
            f"which is not present in its choices. The iApp will fall back "
            f"to the first choice as default.\n"
        )

    # Build the header line: "choice <field> [required] display "<size>" default "<value>" {"
    header_parts = ["    choice ", entry["field_id"]]

    if entry["required"]:
        header_parts.append(" required")

    header_parts.append(f' display "{entry["display"]}"')

    if default:
        default_escaped = default.replace('"', '\\"')
        header_parts.append(f' default "{default_escaped}"')

    header_parts.append(" {")
    lines = ["".join(header_parts)]

    # Emit each choice as: "        "<label>" => "<value>","
    # The final entry has no trailing comma.
    for i, choice in enumerate(choices):
        label = choice["label"].replace('"', '\\"')
        value = choice["value"].replace('"', '\\"')
        suffix = "," if i < len(choices) - 1 else ""

        lines.append(f'        "{label}" => "{value}"{suffix}')

    lines.append("    }")

    return lines


def build_text_block(setting_entries, settings, meta):
    # Build the text { ... } block that maps section.field paths to UI labels.
    #
    # The auto-generated "about" section is emitted first with the version
    # and build_date strings as their displayed text.
    lines = ["text {"]

    # First pass: emit section labels (one per section)
    seen_sections = []
    section_labels = {}

    for section in settings["sections"]:
        seen_sections.append(section["id"])
        section_labels[section["id"]] = section["label"]

    # Calculate column width so labels align nicely
    # Find the widest "section.field" path, including the about section
    paths = ["about", "about.version", "about.build_date"]

    for sid in seen_sections:
        paths.append(sid)

    for entry in setting_entries:
        paths.append(f'{entry["section_id"]}.{entry["field_id"]}')

    width = max(len(p) for p in paths) + 4

    # ----- Auto-generated "about" section text -----
    # These are the LEFT-column labels. The actual values are the inline
    # message text in build_presentation (right column).
    lines.append(f'    {"about".ljust(width)}"About"')
    lines.append(f'    {"about.version".ljust(width)}"Version:"')
    lines.append(f'    {"about.build_date".ljust(width)}"Build date:"')

    # ----- User-defined section labels -----
    # Emit one line per section, then per field
    for sid in seen_sections:
        label = section_labels[sid].replace('"', '\\"')
        lines.append(f'    {sid.ljust(width)}"{label}"')

        for entry in setting_entries:
            if entry["section_id"] != sid:
                continue

            path = f'{sid}.{entry["field_id"]}'
            label = entry["label"].replace('"', '\\"')
            lines.append(f'    {path.ljust(width)}"{label}"')

    lines.append("}")

    return "\n".join(lines)


def answer_or_default(entry, default):
    # Tcl for the answer, or the default when the service has none. The variable is named
    # literally: mcpd warns at load on [info exists $name] and [set $name]. format %s
    # returns the default text unchanged, an empty {} included.
    var = f'::{entry["section_id"]}__{entry["field_id"]}'
    return f"[if {{ [info exists {var}] }} {{ set {var} }} else {{ format %s {default} }}]"


def build_subst_map_entries(setting_entries):
    # Build the list contents that go inside the [list ...] for _SUBST_MAP.
    # Entries fall into two categories:
    #   1. User-form settings: "__section__field__" -> "$::section__field"
    #   2. Internal substitutions: "__placeholder__" -> "$_tcl_var"
    # All placeholders end up in the same map and are resolved by the same
    # [string map] call inside the implementation block.
    parts = []

    # User-form settings first. Only runtime settings participate in iRule
    # placeholder substitution. runtime:false settings (e.g. the HSSR install
    # fields) are consumed by implementation TCL or by internal substitutions,
    # never as __section__field__ placeholders in iRule bodies. Critically,
    # some of them live inside APL "optional" blocks and therefore may not
    # exist as $::vars at deploy time, so referencing them here would throw.
    for entry in setting_entries:
        if not entry.get("runtime", True):
            continue

        placeholder = f'__{entry["section_id"]}__{entry["field_id"]}__'
        iapp_var = f'$::{entry["section_id"]}__{entry["field_id"]}'

        if entry["type"] == "vs_multichoice":
            # Never answered: nothing is ticked, as on a new install.
            parts.append(f'"{placeholder}" "[_escape_answer {answer_or_default(entry, "{}")}]"')
        elif entry["default_when_absent"]:
            parts.append(f'"{placeholder}" "[_escape_answer {answer_or_default(entry, entry["default"] or "{}")}]"')
        else:
            parts.append(f'"{placeholder}" "[_escape_answer {iapp_var}]"')

    # Then internal substitutions. Not escaped: they come from tmsh config
    # rather than a text box, and some land in bare words like
    # `call /__partition__/MIDEYE_SHIELD_COMMON::LOG_DEBUG`, where a backslash
    # would be part of the name.
    for entry in INTERNAL_SUBSTITUTIONS:
        placeholder = entry["placeholder"]
        tcl_ref = f'${entry["tcl_var"]}'

        parts.append(f'"{placeholder}" "{tcl_ref}"')

    # Wrap on multiple lines for readability in the generated file
    return " \\\n    ".join(parts)


def version_suffix(version):
    return "_" + version.replace(".", "_")


def build_internal_setup_code(version):
    # Build the block of TCL code that runs before the iRule substitution.
    # Emitted into the implementation block at the __IAPP_INTERNAL_SETUP__
    # marker: the answer escaper, then each internal substitution's value,
    # with the version being stamped in place of BUILD_VERSION_TOKEN.
    #
    # Codes 92 34 36 91 93 are \ " $ [ ] - everything that ends a double-quoted
    # TCL string or is evaluated inside one - and 123 125 are { }, because the
    # string sits inside the braced RULE_INIT body, whose brace counting does
    # not stop at quotes. They are built with [format %c]
    # rather than written as backslash escapes because a literal \[ inside a
    # [...] substitution breaks TCL's bracket matching, and a proc body is not
    # parsed until it is called: that failure lands mid-deployment, not here.
    # tests/test_answer_escaping.tcl calls both procs out of the built template.
    lines = [
        "# Every answer from the form lands in a double-quoted TCL string inside",
        "# an iRule body. Escape what would end that string or be evaluated in it,",
        "# or a quote in any text field fails the iRule load mid-deployment.",
        "proc _escape_answer { value } {",
        "    set bs [format %c 92]",
        "    set map [list]",
        "    foreach code {" + ESCAPED_CHAR_CODES + "} {",
        "        lappend map [format %c $code] $bs[format %c $code]",
        "    }",
        "    return [string map $map $value]",
        "}",
        "",
        "# Kept so an import over an older build is not refused: mcpd will not delete a proc it defined.",
        "proc _answer_or_default { name default } { return $default }",
        "proc _vs_with_rules { names } { return {} }",
        "proc _answer_or_filter_attached { name } { return {} }",
        "proc _unescape_answer { value } { return $value }",
        "",
    ]

    for entry in INTERNAL_SUBSTITUTIONS:
        lines.extend(
            line.replace(BUILD_VERSION_TOKEN, version).replace(
                BUILD_VERSION_SUFFIX_TOKEN, version_suffix(version)
            )
            for line in entry["setup_code"]
        )
        # Blank line between blocks for readability
        lines.append("")

    return "\n".join(lines)


def count_unescaped_quotes(text):
    # Count unescaped " characters. A backslash escapes the next character.
    # This mirrors how tmsh's outer parser tracks string state inside
    # braced blocks like implementation { ... } and the value of any field
    # held in a TCL braced string.
    count = 0
    i = 0

    while i < len(text):
        ch = text[i]

        if ch == "\\" and i + 1 < len(text):
            # Skip the escaped character entirely
            i += 2
            continue

        if ch == '"':
            count += 1

        i += 1

    return count


def find_odd_quote_lines(text):
    # Return a list of (line_number, count, line_content) for lines whose
    # unescaped " count is odd. tmsh's quote tracking does NOT reset at
    # newlines, but if every line has an even count, cumulative parity is
    # preserved and tmsh stays in the right state.
    bad = []

    for i, line in enumerate(text.split("\n"), 1):
        n = count_unescaped_quotes(line)

        if n % 2 == 1:
            bad.append((i, n, line))

    return bad


def inject_iapp_version(body, version):
    # Insert a "# iApp Version : <version>" comment line into an iRule body,
    # immediately after the existing "# Version : ..." header line. This is
    # applied ONLY to the embedded copy that goes into the generated tmpl,
    # so the iRule's own version (on disk and in the header) is preserved
    # while the deployed iRule also records which iApp build shipped it.
    #
    # The injected line copies the leading "# " style of the matched Version
    # line so it lines up with the surrounding header. If no "# Version :"
    # line is found, the body is returned unchanged (with a warning) rather
    # than guessing where to put the line.
    m = IRULE_VERSION_LINE_PATTERN.search(body)

    if m is None:
        sys.stderr.write(
            "WARNING: No '# Version :' header line found in an iRule body; "
            "the '# iApp Version :' line was not injected.\n"
        )
        return body

    prefix = m.group(1)
    injected_line = f"{prefix}iApp Version : {version}"

    # Insert the new line right after the matched Version line. m.end() is the
    # position just before the trailing newline of the matched line, so we
    # splice in "\n<injected_line>" there.
    return body[:m.end()] + "\n" + injected_line + body[m.end():]


# tmsh hands a rule body to mcpd as one string, and mcpd refuses a string over
# 65535 characters: "01020057:3: The string with more than 65535 characters
# cannot be stored in a message", mid-deployment. MIDEYE_SHIELD_COMMON is past
# that with its comments in, so the embedded copy keeps the file header and
# drops every other comment line and blank line. The source stays readable.
MCP_STRING_LIMIT = 65535

# Deploy-time substitution grows a body: each placeholder becomes a path. The
# build measures a body with a path this long and keeps DEPLOYED_MARGIN below the
# limit for form answers; the deploy checks the real size.
ASSUMED_PARTITION_LENGTH = 40
DEPLOYED_MARGIN = 1000

STRIP_NOTICE = (
    "# Comments are stripped from this deployed copy: tmsh refuses a rule over\n"
    "# 65535 characters. The commented source is in the repository."
)


def deployed_size(body, version):
    # Length of a stripped body after deploy-time substitution with a path of
    # ASSUMED_PARTITION_LENGTH characters. Form placeholders keep their own length.
    path = "x" * ASSUMED_PARTITION_LENGTH
    hssr = "/" + path + "/" + HSSR_RULE_NAME + (version_suffix(version) if version else "")

    return len(
        body.replace("__base_partition__", path)
        .replace("__partition__", path)
        .replace("__hssr_irule__", hssr)
    )


def strip_comments(body):
    # Keep the leading comment block (name, version, purpose, and for
    # MIDEYE_SHIELD_TRAFFIC the BSD notice its license requires). After it,
    # drop lines that are only a comment or only whitespace. Trailing ;#
    # comments stay: they can be load-bearing for tmsh's quote parser.
    # Limit: a line starting with # inside a multi-line string is dropped too.
    lines = body.split("\n")
    i = 0
    while i < len(lines) and (lines[i].startswith("#") or lines[i].strip() == ""):
        i += 1
    header = lines[:i]
    code = [l for l in lines[i:] if not (l.lstrip().startswith("#") or l.strip() == "")]
    return "\n".join(header + [STRIP_NOTICE, ""] + code)


PROC_PATTERN = re.compile(r"^proc\s", re.MULTILINE)
EVENT_PATTERN = re.compile(r"^\s*when\s+(\w+)", re.MULTILINE)
RULE_NAME_PREFIX = "MIDEYE_SHIELD_"
LIBRARY_CALL_PATTERN = re.compile(r"/__partition__/" + RULE_NAME_PREFIX + r"([A-Za-z0-9_]+)(?:(::)|(?![A-Za-z0-9_]))")


def classify_rules(rule_paths):
    # Rule stem -> "library" (has procs, no event but RULE_INIT), "attached"
    # (has an event other than RULE_INIT, no proc) or "settings" (neither).
    roles = {}

    for path in rule_paths:
        filename = os.path.basename(path)
        stem = filename[:-4] if filename.endswith(".tcl") else filename
        body = read_file(path)
        has_proc = PROC_PATTERN.search(body) is not None
        has_event = any(e != "RULE_INIT" for e in EVENT_PATTERN.findall(body))

        if has_proc and has_event:
            sys.stderr.write(
                f"ERROR: {filename} defines a proc and also has an event "
                f"other than RULE_INIT. A rule is either a library (procs) "
                f"or attached to a Virtual Server (events), never both.\n"
            )
            sys.exit(9)

        roles[stem] = "library" if has_proc else "attached" if has_event else "settings"

    return roles


def library_names(roles):
    return {
        stem[len(RULE_NAME_PREFIX):]
        for stem, role in roles.items()
        if role == "library" and stem.startswith(RULE_NAME_PREFIX)
    }


def version_call_paths(filename, body, libraries, suffix):
    # Point every call path at this build's copy of the library.
    def _rewrite(match):
        name = match.group(1)
        is_call = match.group(2) is not None

        if not is_call:
            # A path in a comment: only a library gets the suffix.
            if name not in libraries:
                return match.group(0)

            return f"/__partition__/{RULE_NAME_PREFIX}{name}{suffix}"

        if name not in libraries:
            sys.stderr.write(
                f"ERROR: {filename} calls /__partition__/{RULE_NAME_PREFIX}{name}::, "
                f"which is not a library iRule of this build.\n"
            )
            sys.exit(9)

        return f"/__partition__/{RULE_NAME_PREFIX}{name}{suffix}::"

    return LIBRARY_CALL_PATTERN.sub(_rewrite, body)


def build_irule_bodies(rule_files, bundled_files=None, version=None):
    # For each iRule file, build a "set <varname> { ... }" block where the
    # iRule TCL source is embedded verbatim. Returns the full text block plus
    # two name->varname maps: one for the main (substituted) rules and one
    # for the bundled (verbatim, no-substitution) rules.
    #
    # Main rules: object name derived from filename, body later has the
    #   _SUBST_MAP applied to it (placeholders -> values). When a version is
    #   supplied, a "# iApp Version : <version>" line is injected into the
    #   EMBEDDED copy only (the source file on disk is never modified).
    # Bundled rules (e.g. HSSR): object name comes from BUNDLED_RULE_NAMES,
    #   body is embedded verbatim and NEVER has the subst map applied (HSSR
    #   has no Mideye placeholders and its own static:: content must survive
    #   untouched), and NEVER gets the iApp version line (third-party).
    #   Created only in the "install" branch.
    if bundled_files is None:
        bundled_files = []

    blocks = []
    var_map = {}
    bundled_var_map = {}

    ceiling = MCP_STRING_LIMIT - DEPLOYED_MARGIN

    def _check_size(filename, body, substituted=False):
        size = deployed_size(body, version) if substituted else len(body)

        if size > ceiling:
            what = (
                f"{size} characters after deploy-time substitution with a "
                f"{ASSUMED_PARTITION_LENGTH}-character partition path"
                if substituted
                else f"{size} characters as embedded"
            )
            sys.stderr.write(
                f"ERROR: {filename} is {what}. "
                f"tmsh refuses a rule body over {MCP_STRING_LIMIT} and "
                f"substitution adds to it, so the ceiling here is "
                f"{ceiling}. Split the iRule.\n"
            )
            sys.exit(5)

    # Helper that runs the brace/quote safety checks shared by both kinds.
    def _check_body(filename, body):
        if body.count("{") != body.count("}"):
            sys.stderr.write(
                f"ERROR: Unbalanced braces in {filename}: "
                f"{body.count('{')} opens vs {body.count('}')} closes. "
                f"The generated iApp will not parse on the BIG-IP.\n"
            )
            sys.exit(3)

        odd_lines = find_odd_quote_lines(body)

        if odd_lines:
            sys.stderr.write(
                f"ERROR: {filename} contains line(s) with an odd number of "
                f"unescaped double quotes. This will break tmsh's parser "
                f"when the iApp is imported (Missing RCURLY).\n"
            )

            for line_no, count, line in odd_lines:
                sys.stderr.write(
                    f"  Line {line_no} ({count} unescaped quotes): "
                    f"{line.strip()[:120]}\n"
                )

            sys.stderr.write(
                "Add a balancing comment such as ';# \"' at the end of the "
                "line to bring the quote count to an even number.\n"
            )
            sys.exit(4)

    # ----- Main iRules (substituted) -----
    # Pass 1 checks every source, so the brace and quote exits win over the
    # role exit. Pass 2 versions the call paths and builds the embedded copy.
    sources = []

    for path in rule_files:
        filename = os.path.basename(path)
        body = read_file(path)
        _check_body(filename, body)
        sources.append((filename, body))

    libraries = library_names(classify_rules(rule_files))
    suffix = version_suffix(version) if version is not None else ""

    for filename, body in sources:
        rule_name = filename[:-4] if filename.endswith(".tcl") else filename

        var_name = "_BODY_" + rule_name
        var_map[rule_name] = var_name

        if version is not None:
            body = version_call_paths(filename, body, libraries, suffix)

        # Inject the iApp build version into the embedded copy only. The
        # source file on disk is untouched; the iRule keeps its own version.
        if version is not None:
            body = inject_iapp_version(body, version)

        # What ships is the stripped copy, so it is checked again: a comment
        # with an unbalanced brace is gone, and the size is what tmsh sees.
        body = strip_comments(body)
        _check_body(filename, body)
        _check_size(filename, body, substituted=True)

        block = (
            f"# ----- iRule body: {rule_name} -----\n"
            f"set {var_name} {{\n{body}\n}}\n"
        )
        blocks.append(block)

    # ----- Bundled iRules (verbatim, no substitution) -----
    for path in bundled_files:
        filename = os.path.basename(path)

        if filename not in BUNDLED_RULE_NAMES:
            sys.stderr.write(
                f"WARNING: Bundled rule file '{filename}' is not in "
                f"BUNDLED_RULE_NAMES; skipping. Add a mapping to embed it.\n"
            )
            continue

        rule_name = BUNDLED_RULE_NAMES[filename]
        var_name = "_BODY_" + rule_name
        bundled_var_map[rule_name] = var_name

        body = read_file(path)
        _check_body(filename, body)
        _check_size(filename, body)

        block = (
            f"# ----- bundled iRule body (verbatim): {rule_name} "
            f"(from {filename}) -----\n"
            f"set {var_name} {{\n{body}\n}}\n"
        )
        blocks.append(block)

    return "\n".join(blocks), var_map, bundled_var_map


def build_irule_create_calls(var_map, bundled_var_map=None, roles=None, version=None):
    # Emit the TCL that creates each iRule.
    #
    # Main rules: apply the _SUBST_MAP to every body, check each against mcpd's
    # limit, then tmsh::create each. The iApp framework
    # converts create->modify on re-entry (mark-and-sweep), so no delete is
    # needed. Order: SETTINGS, the libraries (their names carry the build
    # version), then the attached rules, so a rule is never created before
    # the libraries it calls.
    #
    # Bundled rules + the HSSR helper virtual server: created ONLY when the
    # administrator chose "Install for me" (hssr.mode == install). They are
    # iApp-owned (plain create inside the app-folder, no app-service none),
    # so re-deploys upgrade them and deleting the iApp removes them. No
    # _SUBST_MAP is applied to bundled bodies (verbatim HSSR). The HSSR
    # library carries the build version like the other libraries.
    if bundled_var_map is None:
        bundled_var_map = {}

    if roles is None:
        roles = {name: "attached" for name in var_map}

    suffix = version_suffix(version) if version is not None else ""
    settings = sorted(n for n in var_map if roles.get(n) == "settings")
    libraries = sorted(n for n in var_map if roles.get(n) == "library")
    attached = sorted(n for n in var_map if roles.get(n) == "attached")

    lines = []

    def _hssr_library():
        # A library too: COMMON calls into it, so it exists before any attached rule.
        if HSSR_RULE_NAME not in bundled_var_map:
            return
        lines.append("# ----- Deploy iRule: " + HSSR_RULE_NAME + suffix + " (install mode) -----")
        lines.append("if { $::hssr__mode eq \"install\" } {")
        lines.append(f"    tmsh::create ltm rule {HSSR_RULE_NAME}{suffix} ${bundled_var_map[HSSR_RULE_NAME]}")
        lines.append("}")
        lines.append("")

    ordered = settings + libraries + attached
    created_name = {n: n + (suffix if n in libraries else "") for n in ordered}

    # Substitute every body first, so the guard sees the real sizes before the
    # first rule is created. Each character of the Application Service path adds
    # one character per __partition__ (and per __hssr_irule__ when that path is
    # inside the Application Service).
    lines.append("# ----- Size guard: substitute every body, then refuse one mcpd would reject -----")
    lines.append("set _hssr_in_app [expr { [string first \"/${_partition}/\" $_hssr_irule] == 0 }]")
    lines.append("set _guard [list]")

    for rule_name in ordered:
        var_name = var_map[rule_name]
        lines.append(f"set _path_uses [regexp -all {{__partition__}} ${var_name}]")
        lines.append(
            f"if {{ $_hssr_in_app }} {{ incr _path_uses [regexp -all {{__hssr_irule__}} ${var_name}] }}"
        )
        lines.append(f"set {var_name} [string map ${{_SUBST_MAP}} ${var_name}]")
        lines.append(f"lappend _guard {created_name[rule_name]} [string length ${var_name}] $_path_uses")

    lines.append("foreach {_guard_rule _guard_length _guard_uses} $_guard {")
    lines.append(f"    if {{ $_guard_length > {MCP_STRING_LIMIT} }} {{")
    lines.append("        set _guard_hint \".\"")
    lines.append("        if { $_guard_uses > 0 } {")
    lines.append(
        f"            set _guard_hint \", at least [expr {{ ($_guard_length - {MCP_STRING_LIMIT} + $_guard_uses - 1) / $_guard_uses }}] characters shorter.\""
    )
    lines.append("        }")
    lines.append(
        f"        error \"Mideye Shield: the iRule $_guard_rule would be $_guard_length characters after substitution, over the {MCP_STRING_LIMIT} characters the BIG-IP accepts. "
        "The path of this Application Service ($_partition, [string length $_partition] characters) is part of every call in it: "
        "use a shorter Application Service name$_guard_hint\""
    )
    lines.append("    }")
    lines.append("}")
    lines.append("# ----- End of size guard -----")
    lines.append("")

    for rule_name in ordered:
        if rule_name == attached[0]:
            _hssr_library()
        lines.append(f"# ----- Deploy iRule: {created_name[rule_name]} -----")
        lines.append(f"tmsh::create ltm rule {created_name[rule_name]} ${var_map[rule_name]}")
        lines.append("")

    if bundled_var_map:
        lines.append("# ----- Optional HSSR helper install -----")
        lines.append("# Only when the administrator chose 'Install for me'.")
        lines.append("# These objects are iApp-owned (created inside the app")
        lines.append("# folder), so mark-and-sweep upgrades them on re-deploy")
        lines.append("# and removes them when the iApp is deleted.")
        lines.append("if { $::hssr__mode eq \"install\" } {")

        # Create each bundled iRule verbatim (no substitution).
        for rule_name, var_name in bundled_var_map.items():
            if rule_name == HSSR_RULE_NAME:
                continue
            lines.append(f"    # Deploy bundled iRule: {rule_name}")
            lines.append(f"    tmsh::create ltm rule {rule_name} ${var_name}")
            lines.append("")

        # The helper's Server SSL profile. By default the iApp creates one that
        # verifies the chain against the BIG-IP CA bundle, and attaches
        # MIDEYE_SHIELD_CERT_CHECK, which checks the certificate names the
        # host asked for. The stock serverssl profile checks neither, and the
        # token request carries the client secret.
        lines.append("    if { [info exists ::hssr__tls_verify] && $::hssr__tls_verify eq \"profile\" } {")
        lines.append("        set _hssr_ssl_profile $::hssr__ssl_profile")
        lines.append("        set _hssr_rules \"" + HSSR_HELPER_RULE_NAME + "\"")
        lines.append("    } else {")
        lines.append("        tmsh::create ltm profile server-ssl " + HSSR_SSL_PROFILE_NAME + " defaults-from /Common/serverssl peer-cert-mode require ca-file /Common/ca-bundle.crt untrusted-cert-response-control drop expire-cert-response-control drop")
        lines.append("        set _hssr_ssl_profile " + HSSR_SSL_PROFILE_NAME)
        lines.append("        set _hssr_rules \"" + HSSR_HELPER_RULE_NAME + " " + CERT_CHECK_RULE_NAME + "\"")
        lines.append("    }")
        lines.append("")

        # The VS spec is ONE argument to tmsh::create, not eval'd: eval would
        # strip a level of braces and tmsh would report a missing brace.
        #
        # vlans-enabled with no VLANs listed: sideband connections only.
        # vlans-disabled with none listed would mean every VLAN, and the
        # helper forwards wherever its X-HSSR-Helper header says.
        #
        # replace-all-with, so a reconfigure that changes the SSL profile
        # replaces it rather than adding a second one.
        lines.append("    set _hssr_vs_cmd \"ltm virtual " + HSSR_HELPER_VS_NAME + "\"")
        lines.append("    append _hssr_vs_cmd \" destination $::hssr__vs_ip:$::hssr__vs_port\"")
        lines.append("    append _hssr_vs_cmd \" mask 255.255.255.255 ip-protocol tcp\"")
        lines.append("    append _hssr_vs_cmd \" profiles replace-all-with \\{ tcp \\{ \\} http \\{ \\} $_hssr_ssl_profile \\{ context serverside \\} \\}\"")
        lines.append("    append _hssr_vs_cmd \" rules \\{ $_hssr_rules \\}\"")
        lines.append("    append _hssr_vs_cmd \" source-address-translation \\{ type automap \\}\"")
        lines.append("    append _hssr_vs_cmd \" translate-address enabled translate-port enabled vlans-enabled\"")
        lines.append("")
        lines.append("    tmsh::create $_hssr_vs_cmd")
        lines.append("}")
        lines.append("")

    return "\n".join(lines)


def generate(shell, setting_entries, settings, rule_files, meta, bundled_files=None):
    # Build all the substitution blocks and inject them into the shell.
    presentation = build_presentation(setting_entries, meta)
    text_block   = build_text_block(setting_entries, settings, meta)
    subst_map    = build_subst_map_entries(setting_entries)
    internal_setup = build_internal_setup_code(meta["version"])

    bodies, var_map, bundled_var_map = build_irule_bodies(
        rule_files, bundled_files, meta["version"]
    )
    create_calls = build_irule_create_calls(
        var_map, bundled_var_map, classify_rules(rule_files), meta["version"]
    )

    replacements = {
        "__IAPP_PRESENTATION__":          presentation,
        "__IAPP_TEXT__":                  text_block,
        "__IAPP_PLACEHOLDER_MAP_ENTRIES__": subst_map,
        "__IAPP_INTERNAL_SETUP__":        internal_setup,
        "__IAPP_IRULE_BODIES__":          bodies,
        "__IAPP_IRULE_CREATE_CALLS__":    create_calls,
        "__IAPP_ATTACH_READ__":           chr(10).join(_indent(attach_deploy_read_tcl(), 4)),
        "__IAPP_ATTACH_RECORD_PARSE__":   chr(10).join(_indent(attach_record_parse_tcl("_att_rec_"), 8)),
    }

    result = shell

    for marker, value in replacements.items():
        if marker not in result:
            sys.stderr.write(
                f"WARNING: Shell file is missing marker {marker}, "
                f"nothing will be injected for it.\n"
            )

        result = result.replace(marker, value)

    # Inject the IAPP_VERSION and IAPP_BUILD_DATE marker lines near the top
    # of the generated file. They are TCL comments so tmsh ignores them at
    # import time, but the next run of this generator reads back the version
    # via read_previous_version() to propose the bumped default.
    #
    # The markers go right after the leading #TMSH-VERSION: comment to keep
    # them visible without disrupting the document structure.
    version_line = f"{VERSION_MARKER_PREFIX} {meta['version']}"
    build_line   = f"{BUILD_DATE_MARKER_PREFIX} {meta['build_date']}"

    tmsh_header_match = re.match(r"^(#TMSH-VERSION:[^\n]*\n)", result)

    if tmsh_header_match is not None:
        # Insert the markers immediately after the #TMSH-VERSION: line.
        insert_at = tmsh_header_match.end()
        result = (
            result[:insert_at]
            + version_line + "\n"
            + build_line + "\n"
            + result[insert_at:]
        )
    else:
        # No #TMSH-VERSION: header found, just prepend the markers.
        result = version_line + "\n" + build_line + "\n" + result

    # Final safety check on the assembled output. The iRule bodies were
    # already checked individually, but the shell text itself (or the
    # injected presentation block) may contain unbalanced quotes that
    # would trip up tmsh's parser at import time. We check the entire
    # implementation { ... } block end-to-end.
    impl_match = re.search(r"implementation\s*\{", result)

    if impl_match is not None:
        # Extract the implementation block by brace counting.
        start = impl_match.end()
        depth = 1
        pos = start

        while pos < len(result) and depth > 0:
            if result[pos] == "{":
                depth += 1
            elif result[pos] == "}":
                depth -= 1

            pos += 1

        impl_block = result[start:pos - 1]

        odd_lines = find_odd_quote_lines(impl_block)

        if odd_lines:
            start_line = result[:start].count("\n") + 1

            sys.stderr.write(
                "ERROR: The implementation block in the generated tmpl "
                "contains line(s) with an odd number of unescaped double "
                "quotes. tmsh will fail with 'Missing RCURLY' at import.\n"
            )

            for line_offset, count, line in odd_lines:
                sys.stderr.write(
                    f"  Generated tmpl line {start_line + line_offset - 1} "
                    f"({count} unescaped quotes): {line.strip()[:120]}\n"
                )

            sys.stderr.write(
                "If the offending line is in the iApp shell template "
                "(iapp-template.txt), add a balancing comment such as "
                "';# \"' at the end of the line.\n"
            )
            sys.exit(5)

    # Final brace-balance check on the entire assembled template. tmsh uses
    # brace nesting to delimit every block (actions, definition, html-help,
    # implementation, presentation, ...), so a single stray { or } anywhere
    # (even inside a TCL comment, since tmsh's outer parser does not honour
    # TCL comments) shifts the whole structure and produces errors like
    # "Missing RCURLY" at import time. We count every brace, then walk to
    # report where the imbalance first becomes visible.
    total_open = result.count("{")
    total_close = result.count("}")

    if total_open != total_close:
        # Walk to find the first line where running depth goes negative
        # (an unmatched close) for a more actionable hint. If depth never
        # goes negative, the imbalance is an unmatched open somewhere.
        depth = 0
        first_negative_line = None

        for i, ch in enumerate(result):
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1

                if depth < 0 and first_negative_line is None:
                    first_negative_line = result[:i].count("\n") + 1
                    break

        sys.stderr.write(
            f"ERROR: The generated tmpl has unbalanced braces "
            f"({total_open} open vs {total_close} close). tmsh will fail to "
            f"parse it. A common cause is a stray brace inside a comment in "
            f"the iApp shell template (iapp-template.txt) - tmsh counts those "
            f"too.\n"
        )

        if first_negative_line is not None:
            sys.stderr.write(
                f"First unmatched closing brace near generated tmpl line "
                f"{first_negative_line}.\n"
            )
        else:
            sys.stderr.write(
                "There is an unmatched opening brace (depth never returned "
                "to zero). Check recently edited comments and lines for a "
                "lone { without a matching }.\n"
            )

        sys.exit(8)

    return result


def main():
    args = parse_args()

    # Load all inputs
    shell    = read_file(args.template)
    settings = load_settings(args.settings)
    setting_entries = build_setting_entries(settings)

    # Sanity-check that internal placeholders do not collide with user
    # settings before doing any real work.
    validate_internal_substitutions(setting_entries)

    rule_files = discover_irules(args.rules)

    # Find the settings iRule among the discovered rules to extract RULE_INIT
    settings_path = None

    for path in rule_files:
        if os.path.basename(path) == SETTINGS_RULE_FILENAME:
            settings_path = path
            break

    if settings_path is None:
        sys.stderr.write(
            f"ERROR: Could not find {SETTINGS_RULE_FILENAME} in {args.rules}. "
            f"This iRule is required because it owns the RULE_INIT static "
            f"variable declarations: the settings rule owns the statics.\n"
        )
        sys.exit(1)

    # Extract and cross-check. Bundled rules (HSSR) are NOT part of the
    # rule_files passed here, so their own RULE_INIT statics are never
    # cross-checked against the Mideye settings.
    statics = extract_rule_init_statics(settings_path)
    cross_check(statics, setting_entries, args.strict)

    # Discover bundled rules (e.g. HSSR) if a directory was supplied.
    bundled_files = []

    if args.bundled_rules:
        bundled_files = discover_irules(args.bundled_rules)

    # Resolve the version: either taken from --version, or read from the
    # previous output and proposed as the bumped default to the user. The
    # call exits the script on any validation failure.
    version = prompt_or_resolve_version(args.version, args.output)

    # Build date in ISO 8601 format with minute precision (no seconds).
    # Local time is used so that operators reading the iApp config page see
    # the time in the timezone they built it in. If you need UTC, switch to
    # datetime.datetime.utcnow() and append " UTC" to the format string.
    build_date = datetime.datetime.now().strftime("%Y-%m-%d %H:%M")

    meta = {
        "version":    version,
        "build_date": build_date,
    }

    # Generate the final tmpl
    output = generate(
        shell, setting_entries, settings, rule_files, meta, bundled_files
    )

    # Write the output file
    # newline="\n": text mode would write CRLF on Windows, and CI compares bytes.
    with open(args.output, "w", encoding="utf-8", newline="\n") as f:
        f.write(output)

    sys.stderr.write(
        f"Wrote {args.output} ({len(output)} bytes, version {version}, "
        f"built {build_date}, {len(rule_files)} iRule(s), "
        f"{len(bundled_files)} bundled iRule(s), "
        f"{len(setting_entries)} setting(s)).\n"
    )


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        # Backstop for Ctrl-C anywhere outside the version prompt (which has
        # its own handler). Exit cleanly with the conventional 130 status
        # instead of dumping a traceback.
        sys.stderr.write("\nAborted by user (no files were changed).\n")
        sys.exit(130)
