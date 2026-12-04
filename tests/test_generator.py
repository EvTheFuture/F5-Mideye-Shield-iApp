"""Tests for iApp/builder/generate_iapp.py: its exit codes, version bump, comment
stripping, marker warning, and that it rebuilds the committed template.

Standard library only; run as: python3 -I tests/test_generator.py
"""

import contextlib
import importlib.util
import io
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
BUILDER = ROOT / "iApp" / "builder"

sys.dont_write_bytecode = True  # no __pycache__ in the checkout
_spec = importlib.util.spec_from_file_location("generate_iapp", BUILDER / "generate_iapp.py")
gen = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gen)

COMMITTED = ROOT / "iApp" / "MIDEYE_SHIELD.tmpl"
# The two places the build time is written.
BUILD_LINES = re.compile(r"^(# IAPP_BUILD_DATE:|\s*message build_date ).*$", re.MULTILINE)


def read(path):
    return Path(path).read_text(encoding="utf-8")


def committed_version():
    return re.search(r"^# IAPP_VERSION:\s*(\S+)", read(COMMITTED), re.MULTILINE).group(1)


class Inputs:
    """A copy of the real inputs in a temporary directory, for a test to break."""

    def __init__(self, test):
        folder = tempfile.TemporaryDirectory()
        test.addCleanup(folder.cleanup)
        self.dir = Path(folder.name)
        self.rules = self.dir / "iRules"
        self.rules.mkdir()
        for path in (ROOT / "iRules").glob("*.tcl"):
            (self.rules / path.name).write_text(read(path), encoding="utf-8", newline="\n")
        self.settings = self.dir / "settings.json"
        self.settings.write_text(read(BUILDER / "iapp-settings.json"), encoding="utf-8", newline="\n")
        self.template = self.dir / "template.txt"
        self.template.write_text(read(BUILDER / "iapp-template.txt"), encoding="utf-8", newline="\n")
        self.bundled = ROOT / "HSSR"
        self.output = self.dir / "out.tmpl"

    def append(self, path, text):
        with Path(path).open("a", encoding="utf-8", newline="\n") as f:
            f.write(text)

    def run(self, *extra, version="1.0.6"):
        """Run main(); returns (exit code or None, stderr)."""
        argv = [
            "generate_iapp.py", "--rules", str(self.rules), "--settings", str(self.settings),
            "--template", str(self.template), "--bundled-rules", str(self.bundled),
            "--output", str(self.output),
        ]
        if version is not None:
            argv += ["--version", version]
        argv += list(extra)
        err = io.StringIO()
        code = None
        with mock.patch.object(sys, "argv", argv), contextlib.redirect_stderr(err):
            try:
                gen.main()
            except SystemExit as e:
                code = e.code
        return code, err.getvalue()


class ExitCodes(unittest.TestCase):
    def setUp(self):
        self.inputs = Inputs(self)

    def test_clean_inputs_build(self):
        code, err = self.inputs.run("--strict")
        self.assertIsNone(code, err)
        self.assertTrue(self.inputs.output.is_file())

    def test_2_strict_mismatch(self):
        # A setting no RULE_INIT static backs.
        text = read(self.inputs.settings)
        text = text.replace('"fields": [', '"fields": [{"name": "zz_unbacked", "field": "zz", "label": "Z"},', 1)
        self.inputs.settings.write_text(text, encoding="utf-8", newline="\n")
        code, err = self.inputs.run("--strict")
        self.assertEqual(code, 2, err)
        self.assertIn("zz_unbacked", err)
        # Without --strict the same mismatch is a warning.
        code, err = self.inputs.run()
        self.assertIsNone(code, err)

    def test_3_unbalanced_braces_in_a_rule(self):
        self.inputs.append(self.inputs.rules / "MIDEYE_SHIELD_APM.tcl", "\nproc broken {} {\n")
        code, err = self.inputs.run()
        self.assertEqual(code, 3, err)
        self.assertIn("MIDEYE_SHIELD_APM.tcl", err)

    def test_4_odd_quotes_in_a_rule(self):
        self.inputs.append(self.inputs.rules / "MIDEYE_SHIELD_APM.tcl", '\nset broken "x\n')
        code, err = self.inputs.run()
        self.assertEqual(code, 4, err)
        self.assertIn("odd number", err)

    def test_5_rule_body_over_the_limit(self):
        filler = "set filler 1\n" * (gen.RULE_BODY_LIMIT // len("set filler 1\n") + 1)
        self.inputs.append(self.inputs.rules / "MIDEYE_SHIELD_APM.tcl", "\n" + filler)
        code, err = self.inputs.run()
        self.assertEqual(code, 5, err)
        self.assertIn(str(gen.RULE_BODY_LIMIT), err)

    def test_5_odd_quotes_in_the_shell_template(self):
        text = read(self.inputs.template).replace("__IAPP_IRULE_BODIES__", 'set broken "x\n__IAPP_IRULE_BODIES__')
        self.inputs.template.write_text(text, encoding="utf-8", newline="\n")
        code, err = self.inputs.run()
        self.assertEqual(code, 5, err)
        self.assertIn("implementation block", err)

    def test_6_internal_placeholder_collides_with_a_setting(self):
        text = read(self.inputs.settings)
        text = text.replace('"fields": [', '"fields": [{"name": "zz_clash", "field": "clash", "label": "Z"},', 1)
        self.inputs.settings.write_text(text, encoding="utf-8", newline="\n")
        section = json_first_section_id(self.inputs.settings)
        clash = {"placeholder": f"__{section}__clash__", "tcl_var": "_clash", "setup_code": []}
        with mock.patch.object(gen, "INTERNAL_SUBSTITUTIONS", gen.INTERNAL_SUBSTITUTIONS + [clash]):
            code, err = self.inputs.run()
        self.assertEqual(code, 6, err)
        self.assertIn("zz_clash", err)

    def test_7_version_is_not_a_version(self):
        code, err = self.inputs.run(version="git-abc123")
        self.assertEqual(code, 7, err)
        self.assertFalse(self.inputs.output.exists())

    def test_7_no_version_and_no_input(self):
        with mock.patch.object(sys, "stdin", io.StringIO("")):
            code, err = self.inputs.run(version=None)
        self.assertEqual(code, 7, err)

    def test_8_unbalanced_braces_in_the_assembled_template(self):
        # Outside the implementation block, so only the whole-file count sees it.
        self.inputs.append(self.inputs.template, "\n# a stray {\n")
        code, err = self.inputs.run()
        self.assertEqual(code, 8, err)
        self.assertIn("unbalanced braces", err)

    def test_2_a_status_line_without_its_list(self):
        text = read(self.inputs.settings)
        self.inputs.settings.write_text(text.replace('"type": "vs_multichoice"', '"type": "string"', 1),
                                        encoding="utf-8", newline="\n")
        code, err = self.inputs.run()
        self.assertEqual(code, 2, err)
        self.assertIn("vs_status field but no vs_multichoice field", err)


def json_first_section_id(path):
    import json
    return json.loads(read(path))["sections"][0]["id"]


class BumpVersion(unittest.TestCase):
    def test_bumps_the_patch_level(self):
        self.assertEqual(gen.bump_version("1.2.3"), "1.2.4")
        self.assertEqual(gen.bump_version("1.0.9"), "1.0.10")

    def test_short_versions_grow_to_three_parts(self):
        self.assertEqual(gen.bump_version("1.2"), "1.2.1")
        self.assertEqual(gen.bump_version("5"), "5.0.1")

    def test_unusable_input_gives_none(self):
        for value in (None, "", "x", "1.2.3.4", "1.2.x", "v1.2.3"):
            self.assertIsNone(gen.bump_version(value), value)


class StripComments(unittest.TestCase):
    def strip(self, body):
        return gen.strip_comments(body).split("\n")

    def test_header_is_kept_and_the_notice_follows_it(self):
        lines = self.strip("# Name\n# Version : 1\n\nwhen X {\n}\n")
        self.assertEqual(lines[:2], ["# Name", "# Version : 1"])
        self.assertLess(lines.index("# Version : 1"), lines.index(gen.STRIP_NOTICE.split("\n")[0]))
        self.assertEqual(lines[-2:], ["when X {", "}"])

    def test_later_comment_and_blank_lines_go(self):
        out = gen.strip_comments("# H\nwhen X {\n    # note\n\n    set a 1\n}\n")
        self.assertNotIn("# note", out)
        self.assertIn("    set a 1", out)

    def test_trailing_comments_stay(self):
        self.assertIn("set a 1 ;# keep", gen.strip_comments("# H\nwhen X {\n    set a 1 ;# keep\n}\n"))

    def test_a_hash_line_inside_a_multi_line_string_goes_too(self):
        # The stated limit; no iRule or HSSR file has one.
        out = gen.strip_comments('# H\nwhen X {\n    set a "one\n# two\nthree"\n}\n')
        self.assertNotIn("# two", out)


class MarkerWarning(unittest.TestCase):
    def test_a_template_without_a_marker_warns_and_still_builds(self):
        inputs = Inputs(self)
        text = read(inputs.template).replace("__IAPP_TEXT__", "")
        inputs.template.write_text(text, encoding="utf-8", newline="\n")
        code, err = inputs.run()
        self.assertIsNone(code, err)
        self.assertIn("missing marker __IAPP_TEXT__", err)

    def test_the_real_template_has_every_marker(self):
        inputs = Inputs(self)
        code, err = inputs.run()
        self.assertIsNone(code, err)
        self.assertNotIn("missing marker", err)


class AbsentAnswers(unittest.TestCase):
    """An answer a service saved before the question existed is absent: it reads as its default.

    mcpd warns at load when a command that wants a variable name is given $name, so each
    call site names its variable literally and no helper proc takes the name.
    """

    def entries(self, *entries):
        base = {"runtime": True, "default": "", "default_when_absent": False}
        # Only the form entries: the internal substitutions follow them.
        out = gen.build_subst_map_entries([dict(base, section_id="sec", **e) for e in entries])
        return out.split(' \\\n    "__partition__"')[0]

    def test_a_default_when_absent_answer_names_its_variable_literally(self):
        out = self.entries({"field_id": "f", "type": "choice", "default": "30", "default_when_absent": True})
        self.assertEqual(
            out,
            '"__sec__f__" "[_escape_answer [if { [info exists ::sec__f] } { set ::sec__f } else { format %s 30 }]]"',
        )

    def test_an_empty_default_is_still_returned_as_nothing(self):
        out = self.entries({"field_id": "f", "type": "choice", "default_when_absent": True})
        self.assertEqual(
            out,
            '"__sec__f__" "[_escape_answer [if { [info exists ::sec__f] } { set ::sec__f } else { format %s {} }]]"',
        )

    def test_a_multichoice_with_no_answer_has_nothing_ticked(self):
        out = self.entries({"field_id": "v", "type": "vs_multichoice"})
        self.assertEqual(
            out,
            '"__sec__v__" "[_escape_answer [if { [info exists ::sec__v] } { set ::sec__v } else { format %s {} }]]"',
        )

    def test_a_plain_answer_is_read_directly(self):
        out = self.entries({"field_id": "p", "type": "string"})
        self.assertEqual(out, '"__sec__p__" "[_escape_answer $::sec__p]"')

    def test_the_built_template_calls_no_name_helper(self):
        inputs = Inputs(self)
        code, err = inputs.run("--strict")
        self.assertIsNone(code, err)
        built = read(inputs.output)
        self.assertNotIn("[_answer_or_default", built)  # the stub stays defined, never called
        self.assertIn("[if { [info exists ::traffic__max_rate] } { set ::traffic__max_rate } else { format %s 30 }]", built)
        self.assertNotRegex(built, r"info exists \$|\[set \$")


class EarlierSaltField(unittest.TestCase):
    def test_the_hash_section_offers_the_earlier_salt_with_its_own_tcl(self):
        inputs = Inputs(self)
        code, err = inputs.run("--strict")
        self.assertIsNone(code, err)
        built = read(inputs.output)
        section = re.search(r"^section hash \{\n(.*?)^\}", built, re.MULTILINE | re.DOTALL).group(1)
        self.assertRegex(section, r'(?s)string username_salt .*\n    choice earlier_salt display "xlarge" tcl \{')
        field = section[section.index("choice earlier_salt"):]
        self.assertIn("tmsh::cd /", field)
        self.assertIn(r"Keep it\t$salt", field)
        self.assertIn(r"None\t-", field)
        self.assertIn("hash.earlier_salt", built)
        self.assertNotRegex(field, r"\bexec\b|\bopen\b|\bfile\b")
        # How the APL parser treats a backslash brace is not measured.
        self.assertNotIn(r"\{", field)
        self.assertNotIn(r"\}", field)


class CommittedTemplate(unittest.TestCase):
    def test_the_real_inputs_rebuild_the_committed_template(self):
        inputs = Inputs(self)
        code, err = inputs.run("--strict", version=committed_version())
        self.assertIsNone(code, err)
        built = BUILD_LINES.sub("", read(inputs.output))
        committed = BUILD_LINES.sub("", read(COMMITTED))
        # Not assertEqual: a 300 kB diff would bury the first difference.
        if built != committed:
            built_lines, committed_lines = built.split("\n"), committed.split("\n")
            first = next(
                (i for i, (a, b) in enumerate(zip(built_lines, committed_lines)) if a != b),
                min(len(built_lines), len(committed_lines)),
            )
            self.fail(
                f"MIDEYE_SHIELD.tmpl is out of date; first difference at line {first + 1}:\n"
                f"  built:     {built_lines[first:first + 1]}\n"
                f"  committed: {committed_lines[first:first + 1]}\n"
                "Run 'make' and commit the template."
            )

# Every top-level proc the implementation of any released build defined, from
# `git log -p -- iApp/MIDEYE_SHIELD.tmpl` and upstream 1.0.5. mcpd keeps each
# as an object (APP_TMPL_<template>:<proc>) and refuses an import that deletes
# one, so a build that drops a proc cannot be imported over a box running an
# older build.
KEPT_IMPLEMENTATION_PROCS = (
    "_MIDEYE_SHIELD_dg_missing",
    "_MIDEYE_SHIELD_entry_template",
    "_MIDEYE_SHIELD_other_services",
    "_MIDEYE_SHIELD_parse_services",
    "_answer_or_default",
    "_answer_or_filter_attached",
    "_escape_answer",
    "_unescape_answer",
    "_vs_with_rules",
)
# Unused since the answers became literal; kept only for the rule above.
UNUSED_STUB_PROCS = (
    "_MIDEYE_SHIELD_entry_template",
    "_MIDEYE_SHIELD_parse_services",
    "_answer_or_default",
    "_answer_or_filter_attached",
    "_unescape_answer",
    "_vs_with_rules",
)


def implementation_text(template):
    """The implementation section: up to the first bundled iRule body, whose procs are iRule procs."""
    start = template.index("implementation {")
    end = template.index("\nset _BODY_", start)
    return template[start:end]


class KeptImplementationProcs(unittest.TestCase):
    def setUp(self):
        inputs = Inputs(self)
        code, err = inputs.run("--strict")
        self.assertIsNone(code, err)
        self.implementation = implementation_text(read(inputs.output))

    def test_every_proc_an_older_build_defined_is_still_defined(self):
        defined = set(re.findall(r"^proc (\S+) ", self.implementation, re.MULTILINE))
        missing = [name for name in KEPT_IMPLEMENTATION_PROCS if name not in defined]
        self.assertEqual(missing, [], "an import over an older build is refused by mcpd")

    def test_the_stubs_are_never_called(self):
        for name in UNUSED_STUB_PROCS:
            uses = [line for line in self.implementation.splitlines()
                    if re.search(rf"(?<![\w:]){name}(?!\w)", line) and not line.startswith(f"proc {name} ")]
            self.assertEqual(uses, [], f"{name} is referenced")


if __name__ == "__main__":
    unittest.main()
