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

    def test_the_statics_are_read_from_the_settings_rule(self):
        # The statics sit in the settings rule: a setting with none there is a mismatch.
        path = self.inputs.rules / "MIDEYE_SHIELD_SETTINGS.tcl"
        text = read(path).replace("set static::MIDEYE_SHIELD_api_timeout ", "set static::MIDEYE_SHIELD_zz_moved ", 1)
        path.write_text(text, encoding="utf-8", newline="\n")
        code, err = self.inputs.run("--strict")
        self.assertEqual(code, 2, err)
        self.assertIn("MIDEYE_SHIELD_SETTINGS.tcl", err)
        self.assertIn("api_timeout", err)

    def test_1_no_settings_rule(self):
        (self.inputs.rules / "MIDEYE_SHIELD_SETTINGS.tcl").unlink()
        code, err = self.inputs.run()
        self.assertEqual(code, 1, err)
        self.assertIn("MIDEYE_SHIELD_SETTINGS.tcl", err)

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
        limit = gen.MCP_STRING_LIMIT - gen.DEPLOYED_MARGIN
        filler = "set filler 1\n" * (limit // len("set filler 1\n") + 1)
        self.inputs.append(self.inputs.rules / "MIDEYE_SHIELD_APM.tcl", "\n" + filler)
        code, err = self.inputs.run()
        self.assertEqual(code, 5, err)
        self.assertIn(str(limit), err)

    def test_a_body_that_outgrows_the_limit_at_40_characters_is_refused(self):
        limit = gen.MCP_STRING_LIMIT - gen.DEPLOYED_MARGIN
        line = "set filler __partition__\n"
        growth = len(line.replace("__partition__", "x" * gen.ASSUMED_PARTITION_LENGTH)) - len(line)
        base = gen.strip_comments(read(self.inputs.rules / "MIDEYE_SHIELD_APM.tcl"))
        lines = (limit - gen.deployed_size(base, "1.0.6")) // (len(line) + growth) + 3
        self.inputs.append(self.inputs.rules / "MIDEYE_SHIELD_APM.tcl", "\n" + line * lines)
        stripped = len(gen.strip_comments(read(self.inputs.rules / "MIDEYE_SHIELD_APM.tcl")))
        self.assertLessEqual(stripped, 63487)
        code, err = self.inputs.run()
        self.assertEqual(code, 5, err)
        self.assertIn("MIDEYE_SHIELD_APM.tcl", err)
        self.assertIn("after deploy-time substitution", err)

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


class PrivacyList(unittest.TestCase):
    """The form's "What leaves the device" list is the admin's privacy statement."""

    def test_it_names_the_virtual_server(self):
        text = read(BUILDER / "iapp-template.txt")
        item = re.search(r"<li><b>What leaves the device:</b>(.*?)</li>", text, re.DOTALL)
        self.assertIsNotNone(item)
        self.assertIn("Virtual Server", " ".join(item.group(1).split()))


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


class AttachReaders(unittest.TestCase):
    """The lines behind the attach fit check; tests/test_form_blocks.tcl runs them against stub reads."""

    def test_the_irules_it_can_attach(self):
        self.assertEqual(gen.ATTACH_IRULES, ("CONNECTION", "TRAFFIC", "APM"))

    def test_the_shared_reader_leaves_the_facts_and_the_old_results(self):
        text = "\n".join(gen.vs_read_tcl())
        for name in ("vr_listed", "vr_notread", "vr_err", "vr_read", "vr_facts", "vr_unread", "vr_kfail"):
            self.assertIn(name, text)

    def test_the_deploy_reader_reads_each_path_and_lists_nothing_by_partition(self):
        text = "\n".join(gen.vs_read_paths_tcl())
        for name in ("vr_paths", "vr_facts", "vr_gone", "vr_unread", "vr_read", "vr_err", "was not found"):
            self.assertIn(name, text)
        self.assertNotIn("/auth partition", text)
        self.assertNotIn("ltm virtual recursive", text)

    def test_the_fit_lines_name_each_code_and_read_the_service_folder(self):
        text = "\n".join(gen.attach_fit_tcl())
        for code in ("ours", "copy", "unread", "owned", "partition", "no_http", "no_access", "not_tcp", "fits"):
            self.assertRegex(text, rf"\b{code}\b")
        for irule in gen.ATTACH_IRULES:
            self.assertIn(irule, text)
        self.assertIn("$vr_own", text)

    def test_every_line_is_tcl_8_4_in_a_safe_interpreter(self):
        for fn in (gen.vs_read_tcl, gen.vs_read_paths_tcl, gen.attach_fit_tcl):
            text = "\n".join(fn())
            for word in ("exec", "dict", "lassign", "{*}", "open", "file", "lmap", "try"):
                self.assertNotRegex(text, rf"(?<![\w:$-]){re.escape(word)}(?![\w-])", f"{fn.__name__} uses {word}")


class AttachFields(unittest.TestCase):
    """The form section that attaches the three iRules: one status line and one list for each."""

    def built(self):
        inputs = Inputs(self)
        code, err = inputs.run("--strict")
        self.assertIsNone(code, err)
        return read(inputs.output)

    def test_each_irule_has_a_status_and_a_list(self):
        built = self.built()
        section = re.search(r"^section attach \{\n(.*?)^\}", built, re.MULTILINE | re.DOTALL).group(1)
        for irule in gen.ATTACH_IRULES:
            name = irule.lower()
            self.assertRegex(section, rf'(?m)^    choice {name}_status display "xxlarge" tcl \{{$')
            self.assertRegex(section, rf'(?m)^    multichoice {name} display "xxlarge" tcl \{{$')
            self.assertIn(f"attach.{name}_status", built)
            self.assertIn(f"attach.{name} ", built)
        self.assertLess(built.index("section vpatch {"), built.index("section attach {"))
        # No default: a new list starts with nothing ticked.
        self.assertNotRegex(section, r"(?m)^\s*multichoice .*\bdefault\b")

    def test_the_answers_are_never_irule_placeholders(self):
        self.assertNotIn("__attach__", self.built())

    def test_a_status_without_its_list_fails(self):
        inputs = Inputs(self)
        text = read(inputs.settings)
        marker = '"type": "attach_multichoice",\n                    "irule": "APM"'
        self.assertIn(marker, text)
        inputs.settings.write_text(text.replace(marker, '"type": "string",\n                    "irule": "APM"', 1),
                                   encoding="utf-8", newline="\n")
        code, err = inputs.run()
        self.assertEqual(code, 2, err)
        self.assertIn("attach_status field but no attach_multichoice field for APM", err)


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


class Versioning(unittest.TestCase):
    LIBRARIES = ("COMMON", "EVENT_BUFFER", "FILTER", "VPATCH", "TRAFFIC_LIB", "CERT_CHECK_LIB")
    ATTACHED = ("APM", "CERT_CHECK", "CONNECTION", "TRAFFIC")

    def setUp(self):
        self.inputs = Inputs(self)

    def build(self, version):
        code, err = self.inputs.run("--strict", version=version)
        self.assertIsNone(code, err)
        return read(self.inputs.output)

    def created(self, text):
        return re.findall(r"^\s*tmsh::create ltm rule (\S+) ", text, re.MULTILINE)

    def test_library_rules_are_created_with_the_version(self):
        created = self.created(self.build("1.0.8"))
        for name in self.LIBRARIES:
            self.assertIn(f"MIDEYE_SHIELD_{name}_1_0_8", created)
            self.assertNotIn(f"MIDEYE_SHIELD_{name}", created)
        for name in self.ATTACHED + ("SETTINGS",):
            self.assertIn(f"MIDEYE_SHIELD_{name}", created)

    def test_call_paths_name_this_builds_libraries(self):
        text = self.build("1.0.8")
        self.assertNotIn("call /__partition__/MIDEYE_SHIELD_COMMON::", text)
        self.assertIn("call /__partition__/MIDEYE_SHIELD_COMMON_1_0_8::", text)
        for name in self.LIBRARIES:
            self.assertNotRegex(text, rf"/__partition__/MIDEYE_SHIELD_{name}::")

    def test_the_suffix_for_other_versions(self):
        self.assertEqual(gen.version_suffix("1.2"), "_1_2")
        self.assertEqual(gen.version_suffix("1.10.0"), "_1_10_0")
        self.assertIn("MIDEYE_SHIELD_COMMON_1_2", self.created(self.build("1.2")))
        self.assertIn("MIDEYE_SHIELD_COMMON_1_10_0", self.created(self.build("1.10.0")))

    def test_create_order(self):
        text = self.build("1.0.8")
        created = self.created(text)
        position = {name: created.index(name) for name in created}
        settings = position["MIDEYE_SHIELD_SETTINGS"]
        libraries = [position[f"MIDEYE_SHIELD_{n}_1_0_8"] for n in self.LIBRARIES]
        attached = [position[f"MIDEYE_SHIELD_{n}"] for n in self.ATTACHED]
        self.assertEqual(settings, 0)
        self.assertLess(max(libraries), min(attached))
        self.assertLess(settings, min(libraries))
        # The bundled HSSR rule is a library COMMON calls: after the libraries, before any attached rule.
        hssr = text.index("tmsh::create ltm rule MIDEYE_SHIELD_HSSR_1_0_8 ")
        self.assertGreater(hssr, text.index("tmsh::create ltm rule MIDEYE_SHIELD_VPATCH_1_0_8 "))
        self.assertLess(hssr, text.index("tmsh::create ltm rule MIDEYE_SHIELD_APM "))
        self.assertLess(text.index("tmsh::create ltm rule MIDEYE_SHIELD_TRAFFIC "),
                        text.index("tmsh::create ltm rule MIDEYE_SHIELD_HSSR_helper "))
        self.assertIn('if { $::hssr__mode eq "install" } {\n    tmsh::create ltm rule MIDEYE_SHIELD_HSSR_1_0_8 ', text)

    def test_install_mode_hssr_rule_is_versioned(self):
        text = self.build("1.0.8")
        self.assertIn('set _hssr_irule "/${_partition}/MIDEYE_SHIELD_HSSR_1_0_8"', text)
        self.assertIn("tmsh::create ltm rule MIDEYE_SHIELD_HSSR_1_0_8 $_BODY_MIDEYE_SHIELD_HSSR", text)
        self.assertIn("tmsh::create ltm rule MIDEYE_SHIELD_HSSR_helper $_BODY_MIDEYE_SHIELD_HSSR_helper", text)
        self.assertIn("    set _hssr_irule $::hssr__irule\n", text)

    def test_a_rule_with_a_proc_and_an_event_is_refused(self):
        self.inputs.append(self.inputs.rules / "MIDEYE_SHIELD_CONNECTION.tcl", "\nproc x {} {}\n")
        code, err = self.inputs.run()
        self.assertEqual(code, 9, err)
        self.assertIn("MIDEYE_SHIELD_CONNECTION.tcl", err)

    def test_a_call_to_an_unknown_rule_is_refused(self):
        self.inputs.append(self.inputs.rules / "MIDEYE_SHIELD_FILTER.tcl", "\ncall /__partition__/MIDEYE_SHIELD_NOPE::x\n")
        code, err = self.inputs.run()
        self.assertEqual(code, 9, err)
        self.assertIn("MIDEYE_SHIELD_FILTER.tcl", err)
        self.assertIn("NOPE", err)

    def test_a_broken_brace_still_exits_3_before_the_role_check(self):
        self.inputs.append(self.inputs.rules / "MIDEYE_SHIELD_CONNECTION.tcl", "\nproc x {} {\n")
        code, err = self.inputs.run()
        self.assertEqual(code, 3, err)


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
    "_MIDEYE_SHIELD_attach_plan",
    "_MIDEYE_SHIELD_attach_rules",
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


def embedded_body(text, rule):
    marker = f"# ----- iRule body: {rule} -----\nset _BODY_{rule} {{\n"
    start = text.index(marker) + len(marker)
    return text[start:text.index("\n# ----- ", start)].rstrip("\n").removesuffix("}").rstrip("\n")


class VersionedPaths(unittest.TestCase):
    LIBRARIES = {"COMMON", "EVENT_BUFFER"}

    def test_a_header_path_gets_the_suffix(self):
        body = "#   /__partition__/MIDEYE_SHIELD_COMMON\n#   /__partition__/MIDEYE_SHIELD_EVENT_BUFFER, and\n"
        out = gen.version_call_paths("x.tcl", body, self.LIBRARIES, "_1_0_8")
        self.assertEqual(
            out, "#   /__partition__/MIDEYE_SHIELD_COMMON_1_0_8\n#   /__partition__/MIDEYE_SHIELD_EVENT_BUFFER_1_0_8, and\n")

    def test_a_path_of_an_attached_rule_is_left_alone(self):
        body = "# /__partition__/MIDEYE_SHIELD_TRAFFIC\n"
        self.assertEqual(gen.version_call_paths("x.tcl", body, self.LIBRARIES, "_1_0_8"), body)

    def test_a_longer_name_is_not_cut_short(self):
        body = "# /__partition__/MIDEYE_SHIELD_COMMON_LIB\n"
        self.assertEqual(gen.version_call_paths("x.tcl", body, self.LIBRARIES, "_1_0_8"), body)

    def test_the_old_salt_read_in_the_form_stays_unversioned(self):
        inputs = Inputs(self)
        code, err = inputs.run("--strict")
        self.assertIsNone(code, err)
        built = read(inputs.output)
        self.assertIn("tmsh::get_config ltm rule $folder/MIDEYE_SHIELD_COMMON]", built)
        self.assertNotIn("$folder/MIDEYE_SHIELD_COMMON_", built)


class DeployedSize(unittest.TestCase):
    def test_deployed_size_counts_the_partition_and_the_suffix(self):
        body = "call /__partition__/MIDEYE_SHIELD_COMMON_1_0_8::LOG x\nset p __partition__\n"
        self.assertEqual(gen.deployed_size(body, "1.0.8"), len(body) + 2 * (40 - len("__partition__")))
        base = "set b __base_partition__\n"
        self.assertEqual(gen.deployed_size(base, "1.0.8"), len(base) + 40 - len("__base_partition__"))
        hssr = "set h __hssr_irule__\n"
        path = "/" + "x" * 40 + "/MIDEYE_SHIELD_HSSR_1_0_8"
        self.assertEqual(gen.deployed_size(hssr, "1.0.8"), len(hssr) - len("__hssr_irule__") + len(path))
        form = "set f __api__base_url__\n"
        self.assertEqual(gen.deployed_size(form, "1.0.8"), len(form))

    def test_common_keeps_5000_characters_of_headroom(self):
        text, _, _ = gen.build_irule_bodies(gen.discover_irules(ROOT / "iRules"), [], "1.0.8")
        body = embedded_body(text, "MIDEYE_SHIELD_COMMON")
        last_proc = re.findall(r"^proc (\S+)", read(ROOT / "iRules" / "MIDEYE_SHIELD_COMMON.tcl"), re.MULTILINE)[-1]
        self.assertIn(f"proc {last_proc} ", body)
        self.assertGreater(len(body), 40000)
        size = gen.deployed_size(body, "1.0.8")
        self.assertLessEqual(size, gen.MCP_STRING_LIMIT - 5000, size)


if __name__ == "__main__":
    unittest.main()
