"""Tests for tools/check-deploy-tcl.py: which exec calls and hidden catch failures it finds,
how it matches them with the known-failures list, and its exit codes.

Standard library only; run as: python3 -I tests/test_check_deploy_tcl.py
"""

import contextlib
import importlib.util
import io
import re
import sys
import tempfile
import unittest
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

sys.dont_write_bytecode = True  # no __pycache__ in the checkout
_spec = importlib.util.spec_from_file_location("check_deploy_tcl", ROOT / "tools" / "check-deploy-tcl.py")
tool = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(tool)

FIXTURE = """\
            implementation {
{impl}
# iRule bodies
set _BODY_X {
when RULE_INIT { catch { set y 1 } }
exec true
}
# Create or update each iRule
            }
            macro {
            }
            presentation {
section s {
{presentation}
}
            }
"""


def template(impl, presentation=""):
    return FIXTURE.replace("{impl}", impl).replace("{presentation}", presentation)


def keys(text):
    return [(f.kind, f.key) for f in tool.find(text)]


class FindTests(unittest.TestCase):
    def test_bare_catch_found(self):
        found = tool.find(template("catch { set a [tmsh::show /sys version] }"))
        self.assertEqual([(f.kind, f.key, f.line) for f in found],
                         [("catch", "implementation: set a [tmsh::show /sys version]", 2)])

    def test_used_error_passes(self):
        self.assertEqual(keys(template('if { [catch { set a 1 } err] } { puts "failed: $err" }')), [])

    def test_error_followed_by_colon_passes(self):
        self.assertEqual(keys(template('if { [catch { set a 1 } err] } { puts "failed $err: retry" }')), [])
        self.assertEqual(len(keys(template('if { [catch { set a 1 } err] } { puts "failed $err::x" }'))), 1)

    def test_unused_error_found(self):
        self.assertEqual(len(keys(template("if { [catch { set a 1 } err] } { return 1 }"))), 1)

    def test_reused_name_found(self):
        impl = "catch { set a 1 } err\ncatch { set b 2 } err\nputs $err"
        self.assertEqual(keys(template(impl)), [("catch", "implementation: set a 1")])

    def test_not_known_comment_passes(self):
        self.assertEqual(keys(template("# Not known: a stays empty.\ncatch { set a 1 }")), [])
        self.assertEqual(len(keys(template("# Read a.\ncatch { set a 1 }"))), 1)
        self.assertEqual(len(keys(template("# Not known: a stays empty.\n\ncatch { set a 1 }"))), 1)

    def test_only_output_passes(self):
        self.assertEqual(keys(template('catch { puts "x" }')), [])
        self.assertEqual(keys(template('catch { tmsh::log "x" }')), [])
        self.assertEqual(keys(template('catch { puts "a; b [list c; d]" }')), [])
        found = keys(template('catch { puts "x"; catch { set a 1 } }'))
        self.assertEqual(found, [("catch", 'implementation: puts "x"; catch { set a 1 }'),
                                 ("catch", "implementation: set a 1")])

    def test_exec_found(self):
        self.assertEqual(keys(template("set out [exec tmsh list]")),
                         [("exec", "implementation: set out [exec tmsh list]")])
        self.assertEqual(keys(template("set out [::exec tmsh list]")),
                         [("exec", "implementation: set out [::exec tmsh list]")])
        self.assertEqual(keys(template("# exec tmsh list")), [])
        self.assertEqual(keys(template('puts "no exec here"')), [])

    def test_irule_bodies_ignored(self):
        self.assertEqual(keys(template("set a 1")), [])

    def test_proc_unit(self):
        impl = "proc _check_it { a } {\n    catch { set b 1 }\n}\ncatch { set c 2 }"
        self.assertEqual(keys(template(impl)), [("catch", "_check_it: set b 1"),
                                                ("catch", "implementation: set c 2")])

    def test_one_line_proc_does_not_swallow_following_code(self):
        impl = "proc _default { name } { return 1 }\ncatch { set c 2 }"
        self.assertEqual(keys(template(impl)), [("catch", "implementation: set c 2")])

    def test_presentation_unit(self):
        form = ('    choice pick display "large" tcl {\n'
                "        catch { set x [tmsh::get_config /ltm virtual] }\n"
                '        return ""\n'
                "    }")
        self.assertEqual(keys(template("set a 1", form)),
                         [("catch", "presentation s.pick: set x [tmsh::get_config /ltm virtual]")])

    def test_escaped_braces(self):
        exec_line = "exec tmsh -a create ltm data-group internal /x type ip records add \\{ 10.0.0.0/8 \\{ \\} \\}"
        found = keys(template("    " + exec_line + "\ncatch { set a 1 }"))
        self.assertEqual(found, [("exec", "implementation: " + exec_line),
                                 ("catch", "implementation: set a 1")])

    def test_lone_escaped_brace_in_catch_script(self):
        impl = 'catch { set a "\\{" }\ncatch { set b 1 }'
        self.assertEqual(keys(template(impl)), [("catch", 'implementation: set a "\\{"'),
                                                ("catch", "implementation: set b 1")])

    def test_lone_escaped_brace_in_proc_body(self):
        impl = "proc _open { a } {\n    exec tmsh echo \\{\n}\ncatch { set b 1 }"
        self.assertEqual(keys(template(impl)), [("exec", "_open: exec tmsh echo \\{"),
                                                ("catch", "implementation: set b 1")])

    def test_lone_escaped_brace_in_form_block(self):
        form = ('    choice pick display "large" tcl {\n'
                '        catch { set x "\\{" }\n'
                "    }\n"
                '    choice other display "large" tcl {\n'
                "        catch { set y 1 }\n"
                "    }")
        self.assertEqual(keys(template("set a 1", form)),
                         [("catch", 'presentation s.pick: set x "\\{"'),
                          ("catch", "presentation s.other: set y 1")])

    def test_closing_brace_shares_line(self):
        self.assertEqual(keys(template("if { [info exists m] } { catch { tmsh::cd $p } }")),
                         [("catch", "implementation: tmsh::cd $p")])

    def test_closing_brace_shares_line_in_form(self):
        form = ('    choice pick display "large" tcl {\n'
                "        catch { set x 1 }\n"
                '    } display "xlarge"\n'
                '    choice other display "large" tcl {\n'
                "        catch { set y 1 }\n"
                "    }")
        self.assertEqual([k for _, k in keys(template("set a 1", form))],
                         ["presentation s.pick: set x 1", "presentation s.other: set y 1"])

    def test_crlf_same_as_lf(self):
        impl = "set out [exec tmsh list]\ncatch { set a 1 }\n    exec x \\{ \\}"
        form = '    choice pick display "large" tcl {\n        catch { set x 1 }\n    }'
        lf = template(impl, form)
        self.assertEqual(tool.find(lf), tool.find(lf.replace("\n", "\r\n")))
        self.assertEqual(len(tool.find(lf)), 4)

    def test_unterminated_block_raises(self):
        with self.assertRaises(ValueError):
            tool.find(template("set a 1", '    choice p display "l" tcl {\n        set x { 1 { 2'))
        with self.assertRaises(ValueError):
            tool.find(template("catch { set a { 1"))


    def test_unread_field_kind_raises(self):
        form = '    editchoice pick display "large" tcl {\n        catch { set x 1 }\n    }'
        with self.assertRaisesRegex(ValueError, "line 14"):
            tool.find(template("set a 1", form))


class CompareTests(unittest.TestCase):
    def setUp(self):
        self.found = tool.find(template("catch { set a   1 }"))

    def test_known_matching(self):
        known = tool.parse_known("catch implementation: set a 1\n")
        self.assertEqual(tool.compare(self.found, known), ([], []))
        extra = tool.parse_known("catch implementation: set a 1\nexec implementation: ls\n")
        self.assertEqual(tool.compare(self.found, extra), ([], [("exec", "implementation: ls")]))
        twice = tool.find(template("catch { set a 1 }\ncatch { set a 1 }"))
        unlisted, stale = tool.compare(twice, known)
        self.assertEqual((len(unlisted), stale), (1, []))
        spaced = tool.parse_known("catch   implementation:  set a   1  \r\n")
        self.assertEqual(tool.compare(self.found, spaced), ([], []))

    def test_parse_known_rejects(self):
        with self.assertRaises(ValueError) as caught:
            tool.parse_known("# note\n\ncatches x: y\n")
        self.assertIn("3", str(caught.exception))
        with self.assertRaises(ValueError):
            tool.parse_known("catch\n")
        self.assertEqual(tool.parse_known('restricted invalid command name "exec"\n'), Counter())


LINT = ROOT / "tools" / "lint-irules.sh"
PUTS_OR_EXEC_COMMAND = re.compile(r"(^|[\]\[{;])\s*(puts|exec)\s")
# accepted.tcl lines that use file at command position, which the deploy list refuses on purpose
DEPLOY_ONLY_ACCEPTED = set()


def tcl84(impl, presentation=""):
    banned, forms = tool.read_lint_lists(LINT.read_text(encoding="utf-8"))
    units = tool.code_units(template(impl, presentation))
    return [(f.kind, f.key) for f in tool.find_tcl84(units, tool.deploy_words(banned), forms)]


def proc_unit(line):
    return tool.Unit("p", 1, "proc p {} {\n%s\n}" % line)


def tcl_lines(name):
    lines = (ROOT / "tests" / "lint" / name).read_text(encoding="utf-8").replace("\r", "").split("\n")
    return [l for l in lines if l.strip() and not l.lstrip().startswith("#")]


class Tcl84Tests(unittest.TestCase):
    def test_tcl84_in_deploy_proc_found(self):
        self.assertEqual(tcl84("proc p {} {\n    dict get $a b\n}"), [("tcl84", "p: dict get $a b")])

    def test_tcl84_in_form_block_found(self):
        form = ('    choice pick display "large" tcl {\n'
                "        lassign $l a b\n"
                '        return ""\n'
                "    }")
        self.assertEqual(tcl84("set a 1", form), [("tcl84", "presentation s.pick: lassign $l a b")])

    def test_tcl84_puts_allowed(self):
        self.assertEqual(tcl84('proc p {} {\n    puts "deployed"\n}'), [])

    def test_tcl84_exec_left_to_exec_check(self):
        impl = "proc p {} {\n    exec ls\n}"
        self.assertEqual(tcl84(impl), [])
        self.assertEqual(keys(template(impl)), [("exec", "p: exec ls")])

    def test_tcl84_file_found(self):
        self.assertEqual(tcl84("proc p {} {\n    file exists /config\n}"), [("tcl84", "p: file exists /config")])

    def test_tcl84_quoted_text_and_comments_ignored(self):
        self.assertEqual(tcl84('proc p {} {\n    set m "try again"\n    # dict get\n}'), [])
        self.assertEqual(tcl84('proc p {} {\n    set m "[dict get $a b]"\n}'),
                         [("tcl84", 'p: set m "[dict get $a b]"')])

    def test_tcl84_expansion_found(self):
        self.assertEqual(tcl84("proc p {} {\n    list {*}$args\n}"), [("tcl84", "p: list {*}$args")])

    def test_tcl84_irule_bodies_skipped(self):
        text = template("set a 1").replace("exec true\n", "dict get $a b\n")
        self.assertIn("dict get $a b", text)
        banned, forms = tool.read_lint_lists(LINT.read_text(encoding="utf-8"))
        self.assertEqual(tool.find_tcl84(tool.code_units(text), tool.deploy_words(banned), forms), [])

    def test_tcl84_same_constructs_as_irule_lint(self):
        banned, forms = tool.read_lint_lists(LINT.read_text(encoding="utf-8"))
        words = tool.deploy_words(banned)
        for line in tcl_lines("refused.tcl"):
            found = tool.find_tcl84([proc_unit(line)], words, forms)
            only_dropped = PUTS_OR_EXEC_COMMAND.search(line) and not tool.find_tcl84(
                [proc_unit(line)], [w for w in banned if w not in tool.DEPLOY_DROPPED], forms)
            if not only_dropped:
                self.assertTrue(found, "not refused: " + line)
        for line in tcl_lines("accepted.tcl"):
            if line in DEPLOY_ONLY_ACCEPTED:
                continue
            self.assertEqual(tool.find_tcl84([proc_unit(line)], words, forms), [], "refused: " + line)

    def test_read_lint_lists_from_the_real_lint(self):
        banned, forms = tool.read_lint_lists(LINT.read_text(encoding="utf-8"))
        self.assertIn("lassign", banned)
        self.assertTrue(forms)
        for form in forms:
            re.compile(form)

    def run_with_lint(self, script):
        with tempfile.TemporaryDirectory() as tmp:
            lint = Path(tmp, "lint.sh")
            lint.write_text(script, encoding="utf-8")
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = tool.main(["--lint-script", str(lint)])
        return code, err.getvalue()

    def test_lint_script_without_banned_exits_2(self):
        real = LINT.read_text(encoding="utf-8")
        code, err = self.run_with_lint("\n".join(l for l in real.split("\n") if not l.startswith("BANNED=")))
        self.assertEqual(code, 2)
        self.assertIn("BANNED", err)

    def test_lint_script_without_forms_exits_2(self):
        script = "BANNED='dict'\nCMD='x'\nEXPR_OPEN='y'\nEXPR=\"${EXPR_OPEN}z\"\nFORMS=()\n"
        code, err = self.run_with_lint(script)
        self.assertEqual(code, 2)
        self.assertIn("FORMS", err)

    def lint_script(self, banned="dict", form="x"):
        return "BANNED='%s'\nCMD='x'\nEXPR_OPEN='y'\nEXPR=\"${EXPR_OPEN}z\"\nFORMS=(\n%s\n)\n" % (banned, form)

    def test_lint_script_with_empty_banned_exits_2(self):
        code, err = self.run_with_lint(self.lint_script(banned=""))
        self.assertEqual(code, 2)
        self.assertIn("empty alternative", err)

    def test_lint_script_with_empty_alternative_exits_2(self):
        code, err = self.run_with_lint(self.lint_script(banned="dict||lassign"))
        self.assertEqual(code, 2)
        self.assertIn("empty alternative", err)

    def test_lint_script_with_unexpanded_variable_exits_2(self):
        code, err = self.run_with_lint(self.lint_script(form='"${UNKNOWN}a"'))
        self.assertEqual(code, 2)
        self.assertIn("not expanded", err)

    def test_lint_script_with_unknown_class_exits_2(self):
        code, err = self.run_with_lint(self.lint_script(form='"[:digit:]a"'))
        self.assertEqual(code, 2)
        self.assertIn("not expanded", err)


class MainTests(unittest.TestCase):
    def run_main(self, tmpl, known):
        with tempfile.TemporaryDirectory() as tmp:
            t, k = Path(tmp, "t.tmpl"), Path(tmp, "known.txt")
            t.write_text(tmpl, encoding="utf-8", newline="")
            k.write_text(known, encoding="utf-8")
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = tool.main(["--template", str(t), "--known", str(k)])
        return code, out.getvalue()

    def test_missing_anchor(self):
        broken = template("set a 1").replace("# Create or update each iRule", "# x")
        with self.assertRaises(ValueError):
            tool.code_units(broken)
        code, _ = self.run_main(broken, "")
        self.assertEqual(code, 2)

    def test_main_exit_codes(self):
        tmpl = template("catch { set a 1 }")
        code, out = self.run_main(tmpl, "catch implementation: set a 1\n")
        self.assertEqual(code, 0)
        self.assertIn("check-deploy-tcl: 1 listed failures still fail; nothing else found.", out)
        code, out = self.run_main(tmpl, "")
        self.assertEqual(code, 1)
        self.assertIn("NOT LISTED  line 2  catch implementation: set a 1", out)
        code, out = self.run_main(tmpl, "catch implementation: set a 1\nexec implementation: ls\n")
        self.assertEqual(code, 1)
        self.assertIn("STALE       exec implementation: ls", out)


if __name__ == "__main__":
    unittest.main()
