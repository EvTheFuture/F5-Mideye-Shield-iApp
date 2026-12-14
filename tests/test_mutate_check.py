"""tools/mutate-check.py must not hang on a looping mutant, and must not stop at a
moved TRAFFIC anchor. Runs the tool in a small copy of the tree with two mutations.

Standard library only; needs tclsh. Run as: python3 -I tests/test_mutate_check.py
"""

import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

LOOPS = "a request another iRule answered is checked"
MOVED = "the request is checked before it is recorded"

# The tool loaded from the copy, cut down to the given mutations.
DRIVER = """
import importlib.util, sys
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("mutate_check", "tools/mutate-check.py")
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)
by_name = {m[3]: m for m in tool.MUTATIONS}
tool.MUTATIONS[:] = [by_name[name] for name in sys.argv[1].split("|")]
sys.argv = ["mutate-check.py"] + (sys.argv[2:] or ["--timeout", "3"])
sys.exit(tool.main())
"""

# Loops once the mutation LOOPS has removed its anchor.
LOOP_TEST = """set f [open [file join [file dirname [info script]] .. iRules MIDEYE_SHIELD_TRAFFIC.tcl]]
set body [read $f]; close $f
if { [string first {!$ms_vp_ans && [catch} $body] < 0 } { while 1 {} }
"""


class MutateCheck(unittest.TestCase):
    def tree(self, move_anchor=False):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        tree = Path(folder.name)
        (tree / "tools").mkdir()
        (tree / "tests").mkdir()
        (tree / "iApp").mkdir()
        shutil.copy(ROOT / "tools" / "mutate-check.py", tree / "tools")
        shutil.copy(ROOT / "tools" / "trace-reads.tcl", tree / "tools")
        shutil.copytree(ROOT / "iApp" / "builder", tree / "iApp" / "builder", ignore=shutil.ignore_patterns("__pycache__"))
        shutil.copy(ROOT / "iApp" / "MIDEYE_SHIELD.tmpl", tree / "iApp")
        shutil.copytree(ROOT / "iRules", tree / "iRules")
        (tree / "tests" / "test_loop.tcl").write_text(LOOP_TEST, newline="\n")
        if move_anchor:
            traffic = tree / "iRules" / "MIDEYE_SHIELD_TRAFFIC.tcl"
            text = traffic.read_bytes()
            self.assertIn(b"when HTTP_RESPONSE {", text)
            traffic.write_bytes(text.replace(b"when HTTP_RESPONSE {", b"when HTTP_RESPONSE priority 5 {"))
        return tree

    def run_tool(self, tree, *mutations):
        start = time.monotonic()
        result = subprocess.run(
            [sys.executable, "-I", "-c", DRIVER, "|".join(mutations)],
            cwd=tree, capture_output=True, text=True, timeout=120,
        )
        return result, time.monotonic() - start

    def test_a_looping_mutant_times_out_and_counts_as_caught(self):
        result, seconds = self.run_tool(self.tree(), LOOPS)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("TIMEOUT     " + LOOPS, result.stdout)
        self.assertIn("all caught", result.stdout)
        self.assertLess(seconds, 60)

    def test_a_moved_anchor_reports_no_match_and_the_rest_still_run(self):
        result, _ = self.run_tool(self.tree(move_anchor=True), MOVED, LOOPS)
        self.assertNotIn("Traceback", result.stderr)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("NO MATCH    " + MOVED, result.stdout)
        self.assertIn("TIMEOUT     " + LOOPS, result.stdout)
        self.assertIn("1 unaccounted for", result.stdout)

    def test_check_anchors_passes_on_the_real_tree(self):
        result = subprocess.run(
            [sys.executable, "-I", "tools/mutate-check.py", "--check-anchors"],
            cwd=ROOT, capture_output=True, text=True, timeout=120,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("anchors match", result.stdout)

    def test_check_anchors_names_a_moved_anchor(self):
        start = time.monotonic()
        result = subprocess.run(
            [sys.executable, "-I", "-c", DRIVER, MOVED + "|" + LOOPS, "--check-anchors"],
            cwd=self.tree(move_anchor=True), capture_output=True, text=True, timeout=120,
        )
        seconds = time.monotonic() - start
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("NO MATCH    " + MOVED, result.stdout)
        self.assertNotIn("TIMEOUT", result.stdout)
        self.assertLess(seconds, 30)


if __name__ == "__main__":
    unittest.main()
