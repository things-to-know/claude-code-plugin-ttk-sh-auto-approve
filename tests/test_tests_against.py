"""`tools/tests_against.py` runs chosen tests against the working copy's hook and another."""

import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "tests_against.py"
HOOK = ROOT / "plugin" / "scripts" / "sh_auto_approve.py"
SCRIPTS = HOOK.parent
# Fast tests that ask the hook for approvals and refusals both
SELECTED = "TheWideningsHaveAnEdge"
# The line a mutant's `_classify` starts after
CLASSIFY = "def _classify(command: str, depth: int = 0) -> None:\n"

spec = importlib.util.spec_from_file_location("tests_against", TOOL)
assert spec is not None and spec.loader is not None
tests_against = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tests_against)

# The untracked file `RefusesAnUntrackedFileBesideTheHook` writes beside the hook
STRAY = SCRIPTS / f"{tests_against.PREFIX}stray.py"


def setUpModule():
    """Remove the stray an interrupted run left: `unittest` runs no cleanup after a Ctrl-C."""
    STRAY.unlink(missing_ok=True)


def run_tool(*args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-I", "-B", str(TOOL), *args],
        env=None if env is None else os.environ | env,
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )


def listing() -> list[str]:
    return sorted(path.name for path in SCRIPTS.iterdir())


class RunsTestsAgainstTwoHooks(unittest.TestCase):
    def setUp(self):
        stray = tests_against.untracked(SCRIPTS)
        if stray:
            self.skipTest(f"the tool refuses while plugin/scripts holds untracked files: {stray}")
        self.scratch = Path(tempfile.mkdtemp(prefix="tests_against_"))
        self.addCleanup(shutil.rmtree, self.scratch)
        self.before = listing()

    def mutant(self, statement: str) -> Path:
        """A copy of the hook, outside `plugin/scripts/`, whose `_classify` runs `statement`
        first."""
        text = HOOK.read_text()
        self.assertEqual(text.count(CLASSIFY), 1, "the line the mutant changes")
        path = self.scratch / "mutant.py"
        path.write_text(text.replace(CLASSIFY, f"{CLASSIFY}    {statement}\n"))
        return path

    def test_a_mutant_fails_where_the_working_copy_passes(self):
        """The mutant gives no opinion on anything. It sits outside `plugin/scripts/`, and the
        tool runs it from beside the hook, then removes it."""
        mutant = self.mutant('raise NoOpinion("mutant")')
        ran = run_tool("--verbose", "--before", str(mutant), SELECTED)
        self.assertEqual(ran.returncode, 0, ran.stderr)
        name, working, other = ran.stdout.rstrip("\n").split("\t")
        self.assertEqual((name, working), (SELECTED, "ok"))
        self.assertRegex(other, r"^failed \(failures=[1-9][0-9]*, errors=0\)$")
        self.assertIn(f"{SELECTED}\tother\tFAIL: ", ran.stderr)
        self.assertNotIn(f"{SELECTED}\tworking copy\t", ran.stderr)
        self.assertEqual(listing(), self.before, "no copy left beside the hook")

    def test_a_run_in_color(self):
        """From Python 3.14, `unittest` colors its report under either variable, and no result
        would read through the color codes. CI's 3.14 job runs this where it counts. Both
        results are under test, but not whether the working copy passes."""
        mutant = self.mutant('raise NoOpinion("mutant")')
        colors = {"FORCE_COLOR": "1", tests_against.COLORS_ENV: "1"}
        ran = run_tool("--verbose", "--before", str(mutant), SELECTED, env=colors)
        self.assertEqual(ran.returncode, 0, ran.stderr)
        working = r"(?:ok|failed \([^)]*\))"
        other = r"failed \(failures=[1-9][0-9]*, errors=0\)"
        self.assertRegex(ran.stdout, rf"^{SELECTED}\t{working}\t{other}\n$")
        self.assertIn(f"{SELECTED}\tother\tFAIL: ", ran.stderr)

    def test_a_base_is_that_revisions_hook(self):
        """The same lines as for that hook as a file, whatever they say: against `HEAD`, the
        working copy's tests fail where an uncommitted change widens the hook."""
        shown = subprocess.run(
            ["git", "show", f"HEAD:plugin/scripts/{HOOK.name}"],  # noqa: S607
            cwd=ROOT,
            env=tests_against.tests_environment(None),
            capture_output=True,
            check=True,
        )
        before = self.scratch / HOOK.name
        before.write_bytes(shown.stdout)
        ran = run_tool("--base=HEAD", SELECTED)
        self.assertTrue(ran.stdout.startswith(f"{SELECTED}\t"), ran.stderr)
        as_a_file = run_tool("--before", str(before), SELECTED)
        self.assertEqual((ran.returncode, ran.stdout), (as_a_file.returncode, as_a_file.stdout))
        self.assertEqual(listing(), self.before)

    def test_the_other_hook_runs_from_beside_the_working_copys(self):
        """A copy elsewhere fails these 2 by its location alone."""
        copy = self.scratch / "sh_auto_approve.py"
        shutil.copy(HOOK, copy)
        names = (
            "test_the_scratch_directory_is_the_payloads_scratchpad_dir",
            "test_the_keys_claude_code_sends_alongside_the_command",
        )
        ran = run_tool("--before", str(copy), *names)
        self.assertEqual(ran.returncode, 0, ran.stderr)
        self.assertEqual(ran.stdout, "".join(f"{name}\tok\tok\n" for name in names))

    @unittest.skipUnless(os.access(HOOK, os.X_OK), "the hook is not executable: both runs skip")
    def test_the_other_hook_has_the_working_copys_mode(self):
        """`tempfile` writes it 0600, and the shebang test skips a hook it cannot exec, which
        would read as passing on a hook that approves nothing."""
        name = "test_the_shebang_path_works"
        ran = run_tool("--before", str(self.mutant('raise NoOpinion("mutant")')), name)
        self.assertEqual(ran.returncode, 0, ran.stderr)
        self.assertRegex(ran.stdout, rf"^{name}\tok\tfailed \([^)]*\)\n$")

    def test_only_the_tests_that_load_the_other_hook(self):
        """No other module loads it: a test there would run the working copy's hook twice, and
        read as passing on a hook that approves everything. `test_mutating_commands` is
        `test_hook_contract.py`'s, and `RunsTestsAgainstTwoHooks` this module's."""
        names = ("test_mutating_commands", "RunsTestsAgainstTwoHooks")
        ran = run_tool("--before", str(self.mutant("return")), *names)
        self.assertEqual(ran.returncode, 1, ran.stderr)
        self.assertEqual(ran.stdout, "".join(f"{name}\tno test\tno test\n" for name in names))

    def test_an_open_finding_fails_as_any_test_does(self):
        """`SH_AUTO_APPROVE_STRICT=0` would make an `@open_finding` test's failure an expected
        one, which reads as passing, and its pass a failure."""
        name = "test_a_spliced_command_never_reaches_an_allow_payload"
        strict = {tests_against.STRICT_ENV: "0"}
        ran = run_tool("--before", str(self.mutant("return")), name, env=strict)
        self.assertEqual(ran.returncode, 0, ran.stderr)
        self.assertRegex(ran.stdout, rf"^{name}\tok\tfailed \(failures=[1-9][0-9]*, errors=0\)\n$")

    def test_tests_that_cannot_load_against_the_other_hook(self):
        """As against a hook older than a name the tests read at import: `unittest` reports the
        import as a test that errors, whatever `-k` selects. Only the other hook's result is
        under test."""
        older = self.scratch / "older.py"
        older.write_text(HOOK.read_text() + "\ndel SETTINGS_ENV\n")
        ran = run_tool("--before", str(older), SELECTED, "no_test_has_this_name")
        self.assertEqual(ran.returncode, 1, ran.stderr)
        error = r"AttributeError: module 'sh_auto_approve' has no attribute 'SETTINGS_ENV'"
        self.assertRegex(
            ran.stdout,
            rf"^{SELECTED}\t[^\t]*\tcannot load the tests: {error}.*\n"
            rf"no_test_has_this_name\t[^\t]*\tcannot load the tests: {error}.*\n$",
        )

    def test_a_run_that_ends_with_no_result(self):
        """As a killed run ends: here the hook exits as the tests load it. Only the other hook's
        result is under test."""
        exiting = self.scratch / "exiting.py"
        exiting.write_text(HOOK.read_text() + "\nimport os\nos._exit(3)\n")
        ran = run_tool("--before", str(exiting), SELECTED)
        self.assertEqual(ran.returncode, 1, ran.stderr)
        self.assertRegex(ran.stdout, rf"^{SELECTED}\t[^\t]*\tunknown: exit 3\n$")
        self.assertEqual(listing(), self.before)

    def test_a_name_that_selects_no_test(self):
        copy = self.scratch / "sh_auto_approve.py"
        shutil.copy(HOOK, copy)
        ran = run_tool("--before", str(copy), "no_test_has_this_name", SELECTED)
        self.assertEqual(ran.returncode, 1, ran.stderr)
        self.assertEqual(
            ran.stdout, f"no_test_has_this_name\tno test\tno test\n{SELECTED}\tok\tok\n"
        )

    def test_a_before_that_names_no_file(self):
        missing = self.scratch / "missing.py"
        refused = run_tool("--before", str(missing), SELECTED)
        self.assertNotEqual(refused.returncode, 0, refused.stdout)
        self.assertIn(str(missing), refused.stderr)
        self.assertNotIn("Traceback", refused.stderr)
        self.assertEqual(refused.stdout, "")
        self.assertEqual(listing(), self.before)

    def test_a_base_that_looks_like_an_option_is_a_revision(self):
        """Without `--end-of-options`, `git show` reads it as `--output` and writes the file."""
        target = self.scratch / "out:plugin" / "scripts"
        target.mkdir(parents=True)
        refused = run_tool(f"--base=--output={self.scratch / 'out'}", SELECTED)
        self.assertNotEqual(refused.returncode, 0, refused.stdout)
        self.assertEqual(list(target.iterdir()), [])
        self.assertIn("fatal: ", refused.stderr, "git's own reason")
        self.assertNotIn("Traceback", refused.stderr)
        self.assertEqual(listing(), self.before)


class RefusesAnUntrackedFileBesideTheHook(unittest.TestCase):
    def test_it_runs_nothing_while_one_is_there(self):
        """A local marketplace install would ship it, as it would a copy a killed run left."""
        self.addCleanup(STRAY.unlink, missing_ok=True)
        STRAY.write_text("")
        refused = run_tool("--base=HEAD", SELECTED)
        self.assertNotEqual(refused.returncode, 0, refused.stdout)
        self.assertIn(STRAY.name, refused.stderr)
        self.assertEqual(refused.stdout, "")
        self.assertEqual(sorted(SCRIPTS.glob(f"{tests_against.PREFIX}*")), [STRAY])


# How `unittest` reports a test module that fails to import, as Python 3.13 prints it
UNLOADED = """E
======================================================================
ERROR: test_m (unittest.loader._FailedTest.test_m)
----------------------------------------------------------------------
ImportError: Failed to import test module: test_m
Traceback (most recent call last):
  File "/usr/lib/python3.13/unittest/loader.py", line 396, in _find_test_path
    module = self._get_module_from_name(name)
  File "tests/test_m.py", line 1, in <module>
    X = m.X
        ^^^
AttributeError: module 'm' has no attribute 'X'


----------------------------------------------------------------------
Ran 1 test in 0.000s

FAILED (errors=1)
"""


class ReadsAUnittestRun(unittest.TestCase):
    def test_each_ending(self):
        for stderr, returncode, expected in (
            ("...\nRan 3 tests in 0.1s\n\nOK\n", 0, "ok"),
            # A test that only skipped, and 2 that ran and skipped 2 subtests: unittest's counts
            # alone can't tell them apart, so neither does the result
            ("Ran 1 test in 0.1s\n\nOK (skipped=1)\n", 0, "ok (skipped=1)"),
            ("Ran 2 tests in 0.1s\n\nOK (skipped=2)\n", 0, "ok (skipped=2)"),
            (
                "Ran 2 tests\n\nOK (skipped=1, expected failures=1)\n",
                0,
                "ok (skipped=1, expected failures=1)",
            ),
            ("Ran 3 tests in 0.1s\n\nFAILED (failures=2)\n", 1, "failed (failures=2, errors=0)"),
            (
                "Ran 3 tests\n\nFAILED (errors=1, skipped=2)\n",
                1,
                "failed (failures=0, errors=1, skipped=2)",
            ),
            (
                "Ran 1 test\n\nFAILED (unexpected successes=1)\n",
                1,
                "failed (failures=0, errors=0, unexpected successes=1)",
            ),
            ("Ran 0 tests in 0.0s\n\nNO TESTS RAN\n", 5, "no test"),
            (UNLOADED, 1, "cannot load the tests: AttributeError: module 'm' has no attribute 'X'"),
            ("Traceback (most recent call last):\nImportError: x\n", 1, "unknown: ImportError: x"),
            ("", 1, "unknown: exit 1"),
        ):
            with self.subTest(stderr=stderr):
                self.assertEqual(tests_against.result(stderr, returncode), expected)


if __name__ == "__main__":
    unittest.main()
