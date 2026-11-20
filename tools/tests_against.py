#!/usr/bin/env python3
"""Run chosen tests against the working copy's hook and against another, and print each result.

For development only: this file is outside ``plugin/``, so it never ships.

Each name goes to ``unittest``'s ``-k``, as ``make test TEST_ARGS='-k <name>'`` passes it, and the
tests it selects in ``tests/test_sh_auto_approve.py`` run twice: against the working copy's hook,
then against the other one, which they load from ``SH_AUTO_APPROVE_HOOK``. So a review finding's
test can be shown to fail on the hook the review read, and a mutant shown to fail a test.

- No other module's tests run: none loads the hook from ``SH_AUTO_APPROVE_HOOK``, so they would
  pass or fail alike on both runs. ``test_hook_contract.py`` runs the hook ``hooks.json`` names,
  and ``test_explain.py`` and ``test_verdict_diff.py`` copy the working copy's

The other hook is ``--base``, a git revision whose ``plugin/scripts/sh_auto_approve.py`` is
read, or ``--before``, a file. It runs from beside the working copy's, in ``plugin/scripts/``: a
copy anywhere else fails ``HookProtocol.test_the_scratch_directory_is_the_payloads_scratchpad_dir``
and ``HookProcessRobustness.test_the_keys_claude_code_sends_alongside_the_command`` by its location
alone. It is written there under a name no file has, with the working copy's mode, and removed
once the tests have run.

- With the working copy's mode, a test that needs an executable hook, such as
  ``HookProtocol.test_the_shebang_path_works``, runs or skips alike on both
- A local marketplace install copies ``plugin/`` as it is, untracked files included, so this
  refuses to run while ``plugin/scripts/`` holds an untracked file, such as a copy a killed run
  left behind
- ``GIT_DIR`` and ``GIT_WORK_TREE`` are unset for the tests, as a session's shell has them: an
  exec step of ``git rebase -x`` sets ``GIT_DIR``, and the hook then refuses what the tests expect
- ``SH_AUTO_APPROVE_STRICT`` is unset too: at ``0``, an ``@open_finding`` test that fails is an
  expected failure, which ``unittest`` reports as ``OK``
- ``PYTHON_COLORS`` is ``0``: from Python 3.14, ``unittest`` colors its report under
  ``FORCE_COLOR`` or ``PYTHON_COLORS=1``, and no result reads through the color codes; ``0`` wins
  over both

One tab-separated line per name:

    <name>  <result against the working copy's hook>  <result against the other>

A result is one of:

- ``ok``, or ``failed (failures=<n>, errors=<n>)``, each followed by any other count ``unittest``
  gives, as ``ok (skipped=1)``
  - A skip shows only as that count: ``unittest`` counts one per skipped subtest and a run per
    test, so its counts can't tell a test that only skipped from one that skipped some subtests
- ``no test``, when the name selects none
- ``cannot load the tests: <error>``, when ``tests/test_sh_auto_approve.py`` fails to import
  against that hook, as against a hook older than a name the tests read at import
- ``unknown: <stderr's last line>``, when the run ends with no result, as a killed run does

With ``--verbose``, each run's failing tests and their assertion messages go to stderr.

Exit status: 1 when a result is neither ``ok`` nor ``failed``, else 0, even where every test a name
selects skipped.
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

TOOLS = Path(__file__).resolve().parent
ROOT = TOOLS.parent
SCRIPTS = ROOT / "plugin" / "scripts"
# The working copy's hook
HOOK = SCRIPTS / "sh_auto_approve.py"
# The variable the hook's tests load the hook from
HOOK_ENV = "SH_AUTO_APPROVE_HOOK"
# The variable that, at `0`, turns an open finding's failing test into an expected failure
STRICT_ENV = "SH_AUTO_APPROVE_STRICT"
# The variable that, at `0`, keeps `unittest`'s report free of color codes, `FORCE_COLOR` or not
COLORS_ENV = "PYTHON_COLORS"
# The one test module that loads the hook from `HOOK_ENV`
MODULE = "test_sh_auto_approve.py"
# The other hook's name in `SCRIPTS`, before `tempfile`'s random part
PREFIX = "_tests_against_"
# The words a result starts with when its run answered whether the tests pass
ANSWERS = ("ok", "failed")

# `-I` keeps this script's directory off `sys.path`
sys.path.insert(0, str(TOOLS))
import verdict_diff  # noqa: E402


def untracked(directory: Path) -> list[str]:
    """The files git doesn't track in ``directory``, ignored ones left out."""
    listed = subprocess.run(  # noqa: S603 - fixed arguments, the directory after `--`
        ["git", "status", "--porcelain", "--untracked-files=all", "--", directory],  # noqa: S607
        cwd=ROOT,
        env=tests_environment(None),
        capture_output=True,
        text=True,
        check=False,
    )
    if listed.returncode != 0:
        sys.exit(f"cannot list the untracked files in {directory}: {listed.stderr.strip()}")
    return [line[3:] for line in listed.stdout.splitlines() if line.startswith("?? ")]


def tests_environment(hook: Path | None) -> dict[str, str]:
    """The environment the tests run in, ``hook`` the one they load, if not the working copy's."""
    environment = {
        name: value
        for name, value in os.environ.items()
        if name not in {"GIT_DIR", "GIT_WORK_TREE", HOOK_ENV, STRICT_ENV}
    }
    environment[COLORS_ENV] = "0"
    if hook is not None:
        environment[HOOK_ENV] = str(hook)
    return environment


def result(stderr: str, returncode: int) -> str:
    """What a ``unittest`` run's stderr says of it, in one word or a few."""
    # `unittest` reports a module that fails to import as a test of its own, which `-k` keeps:
    # the traceback's last line, before the blank one that ends it, names the error
    unloaded = re.search(
        r"^ImportError: Failed to import test module: .*\n((?:.+\n)*)", stderr, re.MULTILINE
    )
    if unloaded is not None:
        error = unloaded.group(1).splitlines()[-1:] or ["no error named"]
        return f"cannot load the tests: {error[0]}"
    ran = re.search(r"^Ran ([0-9]+) tests?\b", stderr, re.MULTILINE)
    if ran is not None and ran.group(1) == "0":
        return "no test"
    endings = re.findall(r"^(OK|FAILED)(?: \((.*)\))?$", stderr, re.MULTILINE)
    if ran is not None and endings:
        word, listed = endings[-1]
        counts = dict(item.split("=", 1) for item in listed.split(", ") if "=" in item)
        if word == "FAILED":
            # Both counts first, then the others in `unittest`'s order
            counts = {"failures": "0", "errors": "0"} | counts
        listing = ", ".join(f"{name}={count}" for name, count in counts.items())
        if word == "FAILED":
            return f"failed ({listing})"
        if returncode == 0:
            return f"ok ({listing})" if listing else "ok"
    last = stderr.strip().splitlines()[-1:] or [f"exit {returncode}"]
    return f"unknown: {last[0]}"


def failures(stderr: str) -> list[str]:
    """Each failing test of a run, and each assertion message, as ``unittest`` names them."""
    return re.findall(r"^(?:FAIL|ERROR): .*$|^\w*(?:Error|Exception): .*$", stderr, re.MULTILINE)


def run(name: str, hook: Path | None) -> tuple[str, list[str]]:
    """Run the tests ``name`` selects against ``hook``, or the working copy's; their result."""
    # `-B`, as `make test` runs them: no bytecode next to the hooks in `plugin/`
    arguments = ["-B", "-m", "unittest", "discover", "-s", "tests", "-p", MODULE, "-k", name]
    ran = subprocess.run(  # noqa: S603 - the interpreter and fixed arguments, `name` to `-k`
        [sys.executable, *arguments],
        cwd=ROOT,
        env=tests_environment(hook),
        capture_output=True,
        text=True,
        check=False,
    )
    return result(ran.stderr, ran.returncode), failures(ran.stderr)


def main(argv: list[str] | None = None) -> int:
    """Print each name's result against both hooks."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    other = parser.add_mutually_exclusive_group(required=True)
    other.add_argument("--base", help="the git revision of the other hook, e.g. origin/main")
    other.add_argument("--before", type=Path, help="the other hook, as a file")
    parser.add_argument("--verbose", "-v", action="store_true", help="name each failing test")
    parser.add_argument("names", nargs="+", help="a test's name, or part of it, as for -k")
    args = parser.parse_args(argv)

    stray = untracked(SCRIPTS)
    if stray:
        sys.exit(f"{SCRIPTS} holds untracked files, which a local install would ship: {stray}")
    with tempfile.TemporaryDirectory() as scratch:
        if args.base is not None:
            source = verdict_diff.show(
                args.base, verdict_diff.HOOK_PATH, Path(scratch, "sh_auto_approve.py")
            )
        else:
            source = args.before
            if not source.is_file():
                sys.exit(f"--before names no file: {source}")
        text = source.read_bytes()
    with tempfile.NamedTemporaryFile(
        dir=SCRIPTS, prefix=PREFIX, suffix=".py", delete=False
    ) as stream:
        stream.write(text)
        other_hook = Path(stream.name)
    unanswered = False
    try:
        # `tempfile` makes it 0600, which skips the tests that exec the hook
        shutil.copymode(HOOK, other_hook)
        for name in args.names:
            working, working_failed = run(name, None)
            others, others_failed = run(name, other_hook)
            print(name, working, others, sep="\t", flush=True)
            unanswered |= not (working.startswith(ANSWERS) and others.startswith(ANSWERS))
            if args.verbose:
                for hook, lines in (("working copy", working_failed), ("other", others_failed)):
                    for line in lines:
                        print(f"{name}\t{hook}\t{line}", file=sys.stderr)
    finally:
        other_hook.unlink(missing_ok=True)
    return 1 if unanswered else 0


if __name__ == "__main__":
    sys.exit(main())
