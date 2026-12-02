"""`tools/transcript_calls.py` counts each session's matching Bash calls by how each was decided."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "transcript_calls.py"

SESSION = "3f2504e0-4f89-41d3-9a0c-0305e82c3301"
OTHER = "9b2c6d1e-0000-4000-8000-000000000000"
SAME_START = "3f2504e0-aaaa-4000-8000-000000000000"


def call(call_id: str | None, command: str, name: str = "Bash") -> dict:
    """An assistant entry with one tool call, with no id when ``call_id`` is None."""
    tool_input = {"command": command} if name == "Bash" else {"file_path": "/x"}
    block: dict = {"type": "tool_use", "name": name, "input": tool_input}
    if call_id is not None:
        block["id"] = call_id
    return {"type": "assistant", "message": {"role": "assistant", "content": [block]}}


def decided(decision: str, source: str, reason_type: str | None = None) -> dict:
    """A ``permissionDecision`` as Claude Code writes it."""
    written = {"decision": decision, "source": source}
    if reason_type is not None:
        written["reasonType"] = reason_type
    return written


def result(call_id: str | None, decision: dict | None) -> dict:
    """The user entry with a call's result, and Claude Code's decision on it unless None."""
    block: dict = {"type": "tool_result", "content": "ok"}
    if call_id is not None:
        block["tool_use_id"] = call_id
    entry: dict = {"type": "user", "message": {"role": "user", "content": [block]}}
    if decision is not None:
        entry["permissionDecision"] = decision
    return entry


def write(path: Path, *entries: dict, junk: str = "") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = [json.dumps(entry) for entry in entries]
    path.write_text("\n".join([*lines, junk]) + "\n", encoding="utf-8")


def tool(*args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-I", str(TOOL), *args],
        capture_output=True,
        text=True,
        check=False,
        env=env,
    )


def run(*args: str, env: dict[str, str] | None = None) -> list[str]:
    completed = tool(*args, env=env)
    if completed.returncode:
        raise AssertionError(completed.stderr)
    return completed.stdout.splitlines()


class CountsByDecision(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="transcript_calls_")
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.projects = self.root / "projects"
        write(
            self.projects / "-proj" / f"{SESSION}.jsonl",
            call("a", "make -s -C sub check"),
            result("a", decided("accept", "user_temporary")),
            call("b", "make -s check"),
            result("b", decided("accept", "hook", "hook")),
            call("c", "make -C sub lint"),
            call("d", "git status"),
            result("d", decided("accept", "config", "rule")),
            call("e", "make -C ignored", name="Read"),
            junk="{not json",
        )
        write(
            self.projects / "-proj" / SESSION / "subagents" / "agent-1.jsonl",
            call("f", "make -C sub test"),
            result("f", decided("accept", "user_temporary")),
        )
        write(
            self.projects / "-other" / f"{OTHER}.jsonl",
            call("g", "make -C x"),
            result("g", decided("accept", "config", "mode")),
        )

    def test_each_session_and_the_totals(self):
        self.assertEqual(
            run("^make( -s)? -C ", str(self.projects)),
            [
                f"{SESSION} unrecorded=1 user_temporary=2",
                f"{OTHER} config=1",
                "sessions 2 config=1 unrecorded=1 user_temporary=2",
            ],
        )

    def test_a_transcript_given_as_a_file(self):
        self.assertEqual(
            run("^make", str(self.projects / "-proj" / f"{SESSION}.jsonl")),
            [
                f"{SESSION} hook=1 unrecorded=1 user_temporary=1",
                "sessions 1 hook=1 unrecorded=1 user_temporary=1",
            ],
        )

    def test_no_match(self):
        self.assertEqual(run("^cd ", str(self.projects)), ["sessions 0"])

    def test_a_transcript_reached_through_two_paths_counts_once(self):
        self.assertEqual(
            run(
                "^make",
                str(self.projects),
                str(self.projects / "-proj"),
                str(self.projects / "-proj" / f"{SESSION}.jsonl"),
            ),
            run("^make", str(self.projects)),
        )

    def test_a_call_not_accepted_is_labeled_by_its_decision_too(self):
        tree = self.root / "rejects"
        write(
            tree / "-proj" / f"{SESSION}.jsonl",
            call("r1", "make deny-rule"),
            result("r1", decided("reject", "config", "rule")),
            call("r2", "make hook"),
            result("r2", decided("reject", "hook", "hook")),
            call("r3", "make refused"),
            result("r3", decided("reject", "user_reject")),
            call("r4", "make interrupted"),
            result("r4", decided("cancelled", "user_abort")),
            call("r5", "make always"),
            result("r5", decided("accept", "user_permanent")),
        )
        labels = "cancelled:user_abort=1 reject:config=1 reject:hook=1 reject:user_reject=1"
        self.assertEqual(
            run("^make", str(tree)),
            [f"{SESSION} {labels} user_permanent=1", f"sessions 1 {labels} user_permanent=1"],
        )

    def test_an_agent_nested_below_subagents_counts_under_its_session(self):
        """A workflow's agents sit in a run directory below ``subagents``, beside the run's
        journal, which is not a transcript.
        """
        tree = self.root / "nested"
        run_directory = tree / "-proj" / SESSION / "subagents" / "workflows" / "run-1"
        write(
            run_directory / "agent-a1b2c3d4e5.jsonl",
            call("n", "make n"),
            result("n", decided("accept", "config", "rule")),
        )
        write(
            run_directory / "journal.jsonl",
            call("j", "make j"),
            result("j", decided("accept", "config", "rule")),
        )
        self.assertEqual(run("^make", str(tree)), [f"{SESSION} config=1", "sessions 1 config=1"])

    def test_a_directory_named_subagents_above_the_transcripts_keeps_sessions_apart(self):
        """As with ``CLAUDE_CONFIG_DIR=<dir>/subagents``: only an agent's transcript takes its
        session from a ``subagents`` directory.
        """
        tree = self.root / "outer" / "subagents" / "projects"
        write(
            tree / "-proj" / f"{SESSION}.jsonl",
            call("u", "make u"),
            result("u", decided("accept", "config", "rule")),
        )
        write(
            tree / "-proj" / f"{OTHER}.jsonl",
            call("v", "make v"),
            result("v", decided("accept", "hook", "hook")),
        )
        write(
            tree / "-proj" / SESSION / "subagents" / "agent-1.jsonl",
            call("w", "make w"),
            result("w", decided("accept", "user_temporary")),
        )
        self.assertEqual(
            run("^make", str(tree)),
            [
                f"{SESSION} config=1 user_temporary=1",
                f"{OTHER} hook=1",
                "sessions 2 config=1 hook=1 user_temporary=1",
            ],
        )

    def test_a_call_copied_into_another_session_counts_once(self):
        """A session that copied another's history holds its calls, ids included."""
        tree = self.root / "copied"
        for session in (SESSION, OTHER):
            write(
                tree / "-proj" / f"{session}.jsonl",
                call("copied", "make once"),
                result("copied", decided("accept", "user_temporary")),
            )
        self.assertEqual(
            run("^make", str(tree)),
            [f"{SESSION} user_temporary=1", "sessions 1 user_temporary=1"],
        )

    def test_sessions_are_told_apart_by_their_whole_id(self):
        tree = self.root / "ids"
        write(
            tree / "-proj" / f"{SESSION}.jsonl",
            call("p", "make p"),
            result("p", decided("accept", "config", "rule")),
        )
        write(
            tree / "-proj" / f"{SAME_START}.jsonl",
            call("q", "make q"),
            result("q", decided("accept", "config", "rule")),
        )
        write(tree / "-proj" / "transcript.jsonl", call("r", "make r"))
        self.assertEqual(
            run("^make", str(tree)),
            [
                f"{SESSION} config=1",
                f"{SAME_START} config=1",
                "transcript unrecorded=1",
                "sessions 3 config=2 unrecorded=1",
            ],
        )

    def test_a_decision_without_a_source_or_a_call_without_an_id_is_unrecorded(self):
        tree = self.root / "unnamed"
        write(
            tree / "-proj" / f"{SESSION}.jsonl",
            call("s", "make s"),
            result("s", {"decision": "accept"}),
            call(None, "make t"),
            result(None, decided("accept", "user_temporary")),
        )
        self.assertEqual(
            run("^make", str(tree)),
            [f"{SESSION} unrecorded=2", "sessions 1 unrecorded=2"],
        )

    def test_by_default_where_claude_code_keeps_transcripts(self):
        config = self.root / "config"
        home = self.root / "home"
        write(
            config / "projects" / "-proj" / f"{SESSION}.jsonl",
            call("k", "make k"),
            result("k", decided("accept", "config", "rule")),
        )
        write(
            home / ".claude" / "projects" / "-proj" / f"{OTHER}.jsonl",
            call("h", "make h"),
            result("h", decided("accept", "hook", "hook")),
        )
        env = {name: value for name, value in os.environ.items() if name != "CLAUDE_CONFIG_DIR"}
        env["HOME"] = str(home)
        self.assertEqual(run("^make", env=env), [f"{OTHER} hook=1", "sessions 1 hook=1"])
        env["CLAUDE_CONFIG_DIR"] = str(config)
        self.assertEqual(run("^make", env=env), [f"{SESSION} config=1", "sessions 1 config=1"])

    def test_a_missing_path_or_a_bad_expression_is_a_usage_error(self):
        env = {name: value for name, value in os.environ.items() if name != "CLAUDE_CONFIG_DIR"}
        env["HOME"] = str(self.root / "no-home")
        cases = {
            "a missing path": (("^make", str(self.root / "nope")), None),
            "a missing default": (("^make",), env),
            "a bad expression": (("(", str(self.projects)), None),
        }
        for case, (args, case_env) in cases.items():
            with self.subTest(case):
                completed = tool(*args, env=case_env)
                self.assertEqual(completed.returncode, 2)
                self.assertNotIn("Traceback", completed.stderr)
                self.assertEqual(completed.stdout, "")


if __name__ == "__main__":
    unittest.main()
