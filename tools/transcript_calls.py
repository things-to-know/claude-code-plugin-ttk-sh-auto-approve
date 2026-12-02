#!/usr/bin/env python3
r"""Count the Bash calls of Claude Code transcripts whose command matches a regular expression.

For development only: this file is outside ``plugin/``, so it never ships. A retrospective
looks for an earlier occurrence of what a session met, such as a command that prompted, in every
transcript on the machine::

    python3 -I tools/transcript_calls.py '^make( -s)? -C ' [<transcript or directory> ...]

With no path it reads every transcript where Claude Code keeps them, in ``projects`` below
``$CLAUDE_CONFIG_DIR``, or else below ``~/.claude``. Below a ``subagents`` directory, at any depth,
only an agent's transcript, ``agent-*.jsonl``, is read, and its calls count under the session whose
``subagents`` it is. A call counts once, under the first transcript read that holds its id: a
session that copied another's history holds the same calls.

It prints one line per session that has a match, its id and its matching calls counted by how
Claude Code decided each, then a last line with the number of sessions and the totals. An accepted
call is labeled by its ``permissionDecision`` source:

- ``user_temporary``: allowed once at a prompt
- ``user_permanent``: allowed always at a prompt, and, as Claude Code describes it, each later call
  that answer allowed
- ``hook``: a ``PreToolUse`` hook allowed it; ``config``: Claude Code did, by a rule, its mode or
  the auto mode's classifier
- ``unrecorded``: the transcript holds no decision that names a source for it

In an SDK session, a rule of the session or of the user's own settings is labeled ``user_...`` as
well, where an interactive session labels every rule ``config``. Any other decision prefixes the
label, as in ``reject:config`` for a deny rule, ``reject:user_reject`` for a prompt refused, or
``cancelled:user_abort``; Claude Code 2.1.334 names a few more sources, for bad input or a wait
that something else ended.

The regular expression is searched in each command, as Python's ``re.search`` does. Only the
commands are read: nothing a call printed is.
"""

import argparse
import collections
import json
import os
import re
from collections.abc import Iterator
from pathlib import Path

ACCEPT = "accept"
SUBAGENTS = "subagents"
UNRECORDED = "unrecorded"


def default_root() -> Path:
    """Where Claude Code keeps transcripts: ``projects`` in its configuration directory."""
    return Path(os.environ.get("CLAUDE_CONFIG_DIR") or Path.home() / ".claude") / "projects"


def transcripts(paths: list[Path]) -> list[Path]:
    """The transcripts in ``paths``, each once: each file, and those below each directory.

    Below a ``subagents`` directory only an agent's transcript, ``agent-*.jsonl``, is one.
    """
    found: dict[Path, Path] = {}
    for path in paths:
        if not path.is_dir():
            found.setdefault(path.resolve(), path)
            continue
        for file in sorted(path.rglob("*.jsonl")):
            if SUBAGENTS not in file.relative_to(path).parts[:-1] or file.name.startswith("agent-"):
                found.setdefault(file.resolve(), file)
    return list(found.values())


def session_of(path: Path) -> str:
    """The session id: for an agent's transcript, that of the session its ``subagents`` is in."""
    if not path.name.startswith("agent-"):
        return path.stem
    parts = path.parts
    for index in range(len(parts) - 2, 0, -1):
        if parts[index] == SUBAGENTS:
            return parts[index - 1]
    return path.stem


def label(decision: object) -> str | None:
    """How Claude Code decided a call: the source, prefixed by any decision but an accept."""
    if not isinstance(decision, dict):
        return None
    source = decision.get("source")
    if not isinstance(source, str):
        return None
    verdict = decision.get("decision")
    if isinstance(verdict, str) and verdict != ACCEPT:
        return f"{verdict}:{source}"
    return source


def bash_calls(path: Path) -> Iterator[tuple[str | None, str, str]]:
    """Each Bash call in the transcript at ``path``: its id, its command, and how it was decided.

    A call without an id, or without a decision that names a source, is ``unrecorded``.
    """
    labels: dict[str, str] = {}
    calls: list[tuple[str | None, str]] = []
    with path.open(encoding="utf-8", errors="replace") as lines:
        for line in lines:
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(entry, dict):
                continue
            message = entry.get("message")
            content = message.get("content") if isinstance(message, dict) else None
            if not isinstance(content, list) or not content:
                continue
            decided = label(entry.get("permissionDecision"))
            result_of = content[0].get("tool_use_id") if isinstance(content[0], dict) else None
            if decided is not None and isinstance(result_of, str):
                labels[result_of] = decided
            if entry.get("type") != "assistant":
                continue
            for block in content:
                if not isinstance(block, dict):
                    continue
                if block.get("type") != "tool_use" or block.get("name") != "Bash":
                    continue
                arguments = block.get("input")
                command = arguments.get("command") if isinstance(arguments, dict) else None
                call_id = block.get("id")
                if isinstance(command, str):
                    calls.append((call_id if isinstance(call_id, str) else None, command))
    for call_id, command in calls:
        yield call_id, command, UNRECORDED if call_id is None else labels.get(call_id, UNRECORDED)


def count(pattern: re.Pattern[str], paths: list[Path]) -> dict[str, collections.Counter[str]]:
    """For each session with a match, its matching calls counted by how each was decided.

    A call counts once, under the first transcript read that holds its id.
    """
    sessions: dict[str, collections.Counter[str]] = collections.defaultdict(collections.Counter)
    seen: set[str] = set()
    for path in transcripts(paths):
        for call_id, command, decided in bash_calls(path):
            if call_id is not None:
                if call_id in seen:
                    continue
                seen.add(call_id)
            if pattern.search(command):
                sessions[session_of(path)][decided] += 1
    return dict(sessions)


def counts_text(counts: collections.Counter[str]) -> str:
    """``label=count`` pairs, by label."""
    return " ".join(f"{name}={n}" for name, n in sorted(counts.items()))


def main(argv: list[str] | None = None) -> int:
    """Print the counts per session, then the totals."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("pattern", help="a regular expression searched in each command")
    parser.add_argument(
        "paths",
        nargs="*",
        type=Path,
        help="transcripts or directories of them; by default Claude Code's, in projects below"
        " $CLAUDE_CONFIG_DIR, or else below ~/.claude",
    )
    args = parser.parse_args(argv)
    try:
        pattern = re.compile(args.pattern)
    except re.error as error:
        parser.error(f"not a regular expression: {error}")
    paths = args.paths or [default_root()]
    for path in paths:
        if not path.exists():
            parser.error(f"no such file or directory: {path}")
    sessions = count(pattern, paths)
    total: collections.Counter[str] = collections.Counter()
    for session, counts in sorted(sessions.items()):
        total.update(counts)
        print(session, counts_text(counts))
    print(f"sessions {len(sessions)} {counts_text(total)}".rstrip())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
