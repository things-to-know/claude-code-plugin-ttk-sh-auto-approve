#!/usr/bin/env python3
"""Approve read-only Bash commands that a permission rule cannot express.

A Claude Code ``PreToolUse`` hook. It reads the tool call on stdin and prints an ``allow``
decision when every command in it is provably read-only; otherwise it prints nothing,
falling through to the normal user confirmation prompt.

.. warning::

   The "Bash" tool is not always bash. Claude Code runs the command in the operator's login
   shell when that is bash or zsh -- zsh is the macOS default -- or in the one
   ``CLAUDE_CODE_SHELL`` names. The aliases and functions of the operator's shell startup file
   apply as well, e.g. ``grep`` may be ``grep --color=auto ...``.

Under zsh the command is wrapped as
``zsh -c 'source <snapshot>; setopt NO_EXTENDED_GLOB NO_BARE_GLOB_QUAL; ... eval <command>'``.
This module reads a program name as the program itself, and cannot see an alias that makes it write.

Sources: ``CLAUDE_CODE_SHELL`` in https://code.claude.com/docs/en/env-vars, and "Bash tool
behavior" in https://code.claude.com/docs/en/tools-reference. The wrapper is observed, not
documented: ``ps -o args= -p $$`` run through the Bash tool prints it, options included.

Thus, every rule here has to hold under both grammars. Decisions for this hook:

- The grammar modeled is bash's
- What only zsh expands is refused wherever it is spelled. Examples:
  - ``${(e)x}``
  - ``$~x``
  - glob qualifiers
  - ``=(...)``, and ``=ls`` for the path of ``ls``
  - ``echo`` interpreting escapes without ``-e``
  - ``printf '%d'`` evaluating its argument

A command is approved when every simple command in it clears one of two tiers:

    1. nothing in it can write a file, change a resource, or run a program this
        module did not read; or
    2. the module has no reading of it at all, and the operator's own rules in
        ``.claude/settings.json`` and ``.claude/settings.local.json`` already allow that
        exact command text, in a session where Claude Code applies those files
        (``_sources_in_force``).

Tier 1 accepts two writes that the command does not choose, both by a ``git ls-remote`` or
``git remote show`` that reaches its remote: git hands the credential back to the credential
helper, which may store it again, and ssh may record a host key it has not seen. See
``_check_git_ls_remote``. To learn which URL such a command reaches, the module runs
``git ls-remote --get-url``, which contacts nothing; see ``_check_git_remote_reach``. And
before it approves any ``git`` command it asks git which config keys the repository sets and
where its hooks are, since either can name a program a read runs; see ``_check_git_repository``.

Tier 1 is a superset of the host's own built-in read-only set, because a pipeline is only
useful if ``cut``, ``printf``, ``sort`` and ``tr`` are reachable inside it. It reads the
``gh api`` GETs and GraphQL queries (``_check_gh_graphql``), and flag by flag the ``gh``
subcommands ``GH_READ_SPECS`` lists: ``pr view|list|diff|checks``, ``run list|view``,
``issue view|list``, ``repo view`` and ``search issues|prs``. It refuses a ``--jq`` that reads
the environment on every ``gh`` subcommand. It also reads a ``curl`` GET of one URL on a site
the project's ``WebFetch(domain:HOST)`` allow rules list (``_check_curl``): the one approval
that makes a network call.

Tier 2 grants nothing new: each of those commands is one Claude Code would run with no
prompt if it stood on its own, and the host already requires every sub-command of a
compound to match a rule independently. What it fixes is the pipeline that loses its
grant because one filter in the middle -- a ``sed`` stripping ANSI escapes from a help page
-- has no rule of its own. It is bounded in the one direction that matters: an allow rule
may supply a program this module has never heard of, and may never overrule a validator
that read the command and found a write. ``NoOpinion`` is where that line is drawn, and a
deny rule refuses whatever else would have approved.

Hardened against:
- Shlex/Bash grammar discrepancies (comments, newlines, punctuation gluing)
- Command substitution whose body or position cannot be vouched for, and every other
    spelling of it: backticks, process substitution, the Bash 5.3 ``${ ...; }`` forms
- Dynamic linker/environment variable injection (LD_PRELOAD, PATH, BASH_ENV, etc.)
- Program path spoofing: a non-bare executable other than the system's ``grep`` and ``find``,
    and a program name that is quoted, escaped or expanded rather than written
- Embedded DSL exploits in ``sed``, ``awk``, ``gawk``, including ``@include`` inside the program
- Parameter-shifting bypasses and mutating subcommands in ``git``, ``aws``, and ``gcloud``, plus the
    flags that move where a call goes or who it goes as (``--endpoint-url``, ``--git-dir``,
    ``--configuration``, ``--cli-input-json``)
- A writing flag the shell supplies: bundled behind another short option (``sed -ni``,
    ``sort -uo``), or produced by an expansion in the word itself
- An assignment with no ``=`` to find: ``printf -v``, and ``${name:=value}``
- An unquoted glob given to a program with a validator, which can expand into a flag, a
    program text or an extra operand, and non-terminating commands

Quoting is resolved before the command reaches the lexer, by ``_scan``. That is not a
detail: ``posix=True`` strips quotes and returns a token identical to an unquoted one, so
without it every ``>`` in an ``awk`` comparison and every ``|`` closing a ``sed`` script reads as
syntax, and everyday idioms are refused for characters they only contain. What the lexer
sees has nothing quoted left in it, so a ``>`` that survives is one bash will act on.

Why it exists: an allow rule matches the literal command text, so it can never cover a
command the shell builds at runtime. For example:

    for p in $(gcloud projects list --format='value(projectId)');
        do gcloud projects get-iam-policy "${p}-x";
    done

has no text to match and prompts every time, however many rules are added.
This hook reads the whole command instead and decides on what it does.

Requires Python ``MINIMUM_PYTHON`` or later on Linux or macOS. Anywhere else it stays silent,
which is the same as not being installed: every command prompts.

Wiring: ``hooks/hooks.json`` in the plugin runs ``python3 -I`` on this file for every Bash
tool call. Test it by hand from the repository root with the payload Claude Code sends:

    echo '{"tool_name":"Bash","tool_input":{"command":"wc -l README.md"}}' \
        | CLAUDE_PROJECT_DIR="$PWD" python3 -I plugin/scripts/sh_auto_approve.py

``tests/`` holds the cases that pin the behavior down.
"""

from __future__ import annotations

import copy
import functools
import itertools
import json
import math
import os
import re
import shlex
import sys
import unicodedata
from collections.abc import Callable, Container, Iterable, Iterator
from pathlib import Path
from stat import S_ISDIR, S_ISLNK, S_ISREG
from typing import NamedTuple, NoReturn

# Maximum command length inspected before defaulting to user prompt (matches host caution)
HOST_COMMAND_LENGTH_CAP = 10_000

# Where this module is supported. Anywhere else it stays silent, so every command prompts as
# if the hook were not installed: the shells and tools it models are the ones found here,
# and an older interpreter is one nobody has run the tests on.
MINIMUM_PYTHON = (3, 12)
SUPPORTED_PLATFORMS = ("linux", "darwin")

# The project the session works in:
# - What a `cd` is measured against
# - What a reader may read inside
# - Where the settings files are read from
# `main` sets it per call with `_project_root`, since a plugin's copy of this file sits in a cache
# that belongs to no project. The value here is where the file sits in its own repository,
# `plugin/scripts/` being two levels below the root, which is what the tests import it against.
REPO_ROOT = Path(__file__).resolve().parents[2]

# Set by Claude Code for hooks: the directory the session was started in, which a later `cd`
# does not move.
PROJECT_DIR_ENV = "CLAUDE_PROJECT_DIR"

# Where the operator's own rules live, and the variable a test points somewhere else. An
# empty value turns the second tier off, which is how the classifier is exercised alone. While
# it is set, the user's `Read()` allow rules grant nothing either (`_read_rule_grants`).
SETTINGS_ENV = "SH_AUTO_APPROVE_SETTINGS"
SETTINGS_FILES = (".claude/settings.json", ".claude/settings.local.json")

# A settings file larger than this is not one anyone wrote, and reading it costs the Bash call
# it was supposed to approve. A hand-written one is a few KB, so the cap is some tens of times
# that and still small enough to read on every call.
SETTINGS_SIZE_CAP = 256 * 1024

# Claude Code applies a project's settings file only in a session that loaded the file's setting
# source, and only in a workspace it has a trust record for (`_sources_in_force`). The source of
# each file, by the name `--setting-sources` gives it, and every source that flag names:
SETTING_SOURCE_OF = {".claude/settings.json": "project", ".claude/settings.local.json": "local"}
SETTING_SOURCES = frozenset({"user", "project", "local"})
# The source of the user's own settings file, whose `Read()` allow rules Claude Code applies in
# any workspace, trusted or not (`_users_grants_apply`)
USER_SETTING_SOURCE = "user"
SETTING_SOURCES_FLAG = "--setting-sources"

# Claude Code's process id, which it sets for the processes it starts. This hook is one, so its
# parent process is Claude Code, whose command line holds `--setting-sources`.
CLAUDE_PID_ENV = "CLAUDE_PID"

# While the first is set, Claude Code counts no trust record; while the second is, it keeps its
# global config, where the trust records are, in a file of another name
IGNORE_TRUST_ENV = "CLAUDE_CODE_IGNORE_PERSISTED_TRUST"
CUSTOM_OAUTH_ENV = "CLAUDE_CODE_CUSTOM_OAUTH_URL"

# Claude Code's global config is `.claude.json` in this directory, or else in the home directory.
# It grows with every project a session ran in: one with 30 projects is about 160 KB.
CONFIG_DIR_ENV = "CLAUDE_CONFIG_DIR"
GLOBAL_CONFIG_SIZE_CAP = 32 * 1024 * 1024

# The `.git` file of a worktree, and the `commondir` and `gitdir` files git writes for one, hold a
# single path, in which a control character is not one git wrote
GIT_POINTER_SIZE_CAP = 4096
GIT_POINTER_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
# A `commondir` or `.git` file `_git_file_as_git_reads` reads whole: past it, git still reads one
GIT_FILE_SIZE_CAP = 4 * GIT_POINTER_SIZE_CAP

# How long `ps` may take to print Claude Code's command line on macOS, where there is no /proc
PARENT_COMMAND_LINE_TIMEOUT = 5.0

# Base programs that only ever read. Must be invoked by bare name (no slashes), except the system's
# `grep` by its path (`SYSTEM_PROGRAM_PATHS`).
READ_ONLY = {
    "basename",
    "cat",
    "cmp",
    "column",
    "comm",
    "cut",
    "diff",
    "dirname",
    "du",
    "echo",
    "egrep",
    "false",
    "fgrep",
    "grep",
    "head",
    "id",
    "join",
    "jq",
    "ls",
    "md5sum",
    "nl",
    "od",
    "paste",
    "printf",
    "pwd",
    "readlink",
    "realpath",
    "rev",
    "shasum",
    "sha1sum",
    "sha256sum",
    "stat",
    "tac",
    "tail",
    "test",
    "tr",
    "true",
    "uname",
    "wc",
    "which",
    "whoami",
}

# Shell control structure keywords that can precede a simple command
STRUCTURE = {
    "do",
    "done",
    "elif",
    "else",
    "esac",
    "fi",
    "if",
    "then",
    "time",
    "until",
    "while",
    "{",
    "}",
    "!",
    "[[",
    "]]",
}

# Head keywords that introduce a loop variable list
WORD_LIST_HEADS = {"for"}

# zsh 5.9's reserved words, as its `$reswords` lists them. After a `for` header's first name,
# zsh ends the names at one and, under SHORT_LOOPS, on by default, starts the loop's body with
# it: `for p time touch x` runs `time touch x` once for each positional parameter
ZSH_RESERVED_WORDS = {
    "!",
    "[[",
    "{",
    "}",
    "case",
    "coproc",
    "declare",
    "do",
    "done",
    "elif",
    "else",
    "end",
    "esac",
    "export",
    "fi",
    "float",
    "for",
    "foreach",
    "function",
    "if",
    "integer",
    "local",
    "nocorrect",
    "readonly",
    "repeat",
    "select",
    "then",
    "time",
    "typeset",
    "until",
    "while",
}

# Exactly recognized shell separators
SEPARATORS = {";", "|", "&&", "||", "&", "|&", "\n"}

# Shell punctuation characters handled by punctuation_chars=True
PUNCTUATION_CHARS = set("();<>|&")

# Stream redirections that safely discard or merge output streams without file creation
SAFE_REDIRECTS = re.compile(
    r"(?<![^\s;|&(])(?:[12]?>&[12]|&>\s*/dev/null|[12]?>\s*/dev/null|<\s*/dev/null)"
    r"(?=[\s;|&)]|$)"
)

# Reading a file through `<` is a read. The target is left in the reduced command when it
# is literal and is a placeholder when it is quoted; either way nothing is created. The
# forms this must not swallow are `<<`, `<<<`, `<&` and `2<`, each of which fails the
# character class or the lookbehind and stays punctuation for `_segments` to refuse.
FILE_INPUT_REDIRECT = re.compile(r"(?<![^\s;|&(])<\s*([^\s;|&()<>]+)(?=[\s;|&)]|$)")

# A redirection whose target uses a variable, as in `> "$s/x"`, `2> $s/err` and `< $f`, in the
# shapes `_scratch_redirect` and `FILE_INPUT_REDIRECT` read a target written out in, a single
# digit before the `>` included (#94): `_classify_with` reads its target once it knows the values
# the command binds (#128), and refuses the command outright where it can't place it. Until then,
# `REDIRECTION_MARK` and its index in the command's list of them stand in its place, a word of
# their own: `_unsettled_names` reads the target as a word that uses its names where it stands.
SPLICED_REDIRECTION = re.compile(
    r"(?<![^\s;|&(])(?P<operator>(?:&|[0-9])?>>?|<)\s*(?P<target>[^\s;|&()<>]+)(?=[\s;|&)]|$)"
)
REDIRECTION_MARK = "\x06"
REDIRECTION_WORD = re.compile(r"\x06(\d+)\x06")

# What a spliced redirection's target may hold, in its text and in each value it splices: no
# character either shell splits a word at, matches against the directory or expands, under any
# option a startup file can set, such as `GLOB_SUBST`, which matches a value's `*` and expands its
# `~` and a leading `=`. And no `:`, which zsh reads after an unbraced name as a modifier: `$s:h`
# is the directory that holds `$s`.
SPLICED_TARGET_TEXT = re.compile(r"[A-Za-z0-9._@%+,/-]*")

# A socket the shell opens itself, with no program involved. `cat /dev/tcp/h/p` is egress
# spelled as a read, so the path is refused wherever it appears rather than per-program.
NETWORK_DEVICE = re.compile(r"/dev/(?:tcp|udp)/")

# Output is not inert:
# - A terminal acts on an escape sequence
# - OSC 52 writes the clipboard
# - OSC 8 turns any text into a link
# - Some terminals report their title back as input
# A raw ESC or C1 control byte has no business in a command, so it is refused anywhere.
# Spelled out, `\033` is only text until `echo` or `printf` interprets it (zsh's `echo` does
# without `-e`), so a spelling is refused in what either is given, and so is any value either
# expands when the command spells one somewhere, since that value may be the escape.
# Elsewhere it is left alone: `sed 's/\x1b\[[0-9;]*m//g'` is how a help page loses its colors.
TERMINAL_CONTROL_BYTE = re.compile("[\x1b\x9b\x9d]")
TERMINAL_CONTROL_SPELLED = re.compile(
    r"\\(?:0{0,2}33|0{0,2}23[35]|x1[bB]|x9[bBdD]|[uU]0*(?:1[bB]|9[bBdD])|[eE])"
)
INTERPRETS_ESCAPES = ("echo", "printf")

# Claude Code gives each session a scratch directory, tells the model to use it, and names it in
# the hook payload as `scratchpad_dir`, from Claude Code 2.1.257 on. Writes that land inside it
# are contained: the directory sits under the system temp directory, outside the project, and
# is this session's alone, so no other session's scratchpad is in reach. Its files last as long
# as the session's transcript. No setting names one instead: a directory named for every session
# would be one they all share, where one session could rewrite a script another is about to run.
# A path is in it only while it stays there once each link in it is resolved: a link in the
# scratchpad may lead anywhere, such as one a `git worktree add` checks out
# (`_resolves_into_scratch`).

# One path component that is not `..`, spelled only in characters the shell passes through
# untouched. Without the lookahead the trailing `(?:/COMPONENT)+` happily matches
# `scratchpad/../../escape.txt`; without the character class it matches a quoted
# `"../../x"` (a placeholder by now), a `$d` the shell fills in, and a `..*` the shell globs,
# each of which lands wherever it likes.
SCRATCH_COMPONENT = r"(?:/(?!\.\.?(?:/|$|[\s;|&)]))[A-Za-z0-9._@%+=,-]+)"
# A `scratchpad_dir` the hook can match as the shell reads it: absolute and normalized, every
# component spelled in `SCRATCH_COMPONENT`'s characters. One of any other shape gets no
# scratchpad, since the shell would read the same text as another path: it ends the target of
# `> /tmp/a b/scratchpad/x` at the space, and so writes `/tmp/a`.
SCRATCH_DIRECTORY = re.compile(SCRATCH_COMPONENT + "+")

# --------------------------------------------------------------------------------------
# Read scope
#
# Reading is what this module approves, and under a poisoned prompt the read is the attack:
# a credential printed to stdout lands in Claude's context, where the injected instruction
# is waiting for it. Two layers keep a read where it belongs.
#
# Layer B refuses a short list of known credential stores wherever their path appears -- any
# word of any command, before the operator tier is consulted -- because a program the module
# cannot read can still be told to open one: `shellcheck ~/.aws/credentials` echoes the
# lines it flags, `dig -f FILE` reads its queries from a file, and both pass on an operator
# rule. It is a denylist and is fragile the way denylists are, so it is the backstop and not
# the boundary.
#
# Layer A is the boundary, for the readers this module knows: a file operand must resolve
# inside the project, an `additionalDirectories` entry of the project's settings files
# (`_read_roots`), a directory or file one of their `Read()` allow rules, or one of the user's,
# names and no `Read()` deny or ask rule withholds (`_read_rule_grants`), or this session's
# scratch directory. The same roots bound where `git -C` may point, and the files a git read
# subcommand opens (`_git_file_operands`). Anything else, and anything the module cannot
# resolve, is not this module's to approve and falls through to the operator's own rules.
# --------------------------------------------------------------------------------------

# Relative to the home directory. Each is a directory or file whose contents are a secret or
# hand one out: cloud and VCS credentials, key material, package-registry tokens, database
# passwords, Claude Code's own credentials, and the shell histories that hold whatever was
# typed on a command line.
# TODO(decision): this hook only ever allows or stays silent, so refusing a credential read
# here stops the hook from approving it -- it does not stop Claude Code. `cat` is in Claude
# Code's built-in read-only set and runs without a prompt, and a native allow rule such as
# `Bash(shellcheck *)` approves its program whatever path it is given. What blocks the read:
#   * native `Read()` deny rules (evaluated even when a hook says allow), e.g. in
#     ~/.claude/settings.json: ~/.aws/sso/cache, ~/.aws/cli/cache, ~/.ssh/**,
#     ~/.config/gh, ~/.config/op, ~/.docker/config.json, ~/.terraform.d/credentials.tfrc.json,
#     ~/.pgpass, ~/.git-credentials, ~/.claude/.credentials.json, ~/.zsh_history
#   * narrowing broad native allow rules, such as `Bash(shellcheck *)`, `Bash(dig *)`,
#     `Bash(git log *)` or `Bash(git diff *)`
#   * or flipping this module's allow-or-silent invariant so layer B emits `deny`, which
#     the tests currently forbid
# TODO(option): read the operator's own `Read()` deny rules from all four settings files and
# refuse any operand that matches them, instead of keeping a second list here. They are read
# already, from the project's, the user's and the managed settings, but only to withhold what a
# `Read()` allow rule grants (`_read_rule_grants`), not as Layer B.
# TODO(verify): which programs Claude Code's native Read-deny matcher recognizes beyond the
# documented cat/head/tail/sed/tee. Probe: deny `Read(~/deny-probe/**)`, place a junk file
# there, and ask Claude to read it with jq, sort, diff, wc and grep.
CREDENTIAL_HOME_PATHS = (
    ".aws",
    ".ssh",
    ".gnupg",
    ".kube",
    ".azure",
    ".docker/config.json",
    ".config/gcloud",
    ".config/gh",
    ".config/op",
    ".config/hub",
    ".netrc",
    ".git-credentials",
    ".npmrc",
    ".pypirc",
    ".vault-token",
    ".pgpass",
    ".my.cnf",
    ".terraform.d/credentials.tfrc.json",
    ".claude/.credentials.json",
    ".claude.json",
    ".bash_history",
    ".zsh_history",
    ".psql_history",
    ".mysql_history",
    ".python_history",
    ".node_repl_history",
    ".lesshst",
)

# Absolute. `/root` is another user's home; the rest hold system credentials.
CREDENTIAL_SYSTEM_PATHS = ("/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/root")

# Claude Code's own credentials, in the directory `CLAUDE_CONFIG_DIR` (`CONFIG_DIR_ENV`) names:
# where it names one, Claude Code keeps them there rather than where `CREDENTIAL_HOME_PATHS`
# names them, in `~/.claude` and the home directory (`_config_dir_secrets`)
CONFIG_DIR_SECRETS = (".credentials.json", ".claude.json")

# A process's environment and memory, or one of its threads'. `/proc/self/environ` is the hook's
# own environment, which is where the session's tokens live.
PROCESS_SECRETS = re.compile(
    r"^/proc/(?:self|thread-self|\d+)/(?:task/\d+/)?(?:environ|mem|cmdline|auxv)\b"
)

# Paths that read nothing from disk.
DEVICE_READS = frozenset({"/dev/null", "/dev/stdin", "/dev/stdout", "/dev/stderr"})

# A redirection operator glued to its target, as in `2>~/x` or `<~/x`.
REDIRECTION_PREFIX = re.compile(r"^[0-9]*[<>&|]+")

# Characters after which a path's final text is left for the shell to decide.
PATH_SPECIAL = re.compile(r"[$*?\[{`]")

# The working directory Claude Code reports in the hook payload. Set by `main()`; when it is
# set, a relative operand must be in scope from there too.
_SESSION_CWD: str | None = None

# The `scratchpad_dir` of the hook payload. Set by `main()`; the scratchpad in reach is that
# directory, and none is while it is unset. See `_scratch_directory`.
_SCRATCHPAD_DIR: str | None = None

# The symbolic and hard links an `ln` in the command being classified makes: where each will be,
# with each parent directory resolved, mapped to the absolute paths it may lead to. Set by
# `_classify` for each command, and read by `_resolutions`; see `_record_planned_links`.
_PLANNED_LINKS: dict[str, set[str]] = {}

# Whether the command being classified writes into this session's scratchpad, where it may build
# a repository git then runs in: see `_check_git_beside_a_scratch_write`. Set by `_classify` for
# each command, and by each write this module approves there as it reads it.
_WRITES_SCRATCH = False
# Whether `_check_git_repository` asked git while `_WRITES_SCRATCH` was still False, in the pass
# `_classify` is reading: only then does a write it finds later have the command read again.
_GIT_ASKED_UNWRITTEN = False

# The setting sources the session loaded. `main()` sets it to None, so the first call that needs
# it reads them from Claude Code's command line, once for this and `_UNSEEN_RULES`
# (`_read_command_line`). In process, as `tools/explain.py` runs the module, it is every source,
# as in a session started without `--setting-sources`.
_SETTING_SOURCES: frozenset[str] | None = SETTING_SOURCES

# Variable assignment matching
ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\+?=")

# `${var@P}` expands its value as a prompt string, and prompt expansion performs command
# substitution, so the payload need never contain `$(` itself. `${arr[@]}` is not this:
# a transformation is an `@` followed by an operator letter, not by `]`.
PARAMETER_TRANSFORM = re.compile(r"\$\{[^{}]*@[A-Za-z]")

# `${name=value}` and `${name:=value}` assign as a side effect of being expanded, so a command
# that only prints can still hand the next one a writing flag, or a new `PATH`.
# The other `${name:X...}` operators substitute without assigning and must not match:
# only `=`, optionally preceded by the `:` that also tests for empty, is an assignment.
PARAMETER_ASSIGN = re.compile(r"\$\{[A-Za-z_][A-Za-z0-9_]*(?:\[[^]{}]*\])?:?=")

# Arithmetic evaluates a variable's *value* as an expression, and an array subscript in that
# value runs the command substitution inside it: `x='a[$(touch PWNED)]'; echo $((x))` writes
# in bash and in zsh. So every place the shell evaluates arithmetic on something the module
# did not read is refused -- `$((...))` naming a variable (in `_skip_arithmetic`), `$[...]`,
# a subscript or a `${name:offset}` that is not a literal integer, and `${!name}`, which
# evaluates a subscript in the name it looks up. `[@]`, `[*]`, `[3]`, `${x:0:8}` and the
# `${!arr[@]}` key listing evaluate nothing and stay approved.
PARAM_NAME = r"(?:[A-Za-z_][A-Za-z0-9_]*|\d+|[@*#?$!-])"
ARITHMETIC_BRACKET = re.compile(r"\$\[")
SUBSCRIPT = re.compile(
    r"\$\{[#+]?[A-Za-z_][A-Za-z0-9_]*\[(?!(?:[@*]|-?\d+)\])"
    r"|\$[A-Za-z_][A-Za-z0-9_]*\[(?!(?:[@*]|-?\d+)\])"
)
SUBSTRING = re.compile(
    r"\$\{#?" + PARAM_NAME + r"(?:\[(?:[@*]|-?\d+)\])?:"
    r"(?![-=+?]|\s*-?\d+\s*(?::\s*-?\d+\s*)?\})"
)
INDIRECT = re.compile(r"\$\{!(?![A-Za-z_][A-Za-z0-9_]*(?:\[[@*]\]|[@*])\})")

# zsh is one of the 2 shells Claude Code runs these commands in (see the module docstring), and it
# has expansions bash does not. `${(e)x}` re-expands the value -- command substitution included --
# and any `${(...)` flag set is refused rather than read letter by letter. `${~x}` and `$~x`
# turn the value into a glob, and a zsh glob qualifier `*(e:cmd:)` runs a command.
ZSH_PARAMETER_FLAGS = re.compile(r"\$\{\s*\(")
ZSH_GLOB_SUBST = re.compile(r"\$\{?~")
# zsh's braces with no name in front of an operator, as `${:-word}`, which gives the word, and
# `${:+word}`, which gives nothing, behind the `=`, `^` and `~` flags too: the zsh 5.9 manual says
# that in `${name:-word}`, "name may be omitted, in which case word is always substituted". bash
# rejects them as a bad substitution, so the readers, which read the word as bash does, never
# place it, and zsh expands a `~` or an `=cmd` the word leaves. By then a quoted name, as in
# `${"":-word}`, or a command's output, as in `${$(true):-word}`, is a placeholder (`_scan`), and
# zsh takes an empty one for no name. `${#:-word}` is bash's `$#` with a default, and zsh's length
# of the word: a number in both.
ZSH_NAMELESS_PARAMETER = re.compile(r"\$\{(?:[=^~]|\x01\d+\x01)*:")

# A `printf` conversion: `%%`, or a position (`%1$d`), flags, a width and a precision, each a
# number or a `*` that takes it from an operand (`%*s`, `%.*f`, `%*2$d`), length modifiers, and
# the conversion letter. zsh evaluates as arithmetic the operand of a numeric letter, and of
# each `*`. No letter, at the end of the format, is read as unknown.
PRINTF_CONVERSION = re.compile(
    r"%(?:%|(\d+\$)?[-+ #0']*(\*(\d+\$)?|\d+)?(?:\.(\*(\d+\$)?|\d*))?[hlLjzt]*(.)?)", re.DOTALL
)
PRINTF_NUMERIC_LETTERS = frozenset("diouxXeEfFgGaA")
PRINTF_TEXT_LETTERS = frozenset("sbqc")

# A field wider than this is not alignment:
# - `printf '%099999999d' 1` allocates 100 MB and prints them into Claude's context
# - `find -printf` takes the same widths
# A `*` takes the width from an argument, so a number above the cap is refused beside one.
PRINTF_WIDTH_CAP = 1000
PRINTF_WIDTH = re.compile(r"%[-+ #0']*(\d+)?(?:\.(\d+))?")
PRINTF_STAR = re.compile(r"%[-+ #0']*\d*\.?\*")
# A number spelled out, in the forms zsh's arithmetic reads as a constant: an integer, or a
# decimal for `%e`, `%f` and `%g`. Anything else is an expression zsh evaluates, and a name, a
# subscript or a `base#` prefix can run a command: `printf '%d' 'path[`cmd`1]'` runs `cmd`.
PRINTF_NUMBER_ARGUMENT = re.compile(r"[-+]?(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?")

# Text that is parameter expansions and nothing else, so that the shell supplies all of it.
# `$(` never survives the scan, so only the parameter forms are here.
EXPANSION_ONLY = re.compile(r"(?:\$[A-Za-z_][A-Za-z0-9_]*|\$\{[^{}]*\}|\$[0-9@*#?$!-])+")

# Bash opens a socket for a path under these, with no program involved. Only a redirection
# reaches them, and a redirection is refused already -- but a word that names one has no reading
# other than the one bash would give it.
# TODO: `PSEUDO_DEVICE` and `NETWORK_DEVICE` are the same pattern from the two sides of a
# merge. Keep `NETWORK_DEVICE`, whose check in `_classify` also sees redirect targets, and
# drop this one with its loop in `_check_command`.
PSEUDO_DEVICE = re.compile(r"/dev/(?:tcp|udp)/")

# The Bash 5.3 substitution forms, which spell no `$(` of their own.
BRACE_SUBSTITUTION = re.compile(r"\$\{\s*\||\$\{\s+[a-zA-Z0-9_]")

# The scanner below rewrites every quoted span, escape and command substitution to a placeholder
# of this shape, so that what reaches the lexer is unquoted shell syntax and nothing else.
# `\x01` is not a character a command can contain: one that does is refused rather than rewritten,
# so a placeholder can never be forged from the command text.
PLACEHOLDER_MARK = "\x01"
PLACEHOLDER = re.compile(r"\x01(\d+)\x01")

# A part is inert text, text the shell will still expand, or a command to run. The middle
# one exists because `"${x@P}"` is not a substitution the scanner can extract and is not
# inert either: what is quoted there is the `"`, and the expansion inside it runs anyway.
LITERAL = "literal"
DOUBLE_QUOTED = "double-quoted"
SUBSTITUTION = "substitution"
PROCESS_SUBSTITUTION = "process-substitution"
# An arithmetic expansion, which `_skip_arithmetic` lets through only when it names no variable
# and expands nothing. It stands in as `0`, as a literal would, but is a kind of its own so that
# a validator reading each word whole can tell that the shell computes this one: see
# `_rewritten_words`.
ARITHMETIC = "arithmetic"

# Both substitution kinds run a command; `RUNS_A_COMMAND` is what must be recursed into,
# refused in a program-name position, and counted as work that was inspected.
RUNS_A_COMMAND = (SUBSTITUTION, PROCESS_SUBSTITUTION)

# What a substitution contributes to the word it sits in. A value the module never read
# cannot be argued about, so it must be text no validator can mistake for permission.
SUBSTITUTION_MARKER = "__substitution__"

# `$( $( ... ) )` is legal and pointless. The cap bounds the recursion rather than
# the nesting anyone writes.
MAX_SUBSTITUTION_DEPTH = 4

# Dangerous environment variables that must never be set (bare or prefix)
DANGEROUS_ENV_VARS = {
    "PATH",
    "BASH_ENV",
    "ENV",
    "CDPATH",
    "IFS",
    "SHELLOPTS",
    "BASHOPTS",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "GIT_EXTERNAL_DIFF",
    "GIT_CONFIG",
    "GIT_EXEC_PATH",
    "PYTHONPATH",
    "PYTHONHOME",
    "PERL5LIB",
    "RUBYLIB",
    "NODE_OPTIONS",
    "AWS_CONFIG_FILE",
    "CLOUDSDK_CONFIG",
    # Where a later command in the same session sends its traffic, and what it will
    # trust when it gets there. These are the ones normally spelled in lower case, and
    # the membership test upper-cases the name, so both spellings are covered.
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "FTP_PROXY",
    "NO_PROXY",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "CURL_CA_BUNDLE",
    "REQUESTS_CA_BUNDLE",
    "NODE_EXTRA_CA_CERTS",
    # Where a later command looks for its configuration, and what runs before it
    "HOME",
    "TMPDIR",
    "PROMPT_COMMAND",
    "GLIBC_TUNABLES",
    "GCONV_PATH",
    "LOCPATH",
    # Where zsh loads a module from, and it loads some on demand: expanding `$commands` loads
    # `zsh/parameter`. zsh ties it to `module_path`, which the upper-casing covers
    "MODULE_PATH",
    # Names under which zsh holds another value than the one a command binds: the first 3
    # characters for `histchars`, so `envx` is `env`, and the last pipeline's statuses for
    # `pipestatus`. The hook would read the value as bound
    "HISTCHARS",
    "PIPESTATUS",
}

# `aws` read operations pattern
AWS_READ_OP = re.compile(r"^(?:describe|get|list|lookup|search|batch-get|help)\b|^help$")

# `aws` global options that take an argument (to avoid positional shift)
AWS_GLOBAL_OPTS_WITH_ARG = {
    "--profile",
    "--region",
    "--output",
    "--color",
    "--query",
    "--cli-read-timeout",
    "--cli-connect-timeout",
    "--user-agent",
}

# `aws` global options that decide where a signed request goes, what it will trust when it
# arrives, or what the argument list even is. A read verb is still a read; the credential
# it is read with is the operator's, and `--cli-input-json` replaces every other argument
# from a file this module never opened, so the verb it checked is not the verb that runs.
AWS_BLOCKED_OPTS = (
    "--endpoint-url",
    "--ca-bundle",
    "--no-verify-ssl",
    "--cli-input-json",
    "--cli-input-yaml",
)

# Options blocked for one service
AWS_BLOCKED_SERVICE_OPTS = {
    "ssm": (
        # Makes every `ssm get-parameter*` print a `SecureString` in plain text, and a Secrets
        # Manager secret too (read through the reserved `/aws/reference/secretsmanager/` path).
        # Without it, the same reads return ciphertext.
        "--with-decryption",
    )
}

# AWS operations that output files, mint credentials, or print a secret
AWS_BLOCKED_OPS = {
    "batch-get-secret-value",
    "get-object",
    "get-login-password",
    "get-secret-value",
    "get-session-token",
}

# Operations blocked for one service only, because the verb alone is the read everywhere else
AWS_BLOCKED_SERVICE_OPS = {
    # `aws configure get` prints a key from the credentials file.
    # It also refuses the harmless `aws configure get region`, which costs a prompt.
    ("configure", "get")
}

# `gcloud` verbs that strictly only read
GCLOUD_READ_VERBS = {
    "analyze-iam-policy",
    "describe",
    "get",
    "get-ancestors",
    "get-iam-policy",
    "get-value",
    "list",
    "lookup",
    "search-all-iam-policies",
    "search-all-resources",
    "test-iam-permissions",
    "version",
}

# `gcloud` global flags that move where the call goes or who it goes as. A named
# configuration can carry `api_endpoint_overrides`, so `--configuration` is an endpoint
# flag spelled indirectly, and the credential flags run the read as somebody else.
GCLOUD_BLOCKED_OPTS = (
    "--configuration",
    "--account",
    "--impersonate-service-account",
    "--access-token-file",
    "--credential-file-override",
    "--billing-project",
)

# `gcloud` mutating, executing, or credential verbs that must be refused
GCLOUD_BLOCKED_VERBS = {
    "add",
    "add-iam-policy-binding",
    "attach-disk",
    "auth",
    "call",
    "copy-files",
    "cp",
    "create",
    "delete",
    "deploy",
    "detach-disk",
    "disable",
    "enable",
    "grant",
    "import",
    "invoke",
    "login",
    "move",
    "patch",
    "print-access-token",
    "publish",
    "remove",
    "remove-iam-policy-binding",
    "reset",
    "restart",
    "restore",
    "resume",
    "revoke",
    "rm",
    "run",
    "scp",
    "set",
    "set-iam-policy",
    "ssh",
    "start",
    "stop",
    "submit",
    "suspend",
    "sync",
    "terminate",
    "undelete",
    "update",
    "upload",
}

# An `awk` string literal, which is the one place in a program where `>` and `|` are only
# characters. Taken out before either rule below reads the program.
JQ_STRING = re.compile(r'"(?:[^"\\]|\\.)*"')
AWK_STRING = re.compile(r'"(?:\\.|[^"\\])*"')

# A `print` or `printf` statement is the only thing in `awk` that can redirect to a file or
# pipe to a shell, and a statement ends at `;`, `{` or `}`. `||` is the logical or, which
# is how a line selector is spelled; `|&` is `gawk`'s coprocess, which is not.
AWK_OUTPUT = re.compile(r"\b(?:print|printf)\b[^;{}]*(?:>|(?<!\|)\|(?!\|))")

# `gawk`'s `@include` and `@load` are `--include` and `--load` written inside the program,
# where the flag table cannot see them: one pulls in another program file, the other a
# shared object. Neither is a flag, so neither is refused by refusing the flags.
AWK_EXTENSION = re.compile(r"@\s*(?:include|load|namespace)\b")

# `sed` script commands that can neither write a file nor run a program. `w`, `W`, `r`,
# `R`, `e`, `F` and `v` are left out on purpose, and so are the branch commands `b`, `t`,
# `T`, `:` and the `{` `}` group, whose labels would need a parser of their own to read.
SED_SAFE_COMMANDS = set("=DGHNPQdghlnpqsxyz")

# Git options that write a file or run a program: `--ext-diff`, `--textconv` and `--filters`
# run whatever the repository's own config or `.gitattributes` names, and
# `--open-files-in-pager` runs the program it is given. The `--no-` spellings are the safe
# ones and match none of these.
GIT_EXECUTION_OPTS = (
    "--output",
    "--exec-path",
    "--open-files-in-pager",
    "--ext-diff",
    "--textconv",
    "--filters",
    "--upload-pack",
    "--receive-pack",
)

# Git options that point it at a repository whose config this module never read
GIT_LOCATION_OPTS = ("--git-dir", "--work-tree", "--namespace")

# Global options that take a value, which hides the subcommand git runs when the value is the
# next word (see `GIT_GLOBAL_FLAGS`): `--attr-source` (git 2.41 and later), `--shallow-file`, and
# `--super-prefix` (git 2.39 and earlier)
GIT_VALUE_GLOBAL_OPTS = ("--attr-source", "--shallow-file", "--super-prefix")

# The global options, before the subcommand, that `_git_global_options` walks past besides
# `-C <dir>`. None takes a value, and git matches each exactly (`handle_options` in `git.c`
# compares with `strcmp`), so this set is matched exactly too.
# - An allowlist, because a global option that takes the next word as its value makes that word
#   look like the subcommand: `git --attr-source log clean -fdx` reads as `git log`, and git runs
#   `git clean -fdx`. `GIT_VALUE_GLOBAL_OPTS` lists the ones known, and git can add another
# - Left out:
#   - `--bare`, which makes the current directory the repository: `--git-dir=.`
#   - `--help` and `-h`, which end the options, and git runs `help` in their place:
#     `git --help log` is `git help log`, which starts a man viewer
#   - `--version` and `-v`, which end the options too: see `GIT_VERSION_FLAGS`
GIT_GLOBAL_FLAGS = frozenset(
    {"-p", "--paginate", "-P", "--no-pager"}
    | {"--no-replace-objects", "--no-lazy-fetch", "--no-optional-locks", "--no-advice"}
    | {"--literal-pathspecs", "--no-literal-pathspecs", "--glob-pathspecs"}
    | {"--noglob-pathspecs", "--icase-pathspecs"}
)

# Global options that end git's options, where git runs `git version` in their place and hands
# it the words after them: `git --version clean -fdx` fails with `unknown switch 'f'`
GIT_VERSION_FLAGS = frozenset({"--version", "-v"})

# Exact options that are also a prefix of one in `GIT_EXECUTION_OPTS`, which git reads as
# themselves: `git grep --text` and `git diff --text` treat binary files as text.
GIT_EXACT_SAFE_OPTS = frozenset({"--text"})

# Git subcommands that read repository state, and `version`, which prints git's own
GIT_READ_SUBCOMMANDS = {
    "blame",
    "cat-file",
    "check-ignore",
    "describe",
    "diff",
    "grep",
    "log",
    "ls-files",
    "ls-tree",
    "merge-base",
    "range-diff",
    "rev-list",
    "rev-parse",
    "shortlog",
    "show",
    "show-ref",
    "status",
    "tag",
    "version",
    "worktree",
}

# The options of git's read subcommands that open the file they are given, and what each
# prints of it: `blame --contents` the file, `blame -S` each line, as bad graft data, `blame
# --ignore-revs-file` its first line, as an invalid object name, and `grep -f` the first line
# that is not a valid pattern. `ls-files -X` prints none of it, and neither does `-O`, the order
# file of the subcommands that write a diff, which a FIFO hangs. For each subcommand:
# - `long`: the long options, whose value is attached after `=` or is the next word. git takes
#   an unambiguous prefix of one as that option (`blame --cont`)
# - `exact`: long options that are a prefix of one in `long`, which git reads as themselves:
#   `ls-files --exclude <pattern>`
# - `short`: the letter of the short option, whose value is the rest of the word
#   (`blame -wS<file>`) or the next word
# - `values`: the letters before which a `short` in the same word is a value, not an option:
#   each takes the rest of the word as its own value (`grep -e<pattern>`)
# - `names`: long options whose value is a file name, which git joins to each directory it
#   reads, from the top of the working tree: `ls-files --exclude-per-directory=.gitignore`
# `diff` opens every operand too, which `_git_file_operands` reads.
# `ls-files --exclude-per-directory=../../x` reads `x` two levels above each directory, so a
# `names` value must be a plain file name: `GIT_FILE_NAME`.
# The order file has no long option, and git takes it only attached to its letter.
# `_check_git` refuses a word that starts with `-O`, as `grep`'s runs a program, so here it is
# read bundled after another letter: `git log -pO<file>`. `-G`, `-I`, `-S` and `-l` take the rest
# of the word, so an `O` after them is part of their value; git stops on most other letters
# before it reads the file, which costs this table no more than a prompt.
# `_check_git` reads `grep`'s `short` and `values` too, to find its `-O` in a bundle, so a letter
# there that takes nothing would hide an `O` after it: `grep -nO<cmd>` runs `<cmd>`.
# Checked against git 2.48.1 (`builtin/blame.c`, `builtin/grep.c`, `builtin/ls-files.c`), and
# the order file by running each subcommand with a FIFO as the file.
GIT_ORDER_FILE = {"short": "O", "values": "GISl"}
GIT_FILE_OPTIONS = {
    "blame": {
        "long": frozenset({"--contents", "--ignore-revs-file"}),
        "exact": frozenset({"--ignore-rev"}),
        "short": "S",
        "values": "LMC",
    },
    "grep": {"short": "f", "values": "eABCmO"},
    "ls-files": {
        "long": frozenset({"--exclude-from"}),
        "exact": frozenset({"--exclude"}),
        "short": "X",
        "values": "x",
        "names": frozenset({"--exclude-per-directory"}),
    },
    "diff": GIT_ORDER_FILE,
    "log": GIT_ORDER_FILE,
    "range-diff": GIT_ORDER_FILE,
    "show": GIT_ORDER_FILE,
    "stash": GIT_ORDER_FILE,
}

# A file name with no directory in it, in characters the shell passes through untouched. `.`
# and `..` match, and name a directory, which git cannot read as a file.
GIT_FILE_NAME = re.compile(r"[A-Za-z0-9._-]+")

# `diff`'s short options that take the rest of their word as their value. A letter after one of
# these is that one's value, so the next word is an operand again: `-IS <path>`.
# `GIT_DIFF_NEXT_WORD_VALUES`: those that take the next word when nothing is left, which git
# never opens: the string or the regex `-S` and `-G` search the changes for, and the regex of
# lines `-I` ignores. Checked against git 2.48.1, with a file outside the repository as the next
# word, after each letter. Left out:
# - `-O`, whose value git takes only attached
# - `-l`, whose rename limit git 2.48.1 takes from the next word too, but which before git 2.22
#   took it only attached, so the next word was an operand: from git's history, not run
# The long options whose next word git never opens are `GIT_REVISION_VALUES`.
GIT_DIFF_VALUE_LETTERS = frozenset({"-G", "-I", "-O", "-S", "-l"})
GIT_DIFF_NEXT_WORD_VALUES = GIT_DIFF_VALUE_LETTERS - {"-O", "-l"}

# `git branch` lists unless it is handed a name, which creates a branch, or a flag that
# deletes, moves, copies, or sets an upstream. So only the listing flags are read, and
# a name only beside a flag that forces list mode, where it is a pattern or a commit.
# `-l` is left out: before git 2.19 it was `--create-reflog`, so `git branch -l x` created x.
GIT_BRANCH_BARE_FLAGS = frozenset(
    {"--all", "--remotes", "--verbose", "--quiet", "--ignore-case", "--list"}
    | {"--show-current", "--omit-empty", "--no-abbrev", "--no-color", "--no-column"}
)
GIT_BRANCH_BARE_SHORTS = frozenset("arvqi")
# Optional values git reads only when attached: `--abbrev 7` makes 7 a branch name.
GIT_BRANCH_ATTACHED_ONLY = frozenset({"--abbrev", "--color", "--column"})
GIT_BRANCH_VALUE_FLAGS = frozenset({"--sort", "--format", "--points-at"})
GIT_BRANCH_LIST_MODE = frozenset(
    {"--list", "--points-at", "--contains", "--no-contains", "--merged", "--no-merged"}
)

# `git tag` likewise: it creates a tag from a name unless one of these flags, anywhere in the
# command, puts it in list mode, where every operand is a pattern, and the word after a flag
# that takes a commit is that commit or a pattern. So does a short flag with `l` or `n` in it,
# `GIT_TAG_SHORTS`. Every other flag is refused: the ones that create (`-a`, `-m`, `-e` and the
# rest), `-d`, and `-v`, which verifies. Checked against git 2.48.1, `git tag v9 --contains HEAD`
# included, which creates nothing.
# Not stopped here: a `--format` with a `%(signature)` atom runs the program `gpg.program` names,
# as `git branch --format` and `git log --show-signature` do. A repository config that names
# one is no opinion for every git command: `_check_git_repository`.
# A set of its own, not `GIT_BRANCH_LIST_MODE`: a flag added there for `git branch` would make
# every operand of `git tag` a pattern, though git may read that flag otherwise in `git tag`.
GIT_TAG_LIST_MODE = frozenset(
    {"--list", "--points-at", "--contains", "--no-contains", "--merged", "--no-merged"}
)
GIT_TAG_BARE_FLAGS = frozenset({"--ignore-case", "--no-column", "--no-color", "--omit-empty"})
# Optional values git reads only when attached: `git tag --column v9` creates `v9`
GIT_TAG_ATTACHED_ONLY = frozenset({"--column", "--color"})
GIT_TAG_VALUE_FLAGS = frozenset({"--sort", "--format"})
# `-i`, `-l` and `-n` alone or bundled, as `-ln5`: `-n` takes a number only attached, so it ends
# the bundle, and git stops at its usage message on `-nl`
GIT_TAG_SHORTS = re.compile(r"-(?:[il]+(?:n[0-9]*)?|n[0-9]*)")

# `git ls-remote` flags that only shape what is printed. `--sort` is read too, attached only,
# as `--sort=<key>`. Left out on purpose:
# - `--upload-pack` (`-u`), which names a program to run
# - `--server-option` (`-o`), which sends text of the caller's choosing to the server
GIT_LS_REMOTE_FLAGS = frozenset(
    {
        "--heads",
        "--branches",
        "--tags",
        "--refs",
        "--quiet",
        "--exit-code",
        "--get-url",
        "--symref",
    }
)
GIT_LS_REMOTE_SHORTS = frozenset("hbtq")

# A remote as the repository's config names it, never a URL or a path: no `:`, which a scheme,
# `ext::` and `host:path` all need, and no `/`.
GIT_REMOTE_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]*")

# A URL git reaches over the network with a transport of its own: `http(s)`, `ssh` and `git`
# with a host, and the scp-like `[user@]host:path`, which has no `/` before its first `:` and no
# `//` after it, since git reads `<word>://` as a scheme. Not a path or `file://`, which open a
# repository on this machine, and not `<helper>::<address>` or another scheme, which run a
# `git-remote-<name>` program from `PATH`.
GIT_NETWORK_URL = re.compile(
    r"(?:https?|ssh|git|git\+ssh|ssh\+git)://(?!-)[^/]+(?:/.*)?"
    r"|(?!-)[^:/]+:(?!:|//).*"
)

# The longest the hook waits for git to say where a remote leads: `git ls-remote --get-url`
# reads config and contacts nothing, so it takes milliseconds unless a file it opens blocks
GIT_RESOLVE_TIMEOUT = 5.0

# The scopes `git config --list --show-scope` gives a key that the repository didn't set: the
# machine's config, the user's, and the environment's (`GIT_CONFIG_COUNT`), each the operator's
# own. Every other scope is the repository's: `local`, `worktree`, and any a later git adds.
GIT_TRUSTED_CONFIG_SCOPES = frozenset({"system", "global", "command"})

# The keys of a repository's own config that `_check_git_repository` vouches for: under any
# value, git starts no program for it and reads no other directory, in a command this module
# approves. An allowlist, so that a key it lacks, one a later git adds included, is no opinion:
# `core.fsmonitor`, `diff.external`, `gpg.program`, `diff.<driver>.textconv`, `filter.<name>.clean`
# and `core.pager` each name a program a read runs, and `core.worktree` a directory `git diff`
# prints files of. As git prints them: section and key in lower case.
# - What `git init`, `git clone`, `git push -u` and `gh` write, and what the operator's
#   repositories held (13 read on 2026-11-21): the format and filesystem keys, a remote's URLs
#   and refspec, a branch's upstream, and the identity
# - `include.path` and `extensions.worktreeconfig`, since git lists the keys either brings in
#   as the repository's, where they are checked. Not `include.path` in a command that writes into
#   the scratchpad: git lists no key of a file that isn't there yet, and the write may make it
# - `core.hookspath`, since the hooks directory is read wherever it is: `GIT_READ_HOOKS`
# - A superproject's `submodule.active`, which `git clone --recurse-submodules` writes, and a
#   submodule's `url` and `active`, which `git submodule add` and `init` write, and `branch`, a
#   name. With an `ext::` URL and a `!` command set, no program ran under `git status`, `diff`,
#   `log`, `show`, `describe --dirty`, `grep` or `ls-files` (git 2.48.1). Not `update`, which
#   `git submodule update` runs
# - What `git clone --no-tags`, `git clone --mirror` and `git init --object-format` write, and
#   `gc.auto`, a count: a remote's `tagopt`, from which git 2.48.1 passed no `--upload-pack=<cmd>`
#   on to `git fetch`, a remote's `mirror`, and a hash's name
# - `ssh.variant`, the option syntax git passes to ssh: set to a command, git 2.48.1 didn't run it
# `GIT_CONFIG_REMOTE_KEYS` are vouched for only in a command that contacts no remote.
GIT_CONFIG_KEYS = frozenset(
    {"core.repositoryformatversion", "core.filemode", "core.bare", "core.logallrefupdates"}
    | {"core.ignorecase", "core.precomposeunicode", "core.symlinks", "core.hookspath"}
    | {"user.name", "user.email", "include.path", "extensions.worktreeconfig"}
    | {"submodule.active", "extensions.objectformat", "gc.auto", "ssh.variant"}
)
# By section, the keys below any subsection: `remote.<name>.url`
GIT_CONFIG_SUBSECTION_KEYS = {
    "remote": frozenset({"url", "pushurl", "fetch", "gh-resolved", "tagopt", "mirror"}),
    "branch": frozenset({"remote", "merge", "rebase", "pushremote", "gh-merge-base"}),
    "submodule": frozenset({"url", "active", "branch"}),
    # A rewrite of a remote's URL, which `_check_git_remote_reach` reads as rewritten
    "url": frozenset({"insteadof", "pushinsteadof"}),
}
# The keys that name a program git runs to reach a remote, and nowhere else: as
# `GIT_CONFIG_KEYS` and `GIT_CONFIG_SUBSECTION_KEYS`, for a command `_git_remote_names` gives
# no remote for. `core.sshcommand` whatever it holds: `ssh -o ProxyCommand=<cmd>` runs `<cmd>`.
GIT_CONFIG_REMOTE_KEYS = frozenset({"core.sshcommand", "core.gitproxy"})
GIT_CONFIG_REMOTE_SUBSECTION_KEYS = {"remote": frozenset({"uploadpack"})}

# The hooks git runs under a command this module approves: `post-index-change`, when `git
# status` or `git describe --dirty` writes the index it refreshed, which it does with no change
# to record too. git 2.48.1 ran an executable one from `.git/hooks` with no config key set.
GIT_READ_HOOKS = ("post-index-change",)


class NotReadOnly(Exception):  # noqa: N818 - a verdict, not an error
    """Raised when any command component is not provably read-only."""


class NoOpinion(NotReadOnly):
    """Raised where the module has no reading of the command rather than a bad one.

    The distinction is what bounds the second tier. An operator's allow rule may supply a
    program this module has never heard of -- ``gh``, ``shellcheck``, a script in ``scripts/``
    -- because there the module is admitting it cannot tell. It may not overrule a
    validator that read the command and found a write: ``git diff --output=`` and
    ``find . -delete`` stay refused whatever the rule file says, so a broad rule cannot
    quietly cancel a finding.
    """


def _skip_single_quoted(text: str, index: int) -> int:
    """``index`` is the character after the opening quote; return the index after the close.

    Nothing is special inside ``'...'``, a backslash least of all, which is why this is the
    one span the scanner can find with a search rather than a walk.
    """
    end = text.find("'", index)
    if end < 0:
        raise NotReadOnly("unbalanced single quote")
    return end + 1


def _skip_double_quoted(text: str, index: int) -> int:
    """The same, for ``"..."``, whose contents can still run a command."""
    length = len(text)
    while index < length:
        char = text[index]
        if char == "\\":
            index += 2
            continue
        if char == '"':
            return index + 1
        if char == "`":
            raise NotReadOnly("backtick command substitution")
        if text.startswith("$((", index):
            index = _skip_arithmetic(text, index + 3)
            continue
        if text.startswith("$(", index):
            index = _skip_substitution(text, index + 2)
            continue
        index += 1
    raise NotReadOnly("unbalanced double quote")


def _skip_substitution(text: str, index: int) -> int:
    """``index`` is the character after ``$(``; return the index after the matching ``)``.

    The body is a command in its own right, so its quoting starts over: a ``)`` inside
    ``'...'`` or ``"..."`` does not close the substitution, and ``$(echo 'a)b')`` is one span.
    Counting parentheses without reading quotes is what would end the span early and
    leave the rest of the body outside anything this module inspects.
    """
    length, depth = len(text), 1
    while index < length:
        char = text[index]
        if char == "\\":
            index += 2
            continue
        if char == "'":
            index = _skip_single_quoted(text, index + 1)
            continue
        if char == '"':
            index = _skip_double_quoted(text, index + 1)
            continue
        if char == "`":
            raise NotReadOnly("backtick command substitution")
        if text.startswith("$((", index):
            index = _skip_arithmetic(text, index + 3)
            continue
        if text.startswith("$(", index):
            index = _skip_substitution(text, index + 2)
            continue
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0:
                return index + 1
        index += 1
    raise NotReadOnly("unterminated command substitution")


def _skip_arithmetic(text: str, index: int) -> int:
    """``index`` is the character after ``$((``; return the index after the matching ``))``.

    Arithmetic may not carry an expansion: the body of ``$(($(id)))`` has to stay visible to
    the substitution scan rather than be swallowed here. Nor may it name a variable, because
    arithmetic evaluates the variable's value as an expression of its own, and a subscript in
    that value runs the substitution inside it -- ``x='a[$(touch PWNED)]'; echo $((x))``.
    """
    length, depth = len(text), 2
    while index < length:
        char = text[index]
        if char == "$":
            raise NotReadOnly("expansion inside arithmetic")
        if char.isalpha() or char == "_":
            raise NotReadOnly("variable inside arithmetic")
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0:
                return index + 1
        index += 1
    raise NotReadOnly("unterminated arithmetic expansion")


class _EscapedDollar(str):
    r"""Double-quoted text that closes its span and holds a `$` a backslash made literal.

    `_scan_double_quoted` takes the backslash out, so `"\$r"` and `"$r"` are the same text in
    the parts table. `_quoted_splice_name` reads a word's text as the expansion it spells, and
    must not read the first as one: this type is how it tells them apart. Every other reader
    takes the text as a plain `str`, as before.
    """

    __slots__ = ()


def _scan_double_quoted(text: str, index: int, emit: Callable[[str, str], None]) -> int:
    """Scan a ``"..."`` span at word level, emitting its literal runs and substitutions.

    Each piece is emitted separately and the placeholders land side by side in the same
    word, so ``"a$(id)b"`` stays one word and its command is still reachable.
    """
    buffer: list[str] = []
    escaped_dollar = False
    length = len(text)
    while index < length:
        char = text[index]
        if char == "\\" and index + 1 < length:
            following = text[index + 1]
            if following == "\n":  # a line continuation, inside quotes as well
                index += 2
                continue
            if following in '$`"\\':
                buffer.append(following)
                escaped_dollar = escaped_dollar or following == "$"
                index += 2
                continue
        if char == '"':
            span = "".join(buffer)
            emit(DOUBLE_QUOTED, _EscapedDollar(span) if escaped_dollar else span)
            return index + 1
        if char == "`":
            raise NotReadOnly("backtick command substitution")
        if text.startswith("$((", index):
            end = _skip_arithmetic(text, index + 3)
            emit(DOUBLE_QUOTED, "".join(buffer))
            buffer.clear()
            emit(ARITHMETIC, "0")
            index = end
            continue
        if text.startswith("$(", index):
            end = _skip_substitution(text, index + 2)
            emit(DOUBLE_QUOTED, "".join(buffer))
            buffer.clear()
            emit(SUBSTITUTION, text[index + 2 : end - 1])
            index = end
            continue
        buffer.append(char)
        index += 1
    raise NotReadOnly("unbalanced double quote")


def _scan(command: str) -> tuple[str, list[tuple[str, str]]]:
    """Separate what the shell will read as syntax from what it will pass through.

    Returns the command with every quoted span, escape, arithmetic expansion and command
    substitution replaced by a placeholder, and the table those placeholders index. What
    remains is unquoted syntax: every ``>``, ``|``, ``;`` and ``(`` left in it is one bash will
    act on, and every one that is quoted is inside the table instead.

    This is what the lexer alone cannot tell anyone. ``posix=True`` strips the quotes and
    hands back a token identical to an unquoted one, so ``sed 's|a|b|'`` and a trailing pipe
    are the same object by the time ``_segments`` sees them -- and an ``awk`` program that
    compares with ``>`` is indistinguishable from a redirection. Resolving quoting first is
    what lets both be read correctly rather than both be refused.
    """
    parts: list[tuple[str, str]] = []
    out: list[str] = []
    index, length = 0, len(command)

    def emit(kind: str, value: str) -> None:
        parts.append((kind, value))
        out.append(f"{PLACEHOLDER_MARK}{len(parts) - 1}{PLACEHOLDER_MARK}")

    while index < length:
        char = command[index]
        if char == "\\":
            if index + 1 >= length:
                raise NotReadOnly("trailing backslash")
            if command[index + 1] == "\n":  # a line continuation joins the two lines
                index += 2
                continue
            emit(LITERAL, command[index + 1])
            index += 2
            continue
        if char == "'":
            end = _skip_single_quoted(command, index + 1)
            emit(LITERAL, command[index + 1 : end - 1])
            index = end
            continue
        if char == '"':
            index = _scan_double_quoted(command, index + 1, emit)
            continue
        if char == "`":
            raise NotReadOnly("backtick command substitution")
        if command.startswith("$'", index) or command.startswith('$"', index):
            raise NotReadOnly("ANSI-C or locale quoting")
        if command.startswith("$((", index):
            end = _skip_arithmetic(command, index + 3)
            emit(ARITHMETIC, "0")
            index = end
            continue
        if command.startswith("$(", index):
            end = _skip_substitution(command, index + 2)
            emit(SUBSTITUTION, command[index + 2 : end - 1])
            index = end
            continue
        if command.startswith(">(", index):
            # An output process substitution is a command in a redirect position: it both
            # runs a program and receives a stream. The input form below only runs one.
            raise NotReadOnly("output process substitution")
        if command.startswith("<(", index):
            end = _skip_substitution(command, index + 2)
            emit(PROCESS_SUBSTITUTION, command[index + 2 : end - 1])
            index = end
            continue
        out.append(char)
        index += 1

    return "".join(out), parts


def _expand(token: str, parts: list[tuple[str, str]]) -> str:
    """The word bash will hand the program, with substitutions standing in for themselves."""

    def replace(match: re.Match) -> str:
        kind, value = parts[int(match.group(1))]
        return SUBSTITUTION_MARKER if kind in RUNS_A_COMMAND else value

    return PLACEHOLDER.sub(replace, token)


# Marks the character after it as one a quote made literal, which no operator of `_glob_matches`
# reads: `_glob_word` reads `'p (x)/'*` as `p \x05(x\x05)/*`. A byte of its own, which a command
# can't hold (`_classify_with`).
GLOB_LITERAL = "\x05"

# What a quote makes literal in a pattern: each character a wildcard or an operator can be
GLOB_CHARACTERS = frozenset("*?[]()|#^<>~")


def _glob_word(token: str, parts: list[tuple[str, str]]) -> str:
    """The word ``token`` is, as `_expand` gives it, with each glob character a quote holds marked.

    `GLOB_LITERAL` marks each of `GLOB_CHARACTERS` in a quoted or escaped part, so that
    `_glob_matches` reads `'p (x)/'*` as the files in `p (x)`, as the shell matches them, and not
    as a group. The character after a `$` stays as it is, for `_spellings` to read the expansion,
    and a value an expansion puts in stays live, which reads more paths, never fewer. `_plain`
    takes the marks out again.
    """

    def replace(match: re.Match) -> str:
        kind, value = parts[int(match.group(1))]
        if kind in RUNS_A_COMMAND:
            return SUBSTITUTION_MARKER
        if kind not in (LITERAL, DOUBLE_QUOTED):
            return value
        return "".join(
            GLOB_LITERAL + character
            if character in GLOB_CHARACTERS and value[index - 1 : index] != "$"
            else character
            for index, character in enumerate(value)
        )

    return PLACEHOLDER.sub(replace, token)


def _plain(text: str) -> str:
    """``text``, a pattern `_glob_word` built, without its `GLOB_LITERAL` marks."""
    return text.replace(GLOB_LITERAL, "")


def _carries_substitution(token: str, parts: list[tuple[str, str]]) -> bool:
    """Whether any part of this word is produced by running a command."""
    return any(parts[int(index)][0] in RUNS_A_COMMAND for index in PLACEHOLDER.findall(token))


def _has_wildcard(text: str) -> bool:
    """Whether the shell would match this text against the directory, were it unquoted.

    The wildcards are `*`, `?` and a bracket expression: a `[` that a later `]` closes, which
    both shells match against the directory as they match the other two, so `[-]delete` is
    `-delete` once a file of that name is there. A `[` with no `]` after it is none: bash leaves
    the word as it is spelled, and zsh refuses to run the command ("bad pattern"). Any `]`
    counts as the close, which errs toward a wildcard: bash reads `[]x` and `[!]` as unclosed,
    while zsh globs both. Two `find` calls, not a regex: a search for `[`, anything, `]`
    restarts at each `[` it fails from, which is quadratic in a word of unclosed ones.
    """
    if "*" in text or "?" in text:
        return True
    start = text.find("[")
    return start >= 0 and text.find("]", start + 1) >= 0


def _carries_arithmetic(token: str, parts: list[tuple[str, str]]) -> bool:
    """Whether any part of this word is an arithmetic expansion, which reads as `0` here."""
    return any(parts[int(index)][0] == ARITHMETIC for index in PLACEHOLDER.findall(token))


def _carries_live_glob(token: str) -> bool:
    """Whether the shell will expand a wildcard in this word.

    `find . -name '*.md'` and `find . -name *.md` are the same characters by the time a
    validator sees them and are not the same command: in the first the shell passes the
    star through and `find` does the matching, in the second the shell has already
    replaced the word with whatever the directory held -- which is how an operand becomes
    a flag. Only the unquoted one is a hazard, and only the reduced token can tell them
    apart, because quoting put the quoted one in the parts table. The wildcards are the ones
    `_has_wildcard` lists.
    """
    return _has_wildcard(PLACEHOLDER.sub("", token))


# The operators of zsh's `EXTENDED_GLOB` that a word can spell unquoted: `^x`, `x#`, and `x~y`,
# whose `~` at the start of a word is a tilde instead. The others, `(`, `|` and `<`, end a word.
ZSH_GLOB_OPERATOR = re.compile(r"[#^]|(?<!^)~")


def _globbed(token: str, spelled: str) -> bool:
    """Whether the shell matches ``spelled``, one of ``token``'s spellings, against the directory.

    Where the token carries a live wildcard, `_carries_live_glob`, and where an unquoted
    expansion puts a value with a wildcard in it: bash globs the value of an unquoted `$f`, so
    after `for f in 'k*'`, `cat $f/x` reads `k/x`, and so does zsh with `GLOB_SUBST`, which a
    startup file can set. A wildcard a quoted part spells next to it counts too, which reads
    more paths, never fewer.

    And where the token spells an operator of zsh's `EXTENDED_GLOB` unquoted, `ZSH_GLOB_OPERATOR`,
    which a startup file can set: `g/^x/id_rsa` matches `g/k/id_rsa`. bash reads it as the
    character it is, which `_glob_matches` reads too. Only the path checks ask this: the flag
    checks read `HEAD~1` and `HEAD^` as the words they are, as bash does.
    """
    unquoted = PLACEHOLDER.sub("x", token)
    if _carries_live_glob(token) or ZSH_GLOB_OPERATOR.search(unquoted):
        return True
    return (
        _has_wildcard(spelled) or ZSH_GLOB_OPERATOR.search(spelled) is not None
    ) and UNQUOTED_EXPANSION.search(PLACEHOLDER.sub("", token)) is not None


def _zsh_glob_prefix(token: str, parts: list[tuple[str, str]]) -> str | None:
    """The text each name zsh matches ``token`` against starts with, or None where it can't tell.

    For a word that is a glob only through an operator of zsh's `EXTENDED_GLOB`: the text in
    front of its first one, less the character in front of a `#`, which `#` lets match nothing:
    zsh 5.9 matched `a#-o` against a file `-o`. `^` and `~` keep what comes before them, so
    `HEAD^` matches only names that start with `HEAD`. None where that text is empty or starts
    with `-` or `~`, as `^x` may match a file `-o`, and for any other word.
    """
    match = ZSH_GLOB_OPERATOR.search(token)
    if match is None or _carries_live_glob(token) or token.startswith("~"):
        return None
    prefix = _expand(token[: match.start()], parts)
    if match.group() == "#":
        prefix = prefix[:-1]
    return prefix if prefix and not prefix.startswith(("-", "~")) else None


# What bash splits an unquoted expansion's value at, with the default `IFS`
FIELD_SEPARATORS = frozenset(" \t\n")
FIELD_SEPARATOR_RUN = re.compile(r"[ \t\n]+")


def _fields(token: str, spelled: str) -> list[str]:
    """``spelled``, one of ``token``'s spellings, and each field the shell may split it into.

    bash splits the value of an unquoted expansion at a blank: after `for f in "x k/id_rsa"`,
    `cat $f` reads `x` and `k/id_rsa`, and so does zsh with `SH_WORD_SPLIT`, which a startup
    file can set. The whole text is split, the expansion's neighbours included, which reads more
    paths, never fewer. Only at `FIELD_SEPARATORS`: `str.split` splits at any Unicode space too,
    so a no-break space would end a field the shell keeps whole.
    """
    if FIELD_SEPARATORS & set(spelled) and UNQUOTED_EXPANSION.search(PLACEHOLDER.sub("", token)):
        return [spelled, *(field for field in FIELD_SEPARATOR_RUN.split(spelled) if field)]
    return [spelled]


# A brace expansion the shell performs before the command runs: `{a,b}`, `{a,}`, `{1..3}`,
# `a{b,c}d`. It needs a comma or a `..` range inside unnested braces; `{a}`, `{}` and
# `a{}b` are left literal by bash and do not match. The `(?<!\$)` lookbehind keeps a
# parameter expansion -- `${x:-a}`, `${x:+a,b}` -- out, since its `{` follows a `$`.
BRACE_EXPANSION = re.compile(r"(?<!\$)\{[^{}]*(?:,[^{}]*|\.\.[^{}]*)+\}")


def _carries_brace_expansion(token: str) -> bool:
    """Whether the shell will split this word into several by brace expansion.

    The same hazard as `_carries_live_glob`, in the other expansion `_scan` passes
    through: `cat {AGENTS,extra}.md` is one word to an operand check and two files to the
    program, the second placed wherever the brace says. Only the reduced token is tested,
    so a quoted `'{a,b}'` -- which bash leaves as one literal word -- sits in the parts
    table as a placeholder and is not matched.
    """
    return BRACE_EXPANSION.search(PLACEHOLDER.sub("", token)) is not None


# A word that is exactly one *quoted* expansion of `name`, written `"$name"` or
# `"${name}"`, with nothing glued on. Three conditions, each load-bearing:
#
# * **Quoted.** An unquoted `$f` is re-split and re-globbed at the point of use, so even a
#   literal loop value like `*.json` can expand into filenames there, one of which could be
#   `-o`. The quoted form cannot: it is exactly the string `f` holds. The whole word being a
#   single placeholder is how "quoted" shows up after `_scan`.
# * **One expansion, nothing glued.** `"${f}-x"` and `"$f$g"` are handled by
#   `_word_the_shell_decides` already (the suffix idiom), and are not this exemption's job.
# * **A name a literal-list loop binds**, which is the caller's `names` set.
def _is_bare_expansion_of(token: str, parts: list[tuple[str, str]], names: frozenset[str]) -> bool:
    match = PLACEHOLDER.fullmatch(token)
    if match is None:
        return False  # not a single quoted word; an unquoted `$f` fails here
    kind, _ = parts[int(match.group(1))]
    if kind != DOUBLE_QUOTED:
        return False
    expanded = _expand(token, parts)
    return any(expanded == f"${name}" or expanded == "${" + name + "}" for name in names)


# A `for name in word...` header whose list is entirely literal words that do not begin
# with `-`. When that holds, every value `name` can take is spelled out in the command and
# none is a flag, so a later bare `"$name"` cannot arrive as one -- which is the single
# case `_word_the_shell_decides` may exempt. The header is read before its body because a
# segment-by-segment pass has already discarded it (`_strip_structure` returns `[]` for a
# loop head), so the safe names are collected here and passed down.
#
# The list must be literal to count: a `$(...)` body, a `${arr[@]}`, or any word the shell
# still has to build says nothing about what `name` will hold and yields no exemption. And
# such headers must be every binding of `name` that `_bindings` counts: an assignment in the
# body, `for p in a; do p=-i; ...`, or a zsh header that binds it second, `for q p in x -i`,
# leaves it bound to a value no header spells.
def _safe_loop_names(
    segments: list[list[str]],
    parts: list[tuple[str, str]],
    bindings: dict[str, int],
    known_values: dict[str, list[str] | None],
) -> frozenset[str]:
    safe: dict[str, int] = {}
    for segment in map(_binding_words, segments):
        if len(segment) < 3 or segment[0] not in WORD_LIST_HEADS or segment[2] != "in":
            continue
        name = _expand(segment[1], parts)
        values = segment[3:]
        if values and all(_value_is_literal_non_flag(word, parts, known_values) for word in values):
            safe[name] = safe.get(name, 0) + 1
    return frozenset(name for name, count in safe.items() if bindings.get(name) == count)


# A use of `name` that the shell word-splits into the argument list: `$name`, `${name}`,
# and the zsh `${=name}`. All three split an unquoted value into several words, so all
# three are spliceable when the value is one this module resolved. A quoted `"$name"` is
# not here -- it is a single word, which `_quoted_splice_name` reads -- and neither is a
# glued `${name}x`, which is one word too.
# TODO(zsh): under zsh only `${=name}` word-splits; a bare `$name` or `${name}` is one word
# (SH_WORD_SPLIT is off by default). The splice checks the split words, which is the bash
# reading. A differential test under zsh should confirm the joined word never passes where
# the split words were refused.
SPLICE_USE = re.compile(r"^\$\{=?([A-Za-z_][A-Za-z0-9_]*)\}$|^\$([A-Za-z_][A-Za-z0-9_]*)$")


def _splice_name(token: str, splice_vars: dict[str, list[str]]) -> str | None:
    """The variable name this token splices in, or None.

    A bare, unquoted `$name`, `${name}` or `${=name}` whose `name` has a resolved literal
    value. A quoted use is a placeholder, not this literal text, so it never matches here:
    `_quoted_splice_name` reads it. A glued `${name}x` is not a whole-word match either.
    """
    match = SPLICE_USE.match(token)
    if match is None:
        return None
    name = match.group(1) or match.group(2)
    return name if name in splice_vars else None


# The text of a double-quoted span that is one plain expansion: `"$name"` or `"${name}"`. Not
# zsh's `"${=name}"`, which splits the value inside the quotes.
QUOTED_SPLICE_USE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)")


def _quoted_splice_name(
    token: str, parts: list[tuple[str, str]], values: Container[str]
) -> str | None:
    r"""The variable name whose value this token is, as one word, or None (#99).

    A word that is exactly `"$name"` or `"${name}"`, whose `name` is in ``values``: one with a
    resolved literal value, or a loop's that `_gh_loop_turns` reads. Both shells hand the
    program that value as it is, neither split nor globbed. The whole word has to be the one
    double-quoted span, so `"$name"x` and `"$name$other"` are not read here, and neither is
    `"\$name"`, the literal text, which `_EscapedDollar` marks.
    """
    match = PLACEHOLDER.fullmatch(token)
    if match is None:
        return None
    kind, text = parts[int(match.group(1))]
    if kind != DOUBLE_QUOTED or isinstance(text, _EscapedDollar):
        return None
    use = QUOTED_SPLICE_USE.fullmatch(text)
    if use is None:
        return None
    name = use.group(1) or use.group(2)
    return name if name in values else None


def _literal_assignments(
    segments: list[list[str]], parts: list[tuple[str, str]], bindings: dict[str, int]
) -> dict[str, str]:
    """Variables assigned a fully literal value in a sibling segment, each with the value it holds.

    `_p='--profile admin --region us-east-1'` puts those three flags in `_p`, and because
    the assignment is in the same command as the `${=_p}` that uses it, the value is right
    here to read. The value counts as literal only when nothing in it is left for the shell
    to decide -- no `$(...)`, no nested `$var`, no glob, no brace -- so what it splits into
    is fixed and checkable.

    Only an assignment that starts its segment is read, after any `do`, `then` or `{` in front
    of it, `_binding_words`, and only when it is the one binding of its name that `_bindings`
    counts. Any other binding, wherever it stands, drops the name, so an attacker cannot shadow
    a safe value with a later dangerous one: a second assignment, one after `else` or `!`, a
    `for` header, a builtin such as `export` or `read`, or `$_`, which every command binds. An
    append is not read either: `p+=x` adds to the value `p` had, which this module never read.

    The split is on the shell's default IFS (space, tab, newline), which is what an
    unquoted expansion undergoes. That is an approximation -- a custom `IFS` would split
    differently -- but a command that reset `IFS` carries that binding too, and every binding
    of `IFS` is refused before this runs: an assignment and a `for` header by
    `_strip_structure`, a builtin's by `_bindings`.
    """
    assigned: dict[str, list[str]] = {}
    for segment in segments:
        for word in _binding_words(segment):
            if not ASSIGNMENT.match(word):
                break  # assignments come first in a segment; a non-assignment ends them
            name, _, value_token = word.partition("=")
            if name.endswith("+") or bindings.get(name) != 1:
                continue  # an append, or bound elsewhere too: no value here to trust
            expanded_value = _expand(value_token, parts)
            if (
                _word_the_shell_builds(value_token, parts)
                # The value as expanded, not the token: bash globs the words of an unquoted
                # `$q` where it is used, however the assignment quoted them, so `q='*'; find .
                # $q` hands find every name in the directory. zsh does not, but `${=q}` and
                # `$q` are read the same here.
                or _has_wildcard(expanded_value)
                # Defense in depth: word-splitting does not re-run the parser, so a `;` in
                # the value is an inert argument rather than a new command -- but a value
                # that carries one was likely meant as a command, and splicing it is too
                # sharp an edge to auto-approve. A value destined for the argument list is
                # plain flags and operands or it is not spliced.
                or any(ch in expanded_value for ch in ";|&<>`()$\n")
            ):
                continue
            # Both shells expand a tilde in an assignment's value, so `x=~/a` holds the
            # home-relative path, not the two characters. Storing the expansion is what lets
            # the read scope see where `"$x"` really points. A value the two store differently,
            # or one with a directory the shell picks, as `x=~-`, is none to read: see
            # `_assigned_value`.
            value = _assigned_value(value_token, parts)
            if value is not None:
                assigned[name] = value
    return assigned


def _has_bare_variable(token: str, parts: list[tuple[str, str]]) -> bool:
    """Whether the value itself contains an unresolved `$var`, in or out of quotes.

    A value like `--profile $other` cannot be spliced, because `$other` is a word this
    module never read; the splice would check `--profile` and a placeholder, not the real
    second flag. Both the bare `$x` left in the reduced token and a `$x` inside a
    double-quoted part count.
    """
    if "$" in PLACEHOLDER.sub("", token):
        return True
    return any(
        kind == DOUBLE_QUOTED and "$" in value
        for index in PLACEHOLDER.findall(token)
        for kind, value in [parts[int(index)]]
    )


# Marks a value the shell picks by matching the pattern after it against the directory: each path
# a `for` list's wildcard matches, as `src/*` does, and each name a `$(ls)` lists, which `*` stands
# for wherever the word is used, as no `.` or `..`. The word it ends up in is read as each path
# that pattern matches (`_unpicked`), by both layers and the walk of a reader that follows links;
# it never exempts a word from the flag check, because a directory can hold a file called `-rf`.
# A byte of its own, which a command can't hold (`_classify_with`): `UNREAD_VALUE`, `\x02`, is
# text a word can spell around, as `${a}x$b` is `\x02x\x02`.
PICKED = "\x04"


def _unpicked(spelled: str) -> tuple[str, bool]:
    """``spelled`` without its `PICKED` marks, and whether it had one: then the shell matches it."""
    return spelled.replace(PICKED, ""), PICKED in spelled


def _picked_values(loop_values: dict[str, list[str]]) -> dict[str, list[str]]:
    """The names in ``loop_values`` whose values the shell picks, `PICKED`, with those values."""
    return {
        name: values
        for name, values in loop_values.items()
        if any(PICKED in value for value in values)
    }


# A command substitution whose output is bare directory-entry names: `ls` or `ls -1`, with at most
# one operand, `.group(1)`. Any other flag prints something else: `-a` prints `..`, `-l`
# a link's target, and `-d` the operand; and with two operands, `ls` prints a header for each. An
# operand that is no directory prints itself, which `_loop_value_shapes` reads too.
LISTING_BODY = re.compile(r"^\s*ls(?:\s+-1)?(?:\s+(?!-)([A-Za-z0-9_./-]+))?\s*$")


def _glob_may_climb(path: str, *, dot_components: bool = True) -> bool:
    """Whether a path the shell globs can land above the directory in front of its wildcard.

    The read scope places a globbed path in that directory, which holds only while nothing
    from the wildcard on climbs out of it. A `..` after the wildcard, as in `*/../../x`, climbs
    from whatever the wildcard matched. A component that starts with `.` and carries a
    wildcard, as `.*` and `.?` do, matches `..` itself in a bash older than 5.2, or in one
    with `globskipdots` off; without `dot_components`, only a `..` counts.
    """
    special = PATH_SPECIAL.search(path)
    if special is None:
        return False
    start = path.rfind("/", 0, special.start()) + 1
    return any(
        component == ".." or (dot_components and _may_match_dot_dot(component))
        for component in path[start:].split("/")
    )


def _may_match_dot_dot(component: str) -> bool:
    """Whether a glob component can match `..`: a `.`, then a rest that can be `.` alone.

    `.*`, `.?` and `.[!a]` can; `.env*` can't, as its `e` is no `.`. A bracket expression counts
    as one that matches `.`, and a value the shell supplies, `$`, `{` or a backtick, as one that
    may be `.`, both of which err toward a climb.
    """
    if not component.startswith("."):
        return False
    rest = component[1:]
    if any(char in rest for char in "${`"):
        return True
    positions = {0}  # how much of the one-character "." the pattern has consumed
    index = 0
    while index < len(rest) and positions:
        char = rest[index]
        close = _set_end(rest, index) if char == "[" else -1
        if char == "*":
            positions = {0, 1} if 0 in positions else positions
        elif char == "?" or close >= 0:
            positions = {1} if 0 in positions else set()
            index = close if close >= 0 else index
        else:
            positions = {1} if char == "." and 0 in positions else set()
        index += 1
    return 1 in positions


def _set_end(text: str, start: int) -> int:
    """The index of the `]` that closes the bracket expression at `start`, or -1.

    A `]` first in the set, after any `!` or `^`, is a member, and `[:punct:]`, `[=a=]` and
    `[.a.]` inside it are one member each, whose own `]` closes nothing: `.[[...]]` matches `..`.
    `_may_match_dot_dot` reads with it. `_bracket_end`, the walk's, reads `[.a.]` as it does a
    `[` and returns None for an unclosed set: under one name, the later definition replaced the
    earlier, and `_may_match_dot_dot` raised `TypeError` on `.[x*` (#123).
    """
    index = start + 1
    if text[index : index + 1] in ("!", "^"):
        index += 1
    if text[index : index + 1] == "]":
        index += 1
    while index < len(text):
        if text[index] == "[" and text[index + 1 : index + 2] in (":", "=", "."):
            end = text.find(text[index + 1] + "]", index + 2)
            if end >= 0:
                index = end + 2
                continue
        if text[index] == "]":
            return index
        index += 1
    return -1


def _loop_value_shapes(token: str, parts: list[tuple[str, str]]) -> list[str] | None:
    """What one `for`-list word contributes to the variable, for the read scope.

    A literal word is itself. An unquoted glob is each path it matches, and a `$(ls ...)` each
    name it lists: `PICKED`, with the pattern, and `*` for the listing, with its operand too,
    which `ls` prints where it is no directory. Anything else -- a substitution with another body,
    a parameter expansion, a glob that could match `.` or `..` -- is None: unresolvable.
    """
    expanded = _expand(token, parts)
    whole = PLACEHOLDER.fullmatch(token)
    if whole is not None and parts[int(whole.group(1))][0] == SUBSTITUTION:
        body = parts[int(whole.group(1))][1]
        listing = LISTING_BODY.match(body)
        if listing is None or ".." in body:
            return None
        return [PICKED + "*"] + ([listing.group(1)] if listing.group(1) else [])
    if _carries_substitution(token, parts) or _has_bare_variable(token, parts):
        return None
    if _carries_brace_expansion(token):
        return None
    # A word that spells an operator of zsh's `EXTENDED_GLOB` unquoted is a glob too, which zsh
    # matches with a startup file's `setopt extendedglob`: `for f in d/^x` binds `d/y`
    zsh = ZSH_GLOB_OPERATOR.search(PLACEHOLDER.sub("x", token)) is not None
    if _carries_live_glob(token) or zsh:
        head = PATH_SPECIAL.split(expanded, 1)[0]
        directory = head.rpartition("/")[0]
        if _glob_may_climb(expanded) or ".." in (expanded if zsh else directory).split("/"):
            return None
        # The pattern in which a quote's glob characters are literal, `_glob_word`, at each
        # reading of its tildes, `_tilde_readings`; one that starts at `/` is matched from there.
        # One that keeps a tilde, as bash reads `~"/k"*`, matches names that keep it: none to
        # read, `LITERAL_TILDE`
        patterns = _tilde_readings(token, parts, marked=True)
        if any(
            UNREAD_VALUE in pattern or LITERAL_TILDE.search(_plain(pattern)) for pattern in patterns
        ):
            return None
        return [PICKED + pattern for pattern in patterns]
    # Quoted, the word is a literal here, but bash globs it again where an unquoted `$f` uses
    # it: `for f in '.?'; do grep -r x $f; done` reads `..` in a bash older than 5.2. Placed as
    # the literal it spells, such a value would be measured below the directory it climbs from.
    if _has_wildcard(expanded) and _glob_may_climb(expanded):
        return None
    return _literal_readings(token, parts)


def _literal_readings(token: str, parts: list[tuple[str, str]]) -> list[str] | None:
    """Each value a `for`-list word the shell doesn't glob gives, or None where it can't tell.

    Both shells expand a `~` that starts a word of the list, and bash one in a word shaped like
    an assignment: `for p in ~` binds the home directory, which the text `~` would place in the
    project. Each reading is one value the name may hold, `_tilde_readings`. One that keeps a
    tilde, as `for p in '~'` binds, is none to read: `LITERAL_TILDE`.
    """
    readings = _tilde_readings(token, parts)
    if any(UNREAD_VALUE in reading or LITERAL_TILDE.search(reading) for reading in readings):
        return None
    return readings


def _loop_flag_values(words: list[str], parts: list[tuple[str, str]]) -> list[str] | None:
    """The values a `for` list gives its name, as the flag checks read them, or None.

    A word that gives a `PICKED` value is none to read, as a file `-rf` may be one of its
    matches, unless zsh alone globs it, through an operator of `EXTENDED_GLOB`, after a text no
    match can make a flag, `_zsh_glob_prefix`. Then it is read as bash reads it, the word it is,
    and as zsh may, that text followed by any other, `OPERATOR_VALUE`: `for r in HEAD~1 HEAD^`
    gives no flag to `git diff $r..HEAD`, while a `printf $r` still reads a format it didn't read.
    Only the flag checks and the validators ask this: a `cd $d`, which zsh takes to a match,
    reads `$d` as unread, `_classify_with`.
    """
    values: list[str] = []
    for word in words:
        shapes = _loop_value_shapes(word, parts)
        if shapes is None:
            return None
        if any(PICKED in shape for shape in shapes):
            prefix = _zsh_glob_prefix(word, parts)
            readings = None if prefix is None else _literal_readings(word, parts)
            if prefix is None or readings is None:
                return None
            shapes = [*readings, prefix + OPERATOR_VALUE]
        values.extend(shapes)
    return values


def _tilde_expansion(text: str) -> str | None:
    """The directory a word starting with an unquoted `~` names, or None where the shell picks it.

    `~` and `~/x` are in the home directory. Any other prefix is a value the shell holds:
    `~+` and `~-` are `$PWD` and `$OLDPWD`, and `~1`, `~+1` and `~-1` entries of the directory
    stack. zsh reads `~name` as a named directory before a user's home: one a startup file's
    `hash -d` names, or a parameter whose value starts with `/`, as `~HOME` and `~OLDPWD` are.
    `os.path.expanduser` leaves each of these as the text it is, a name in the project, unless a
    user has the name, whose home directory bash reads.
    """
    if text[1:].split("/", 1)[0]:
        return None
    return os.path.expanduser(text)


def _tilde_word(text: str) -> str:
    """``text``, which starts with an unquoted `~`, with its prefix read by `_tilde_expansion`.

    Where the shell picks the directory, it is `UNREAD_VALUE`, and the rest of the word below it.
    """
    directory = _tilde_expansion(text)
    if directory is not None:
        return directory
    _, slash, rest = text.partition("/")
    return UNREAD_VALUE + slash + rest


def _tilde_elements(token: str, parts: list[tuple[str, str]]) -> list[tuple[str, bool]]:
    """``token``'s characters as the shell reads them, each with whether a quote made it literal.

    A backslash is a quote here. A quoted part with no character, as `""` is, stands as one
    element with none: it still quotes a tilde-prefix it sits in. A substitution is
    `SUBSTITUTION_MARKER`, quoted.
    """
    elements: list[tuple[str, bool]] = []
    index = 0
    for match in PLACEHOLDER.finditer(token):
        elements += [(char, False) for char in token[index : match.start()]]
        kind, value = parts[int(match.group(1))]
        text = SUBSTITUTION_MARKER if kind in RUNS_A_COMMAND else value
        elements += [(char, True) for char in text] or [("", True)]
        index = match.end()
    elements += [(char, False) for char in token[index:]]
    return elements


def _tilde_reading(
    elements: list[tuple[str, bool]], *, bash: bool, value_from: int | None, marked: bool = False
) -> str:
    """The text bash, or else zsh, makes of a word by expanding its tildes.

    A `~` that starts the word expands. With ``value_from``, where the value of an assignment
    starts, or of a word shaped like one, so does one that starts the value or follows a `:` in it.
    The tilde-prefix runs to the next `/`, or `:` in a value, and an empty one is the home
    directory; any other is `UNREAD_VALUE`, as `_tilde_expansion` reads it.

    The shells differ on quoting. bash expands only after an unquoted `:`, and only where no
    character of the prefix is quoted, the prefix running to the next unquoted `/` or `:`: it keeps
    `~"/x"` and `a':'~/x` as they are spelled. zsh expands wherever the `~` itself is unquoted, the
    prefix running to the next `/` or `:` however quoted: `~"/x"` is its home directory's `x`.

    They differ on an empty quote too. bash looks for a tilde in the word as written, so an empty
    quote in front of the `~` keeps it. zsh looks once the quotes are gone, unless a startup file
    sets `SH_FILE_EXPANSION`, so a `~` with only empty quotes in front of it is where it would be
    without them: zsh 5.9 read `""~/x` and `''~/x` as the home directory's `x`, where bash 5.2
    read `~/x` in the working directory (#229).

    With ``marked``, each glob character a quote holds is marked as `_glob_word` marks it.
    """
    starts = {0}
    if value_from is not None:
        starts.add(value_from)
    out: list[str] = []
    index = 0
    while index < len(elements):
        char, quoted = elements[index]
        if index in starts and not char and not bash:
            # An empty quote, which zsh has removed by the time it reads the tilde
            starts.add(index + 1)
        if index in starts and char == "~" and not quoted:
            delimiters = "/:" if value_from is not None and index >= value_from else "/"
            end = index + 1
            while end < len(elements):
                following, following_quoted = elements[end]
                if following and following in delimiters and not (bash and following_quoted):
                    break
                end += 1
            prefix = elements[index + 1 : end]
            if not (bash and any(prefix_quoted for _, prefix_quoted in prefix)):
                name = "".join(prefix_char for prefix_char, _ in prefix)
                out.append(UNREAD_VALUE if name else _home())
                index = end
                continue
        if value_from is not None and index >= value_from and char == ":" and not (bash and quoted):
            starts.add(index + 1)
        literal = (
            marked
            and quoted
            and char in GLOB_CHARACTERS
            and not (index and elements[index - 1][0] == "$")
        )
        out.append(GLOB_LITERAL + char if literal else char)
        index += 1
    return "".join(out)


def _tilde_readings(
    token: str, parts: list[tuple[str, str]], *, assignment: bool = False, marked: bool = False
) -> list[str]:
    """Each text bash or zsh makes of ``token``, a reduced word, by expanding its tildes.

    With ``assignment``, ``token`` is an assignment's value. Otherwise it is a word of a command,
    which a shell may also expand as a value after its first unquoted `=`: bash in a word whose
    name is an identifier, outside posix mode, `for` lists included, and zsh in any word under
    `magic_equal_subst`, which a startup file can set. Each reading is one `_tilde_reading` makes;
    a word without a `~` has one, its text. With ``marked``, each is a pattern `_glob_word` would
    build, in which a quote's glob characters are marked.
    """
    text = _expand(token, parts)
    if "~" not in text:
        return [_glob_word(token, parts) if marked else text]
    elements = _tilde_elements(token, parts)
    value_froms: list[int | None] = [0] if assignment else [None]
    if not assignment:
        # Not one at the start: a word that starts with `=` is zsh's `=cmd`
        equals = next(
            (index for index, (char, quoted) in enumerate(elements) if char == "=" and not quoted),
            0,
        )
        if equals:
            value_froms.append(equals + 1)
    readings = [
        _tilde_reading(elements, bash=bash, value_from=value_from, marked=marked)
        for value_from in value_froms
        for bash in (True, False)
    ]
    return list(dict.fromkeys(readings))


def _assigned_value(value_token: str, parts: list[tuple[str, str]]) -> str | None:
    """The value an assignment stores in both shells, or None where it can't be read.

    That is where they store different ones, as for `x=~"/a"`, `~/a` to bash and the home
    directory's `a` to zsh, and where the shell picks a directory in it, as `$OLDPWD` for `x=~-`.
    """
    readings = _tilde_readings(value_token, parts, assignment=True)
    if len(readings) != 1 or UNREAD_VALUE in readings[0]:
        return None
    return readings[0]


# A `~` in a value that filename expansion reads in each word the value splits into: one that
# starts it, and under zsh's `magic_equal_subst` one after an `=` or a `:`. bash keeps it where an
# unquoted `$x` uses the value, and zsh expands it under `glob_subst`, which a startup file can
# set: such a value, as `x='a ~/b'` and `for x in '~'` hold, has no one reading there. It is not
# spliced, and a `for` value is not read at all.
LITERAL_TILDE = re.compile(r"(?:^|[\s=:])~")


def _literal_loop_values(
    segments: list[list[str]], parts: list[tuple[str, str]], bindings: dict[str, int]
) -> dict[str, list[str]]:
    """The values each `for` variable can take, for resolving it inside a path.

    Wider than `_safe_loop_names`: a glob or `$(ls)` list resolves here, to each path it can
    give `"$f"`, `PICKED`, but it is never a reason to exempt `"$f"` from the flag check.
    A header is read where it starts its segment, after any `do`, `then` or `{` in front of it,
    `_binding_words`. A name is left out unless the loop is the one binding of it that
    `_bindings` counts, and its list is resolvable: `for p in .; do p=~; ...` reads `~`.
    """
    values: dict[str, list[str]] = {}
    for segment in map(_binding_words, segments):
        if len(segment) < 3 or segment[0] not in WORD_LIST_HEADS or segment[2] != "in":
            continue
        name = _expand(segment[1], parts)
        if bindings.get(name) != 1:
            continue
        shapes: list[str] = []
        for word in segment[3:]:
            shape = _loop_value_shapes(word, parts)
            if shape is None:
                break
            shapes.extend(shape)
        else:
            values[name] = shapes
    return values


# A parameter expansion in the unquoted part of a word: `$q`, `${q}`, `${=q}`, `${q:-x}`.
UNQUOTED_EXPANSION = re.compile(r"\$\{?=?([A-Za-z_][A-Za-z0-9_]*)")

# What a clean value may not hold: a separator, which splits it into words, and a pattern
# character, which can close a pattern with the text around the use: `q=']'; sort [-${q}o` is
# `[-]o`. A parenthesis is one under bash's `extglob`.
UNSAFE_IN_A_GLUED_VALUE = frozenset(" \t\n*?[]()")


def _header(words: list[str], index: int) -> tuple[list[str], int | None]:
    """The names the `for` at ``words[index]`` binds, and the index of the `do` its body follows.

    The word after `for` is a name whatever it is, `do` included, and zsh binds every word
    after it up to `in` or `do`: `for q p in a --o` sets `p` to `--o`. After `in` come the
    loop's words, which are data. Without an `in`, the header loops over the positional
    parameters, and a `do` ends it in the same segment, so `for p do touch x` runs `touch x`
    once for each, and zsh's `argv=a` sets one. The index is None for a header whose body is in
    a later segment.
    """
    end = index + 2
    while end < len(words) and words[end] not in ("in", "do"):
        end += 1
    body = end if end < len(words) and words[end] == "do" else None
    return words[index + 1 : end], body


def _refuse_binding(name: str) -> None:
    """Refuse a binding of a name a later program reads, `_names_the_environment`.

    By an assignment or a builtin: `PATH=.` and `export XDG_CONFIG_HOME=.` each make a later
    `git status` run a program of the project's. A `for` header's names get the same check in
    `_check_loop_names`.
    """
    if _names_the_environment(name):
        raise NotReadOnly(f"refused environment variable assignment: {name}")


# The words in front of a builtin that still run it as one: `builtin read p` reads into `p`.
# `command` is one too, which `_check_command_builtin` refuses outright, except before `grep` or
# `find` (`COMMAND_RUNS`).
PRECOMMANDS = frozenset({"builtin", "noglob", "nocorrect"})

# The builtins of bash and zsh that bind the names their operands give, as `read p`,
# `export p=x` and `unset p` do, each with the letters of the options that take the next word
# as a value: bash's `read -p prompt`.
NAME_OPERAND_BINDERS = {
    "declare": "",
    "export": "",
    "float": "",
    "integer": "",
    "local": "",
    "readonly": "",
    "typeset": "",
    "unset": "",
    "mapfile": "CcdnOsu",
    "readarray": "CcdnOsu",
    "read": "diNnptu",
    "vared": "fiMmprt",
}

# The options of bash's `read` whose value, as the next word, zsh's `read` takes for a name:
# zsh's `-n` takes no value and its `-t` only a number, so `read -t p` reads into `p`. Glued
# on, as in `-tp`, the letters are more options to zsh. zsh 5.9 has no `-i` or `-N`, and its
# `-p` reads a coprocess.
READ_NAME_LETTERS = "nt"

# The builtins that bind the name one option takes, and none of their operands: zsh's `print
# -v p` and `set -A p`, and bash's `wait -p p`. Each with that option's letter, then the
# letters of its other options that take the next word. `printf -v p` binds too, which
# `_check_printf` refuses in every spelling, a value the command sets in place included.
NAME_OPTION_BINDERS = {"print": ("v", "CfuxX"), "set": ("A", "o"), "wait": ("p", "")}

# The names a builtin binds that none of its words spell: zsh's `read -A` with no name fills
# `reply`, and `set` and `shift` rebind the positional parameters, which zsh's `argv` holds.
# Only a name an assignment may bind matters: bash's `REPLY`, `MAPFILE` and `OPTARG`, filled
# the same way, are refused wherever the command assigns them, so no reader trusts a value.
IMPLICIT_BINDINGS = {"read": ("reply",), "set": ("argv",), "shift": ("argv",)}

# The builtins that bind names neither table reads: `getopts` its second operand, and `let`
# each name it assigns
OTHER_BINDERS = frozenset({"getopts", "let"})
BINDER_TABLES = (NAME_OPERAND_BINDERS, NAME_OPTION_BINDERS, IMPLICIT_BINDINGS, OTHER_BINDERS)

# The builtins whose `-n` declares a nameref: after `declare -n r=p`, `r=x` binds `p`
NAMEREF_BINDERS = frozenset({"declare", "local", "typeset"})

# The builtins whose `-m` makes each operand a pattern in zsh: `unset -m 'p*'` unsets each name
# it matches, and `typeset -m '(p)'=x` binds `p`, a pattern with no wildcard in it
PATTERN_BINDERS = frozenset(
    {"declare", "export", "float", "integer", "local", "readonly", "typeset", "unset"}
)

# A name at the start of a word, as `p=x`, `p+=x` and `p[1]=x` assign to `p`
NAME_PREFIX = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)(?:\+?=|\[)")

# A word that is a name: `p`, or zsh's `read 'p?prompt'`
NAME_OPERAND = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)(?:\?.*)?", re.DOTALL)

# A name in an arithmetic expression, and one a plain `=` assigns, as each of `p=q=1` does. A
# letter after a digit, a `#` or a `.` is part of a number: `0x1f`, `16#ff`, `1e5`.
ARITHMETIC_NAME = re.compile(r"(?<![A-Za-z0-9_#.])[A-Za-z_][A-Za-z0-9_]*")
ARITHMETIC_ASSIGNED = re.compile(r"(?<![A-Za-z0-9_#.])([A-Za-z_][A-Za-z0-9_]*)\s*=(?!=)")


def _bindings(segments: list[list[str]], parts: list[tuple[str, str]]) -> dict[str, int]:
    """How many times this command binds each name, counted wherever it does.

    A reader takes a name's values only where the bindings it read are every one counted here:
    `p=a; { p=b; }` binds `p` twice, and a reader that sees one of them reads a value the shell
    may not hold. So a word that may bind a name is counted as one:

    - every word shaped as `name=`, wherever it stands: after `then` or `{`, and as an argument
      such as `make q=1`, which costs only a refusal of a word that uses `q`
      - but no argument of `gh`, a program of its own, which binds no name of the shell: a field
        is a `key=value`, whose key is often the name of the value it holds, as in `-f q="$q"`.
        bash's `set -k` puts such a word in `gh`'s environment alone
    - every name a `for` header binds, `_header`, wherever the `for` stands
    - each name a builtin binds: `NAME_OPERAND_BINDERS`, `NAME_OPTION_BINDERS`,
      `IMPLICIT_BINDINGS`, the second operand of `getopts`, and each name `let` assigns
    - `_`, which every command binds to its last word: `echo --o` makes `"${_}utput=x"`
      `--output=x`

    A builtin can bind a name the command doesn't spell, which can be any name, so these are
    refused outright: a name the shell builds, as in `export $n=x` and `read -t "$n"`, or a
    pattern names, as in zsh's `unset -m 'p*'` and `typeset -m '(p)'`, a nameref, after which
    `r=x` binds the name `r` holds, and a `let` that reads a variable, `_let_names`. So is a
    binding of a name `_refuse_binding` refuses, `READ_NAME_LETTERS` included.

    A builtin is read where it is the program, `_program_index`. A binding that no such builtin
    spells, by an alias or a function of a startup file, or by `eval` or `source` under a rule,
    is not counted.
    """
    counts: dict[str, int] = {"_": 1}
    for segment in segments:
        start = _program_index(segment)
        program = _expand(segment[start], parts) if start is not None else ""
        # A builtin's own words are read by `_builtin_names`; anywhere else, a word shaped as
        # `name=` counts, but for `gh`'s arguments
        binder = start is not None and _binds(program)
        end = len(segment)
        if start is not None and (binder or program == "gh"):
            end = start + 1
        names: list[str] = []
        for index, word in enumerate(segment[:end]):
            if word in WORD_LIST_HEADS:
                names += [_expand(name, parts) for name in _header(segment, index)[0]]
            elif ASSIGNMENT.match(word):
                names.append(word.split("=", 1)[0].rstrip("+"))
        if binder:
            bound, maybe = _builtin_names(program, segment[end:], parts)
            for name in bound + maybe:
                _refuse_binding(name)
            names += bound + maybe + list(IMPLICIT_BINDINGS.get(program, ()))
        for name in names:
            counts[name] = counts.get(name, 0) + 1
    return counts


def _command_index(
    words: list[str],
    *,
    refuse: bool,
    assignments: list[str] | None = None,
    headers: list[int] | None = None,
) -> int | None:
    """The index of the command in this segment, past the structure in front of it, or None.

    The one walk to it, so that `_strip_structure`, which checks the command there, and
    `_bindings`, which reads the builtin there, agree on where it starts, and
    `_wildcard_assignments`, which reads the assignments it steps past, into ``assignments``,
    and `_loop_headers`, which reads the index of each `for` it steps past, into ``headers``.
    With ``refuse``, it refuses what `_strip_structure` does on the way: `case` and `select`, a
    binding of a name `_refuse_binding` refuses, by an assignment or a `for` header, and an
    assignment that prefixes a command.
    """
    index = 0
    while index < len(words):
        word = words[index]
        if word in ("case", "select"):
            if refuse:
                raise NotReadOnly(f"unsupported shell control structure: {word}")
            return index
        if word in WORD_LIST_HEADS:
            if headers is not None:
                headers.append(index)
            # The values a header binds are data, and its names are bindings, held to the
            # check an assignment gets: `for PATH in .` is `PATH=.`. A body after its `do` in
            # this segment is a command, as in `for p do touch x`.
            names, body = _header(words, index)
            if refuse:
                _check_loop_names(names)
            if body is None:
                return None
            index = body
            continue
        if word in STRUCTURE:
            index += 1
            continue
        if ASSIGNMENT.match(word):
            if assignments is not None:
                assignments.append(word)
            if refuse:
                # TODO(decision): `while IFS= read -r line; do ...; done` prompts here. An
                # *empty* `IFS=` prefixed to one command is scoped to that command and can
                # only reduce word-splitting, so it could be allowed; `read` itself only
                # assigns variables and could join READ_ONLY. A `read` variable stays
                # unresolvable, so it still prompts in a flag or file position.
                _refuse_binding(word.split("=", 1)[0].rstrip("+"))
                # Refuse prefix environment assignments before command execution
                if index + 1 < len(words) and not ASSIGNMENT.match(words[index + 1]):
                    raise NotReadOnly(f"environment variable prefix on command: {word}")
            index += 1
            continue
        return index
    return None


def _loop_headers(segment: list[str]) -> list[tuple[list[str], list[str]]]:
    """Each `for` header with an `in` in this segment: the names it binds, and its list's words.

    Wherever the walk to the segment's command steps past it, `_command_index`: at the start,
    and after `do`, `then`, `{` or `!` too.
    """
    starts: list[int] = []
    _command_index(segment, refuse=False, headers=starts)
    found: list[tuple[list[str], list[str]]] = []
    for start in starts:
        names, _ = _header(segment, start)
        end = start + 1 + len(names)
        if segment[end : end + 1] == ["in"]:
            found.append((names, segment[end + 1 :]))
    return found


def _program_index(words: list[str]) -> int | None:
    """The index of the program this segment runs, past `PRECOMMANDS` too, or None.

    `builtin read p` runs `read`, which binds `p`.
    """
    index = _command_index(words, refuse=False)
    while index is not None and words[index] in PRECOMMANDS:
        index = index + 1 if index + 1 < len(words) else None
    return index


def _binds(program: str) -> bool:
    """Whether this program is a builtin `_builtin_names` reads the bindings of."""
    return any(program in table for table in BINDER_TABLES)


def _builtin_names(
    program: str, args: list[str], parts: list[tuple[str, str]]
) -> tuple[list[str], list[str]]:
    """The names a binding builtin binds: those it does, and those it may.

    The second are the words zsh's `read` takes for a name where bash's reads an option's
    value, `READ_NAME_LETTERS`, as in `read -t p`. Options end at the first operand or `--`, as
    both shells' builtins read them.
    """
    if program == "let":
        return _let_names(args, parts), []
    if program == "getopts":
        # `getopts optstring name`, after the `--` that may end its options
        operands = args[1:] if args and _expand(args[0], parts) == "--" else args
        return _operand_names(operands[1:2], parts), []
    if program not in NAME_OPERAND_BINDERS and program not in NAME_OPTION_BINDERS:
        return [], []  # it binds only what `IMPLICIT_BINDINGS` gives it
    name_letter, value_letters = NAME_OPTION_BINDERS.get(
        program, (None, NAME_OPERAND_BINDERS.get(program, ""))
    )
    name_letters = READ_NAME_LETTERS if program == "read" else ""
    bound: list[str] = []
    maybe: list[str] = []
    index = 0
    while index < len(args):
        token, text = args[index], _expand(args[index], parts)
        if _word_the_shell_builds(token, parts):
            # It can be an option: the one that takes a name, as `$o` holding `-v` is to
            # `print $o p`. A name operand the shell builds is refused below.
            if name_letter is not None:
                raise NotReadOnly(f"{program} given an option the shell builds: {text}")
            break
        if len(text) < 2 or text[0] not in "-+":
            break
        index += 1
        if text == "--":
            break
        if program in NAMEREF_BINDERS and "n" in text[1:]:
            raise NotReadOnly(f"{program} declares a nameref: {text}")
        if program in PATTERN_BINDERS and "m" in text[1:]:
            raise NotReadOnly(f"a builtin binds the variables a pattern names: {text}")
        for position, letter in enumerate(text[1:], 1):
            if letter != name_letter and letter not in value_letters:
                continue
            # The option's value: the rest of the word, or the next one
            glued = position < len(text) - 1
            if glued:
                value = [text[position + 1 :]]
            else:
                value, index = args[index : index + 1], index + 1
            if letter == name_letter:
                bound += _operand_names(value, parts)
            elif letter in name_letters and not glued:
                maybe += _operand_names(value, parts)
            break
    if name_letter is None:
        bound += _operand_names(args[index:], parts)
    return bound, maybe


def _let_names(args: list[str], parts: list[tuple[str, str]]) -> list[str]:
    """The names `let` assigns, each with a plain `=`.

    Arithmetic reads a variable's value as an expression of its own, so a `let` that reads a
    variable binds whatever that value assigns, which can be any name: after `q=PATH=1`, `let
    q` sets `PATH`, and so do `let i++` and `let "i=$i+1"` after `i=PATH=1`, the shell putting
    `$i`'s value in first. Such a `let` is refused, as `$((q))` is: one that reads a name, as
    an operator other than `=` does, or one the shell builds. What is left assigns numbers, as
    `let i=0` and `let 'a = b = 1'` do.
    """
    names = []
    for token in args:
        text = _expand(token, parts)
        if _word_the_shell_builds(token, parts):
            raise NotReadOnly(f"let given a word the shell builds: {text}")
        assigned = list(ARITHMETIC_ASSIGNED.finditer(text))
        starts = {match.start() for match in assigned}
        if any(match.start() not in starts for match in ARITHMETIC_NAME.finditer(text)):
            raise NotReadOnly(f"variable inside arithmetic: {text}")
        names += [match.group(1) for match in assigned]
    return names


def _operand_names(args: list[str], parts: list[tuple[str, str]]) -> list[str]:
    """The name each of a builtin's name operands binds.

    `p`, `p=x`, `p+=x`, `p[1]=x` and zsh's `'p?prompt'` each bind `p`. One whose name the shell
    builds, as `$n=x` and `"$n"` are, can bind any name, and is refused. Any other word, such as
    a number zsh's `typeset -L 10` takes, or `'p*'`, binds none: an operand is a pattern only
    after zsh's `-m`, which `_builtin_names` refuses.
    """
    names = []
    for token in args:
        match = NAME_PREFIX.match(token)  # the name spelled out, whatever the value is
        if match is None and _word_the_shell_builds(token, parts):
            raise NotReadOnly(
                f"a builtin binds a variable whose name the shell builds: {_expand(token, parts)}"
            )
        text = _expand(token, parts)
        match = match or NAME_OPERAND.fullmatch(text) or NAME_PREFIX.match(text)
        if match is not None:
            names.append(match.group(1))
    return names


def _word_the_shell_builds(token: str, parts: list[tuple[str, str]]) -> bool:
    """Whether the shell still builds this word.

    An expansion, a substitution, a wildcard it expands or a brace.
    """
    return (
        _has_bare_variable(token, parts)
        or _carries_substitution(token, parts)
        or _carries_live_glob(token)
        or _carries_brace_expansion(token)
    )


def _known_values(
    segments: list[list[str]],
    parts: list[tuple[str, str]],
    splice_vars: dict[str, list[str]],
    loop_values: dict[str, list[str]],
    bindings: dict[str, int],
) -> dict[str, list[str] | None]:
    """Each name this command binds, with the values it can hold, or None where they are unread.

    A name's values are known where its one binding is one this module read as literal: an
    assignment that `_literal_assignments` accepted, or a `for` header that
    `_literal_loop_values` resolved, as `_loop_flag_values` reads it. Each of those holds only a
    name that `_bindings` counts once, so the binding it read is the name's only one. The value
    is the one bash stores, before any split: `q=' -o'` holds ` -o`, which `splice_vars` keeps as
    the one word `-o`.

    Each is read where it starts its segment, after any `do`, `then` or `{` in front of it,
    `_binding_words`. Any other name ``bindings`` holds is unread: one bound twice, by an
    append, after `else` or `!`, by a header that binds the name second, by a builtin, or by a
    glob or `$(ls)` list, which a planted file name decides, and which only the path checks
    read, as its `PICKED` values, unless zsh alone globs it after a text no match can make a
    flag. `$_` is always unread: each command sets it to its last word.

    A name this command never binds is left out: the residual `_word_the_shell_decides`
    documents.

    These are the values wherever the binding stands: `_classify_with` then reads as unread
    each name whose value the shell may not hold where a word uses it, `_unsettled_names`.
    """
    values: dict[str, list[str]] = {}
    for segment in map(_binding_words, segments):
        if len(segment) >= 3 and segment[0] in WORD_LIST_HEADS and segment[2] == "in":
            name = _expand(segment[1], parts)
            flag_values = _loop_flag_values(segment[3:], parts) if name in loop_values else None
            if flag_values is not None:
                values[name] = flag_values
            continue
        for word in segment:
            if not ASSIGNMENT.match(word):
                break
            name, _, value_token = word.partition("=")
            # `name` keeps the `+` of an append, which `splice_vars` never holds
            if name in splice_vars:
                value = _assigned_value(value_token, parts)
                if value is not None:
                    values[name] = [value]
    return {name: values.get(name) for name in bindings}


# The separators in front of a binding that run it whatever came before: the start of the command
# or of a line, `;`, and `&`, which puts the command before it in the background
SETTLING_SEPARATORS = frozenset({"\n", ";", "&"})

# The separators after a binding that run it outside the shell: bash runs each command of a
# pipeline in a subshell, and `&` runs it in one in the background
SUBSHELL_SEPARATORS = frozenset({"|", "|&", "&"})

# The words that open a compound command whose body is in the segments after them, and those that
# close one. The shell may skip a body, as in `false && { d=src; }` and `if false; then d=src; fi`,
# and runs one in a pipeline or behind `&` in a subshell, as in `{ d=src; } &`. A `for` header
# opens one where a `do` follows it, `_compound_structure`.
COMPOUND_OPENERS = frozenset({"{", "if", "while", "until"})
COMPOUND_CLOSERS = frozenset({"}", "fi", "done"})

# The words in front of a binding that start the body it runs in: a loop's, a branch's and a
# group's. The shell runs the binding first in that body, whenever it runs the body. Only the 3
# #178 names: a binding after `else`, `!` or `time`, or in a condition after `if`, `elif`,
# `while` or `until`, stays unread
BINDING_OPENERS = frozenset({"do", "then", "{"})

# A redirection, in any shape `_classify_with` strips or marks before it splits the segments,
# then one of `BINDING_OPENERS` on the same line. bash takes that word for no reserved word but a
# program's name, with the binding after it as an argument, and zsh rejects it: bash 5.2.21 ran
# `2>/dev/null { d=<s>; echo x >> "$d<dir>/f"` with `d` unset, and wrote `<dir>/f`, and zsh 5.9
# reported a parse error. The stripping leaves the word first in its segment, where
# `_binding_start` and `_body_end` read it as a body's opener, so the command is refused instead
REDIRECTED_OPENER = re.compile(
    r"(?<![^\s;|&(])(?:&|[0-9]*)(?:>>?|<)&?[ \t]*[^\s;|&()<>]+"
    r"[ \t]+(?:\{|do|then)(?=[\s;|&)]|$)"
)


def _binding_start(segment: list[str]) -> int:
    """The index of the first word past the `BINDING_OPENERS` in front of a segment's binding."""
    index = 0
    while index < len(segment) and segment[index] in BINDING_OPENERS:
        index += 1
    return index


def _binding_words(segment: list[str]) -> list[str]:
    """A segment's words from where an assignment or a `for` header in it may start (#178).

    Past each `do`, `then` or `{` in front of it, `BINDING_OPENERS`, so that `for r in o/a o/b;
    do for n in 1 2; do gh issue view $n -R $r; done; done` reads the inner header, as it reads
    one a newline puts at the start of its segment. Where its value holds is
    `_unsettled_names`'.
    """
    return segment[_binding_start(segment) :]


def _names_used(words: list[str], parts: list[tuple[str, str]]) -> set[str]:
    """Each name these words expand: unquoted, double-quoted, or in a substitution's body.

    Read wider than the shell reads them, which costs only a name read as unread: a body is
    searched as its raw text, so a `'$d'` inside it counts too. A part's value holds no
    placeholder, as the command can't carry `PLACEHOLDER_MARK`, so there is one level to read.
    """
    names: set[str] = set()
    for word in words:
        names.update(UNQUOTED_EXPANSION.findall(PLACEHOLDER.sub("", word)))
        for index in map(int, PLACEHOLDER.findall(word)):
            kind, value = parts[index]
            if kind == DOUBLE_QUOTED or kind in RUNS_A_COMMAND:
                names.update(UNQUOTED_EXPANSION.findall(value))
    return names


def _first_bindings(segment: list[str], parts: list[tuple[str, str]]) -> list[str]:
    """The names this segment binds where `_known_values` reads a value.

    Each assignment that starts the segment, or the name of the `for` header the segment is,
    after any `do`, `then` or `{` in front of them, `_binding_words`.
    """
    segment = _binding_words(segment)
    if len(segment) >= 3 and segment[0] in WORD_LIST_HEADS and segment[2] == "in":
        return [_expand(segment[1], parts)]
    names = []
    for word in segment:
        if not ASSIGNMENT.match(word):
            break
        names.append(word.partition("=")[0])
    return names


def _compound_structure(segments: list[list[str]]) -> tuple[list[int], dict[int, int]]:
    """How many compound commands each segment starts inside, and where each `for` loop ends.

    The structure words in front of each segment's command, as `_command_index` walks them, open
    and close them: `COMPOUND_OPENERS`, a `for` header a `do` follows, and `COMPOUND_CLOSERS`.
    zsh's short `for`, `for d in a; true`, which its default `SHORT_LOOPS` allows and bash
    refuses, has neither `do` nor `done`: every segment after it counts as inside one more, and
    a later `done` closes the loop around it. The second value maps the segment of each `for`
    header that opens a loop to the segment of the `done` that closes it.
    """
    depths: list[int] = []
    loop_ends: dict[int, int] = {}
    # The compounds open at this point, innermost last: the segment of a `for` header, or None
    opened: list[int | None] = []
    short_loops = 0
    for position, segment in enumerate(segments):
        depths.append(len(opened) + short_loops)
        index = 0
        while index < len(segment):
            word = segment[index]
            if word in COMPOUND_CLOSERS:
                header = opened.pop() if opened else None
                if header is not None and word == "done":
                    loop_ends[header] = position
                index += 1
            elif word in WORD_LIST_HEADS:
                _, body = _header(segment, index)
                following = segments[position + 1][:1] if position + 1 < len(segments) else []
                if body is not None or following == ["do"]:
                    opened.append(position)
                else:
                    short_loops += 1
                if body is None:
                    break
                index = body
            elif word in COMPOUND_OPENERS:
                opened.append(None)
                index += 1
            elif word in STRUCTURE:
                index += 1
            else:
                break
    return depths, loop_ends


def _unsettled_names(
    segments: list[list[str]],
    separators: list[tuple[str, str]],
    parts: list[tuple[str, str]],
    names: set[str],
) -> set[str]:
    """Each of ``names`` whose value from this command the shell may not hold where it is used.

    `_known_values` reads a name's one binding wherever it stands, but the shell holds that
    value only once the binding has run, in the shell itself. Before that, or where it never
    runs, the name holds the value it had before, and an unset one expands to nothing: in
    `cd $d; d=src`, and in `false && d=src; cd $d`, the `cd` goes to the home directory.

    A name a `for` header binds keeps its values in the loop's body, which runs only once the
    header has bound it, in the same shell, wherever the loop stands. Not in a redirection of the
    loop's own `done`, which the shell opens before the first turn: bash 5.2.21 wrote
    `for s in a; do true; done > ./${s}x` to `x`. Anywhere else, a name keeps its values only
    where its binding:

    - comes before every segment that uses it, `_names_used`, its own included
    - stands in no compound command, `_compound_structure`, or has every use in the body that
      holds it, `_body_end`: the shell may skip a body, and runs one in a subshell in a pipeline
      or behind `&`, but a use in it runs after the binding, in the same shell, as in
      `if true; then n=1; gh api "repos/o/r/issues/$n"; fi` (#178)
    - follows a separator that runs it whatever came before, `SETTLING_SEPARATORS`: not `&&`,
      `||` or a pipe; or starts its body, after `do`, `then` or `{`, `BINDING_OPENERS`
    - runs in the shell itself, `SUBSHELL_SEPARATORS`: not in a pipeline, nor behind `&`, by
      the separator after its segment, or after the `done` of the loop it opens
    - is no `for` whose list may hold no word, which then runs no turn: one with a word that may
      give none, `_may_give_no_word`, such as a wildcard, which bash's `nullglob` and zsh's
      `null_glob` drop where it matches nothing, or a `$(ls)` of an empty directory

    ``separators`` holds the separator before and after each segment, `_segment_separators`.
    """
    depths, loop_ends = _compound_structure(segments)
    binders: dict[str, list[int]] = {}
    # The segments that use each name, in order
    uses: dict[str, list[int]] = {}
    for position, segment in enumerate(segments):
        for name in _first_bindings(segment, parts):
            binders.setdefault(name, []).append(position)
        for name in _names_used(segment, parts):
            uses.setdefault(name, []).append(position)
    unsettled: set[str] = set()
    for name in names:
        bound = binders.get(name, [])
        if len(bound) != 1:
            unsettled.add(name)
            continue
        index = bound[0]
        used = uses.get(name, [])
        first, last = (used[0], used[-1]) if used else (len(segments), -1)
        start = _binding_start(segments[index])
        header = segments[index][start:]
        loop = header[0] in WORD_LIST_HEADS
        # The segment that ends what binds the name: the `done` of a loop, else its own
        end = loop_ends.get(index) if loop else index
        if end is None or first <= index or end in used:
            # zsh's short `for`, or one no `done` closes, ends where this module doesn't read,
            # and a use in its `done` is one before its first turn
            unsettled.add(name)
        elif last > end and (
            # A `{` in front of the binding opens the body that holds it, and a `do` or a `then`
            # one this module may not count, as zsh's `repeat`
            ((depths[index] > 0 or start > 0) and last > _body_end(segments, end + 1))
            or (start == 0 and separators[index][0] not in SETTLING_SEPARATORS)
            or separators[end][1] in SUBSHELL_SEPARATORS
            or (loop and any(_may_give_no_word(word, parts) for word in header[3:]))
        ):
            unsettled.add(name)
    return unsettled


def _body_end(segments: list[list[str]], position: int) -> int:
    """The last segment of the body that holds the segment before ``position``.

    The walk reads the structure words in front of each segment's command as
    `_compound_structure` does, from ``position`` on: the body ends before the `}`, `fi` or
    `done` that closes the compound around it, and before an `else` or an `elif` of its own,
    which starts another branch. A `for` with no `do`, zsh's short `for`, ends it too, as this
    module doesn't read where that loop ends.
    """
    level = 0
    for index in range(position, len(segments)):
        segment = segments[index]
        word_index = 0
        while word_index < len(segment):
            word = segment[word_index]
            if word in COMPOUND_CLOSERS:
                level -= 1
                if level < 0:
                    return index - 1
            elif word in ("else", "elif") and level == 0:
                return index - 1
            elif word in WORD_LIST_HEADS:
                _, body = _header(segment, word_index)
                following = segments[index + 1][:1] if index + 1 < len(segments) else []
                if body is None and following != ["do"]:
                    return index - 1
                level += 1
                if body is None:
                    break
                word_index = body
            elif word in COMPOUND_OPENERS:
                level += 1
            elif word not in STRUCTURE:
                break
            word_index += 1
    return len(segments) - 1


def _may_give_no_word(token: str, parts: list[tuple[str, str]]) -> bool:
    """Whether a `for` list word may give no word at all, so that the loop runs no turn.

    One the shell builds, `_word_the_shell_builds`, and one that spells an operator of zsh's
    `EXTENDED_GLOB` unquoted, `ZSH_GLOB_OPERATOR`, which `null_glob` drops where it matches
    nothing as it drops a wildcard.
    """
    return (
        _word_the_shell_builds(token, parts)
        or ZSH_GLOB_OPERATOR.search(PLACEHOLDER.sub("x", token)) is not None
    )


def _unclean_expansion(token: str, known_values: dict[str, list[str] | None]) -> str | None:
    """The first expansion in the unquoted part of ``token`` that bash may split or glob.

    bash splits and globs what an unquoted expansion expands to, where it is used, so
    `q='*'; awk x$q` is `awk x*`, and `q='a -o out'; sort x$q` is `sort xa -o out`. A name is
    clean when `known_values` holds its values and every value holds none of
    `UNSAFE_IN_A_GLUED_VALUE`, which an empty value doesn't. The expansion comes back as
    `$name`.
    """
    for match in UNQUOTED_EXPANSION.finditer(PLACEHOLDER.sub("", token)):
        values = known_values.get(match.group(1))
        if values is None or any(UNSAFE_IN_A_GLUED_VALUE & set(v) for v in values):
            return f"${match.group(1)}"
    return None


# Stand-ins, in a word's shapes, for an expansion whose value this module did not read: a plain
# name the command never binds, and anything else, which can produce any text, the command's own
# included: a name it binds to values unread, `${q:-x}`, `${q#x}`, `$1`, a command substitution.
# The credential check reads every such value, and a working directory it can't resolve, as
# `UNREAD_VALUE`: any directory, see `_below_an_unread_value`.
UNREAD_VALUE = "\x02"
OPERATOR_VALUE = "\x03"

# The bytes the path checks read as this module's own marks, which a command can't hold: a name
# read from the disk that holds one would read as a mark too, as a directory `a\x02b` reads as one
# below a value this module didn't read, whose links a walk then skips. So such a name refuses
# the command (`_directory_names`, `_walk_directories`).
RESERVED_BYTES = frozenset((UNREAD_VALUE, PICKED, GLOB_LITERAL))

# An expansion in unquoted or double-quoted text: a plain `$q` or `${q}`, or any other `$` form.
TEXT_EXPANSION = re.compile(
    r"\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*)|(\{[^}]*\}|.?))"
)

# The most shapes one word, or one argument list, is read as: each is a combination of the
# values its names hold. Past it, the word is one this module cannot read.
MAX_WORD_SHAPES = 64
TOO_MANY_SHAPES = "too many combinations of the values this command sets to read"


def _word_shapes(
    token: str, parts: list[tuple[str, str]], known_values: dict[str, list[str] | None]
) -> list[str] | None:
    r"""The words this token can be, each value the command sets put in its expansion's place.

    `known_values` gives a name's values. A name it lacks is `UNREAD_VALUE`; one whose values it
    holds as None, any other `$` form and a command substitution are `OPERATOR_VALUE`. Single
    quotes and a backslash keep their text. None for a word with more than `MAX_WORD_SHAPES`
    shapes.

    `_scan` has already taken the backslash out of `\$`, `` \` ``, `\"` and `\\` inside double
    quotes, so a backslash left in such a part is one bash keeps too: `"${q}u\t"` is `-ou\t`
    with `q=-o`. A `$` that a backslash made literal is read as an expansion here, as `_scan` no
    longer tells the two apart; that only adds shapes, and the validator also reads the word as
    spelled.
    """
    shapes = [""]

    def add(texts: list[str]) -> None:
        nonlocal shapes
        shapes = [shape + text for shape in shapes for text in texts]

    def expand(text: str) -> bool:
        index = 0
        for match in TEXT_EXPANSION.finditer(text):
            add([text[index : match.start()]])
            name = match.group(1) or match.group(2)
            if name is None:
                add(["$"] if match.group(3) == "" else [OPERATOR_VALUE])
            elif name not in known_values:
                add([UNREAD_VALUE])
            else:
                values = known_values[name]
                add([OPERATOR_VALUE] if values is None else values or [""])
            index = match.end()
        add([text[index:]])
        return len(shapes) <= MAX_WORD_SHAPES

    index = 0
    for match in PLACEHOLDER.finditer(token):
        if not expand(token[index : match.start()]):
            return None
        kind, value = parts[int(match.group(1))]
        if kind in RUNS_A_COMMAND:
            add([OPERATOR_VALUE])
        elif kind == DOUBLE_QUOTED:
            if not expand(value):
                return None
        else:
            add([value])
        index = match.end()
    return shapes if expand(token[index:]) else None


def _flag_an_expansion_spells(shape: str) -> bool:
    """Whether a value this module did not read can make this shape a flag, or name the flag.

    An operator that starts the word can supply the `-` itself: `${q:--o}ut`, and so can a name
    the command binds to values unread: `q=a; q=-o; sort "${q}ut"`. A value that stands in a
    flag's name, before any `=`, supplies its letters: `-${q}`, `--${q}`. A plain name the
    command never binds that starts the word stays the residual `_word_the_shell_decides`
    documents, and one after an `=`, as in `--project="${p}"`, is the value of a flag the
    command spells.
    """
    if shape.startswith(OPERATOR_VALUE):
        return True
    name = shape.split("=", 1)[0]
    return name.startswith("-") and (UNREAD_VALUE in name or OPERATOR_VALUE in name)


def _arg_variants(
    args: list[str],
    arg_tokens: list[str],
    spliced: list[bool],
    parts: list[tuple[str, str]],
    known_values: dict[str, list[str] | None],
) -> list[list[str]]:
    """The argument lists the program can get once each value the command sets is in place.

    `args` holds `-${q}ut` as spelled; with `q=o` the program gets `-out`. Every combination of
    the values a name holds is one list; a word with a value this module did not read stays as
    spelled, which `_flag_an_expansion_spells` has already judged. `args` itself is left out.
    """
    choices: list[list[str]] = []
    for arg, token, was_spliced in zip(args, arg_tokens, spliced, strict=True):
        shapes = (
            [arg] if was_spliced or "$" not in arg else _word_shapes(token, parts, known_values)
        )
        if shapes is None:
            raise NoOpinion(TOO_MANY_SHAPES)
        read = [s for s in shapes if UNREAD_VALUE not in s and OPERATOR_VALUE not in s]
        choices.append(read or [arg])
    if math.prod(len(choice) for choice in choices) > MAX_WORD_SHAPES:
        raise NoOpinion(TOO_MANY_SHAPES)
    return [list(variant) for variant in itertools.product(*choices) if list(variant) != args]


def _check_variants(
    check: Callable[[list[str]], None],
    args: list[str],
    arg_tokens: list[str],
    spliced: list[bool],
    parts: list[tuple[str, str]],
    known_values: dict[str, list[str] | None],
) -> None:
    """Run `check` on each argument list `_arg_variants` gives, naming the list in a refusal."""
    for variant in _arg_variants(args, arg_tokens, spliced, parts, known_values):
        try:
            check(variant)
        except NotReadOnly as error:
            raise type(error)(
                f"{error}, with the values this command sets: {' '.join(variant)}"
            ) from None


def _a_value_may_start_an_option(
    args: list[str],
    arg_tokens: list[str],
    spliced: list[bool],
    parts: list[tuple[str, str]],
    known_values: dict[str, list[str] | None],
) -> bool:
    """Whether a value the command sets can start one of `args` with `-`, as `_arg_variants` reads.

    A check that reads options alone, as `_check_grep` does, skips every word that isn't one, so
    only such a value makes a list `_arg_variants` gives read differently from `args`.

    Only a word's first character decides, so each value is read as its kind alone: empty, which
    leaves the first character to what follows, starting with `-`, or anything else. A name used
    twice in one word then gives at most 9 shapes, where its values would give their square. A word
    with more shapes than `_word_shapes` reads even so counts, for `_arg_variants` to give no
    opinion.
    """
    kinds = {
        name: None if values is None else list(dict.fromkeys(map(_first_character_kind, values)))
        for name, values in known_values.items()
    }
    for arg, token, was_spliced in zip(args, arg_tokens, spliced, strict=True):
        if was_spliced or "$" not in arg:
            continue
        shapes = _word_shapes(token, parts, kinds)
        if shapes is None:
            return True
        read = [s for s in shapes if UNREAD_VALUE not in s and OPERATOR_VALUE not in s]
        if any(shape.startswith("-") for shape in read):
            return True
    return False


def _first_character_kind(value: str) -> str:
    """``value`` as `_a_value_may_start_an_option` reads it: empty, ``-``, or another character."""
    if not value:
        return ""
    return "-" if value.startswith("-") else "x"


def _value_is_literal_non_flag(
    token: str, parts: list[tuple[str, str]], known_values: dict[str, list[str] | None]
) -> bool:
    """A single loop-list value that the operator wrote out and that is not a flag.

    It must carry no substitution, glob or brace the shell would still act on, and not be
    nothing but expansions, as `_word_the_shell_decides` reads them. An expansion glued to
    literal text is read with the values the command sets, as `_word_shapes` reads an
    argument's: `o=--o; for p in ${o}utput=x` is `--output=x`. No shape may begin with `-`, nor
    be one `_flag_an_expansion_spells`, and an unquoted expansion must hold a value bash
    neither splits nor globs, as `_unclean_expansion` reads it.
    """
    if _word_the_shell_decides(token, parts) or _carries_substitution(token, parts):
        return False
    if _carries_live_glob(token) or _carries_brace_expansion(token):
        return False
    if _unclean_expansion(token, known_values) is not None:
        return False
    shapes = _word_shapes(token, parts, known_values)
    return shapes is not None and not any(
        shape.startswith("-") or _flag_an_expansion_spells(shape) for shape in shapes
    )


def _word_the_shell_decides(token: str, parts: list[tuple[str, str]]) -> bool:
    """Whether the shell, not the operator, decides what kind of word this is.

    Every flag table reads a word that is already complete. Two shapes are not:

    * a word carrying a command substitution, because the body ran and its output is
        this word -- ``sort "$(echo -o)" PWNED`` is ``sort -o PWNED`` and says so nowhere;
    * a word that is nothing but parameter expansions, because its whole text, leading
        ``-`` included, was set by some earlier command in the same shell -- ``sort ${o}``
        is whatever ``o`` holds.

    A parameter glued to literal text is neither, and that is deliberate: the everyday idioms
    are ``"${_p}-example-project"``, a key with a suffix, and ``--project="${p}"``, a flag
    whose value is a parameter. Refusing those buys nothing -- the option is already spelled
    out in the command -- and costs every such loop.
    The residual is narrow and real: ``"${o}-x"`` is still a flag if ``o`` begins with one.
    """
    if _carries_substitution(token, parts):
        return True

    index, length, expansions = 0, len(token), False
    while index < length:
        match = PLACEHOLDER.match(token, index)
        if match is None:
            end = token.find(PLACEHOLDER_MARK, index)
            chunk = token[index : length if end < 0 else end]
            if not EXPANSION_ONLY.fullmatch(chunk):
                return False
            expansions = True
            index = length if end < 0 else end
            continue
        kind, value = parts[int(match.group(1))]
        # Single quotes and a backslash make the text literal; double quotes do not, and
        # ``"${o}"`` expands exactly as ``${o}`` does.
        if value:
            if kind != DOUBLE_QUOTED or not EXPANSION_ONLY.fullmatch(value):
                return False
            expansions = True
        index = match.end()
    return expansions


def _bundled_short(arg: str, letters: str, value_letters: str = "") -> bool:
    """Whether a short-option cluster carries one of ``letters``.

    ``-ni`` is one argument whose second letter is the write flag, so a table keyed on the
    argument as a whole does not see it and a ``startswith('-i')`` guard does not fire.
    Only the leading run of letters is read: an option that takes an inline value ends
    the cluster, so ``sort -k1,1`` is ``k`` and not an ``o`` hiding behind a digit.

    ``value_letters`` names the options whose value can be attached *letters*, which a
    non-letter test cannot see the end of: ``date -Iseconds`` is ``-I`` with the value
    ``seconds``, not ``-I -s ...``, and ``sort -to`` is ``-t`` with the separator ``o``.
    The cluster stops after one of those. A caller that passes none is saying it has none.
    """
    if not arg.startswith("-") or arg.startswith("--"):
        return False
    cluster = ""
    for char in arg[1:]:
        if not char.isalpha():
            break
        cluster += char
        if char in value_letters:
            break
    return any(letter in cluster for letter in letters)


def _tokenize(command: str) -> list[str]:
    """Tokenize command into shell words with bash-aligned punctuation and comments.

    The input is the reduced command, so there is no quoting left to interpret and the
    lexer's only remaining job is to split on whitespace and on punctuation, exactly as
    bash does.
    """
    lexer = shlex.shlex(command, posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    # Do not let shlex drop comments mid-token; '#' must be handled safely
    lexer.commenters = ""
    try:
        return list(lexer)
    except ValueError as exc:
        raise NotReadOnly(f"unparseable syntax: {exc}") from exc


def _segments(tokens: list[str]) -> list[list[str]]:
    """Split token stream into simple commands, strictly rejecting invalid punctuation."""
    out: list[list[str]] = [[]]
    for token in tokens:
        # Check if the token consists purely of punctuation characters
        if set(token).issubset(PUNCTUATION_CHARS):
            if token in SEPARATORS:
                out.append([])
            else:
                # Any punctuation run not matching exact separators (; | && || & |& \n)
                # is a redirection, subshell, or glued syntax (e.g. ';(', ';>', '<>', '&>>')
                raise NotReadOnly(f"disallowed punctuation or redirection: {token}")
        elif any(c in "<>" for c in token) or token.endswith(("&", "|", ";")):
            raise NotReadOnly(f"redirection or separator inside token: {token}")
        else:
            out[-1].append(token)
    return [segment for segment in out if segment]


# The separators after which bash reads on to the next line, as the rest of the same list
CONTINUING_SEPARATORS = frozenset({"&&", "||", "|", "|&"})


def _segment_separators(tokens: list[str], before: str) -> tuple[list[tuple[str, str]], str]:
    """The separator before and after each segment `_segments` makes of ``tokens``, in order.

    ``before`` is the one in front of the first segment: a newline, or the `&&`, `||`, `|` or
    `|&` that ended the line before, after which bash reads this line as the rest of its list.
    The end of the line is a newline. Also returns the separator this line hands the next one,
    by the same rule.
    """
    out: list[tuple[str, str]] = []
    current = False
    for token in tokens:
        if token in SEPARATORS and set(token).issubset(PUNCTUATION_CHARS):
            if current:
                out.append((before, token))
                current = False
            before = token
        else:
            current = True
    if current:
        out.append((before, "\n"))
        return out, "\n"
    return out, before if before in CONTINUING_SEPARATORS else "\n"


def _strip_structure(words: list[str]) -> list[str]:
    """The simple command in this segment, past the control structure in front of it.

    Refuses what `_command_index` refuses on the way to it: a binding of a name
    `_names_the_environment` names, by an assignment or a `for` header, a header `_check_loop_names`
    refuses, and an assignment that prefixes a command.
    """
    start = _command_index(words, refuse=True)
    return [] if start is None else words[start:]


def _names_the_environment(name: str) -> bool:
    """Whether a later command, or the shell itself, reads ``name``'s value as configuration.

    `PATH` picks the program a word runs, `HOME` where git and the vendor CLIs read their
    config, `IFS` how every later expansion splits, which a command may set by assigning the
    name or by looping over it. The check upper-cases the name, so zsh's `path`, tied to `PATH`,
    is one too. So are zsh's `histchars` and `pipestatus`, which hold another value than the one
    bound, where the hook would read the value as bound.
    """
    return (
        name.upper() in DANGEROUS_ENV_VARS
        or name.startswith(("LD_", "GIT_", "BASH_", "AWS_", "CLOUDSDK_"))
        or name != name.lower()
    )


# A word a `for` header binds. Both shells reject any other there, a quoted name among them, so
# a word this doesn't match is no name the hook reads
LOOP_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _check_loop_names(names: list[str]) -> None:
    """Refuse a `for` header whose names, as `_header` reads them, hold one the hook refuses.

    Each gets the check an assignment's name gets: zsh binds every one of them, so `for q PATH
    in a .` sets `PATH` to `.`, as `for PATH in .` does in both shells. The first word is a name
    even when it is `in`, `do` or another reserved word: zsh's `for in PATH in . .` sets `PATH`
    to `.` too. A header that holds any other reserved word is refused, as zsh starts the
    loop's body there.
    """
    for index, word in enumerate(names):
        if index and word in ZSH_RESERVED_WORDS:
            raise NotReadOnly(f"a for header holds a word zsh runs as the loop's body: {word}")
        if not LOOP_NAME.match(word):
            raise NotReadOnly("a for header binds a word that is not a plain name")
        if _names_the_environment(word):
            raise NotReadOnly(f"a for loop over a refused environment variable: {word}")


def _skip_sed_delimited(script: str, index: int, delimiter: str) -> int:
    """Advance past the next unescaped ``delimiter``, starting from inside the section."""
    length = len(script)
    while index < length:
        if script[index] == "\\":
            index += 2
            continue
        if script[index] == delimiter:
            return index + 1
        index += 1
    raise NotReadOnly("sed unterminated expression")


def _skip_sed_address(script: str, index: int) -> int:
    """Advance past one address, or return ``index`` unchanged when there is none."""
    length = len(script)
    if index >= length:
        return index
    char = script[index]
    if char.isdigit():
        while index < length and script[index].isdigit():
            index += 1
        if index < length and script[index] == "~":  # GNU `first~step`
            index += 1
            while index < length and script[index].isdigit():
                index += 1
        return index
    if char == "$":
        return index + 1
    if char == "/":
        return _skip_sed_delimited(script, index + 1, "/")
    if char == "\\":  # `\%regexp%`, with any character as the delimiter
        if index + 1 >= length:
            raise NotReadOnly("sed truncated address")
        return _skip_sed_delimited(script, index + 2, script[index + 1])
    return index


def _scan_sed_script(script: str) -> None:
    r"""Walk a ``sed`` script command by command, allowing only what cannot write or execute.

    An allowlist, because the denylist this replaces searched for ``w``, ``r`` or ``e`` after a
    numeric address, and ``sed`` accepts many more address forms than that. Every one of
    ``/re/w out``, ``/a/,/b/w out``, ``1!w out``, ``\%re%w out`` and ``2d;/re/w out`` walked past
    it, and ``/re/e cmd`` runs a program rather than merely writing a file.
    """
    index, length, commands = 0, len(script), 0
    while index < length:
        char = script[index]
        if char in " \t\n;":
            index += 1
            continue
        if char == "#":
            raise NotReadOnly("sed comment")

        after = _skip_sed_address(script, index)
        if after > index:
            index = after
            while index < length and script[index] in "IM":
                index += 1
            while index < length and script[index] in " \t":
                index += 1
            if index < length and script[index] == ",":
                index += 1
                while index < length and script[index] in " \t":
                    index += 1
                second = _skip_sed_address(script, index)
                if second == index:
                    raise NotReadOnly("sed range with no second address")
                index = second
                while index < length and script[index] in "IM":
                    index += 1
        while index < length and script[index] in " \t!":
            index += 1
        if index >= length:
            raise NotReadOnly("sed address with no command")

        command = script[index]
        index += 1
        if command not in SED_SAFE_COMMANDS:
            raise NotReadOnly(f"sed command: {command}")

        if command in "sy":
            if index >= length:
                raise NotReadOnly("sed substitution with no delimiter")
            delimiter = script[index]
            if delimiter.isalnum() or delimiter in "\\\n":
                raise NotReadOnly(f"sed delimiter: {delimiter}")
            index = _skip_sed_delimited(script, index + 1, delimiter)
            index = _skip_sed_delimited(script, index, delimiter)
            start = index
            while index < length and script[index] not in ";\n":
                index += 1
            flags = script[start:index].strip()
            # `w` names a file and `e` runs the replacement as a command; neither is here
            allowed = "gpiImM0123456789" if command == "s" else ""
            if not set(flags) <= set(allowed):
                raise NotReadOnly(f"sed {command} flags: {flags}")
        else:
            start = index
            while index < length and script[index] not in ";\n":
                index += 1
            argument = script[start:index].strip()
            if argument and not argument.isdigit():
                raise NotReadOnly(f"sed argument to {command}: {argument}")
        commands += 1

    if commands == 0:
        raise NotReadOnly("empty sed script")


# sed short options whose letter takes a value, so everything after one in a bundle is
# that value rather than another option.
SED_VALUE_LETTERS = "efil"


def _bundled_shorts(arg: str) -> str:
    """The option letters bash will hand the program as one bundled short argument.

    `-ni` is not `-i` and does not start with it, which is how an in-place edit gets past
    a table keyed on whole arguments -- the reason this exists. Walking stops at the first
    letter that consumes a value, because everything after it is that value: in `sed -to`
    the `o` is the separator argument to `-t`, not a second flag, and reading it as one
    would refuse a command that writes nothing.
    """
    if not arg.startswith("-") or arg.startswith("--") or arg == "-":
        return ""
    letters: list[str] = []
    for letter in arg[1:]:
        letters.append(letter)
        if letter in SED_VALUE_LETTERS:
            break
    return "".join(letters)


def _check_sed(args: list[str]) -> None:
    """Validate sed: every script is read, and operands are files it may only read.

    Reading a file is what sed is for, so refusing every operand -- which left `sed` usable
    only inside a pipeline -- was never the rule this module wanted. What has to hold is
    that no *script* writes and no *flag* turns the read into an edit, and both are checked
    here: `-i` and `-f` are refused by name, and every script reaches `_scan_sed_script`,
    including the second one in `-e A -e B`, which the old operand count silently skipped.
    """
    for arg in args:
        if arg.startswith(("-i", "--in-place", "-f", "--file")) or arg in ("-f", "--file"):
            raise NotReadOnly(f"sed file/in-place argument: {arg}")
        bundled = _bundled_shorts(arg)
        if "i" in bundled or "f" in bundled:
            raise NotReadOnly(f"sed file/in-place flag bundled into: {arg}")

    # Every value-taking option consumes its value wherever it sits, so that no word sed
    # reads as a script can be mistaken here for a file. `sed -ne 'w PWNED' -e p f` is the
    # case that matters: the bundle ends in `e`, so `w PWNED` is a script, and treating it
    # as an operand would leave it unscanned while the `-e p` after it passed for the script.
    scripts: list[str] = []
    operands: list[str] = []
    index = 0
    while index < len(args):
        arg = args[index]
        following = args[index + 1] if index + 1 < len(args) else ""
        if arg in ("-e", "--expression"):
            scripts.append(following)
            index += 2
            continue
        if arg in ("-l", "--line-length"):
            index += 2
            continue
        if arg.startswith("--expression="):
            scripts.append(arg[len("--expression=") :])
        elif arg.startswith("--"):
            pass
        elif arg.startswith("-") and arg != "-":
            cluster = _bundled_shorts(arg)
            value = arg[1 + len(cluster) :]
            if cluster.endswith(("e", "l")) and not value:
                value = following
                index += 1
            if cluster.endswith("e"):
                scripts.append(value)
        else:
            operands.append(arg)
        index += 1

    if not scripts:
        if not operands:
            raise NotReadOnly("sed with no script")
        scripts.append(operands.pop(0))

    for script in scripts:
        _scan_sed_script(script)


def _check_awk(args: list[str]) -> None:
    """
    Validate ``awk``/``gawk``: stream computation only, no extensions, program files, or shell-outs.

    Reading the program rather than searching it for characters is what separates
    ``length($0)>100`` from ``print > "out"``. In ``awk``'s grammar, a redirection and a pipe are
    part of a ``print`` or ``printf`` statement and of nothing else, so a ``>`` that no print
    statement reaches is a comparison, which is how an over-length check is usually written.

    Both rules are applied with string literals taken out: a format string is where
    ``|`` and ``>`` appear most often and mean least.
    """
    for arg in args:
        if (
            arg.startswith(("-f", "-l", "-i", "-e", "--file", "--load", "--include", "--source"))
            or arg in ("-f", "-l", "-i", "-e", "--file", "--load", "--include", "--source")
            or _bundled_short(arg, "flie")
        ):
            raise NotReadOnly(f"awk disallowed script/library option: {arg}")

        program = AWK_STRING.sub('""', arg)
        if AWK_OUTPUT.search(program):
            raise NotReadOnly("awk redirection or pipe out of a print statement")
        if AWK_EXTENSION.search(program):
            raise NotReadOnly("awk include or load directive inside the program")
        if re.search(r"\b(?:system|getline|close|fflush|ENVIRON)\b", program):
            raise NotReadOnly("awk external access function")


def _check_git(args: list[str]) -> None:
    """Validate ``git`` subcommands, ensuring read-only behavior and safe options.

    A wildcard the shell expands is refused before this runs, in `_check_command`. A quoted one
    is git's own pattern, a pathspec or a ref or grep pattern, which every subcommand read here
    only matches: `git ls-files '*.py'` lists, and a pathspec above the repository is an error
    git raises itself.
    """
    # Flags that write a file or run a program, wherever they are: after the subcommand they are
    # its own (`git diff --output=x`), and before it `--exec-path=<dir>` is git's. The global
    # options that set config or move the repository are refused by `_git_global_options`,
    # before the subcommand, the only place git reads them.
    for arg in args:
        # `--ext-diff`, `--textconv` and `--filters` run whatever the repository's own
        # config or `.gitattributes` names, so a read of a checkout is an execution of it.
        # The `--no-` spellings are the safe ones and do not match these prefixes.
        if arg.startswith("-O") or any(_git_option_is(arg, o) for o in GIT_EXECUTION_OPTS):
            raise NotReadOnly(f"git mutating or execution flag: {arg}")

    index, _ = _git_global_options(args)
    subcommand = "version" if args[index] in GIT_VERSION_FLAGS else args[index]
    sub_args = args[index + 1 :]

    # `grep -O` runs the rest of its word as a program, and the configured pager when nothing is
    # left. git reads it anywhere in a bundle of short flags, after a `-<num>` too: `git grep
    # -iO<cmd>`, `-5O<cmd>` and `-nO` each run one. A letter that takes the rest of the word ends
    # the bundle before it, so in `-eO` the `O` is the pattern. `GIT_FILE_OPTIONS["grep"]` has
    # those letters, and `O`, and `_short_flag` walks past a digit as past a letter that takes
    # nothing.
    if subcommand == "grep":
        spec = GIT_FILE_OPTIONS["grep"]
        letters = {f"-{letter}" for letter in spec["short"] + spec["values"]}
        for arg in sub_args:
            single_dash = arg.startswith("-") and not arg.startswith("--")
            if single_dash and _short_flag(arg, letters, bundles=True)[0] == "-O":
                raise NotReadOnly(f"git mutating or execution flag: {arg}")

    # git takes the first word after `stash` alone as its subcommand. Any other word there, an
    # option included, runs `git stash push` with every word: `git stash -m list` stashes the
    # working tree, with `list` as its message. The options after `list` and `show` go to
    # `git log` and `git diff`, and the scan above reads them.
    if subcommand == "stash":
        if sub_args[:1] not in (["list"], ["show"]):
            raise NotReadOnly("git stash other than list or show")
        return

    if subcommand == "tag":
        _check_git_tag(sub_args)
        return

    if subcommand == "worktree":
        operands = [a for a in sub_args if not a.startswith("-")]
        if not operands or operands[0] != "list":
            raise NotReadOnly("git worktree mutation")
        return

    if subcommand == "branch":
        _check_git_branch(sub_args)
        return

    if subcommand == "remote":
        _check_git_remote(sub_args)
        return

    if subcommand == "ls-remote":
        _check_git_ls_remote(sub_args)
        return

    if subcommand not in GIT_READ_SUBCOMMANDS:
        raise NotReadOnly(f"git non-read subcommand: {subcommand}")


def _check_git_branch(args: list[str]) -> None:
    """Validate ``git branch``: the listing forms only.

    See ``GIT_BRANCH_BARE_FLAGS``.

    A flag is matched exactly, so an abbreviation git would accept (``--del``) is refused along
    with the long form it abbreviates.
    """
    list_mode = False
    names = 0
    index = 0
    while index < len(args):
        arg = args[index]
        index += 1
        if not arg.startswith("-"):
            names += 1
            continue
        name, equals, _ = arg.partition("=")
        if arg in GIT_BRANCH_BARE_FLAGS or name in GIT_BRANCH_ATTACHED_ONLY:
            pass
        elif name in GIT_BRANCH_VALUE_FLAGS:
            index += 0 if equals else 1
        elif name in GIT_BRANCH_LIST_MODE:
            pass  # an optional commit, attached or next; either way list mode is on
        elif arg.startswith("--") or not set(arg[1:]) <= GIT_BRANCH_BARE_SHORTS or arg == "-":
            raise NotReadOnly(f"git branch flag that is not a listing flag: {arg}")
        list_mode = list_mode or name in GIT_BRANCH_LIST_MODE
    if names and not list_mode:
        raise NotReadOnly("git branch given a name outside list mode, which creates a branch")


def _check_git_tag(args: list[str]) -> None:
    """Validate ``git tag``: the listing forms only, flags from an allowlist.

    See ``GIT_TAG_LIST_MODE``. A flag is matched exactly, as for ``git branch``, and after
    ``--`` every word is a name.
    """
    list_mode = False
    names = 0
    index = 0
    while index < len(args):
        arg = args[index]
        index += 1
        if arg == "--":
            names += len(args) - index
            break
        if not arg.startswith("-"):
            names += 1
            continue
        name, equals, _ = arg.partition("=")
        if arg in GIT_TAG_BARE_FLAGS or name in GIT_TAG_ATTACHED_ONLY:
            pass
        elif name in GIT_TAG_VALUE_FLAGS:
            index += 0 if equals else 1
        elif name in GIT_TAG_LIST_MODE:
            list_mode = True  # an optional commit, attached or next, is read either way
        elif not GIT_TAG_SHORTS.fullmatch(arg):
            raise NotReadOnly(f"git tag flag that is not a listing flag: {arg}")
        else:
            list_mode = list_mode or "l" in arg or "n" in arg
    if names and not list_mode:
        raise NotReadOnly("git tag given a name outside list mode, which creates a tag")


def _check_git_remote(args: list[str]) -> None:
    """Validate ``git remote``: the listing, ``get-url``, and ``show``.

    Every other verb rewrites the configuration or fetches. A URL with a token in it is printed
    no more than ``cat .git/config`` prints it.

    ``show`` contacts each remote it names unless given ``-n``, as ``git ls-remote`` does, whose
    docstring says what that writes. It is read for names that ``GIT_REMOTE_NAME`` matches only:
    git takes a word that names no configured remote as a URL, so a URL in the command would be
    a host of the caller's choosing. Where each name leads is checked where the command's
    directories are known: ``_check_git_remote_reach``.
    """
    if args in ([], ["-v"], ["--verbose"]):
        return
    if args[:1] == ["get-url"]:
        flags = [arg for arg in args[1:] if arg.startswith("-")]
        names = [arg for arg in args[1:] if not arg.startswith("-")]
        if set(flags) <= {"--push", "--all"} and len(names) == 1:
            return
    if args[:1] == ["show"]:
        names = _git_operands(args[1:])
        flags = set(args[1:]) - set(names)
        if flags <= {"-n"} and all(GIT_REMOTE_NAME.fullmatch(name) for name in names):
            return
    raise NotReadOnly(f"git remote other than a listing, get-url or show: {' '.join(args)}")


def _check_git_ls_remote(args: list[str]) -> None:
    """Validate ``git ls-remote``: a configured remote's refs, printed and never stored.

    It contacts the remote, with whatever credential helper the environment provides, as
    ``git remote show`` does. So the repository operand, the first one, must be a remote name
    that ``GIT_REMOTE_NAME`` matches, or absent, which reads the default remote. A URL, a path
    or ``ext::`` would make the host, or the command, the caller's choice. The operands after it
    are ref patterns, which only filter the output. Where the name, or the default, leads is
    checked where the command's directories are known: ``_check_git_remote_reach``.

    Contacting a remote can write, though nothing the command chooses, and both are accepted:
    - On success git hands the credential it used back to the credential helper, which may
      store it again: ``credential-store`` rewrites ``~/.git-credentials``, and the macOS
      keychain and Git Credential Manager store theirs
    - Under ``StrictHostKeyChecking accept-new``, ssh adds the key of a host it has not seen
      to ``~/.ssh/known_hosts``
    """
    for arg in args:
        if not arg.startswith("-") or arg == "-":
            continue
        name, equals, _ = arg.partition("=")
        if arg in GIT_LS_REMOTE_FLAGS or (name == "--sort" and equals):
            continue
        if not arg.startswith("--") and set(arg[1:]) <= GIT_LS_REMOTE_SHORTS:
            continue
        raise NotReadOnly(f"git ls-remote flag that only a listing does not need: {arg}")
    operands = _git_operands(args)
    if operands and not GIT_REMOTE_NAME.fullmatch(operands[0]):
        raise NotReadOnly(f"git ls-remote of other than a configured remote: {operands[0]}")


def _git_operands(args: list[str]) -> list[str]:
    """The words of ``args`` that are not flags, a lone ``-`` among them."""
    return [arg for arg in args if not arg.startswith("-") or arg == "-"]


def _git_remote_names(args: list[str]) -> list[str] | None:
    """The remotes a ``git`` command contacts, given ``args`` from its subcommand on.

    None for a command that contacts no remote: any other subcommand, an ``ls-remote
    --get-url``, a ``remote show -n``, and a ``remote show`` given no name, which lists. An
    ``ls-remote`` given no name contacts the default remote, which is ``[]`` here.

    ``ls-remote`` reads its options up to its first operand only, and ``remote show`` reads them
    wherever they are. So in ``git ls-remote origin --get-url`` the ``--get-url`` is a ref
    pattern, and the remote is contacted.
    """
    subcommand, rest = args[:1], args[1:]
    if subcommand == ["ls-remote"]:
        operands = _git_operands(rest)
        options = rest[: rest.index(operands[0])] if operands else rest
        return None if "--get-url" in options else operands[:1]
    if subcommand == ["remote"] and rest[:1] == ["show"]:
        names = _git_operands(rest[1:])
        return None if "-n" in rest[1:] or not names else names
    return None


def _check_git_remote_reach(args: list[str], scope: _ReadScope | None) -> None:
    """Require each remote a ``git`` command contacts to be reached over the network.

    ``args`` run from the subcommand on. ``scope`` has the ``-C`` directory, if any, joined to
    each of its bases by `_directory_scope`, after the read scope cleared that directory. git reads
    a name it has no URL for as a path, a URL in the config may be a path too, and either opens a
    repository on this machine with ``git upload-pack``, whose config this module never read.
    ``url.<base>.insteadOf``, the current branch's remote, ``safe.directory`` and the ``GIT_``
    variables all decide which it is.

    So git is asked, from every directory the command may run in, ``scope.run_bases``: ``git
    ls-remote --get-url`` prints the URL the command would reach, every one of those applied,
    and contacts nothing. Not from the project as well, where the session's working directory
    is another: in a directory that holds the repository, git there takes the name for a path.
    Before git runs anywhere, a directory `_unvouched_directory` finds is no opinion: one below
    `UNREAD_VALUE`, which this module didn't read, as after `pushd "$d"` or a `cd` that `CDPATH`
    may redirect, whose reason names the ``./`` spelling `CDPATH` never redirects, and one the read
    scope doesn't hold, whose config may name a program git runs, as for ``-C``. A `cd` counts
    wherever it stands, as for the read scope: one after git too, since a loop can run git again
    after it. A remote with ``remote.<name>.vcs`` is fetched by a ``git-remote-<vcs>`` program,
    which no URL shows, so any one configured is no opinion as well.

    Each failure is no opinion, which an operator's rule can still grant. With no scope there is
    no directory to ask from.
    """
    names = _git_remote_names(args)
    if names is None:
        return
    if scope is None:
        raise NoOpinion("git given a remote, and no directory to resolve it from")
    _check_where_it_runs(_unvouched_directory(scope.run_bases, _for_git(scope)))
    for cwd in scope.run_bases:
        for name in names or [None]:
            url = _git_remote_url(cwd, name, scope)
            if url is None:
                remote = name or "the default remote"
                raise NoOpinion(f"git cannot tell where {remote} leads from {cwd}")
            # `.`, from `branch.<name>.remote = .`, is the repository the command runs in
            if url != "." and not GIT_NETWORK_URL.fullmatch(url):
                raise NoOpinion(f"git reaches {url}, not a network URL")
        helpers = _run_git(scope, cwd, "config", "--get-regexp", r"^remote\..*\.vcs$")
        if helpers is None or helpers[0] not in (0, 1):
            raise NoOpinion(f"git cannot tell which remotes a program fetches, from {cwd}")
        if helpers[0] == 0:
            raise NoOpinion("git remote fetched by a git-remote-<vcs> program")


def _git_remote_url(directory: str, name: str | None, scope: _ReadScope) -> str | None:
    """The URL ``git ls-remote [<name>]`` reaches from ``directory``, or None if git cannot say.

    For a name no remote has, git prints the name, which is the path it would read.
    """
    result = _run_git(scope, directory, "ls-remote", "--get-url", *([name] if name else []))
    if result is None or result[0] != 0:
        return None
    lines = result[1].splitlines()
    return lines[0] if len(lines) == 1 else None


def _check_git_repository(args: list[str], scope: _ReadScope | None) -> None:
    """Require the repository a ``git`` command runs in to name no program git would run.

    ``args`` run from the subcommand on, and ``scope`` is `_check_git_remote_reach`'s. A
    repository's config can name a program a read runs, `core.fsmonitor` on ``git status``
    among them, and so can its hooks directory: see `GIT_CONFIG_KEYS` and `GIT_READ_HOOKS`. The
    directories a command starts in are judged as any other: a repository gets there as an
    archive that holds its `.git`, or file by file through the `Write` tool, which no hook reads
    (#104).

    So git is asked, from every directory the command may run in, ``scope.run_bases``:
    - ``git config --list --show-scope`` for the keys the repository sets, in its config, a
      worktree's, or a file either includes. One this module doesn't vouch for is no opinion
    - ``git rev-parse --git-path hooks`` for the hooks directory, `core.hooksPath` applied.
      One that holds a hook of `GIT_READ_HOOKS` is no opinion, executable or not, unless the
      operator's own config names the directory by an absolute path: a relative one is inside
      each repository, which decides what it holds. Where git finds no repository there is none

    Neither starts a program the config names: with `core.fsmonitor` set, git 2.48.1 ran it for
    ``git status`` and for neither of these. Before git runs anywhere, a directory
    `_unvouched_directory` finds is no opinion, as in `_check_git_remote_reach`. A directory
    below `UNREAD_VALUE`, where `CDPATH` may take a `cd`, is not asked from: it is in the bases
    as well, so `_check_where_git_runs` leaves git to the rules after this check (#118).

    Not read: a nested repository the index holds as a gitlink, whose config ``git status`` and
    ``git diff`` run git under (#179), and what changes between this check and the command,
    but for what this module approves the command to write: `_check_git_beside_a_scratch_write`.
    A key the operator's scope lists is trusted wherever its file is, as a file in the read roots
    that ``~/.gitconfig`` links to or includes.

    Not decided here: ``git status``, ``git log -1`` and ``git diff``, which Claude Code 2.1.334
    ran through its own read-only set with no hook and no rule, so whatever this answers (#206).

    Each failure is no opinion, which an operator's rule can still grant: a directory that
    isn't there among them, where git can't be asked, and which a program before git in the
    command may yet make, as `tar x` under a rule. With no scope there is no directory to ask
    from, as for Layer A.
    """
    global _GIT_ASKED_UNWRITTEN  # noqa: PLW0603 - per pass, as `_classify` resets it
    if scope is None:
        return
    bases = [cwd for cwd in scope.run_bases if UNREAD_VALUE not in cwd]
    _check_where_it_runs(_unvouched_directory(bases, _for_git(scope)))
    contacts_a_remote = _git_remote_names(args) is not None
    for cwd in bases:
        if _WRITES_SCRATCH:
            _check_git_beside_a_scratch_write(scope, cwd)
        else:
            _GIT_ASKED_UNWRITTEN = True
        listed = _run_git(scope, cwd, "config", "--list", "--show-scope", "--name-only", "-z")
        fields = listed[1].split("\0") if listed is not None and listed[0] == 0 else [None]
        # Each row is a scope and a key, each ended by a NUL
        if fields.pop() != "" or len(fields) % 2:
            raise NoOpinion(f"git cannot list the config it reads from {cwd}")
        rows = list(zip(fields[0::2], fields[1::2], strict=True))
        own = [key for origin, key in rows if origin not in GIT_TRUSTED_CONFIG_SCOPES]
        for key in own:
            # git lists the keys of a file an include names only once the file is there, and
            # reads it when it runs, after a write the command makes first
            if _WRITES_SCRATCH and key == "include.path":
                raise NoOpinion(
                    "git reads a file the repository's config includes, which the command may "
                    "write first: include.path"
                )
            if not _git_config_key_vouched(key, contacts_a_remote=contacts_a_remote):
                raise NoOpinion(f"git reads a repository config key not known to be inert: {key}")
        # The last one set decides, and git lists the repository's after the operator's
        hooks_set_by = [origin for origin, key in rows if key == "core.hookspath"][-1:]
        found = _run_git(scope, cwd, "rev-parse", "--git-path", "hooks")
        if found is not None and found[0] != 0 and not own:
            continue  # no repository here, so no hooks directory and no config of its own
        lines = found[1].splitlines() if found is not None and found[0] == 0 else []
        if len(lines) != 1:
            raise NoOpinion(f"git cannot tell where its hooks are from {cwd}")
        operators = bool(hooks_set_by) and hooks_set_by[0] in GIT_TRUSTED_CONFIG_SCOPES
        # git prints the operator's absolute path as it is, and `~/` expanded
        if operators and os.path.isabs(lines[0]):
            continue
        for name in GIT_READ_HOOKS:
            # git prints the directory relative to where it ran
            if os.path.lexists(os.path.join(cwd, lines[0], name)):
                raise NoOpinion(f"git may run a hook of the repository: {name}")


def _check_git_beside_a_scratch_write(scope: _ReadScope, cwd: str) -> None:
    """Leave git to the rules where the command may build or change its repository first.

    This module approves a write into the scratchpad, and git reads what it finds there when it
    runs, after the write, not when `_check_git_repository` asked it: with `.git/objects` and
    `.git/refs` there, which the `Write` tool makes with no prompt, a redirection that writes
    `.git/HEAD` and a `.git/config` that sets `core.fsmonitor` made git 2.43.0 run that program
    on a ``git status`` in the same command. So in a command that writes there,
    `_WRITES_SCRATCH`, git is no opinion where it may find its repository in the scratchpad:
    - Where it runs there: it looks for one in that directory and each above it
    - Where the repository it finds from elsewhere has its git directory or common directory
      there, as a worktree whose `.git` points into the scratchpad: ``git rev-parse
      --absolute-git-dir --git-common-dir``, which starts no program the config names. Where it
      finds none, it looked only in ``cwd`` and above it, out of the scratchpad
    - Where a directory git may take for one, from ``cwd`` up, leads there, valid now or not:
      `_git_directory_into_scratch`. git skips one that isn't valid yet and reports the one
      above it, and the write can make it valid
    """
    if _reaches_scratchpad(cwd):
        raise NoOpinion(f"git may run in a repository the command writes, in the scratchpad: {cwd}")
    try:
        leading = _git_directory_into_scratch(cwd)
    except (OSError, ValueError):
        leading = cwd
    if leading is not None:
        raise NoOpinion(
            f"git may take a repository the command writes, through {leading}, in the scratchpad"
        )
    found = _run_git(scope, cwd, "rev-parse", "--absolute-git-dir", "--git-common-dir")
    if found is not None and found[0] != 0:
        return
    lines = found[1].splitlines() if found is not None else []
    if len(lines) != 2:
        raise NoOpinion(f"git cannot tell where its repository is from {cwd}")
    for line in lines:
        # git prints the common directory relative to where it ran
        if _reaches_scratchpad(os.path.join(cwd, line)):
            raise NoOpinion(
                f"git reads a repository the command may write, in the scratchpad: {line}"
            )


# What git reads from a directory it takes for a git directory: it takes one with a `HEAD`, and
# `objects` and `refs` in the directory its `commondir` names, if any, or in its own
GIT_DIRECTORY_ENTRIES = ("HEAD", "objects", "refs", "commondir", "config", "config.worktree")
GIT_COMMON_ENTRIES = ("objects", "refs", "config")


def _git_directory_into_scratch(cwd: str) -> str | None:
    """A path git may take its repository from, running in ``cwd``, that leads into the scratchpad.

    git looks in ``cwd`` and each directory above it, and takes the first that holds a git
    directory then: its `.git`, as a directory, a link or a file whose `gitdir:` names one, or the
    directory itself, as a bare repository. One that isn't valid when `_check_git_repository`
    asks is skipped, and git reports the one above it: a `.git` whose `commondir` names a
    directory of the scratchpad that holds no `objects` and `refs` yet, which a `mkdir` there
    makes. So each candidate is read in every directory up to `/`, valid or not, by text and
    through each link: the candidate, each of `GIT_DIRECTORY_ENTRIES` that is there, the
    directory its `commondir` names and each of `GIT_COMMON_ENTRIES` there. A missing entry out
    of the scratchpad stays missing: this module approves no write anywhere else. A `.git` file
    and a `commondir` are read as git reads them, `_git_file_as_git_reads`.

    Up from the directory by its text and from where it leads, since git runs in the latter.
    """
    seen: set[str] = set()
    for start in (os.path.normpath(cwd), os.path.realpath(cwd)):
        directory = start
        while directory not in seen:
            seen.add(directory)
            dot_git = os.path.join(directory, ".git")
            candidates = [directory, dot_git]
            if os.path.lexists(dot_git):
                if _reaches_scratchpad(dot_git):
                    return dot_git
                text = _git_file_as_git_reads(dot_git) if os.path.isfile(dot_git) else None
                if text is not None and text.startswith("gitdir: "):
                    candidates.append(os.path.join(directory, text[len("gitdir: ") :]))
            for candidate in candidates:
                leading = _git_candidate_into_scratch(candidate)
                if leading is not None:
                    return leading
            directory = os.path.dirname(directory)
    return None


def _git_candidate_into_scratch(git_dir: str) -> str | None:
    """The path of `_git_directory_into_scratch` that leads from ``git_dir`` into the scratchpad."""
    if _reaches_scratchpad(git_dir):
        return git_dir
    paths = [os.path.join(git_dir, name) for name in GIT_DIRECTORY_ENTRIES]
    text = _git_file_as_git_reads(os.path.join(git_dir, "commondir"))
    if text is not None:
        common = os.path.join(git_dir, text)
        if _reaches_scratchpad(common):
            return common
        paths += [os.path.join(common, name) for name in GIT_COMMON_ENTRIES]
    for path in paths:
        if os.path.lexists(path) and _reaches_scratchpad(path):
            return path
    return None


def _git_file_as_git_reads(path: str) -> str | None:
    """The text of a `commondir` or a `.git` file, as git reads it, or None where there is none.

    git takes the whole file less its trailing line feeds and carriage returns, up to its first
    NUL, and places a path that doesn't start with `/` from the git directory, or from the `.git`
    file's directory. `_git_pointer` strips both ends, and skips a long file or one with a control
    character: a leading space makes git read a relative path where it reads an absolute one.

    Raises ``OSError`` for a file this module won't read whole, past `GIT_FILE_SIZE_CAP` or not a
    regular file, which the caller takes as no opinion. None where the path isn't there, or is
    below a file, as a `commondir` below a worktree's `.git` file is.
    """
    try:
        info = os.stat(path)
    except (FileNotFoundError, NotADirectoryError):
        return None
    if not S_ISREG(info.st_mode) or info.st_size > GIT_FILE_SIZE_CAP:
        raise OSError(f"a git pointer this module won't read whole: {path}")
    return os.fsdecode(Path(path).read_bytes().rstrip(b"\r\n").split(b"\0", 1)[0])


def _reaches_scratchpad(path: str) -> bool:
    """Whether ``path`` is in this session's scratchpad, by its text or where it leads.

    True where it can't be placed, past `MAX_RESOLUTIONS`.
    """
    root = _scratch_root()
    if root is None:
        return False
    try:
        resolved_root = os.path.realpath(root)
        return _is_under(os.path.normpath(path), root) or any(
            _is_under(resolved, resolved_root) for resolved in _resolutions(path)
        )
    except (OSError, ValueError):
        return True


def _git_config_key_vouched(key: str, *, contacts_a_remote: bool) -> bool:
    """Whether ``key``, as ``git config --list`` prints it, is one `GIT_CONFIG_KEYS` vouches for.

    A subsection may hold dots, so the key is cut at its first and its last: `branch.a.b.merge`
    is `merge` of the branch `a.b`.
    """
    section, _, rest = key.partition(".")
    _subsection, dot, name = rest.rpartition(".")
    if dot:
        allowed = GIT_CONFIG_SUBSECTION_KEYS.get(section, frozenset())
        remote_only = GIT_CONFIG_REMOTE_SUBSECTION_KEYS.get(section, frozenset())
        return name in allowed or (name in remote_only and not contacts_a_remote)
    return key in GIT_CONFIG_KEYS or (key in GIT_CONFIG_REMOTE_KEYS and not contacts_a_remote)


def _run_git(scope: _ReadScope, directory: str, *args: str) -> tuple[int, str] | None:
    """The exit status and output of ``git <args>`` run in ``directory``, once per command.

    Only for subcommands that read config, start no program it names and contact nothing. It
    is the ``git`` on ``PATH``, in this process's environment, which is the one the command
    gets, short of what the shell's startup file changes. git still does whatever that config
    has it do on every call, such as writing a ``trace2`` target. None where git cannot run,
    does not finish within ``GIT_RESOLVE_TIMEOUT`` (a FIFO it opens blocks it), or prints other
    than UTF-8.

    The caller vouches for ``directory`` first, as `_check_git_remote_reach` does with
    `_unvouched_directory`: git reads that directory's config, which may name a program it runs,
    and `_classify_with` applies its own such check only after `_check_command`, where this runs.
    """
    key = (directory, *args)
    if key not in scope.git_runs:
        scope.git_runs[key] = _run_git_uncached(directory, args)
    return scope.git_runs[key]


def _run_git_uncached(directory: str, args: tuple[str, ...]) -> tuple[int, str] | None:
    # Imported here, not at the top: `subprocess` costs about 10 ms to import, which every Bash
    # call would pay, and only a git command needs it
    import shutil  # noqa: PLC0415
    import subprocess  # noqa: PLC0415

    git = shutil.which("git")
    if git is None or not os.path.isabs(git):
        return None
    try:
        result = subprocess.run(  # noqa: S603 - git's own path, and arguments this module wrote
            [git, "--no-pager", *args],
            cwd=directory,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=GIT_RESOLVE_TIMEOUT,
            check=False,
        )
        return result.returncode, result.stdout.decode("utf-8")
    except (OSError, subprocess.SubprocessError, UnicodeDecodeError):
        return None


def _refuse_git_global(arg: str) -> None:
    """Refuse ``arg`` where git reads it as a global option this module refuses.

    Those set config, point git at another repository, or take a value. git matches each of
    them exactly, so ``arg`` is too, up to any ``=``.
    """
    name = arg.partition("=")[0]
    # `-c diff.external=cmd` and `-c core.pager=cmd` name a program to run, and `--config-env`
    # does the same by way of a variable. No read-only call needs one.
    if name in ("-c", "--config-env"):
        raise NotReadOnly(f"git configuration override: {arg}")
    # A repository whose config this module never read names the programs `git` will run:
    # `core.pager`, `diff.external`, a hook path. Pointing at one gets the execution that
    # `-c core.pager=touch` gets, with no `-c` in the command. `--bare` is `--git-dir=.`.
    if name in GIT_LOCATION_OPTS or name == "--bare":
        raise NotReadOnly(f"git repository location override: {arg}")
    if name in GIT_VALUE_GLOBAL_OPTS:
        raise NotReadOnly(f"git global option that takes a value: {arg}")


def _git_global_options(args: list[str]) -> tuple[int, list[int]]:
    """The index into ``args`` of ``git``'s subcommand, and of each ``-C`` directory before it.

    Walks past ``-C <dir>`` and ``GIT_GLOBAL_FLAGS`` only, and stops at ``GIT_VERSION_FLAGS``,
    which stand for the subcommand: whether an option takes the next word as its value is what
    decides which word git runs. ``_refuse_git_global`` refuses the options
    known to set config, move the repository or take a value. Any other option before the
    subcommand, the next one git adds included, is one this module cannot read, and the
    operator's rules decide. After the subcommand ``-C`` is another flag: copy detection in
    ``log``, ``diff`` and ``blame``.
    """
    directories: list[int] = []
    index = 0
    while index < len(args) and args[index].startswith("-"):
        arg = args[index]
        if arg == "-C":
            directories.append(index + 1)
            index += 2
        elif arg in GIT_GLOBAL_FLAGS:
            index += 1
        elif arg in GIT_VERSION_FLAGS:
            break
        else:
            _refuse_git_global(arg)
            # Whether this option takes the next word as its value decides where git's own
            # options end, so one refused anywhere after it may still be git's:
            # `git --frobnicate -c core.pager=touch log`
            for later in args[index + 1 :]:
                _refuse_git_global(later)
            raise NoOpinion(f"git global option not known to be read-only: {arg}")
    # A `-C` with nothing after it leaves `index` past the end, so each index returned is in range
    if index >= len(args):
        raise NotReadOnly("git with no subcommand")
    return index, directories


def _git_option_is(arg: str, option: str) -> bool:
    """Whether git reads ``arg`` as ``option``, or as a longer form of it.

    A subcommand built on git's option parser (`grep`, `cat-file`, `tag`) takes any unambiguous
    prefix of a long option, as the AWS CLI does: `git grep --open=cmd` is `--open-files-in-pager`
    nd runs `cmd`, checked against git 2.48.1.

    The revision and diff options of `log`, `diff` and `show` do not, and are refused alike,
    which costs nothing: an abbreviation git rejects is one that does not run.
    """
    name = arg.partition("=")[0]
    if name in GIT_EXACT_SAFE_OPTS:
        return False
    return name.startswith(option) or (
        len(name) > 2 and name.startswith("--") and option.startswith(name)
    )


def _git_file_operands(args: list[str], index: int) -> list[tuple[int, int]]:
    """Where in ``args`` the words are that git's subcommand, at ``index``, opens as files.

    Each entry is as ``_file_operands`` gives it: an index into ``args``, and where the path
    starts in that word, 0 when the word is all path.

    ``diff`` opens every operand: two paths with ``--no-index``, and without it as well when
    either is outside the working tree, so a revision such as ``HEAD~1`` is read as a path too,
    which resolves inside the working directory git runs in. That is every word not starting
    with ``-``, and every word after the first ``--``: a word an option takes as its value, the
    ``--`` included, is read as a path at worst. Left out is the next word after an option whose
    value git takes from it and never opens: ``GIT_REVISION_VALUES``, as a word of its own, and
    ``GIT_DIFF_NEXT_WORD_VALUES``, at the end of a bundle too.

    Each subcommand in ``GIT_FILE_OPTIONS``, ``diff`` included, opens the values of its options
    there. Every word is read for one, the ones after a ``--`` too: an option that takes the next
    word as its value takes a ``--`` as well, and git goes on reading options after it. Raises
    ``NoOpinion`` for a value of a ``names`` option that ``GIT_FILE_NAME`` does not match.
    """
    subcommand = args[index]
    found: list[tuple[int, int]] = []
    if subcommand == "diff":
        after_terminator = False
        value_next = False
        for position in range(index + 1, len(args)):
            arg = args[position]
            if value_next:
                value_next = False
                continue
            if after_terminator or not arg.startswith("-"):
                found.append((position, 0))
            elif arg in GIT_REVISION_VALUES:
                value_next = True
            elif not arg.startswith("--") and arg != "-":
                flag, start = _short_flag(arg, GIT_DIFF_VALUE_LETTERS, bundles=True)
                value_next = flag in GIT_DIFF_NEXT_WORD_VALUES and not start
            after_terminator = after_terminator or arg == "--"
    spec = GIT_FILE_OPTIONS.get(subcommand)
    if spec is None:
        return found
    short = spec.get("short", "")
    letters = {f"-{letter}" for letter in short + spec.get("values", "")}
    for position in range(index + 1, len(args)):
        arg = args[position]
        if arg.startswith("--"):
            name, equals, _ = arg.partition("=")
            if name in spec.get("exact", ()):
                continue
            value = (position, len(name) + 1) if equals else (position + 1, 0)
            if any(_git_option_is(name, option) for option in spec.get("long", ())):
                found.append(value)
            elif any(_git_option_is(name, option) for option in spec.get("names", ())):
                at, start = value
                file_name = args[at][start:] if at < len(args) else ""
                if not GIT_FILE_NAME.fullmatch(file_name) or SUBSTITUTION_MARKER in file_name:
                    raise NoOpinion(f"git {subcommand} {name} given other than a file name")
        elif arg.startswith("-") and arg != "-":
            flag, start = _short_flag(arg, letters, bundles=True)
            if flag == f"-{short}":
                found.append((position, start) if start else (position + 1, 0))
    return [(position, start) for position, start in dict.fromkeys(found) if position < len(args)]


def _check_aws(args: list[str]) -> None:
    """Validate ``aws`` calls, accounting for global options and positional verbs."""
    # The usual way to record which CLI ran: it prints the version and exits before reading
    # a profile, so it reaches no account.
    if args == ["--version"]:
        return
    for arg in args:
        if any(_aws_option_is(arg, option) for option in AWS_BLOCKED_OPTS):
            raise NotReadOnly(f"aws endpoint, trust or input override: {arg}")
        # `file://` and `fileb://` hand the CLI a file as the value of any parameter, so
        # what the call does is in a document this module never opened.
        if arg.startswith(("file://", "fileb://")):
            raise NotReadOnly(f"aws argument read from a file: {arg}")

    # Filter global options that take arguments. The CLI reads one wherever it sits, after
    # the service too, and takes any prefix of it: `aws ec2 --qu list terminate-instances`
    # is a `--query` of `list` and a terminate, where an exact match read `list` as the
    # operation and approved it.
    filtered: list[str] = []
    skip_next = False
    for arg in args:
        if skip_next:
            skip_next = False
            continue
        if any(_aws_option_is(arg, option) for option in AWS_GLOBAL_OPTS_WITH_ARG):
            skip_next = "=" not in arg
            continue
        filtered.append(arg)

    operands = [arg for arg in filtered if not arg.startswith("-")]
    if not operands:
        raise NotReadOnly("aws with no operation")

    operation = operands[1] if len(operands) > 1 else operands[0]
    if operation in AWS_BLOCKED_OPS:
        raise NotReadOnly(f"aws blocked operation: {operation}")
    if (operands[0], operation) in AWS_BLOCKED_SERVICE_OPS:
        raise NotReadOnly(f"aws blocked operation: {operands[0]} {operation}")
    for arg in args:
        if any(_aws_option_is(arg, o) for o in AWS_BLOCKED_SERVICE_OPTS.get(operands[0], ())):
            raise NotReadOnly(f"aws {operands[0]} option that prints a secret: {arg}")
    if not AWS_READ_OP.match(operation):
        raise NotReadOnly(f"aws non-read operation: {operation}")


def _aws_option_is(arg: str, option: str) -> bool:
    """Whether the AWS CLI reads ``arg`` as ``option``.

    It takes any unambiguous prefix of a long option, global or not: `--endpoint` is
    `--endpoint-url` and `--with-decr` is `--with-decryption`. A prefix that is ambiguous
    is one the CLI refuses to run, so reading every prefix as the option costs nothing.
    """
    name = arg.partition("=")[0]
    return len(name) > 2 and name.startswith("--") and option.startswith(name)


def _check_gcloud(args: list[str]) -> None:
    """Validate ``gcloud`` CLI calls, enforcing read-only verbs and rejecting flags files."""
    if any(arg == "--flags-file" or arg.startswith("--flags-file=") for arg in args):
        raise NotReadOnly("gcloud --flags-file option")

    # Checked before `--help`, because these decide where the call goes and as whom, and
    # a help page is not what makes them safe.
    blocked = tuple(f"{option}=" for option in GCLOUD_BLOCKED_OPTS)
    for arg in args:
        if arg in GCLOUD_BLOCKED_OPTS or arg.startswith(blocked):
            raise NotReadOnly(f"gcloud endpoint or identity override: {arg}")

    operands = [arg for arg in args if not arg.startswith("-")]
    # `--help` is a parse-time action: `gcloud` prints the page and exits before the verb
    # runs, so it clears a blocked verb too. This has to be tested first, or the only
    # shape anyone writes -- `gcloud services disable --help` -- never reaches it.
    if "--help" in args or "help" in operands:
        return
    if any(word in GCLOUD_BLOCKED_VERBS for word in operands):
        raise NotReadOnly("gcloud disallowed verb")
    if not any(word in GCLOUD_READ_VERBS for word in operands):
        raise NotReadOnly("gcloud with no read verb")


# `gh api` flags that cannot send a body, change the method, or reach another host, split
# by whether they take a value. `-X`/`--method` is read after the flags: only `GET` passes for a
# REST path, and only `POST` for `graphql`.
GH_API_VALUE_FLAGS = {
    "-H",
    "--header",
    "-q",
    "--jq",
    "-t",
    "--template",
    "-p",
    "--preview",
    "--cache",
}
GH_API_BARE_FLAGS = {"-i", "--include", "--paginate", "--slurp", "--silent"}
# What `_unread_words` says of a word the program gets: every text in it is one this module read; or
# one it didn't read stands in a REST path, past the start the command spells (`REST_PATH_START`);
# or it stands anywhere else.
READ, UNREAD_IN_A_PATH, UNREAD = "read", "unread in a path", "unread"

# How a REST path starts, as in `repos/o/r` and `/repos/o/r`. It keeps the request on the API's
# host whatever follows it: gh 2.89.0 requests an endpoint that holds `://` as a URL, and Go reads
# a scheme only in front of the first `/`. With `s=x://127.0.0.1:<port>/`, gh made no request for
# `"repos/o/$s"` or `"/repos/o/$s"`, `unsupported protocol scheme ""`, and one to 127.0.0.1 for
# `"http$s"` and `"http:/$s"` with the rest of the URL in `s`. Not `graphql/`, which an empty value
# leaves as the GraphQL endpoint.
REST_PATH_START = re.compile(r"/?(?!graphql/)[a-z]+/")

# Only these headers may be set, because a header can carry a method override.
GH_API_HEADERS = re.compile(r"^\s*(?:accept|x-github-api-version)\s*:", re.IGNORECASE)


def _check_gh(args: list[str], unread: list[str] | None = None) -> None:
    """Validate ``gh api``: a GET, or a GraphQL query, reading nothing it was not asked to.

    The subcommands ``GH_READ_SPECS`` lists are read by ``_check_gh_read`` and every other one
    is left to the operator's rules, both in ``_check_command``. ``gh api`` is a generic HTTP
    client holding the operator's token, so it is read the way ``curl`` would have to be:

    * the method is ``GET``, because ``-X``/``--method`` sets anything, and a request body
      (``-f``, ``-F``, ``--field``, ``--raw-field``, ``--input``) switches the default to POST
    * the endpoint is a path, not a full URL, and ``--hostname`` is refused, so the token goes
      to no host but the default
    * or the endpoint is ``graphql``, which ``_check_gh_graphql`` reads: a POST of a document
      that only queries, since one can hold a mutation
    * headers are limited to ``Accept`` and the API version, since a header can override a
      method; ``--verbose`` is refused, since it prints the request, credentials included
    * ``--jq`` gets the ``jq`` rule against reading the environment: gh's own jq has ``env``
    * an unknown flag, or a bundle such as ``-iX``, is refused rather than guessed at
    * no word holds text this module didn't read, save the endpoint of a GET past the start of
      its path (``UNREAD_IN_A_PATH``): what is read below is the word as written

    ``unread`` says, word by word, what this module didn't read of the text gh gets
    (``_unread_words``). None reads each word as written, as for a list ``_check_variants``
    gives, whose values the command sets.
    """
    # Merged from the parallel validator: `gh api --help` prints help and sends nothing. It is
    # the command that first prompted, and the flag loop below would refuse `--help` as unknown.
    if args[1:] in (["--help"], ["-h"]):
        return

    if unread is None:
        unread = [READ] * len(args)
    # A value this module didn't read is any text: in bash, `@path` in `-F "q=$q"`, which gh
    # reads and sends, `raphql` in the endpoint `"g$v"`, which makes it `graphql`, or the rest of a
    # URL in `"http$s"`, which gh requested from the host it names, file text included. And zsh's
    # `GLOB_SUBST` matches a value an unquoted expansion puts in as a pattern, which can give
    # several words: beside files `+5m` and `-XDELETE`, `--cache 1h$v` with `v='x|+5m|-XDELETE'`
    # is `--cache +5m -XDELETE`, for which gh 2.89.0 built a DELETE. So a filter, a field, a
    # header and a flag's value alike, and an endpoint, save past the start of its path, where a
    # value in quotes is one word, and any text gives a path on the API's host.
    in_a_path = set()
    for position, (word, word_unread) in enumerate(zip(args, unread, strict=True)):
        if word_unread == UNREAD:
            raise NotReadOnly(f"gh api given a word the shell rewrites: {word}")
        if word_unread == UNREAD_IN_A_PATH:
            in_a_path.add(position)
    endpoints: list[str] = []
    fields: list[_GhField] = []
    methods: list[str] = []
    index = 1
    while index < len(args):
        arg = args[index]
        name, _, attached = arg.partition("=") if arg.startswith("--") else (arg, "", "")
        if name in ("-f", "-F", "--field", "--raw-field"):
            value = attached or (args[index + 1] if index + 1 < len(args) else "")
            if not attached:
                index += 1
            fields.append(_GhField(name, value))
            # `-F key=@path` sends a local file, and `@-` stdin, as the parameter's value
            if name in ("-F", "--field") and value.partition("=")[2].startswith("@"):
                raise NotReadOnly(f"gh api field read from a file: {value}")
        elif (
            arg in ("-X", "--method")
            or name == "--method"
            or (arg.startswith("-X") and len(arg) > 2)
        ):
            if arg in ("-X", "--method"):
                value = args[index + 1] if index + 1 < len(args) else ""
                index += 1
            else:
                value = attached if name == "--method" else arg[2:]
            methods.append(value)
        elif arg in GH_API_VALUE_FLAGS or name in GH_API_VALUE_FLAGS:
            value = (
                attached
                if name in GH_API_VALUE_FLAGS and attached
                else (args[index + 1] if index + 1 < len(args) else "")
            )
            if not (name in GH_API_VALUE_FLAGS and attached):
                index += 1
            if name in ("-H", "--header") and not GH_API_HEADERS.match(value):
                raise NotReadOnly(f"gh api header outside Accept and the API version: {value}")
            if name in ("-q", "--jq"):
                _check_gh_filter(value, rewritten=False)
        elif arg in GH_API_BARE_FLAGS:
            pass
        elif arg.startswith("-"):
            raise NotReadOnly(f"gh api flag not known to be read-only: {arg}")
        else:
            endpoints.append(arg)
            in_a_path.discard(index)
        index += 1
    # A field, a header or a flag's value that only looks like a path
    for position in sorted(in_a_path):
        raise NotReadOnly(f"gh api given a word the shell rewrites: {args[position]}")

    # gh reads exactly this spelling as GraphQL, which it posts to the host's GraphQL endpoint.
    # It posts `/graphql` as a REST path, with the variables beside the document: refused below.
    if endpoints == ["graphql"]:
        _check_gh_graphql(fields, methods)
        return
    for method in methods:
        if method.upper() != "GET":
            raise NotReadOnly(f"gh api method other than GET: {method}")
    # A field makes the request a POST unless the method was set: with `-X GET` the fields
    # are sent as query parameters instead, which is how the search endpoints are called.
    if fields and not methods:
        raise NotReadOnly("gh api with fields and no explicit GET is a POST")
    if len(endpoints) != 1:
        raise NotReadOnly("gh api needs exactly one endpoint")
    endpoint = endpoints[0]
    # Merged from the parallel validator: `//host/path` is refused too. Whether gh reads it as
    # a host or as a path was not tested -- no REST path begins with `//`, so refusing it costs
    # nothing either way.
    if endpoint.strip("/").lower() == "graphql" or "://" in endpoint or endpoint.startswith("//"):
        raise NotReadOnly(f"gh api endpoint that is not a REST path: {endpoint}")


class _GhField(NamedTuple):
    """A ``gh api`` field, as ``_check_gh`` reads it: its flag, and ``key=value`` as gh reads it."""

    flag: str
    text: str


# What gh fills into the value of a `-F` field from the repository it stands in, the current
# branch's name among them, which git lets hold `"` and `}`: on gh 2.89.0, on a branch named
# `p"}mutation{x`, `-F 'query={ a(b: "{branch}") { c } }'` posted `{ a(b: "p"}mutation{x") { c } }`.
# Wider than gh 2.89.0's own pattern, which takes `:owner`, `:repo` and `:branch` only at a
# word's end, and in lower case.
GH_FIELD_PLACEHOLDER = re.compile(
    r":(?:owner|repo|branch)|\{(?:owner|repo|branch)\}", re.IGNORECASE
)


def _check_gh_graphql(fields: list[_GhField], methods: list[str]) -> None:
    r"""Validate ``gh api graphql``: a POST of a document that only queries, with its variables.

    On gh 2.89.0, ``gh api graphql`` posts its fields to the host's GraphQL endpoint as JSON: the
    field ``query``, the document, and ``operationName`` at the top, and every other one under
    ``variables``. A variable is a value the document reads, and can't make it write, so what
    decides is the document, which ``_check_graphql_document`` reads. The rest of the call is
    read as for a REST GET, by ``_check_gh``:

    * the method is POST, the one gh sets for a call with fields: ``-X GET`` sends them as the
      URL's query instead
    * exactly one field is ``query``, the document; no other field's key starts ``query[``,
      which gh reads as the same key, nested
    * a ``-F`` document holds nothing gh fills in (``GH_FIELD_PLACEHOLDER``), and none is read
      from a file, which ``_check_gh`` refuses for every field
    * no field holds a value this module didn't read, which ``_check_gh`` refuses in every
      word: with ``-f query="$q"``, or ``-f query="{ search(query: \"$q\") { issueCount } }"``,
      the shell's value can close the string and add a mutation, and with ``-F "n=$n"``, a value
      ``@path`` reads the file
    """
    for method in methods:
        if method.upper() != "POST":
            raise NotReadOnly(f"gh api graphql method other than POST: {method}")
    documents = []
    for field in fields:
        key, _, value = field.text.partition("=")
        if key == "query":
            if field.flag in ("-F", "--field") and GH_FIELD_PLACEHOLDER.search(value):
                raise NotReadOnly(f"gh api graphql document gh fills in: {value}")
            documents.append(value)
        elif key.startswith("query["):
            raise NotReadOnly(f"gh api graphql field nested under the document: {field.text}")
    if len(documents) != 1:
        raise NotReadOnly("gh api graphql needs exactly one query field")
    _check_graphql_document(documents[0])


# GraphQL's lexical grammar, as its October 2021 specification defines it (section 2.1), for
# `_graphql_tokens`: what is ignored between tokens, the punctuators but `...`, a name, a number,
# which no `.`, name or digit may follow, and a comment, which runs to `\n` or `\r`, the line ends
GRAPHQL_IGNORED = frozenset(" \t\n\r,")
GRAPHQL_PUNCTUATORS = frozenset("!$&():=@[]{|}")
GRAPHQL_NAME = re.compile(r"[_A-Za-z][_0-9A-Za-z]*")
GRAPHQL_NUMBER = re.compile(
    r"-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?(?![._0-9A-Za-z])"
)
GRAPHQL_COMMENT = re.compile(r"#[^\n\r]*")
# A string on one line, with no escape but those the grammar lists: a lexer that took another,
# or a line end, could end it elsewhere. Not `\u{...}`, which later drafts add.
GRAPHQL_STRING = re.compile(r'"(?:[^"\\\n\r]|\\["\\/bfnrt]|\\u[0-9A-Fa-f]{4})*"')
# A block string with no `"` and no backslash in it, which ends at the first `"""` however a
# lexer reads the grammar's `\"""` escape, or a run of quotes before the end
GRAPHQL_BLOCK_STRING = re.compile(r'"""[^"\\]*"""')
# Characters some lexer may read as a line's end, or as the input's, where the grammar reads
# neither: control characters but the tab and the 2 line ends, and Unicode's line and paragraph
# separators. And a `\r` with no `\n` after it, a line's end to the grammar that a lexer may read
# through: Ruby 3.3's `$` matches before a `\n` alone, so `/#.*$/` ran on past it to the `\n`.
GRAPHQL_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u2028\u2029]|\r(?!\n)")
# What stands for a string and for a number in what `_graphql_tokens` gives: no name starts
# with either
GRAPHQL_STRING_MARK = '"'
GRAPHQL_NUMBER_MARK = "0"
GRAPHQL_CLOSERS = {"(": ")", "[": "]", "{": "}"}


def _check_graphql_document(document: str) -> None:
    """Refuse a GraphQL document unless each of its definitions is a query or a fragment.

    Each definition is read as the grammar spells an executable one (section 2.2), up to its
    selection set, from ``{`` to the ``}`` that closes it, which ends it:

    * ``{``, the query with no keyword
    * ``query``, then a name and variables in parentheses, each optional, then directives
    * ``fragment``, a name, ``on`` and a type's name, then directives

    A directive is ``@`` and a name, then arguments in parentheses, which are optional. What a
    selection set or parentheses hold is read only for its brackets: no operation starts in
    them, and a ``mutation`` in a string, as in ``search(query: "mutation")``, is data. Any
    other definition is refused, a ``mutation`` or ``subscription`` operation among them. The
    tokens are ``_graphql_tokens``'.
    """
    tokens = _graphql_tokens(document)
    if not tokens:
        raise NotReadOnly("gh api graphql with an empty document")
    index = 0
    while index < len(tokens):
        keyword = tokens[index]
        if keyword == "{":
            index = _graphql_group_end(tokens, index)
            continue
        if keyword == "query":
            index += 1
            if _is_graphql_name(tokens, index):
                index += 1
            if tokens[index : index + 1] == ["("]:
                index = _graphql_group_end(tokens, index)
        elif keyword == "fragment":
            if not (
                _is_graphql_name(tokens, index + 1)
                and tokens[index + 2 : index + 3] == ["on"]
                and _is_graphql_name(tokens, index + 3)
            ):
                raise NotReadOnly("gh api graphql fragment with no name or no type")
            index += 4
        else:
            raise NotReadOnly(f"gh api graphql definition that is not a query: {keyword}")
        while tokens[index : index + 1] == ["@"] and _is_graphql_name(tokens, index + 1):
            index += 2
            if tokens[index : index + 1] == ["("]:
                index = _graphql_group_end(tokens, index)
        if index == len(tokens):
            raise NotReadOnly(f"gh api graphql {keyword} with no selection")
        if tokens[index] != "{":
            raise NotReadOnly(f"gh api graphql {keyword} with {tokens[index]} before its selection")
        index = _graphql_group_end(tokens, index)


def _is_graphql_name(tokens: list[str], index: int) -> bool:
    """Whether the token at ``index`` is a name: a keyword is one too."""
    return index < len(tokens) and GRAPHQL_NAME.fullmatch(tokens[index]) is not None


def _graphql_group_end(tokens: list[str], start: int) -> int:
    """The index past the bracket that closes the one at ``start``, which the tokens nest in."""
    expected: list[str] = []
    for index in range(start, len(tokens)):
        token = tokens[index]
        if token in GRAPHQL_CLOSERS:
            expected.append(GRAPHQL_CLOSERS[token])
        elif token in GRAPHQL_CLOSERS.values():
            if not expected or token != expected.pop():
                raise NotReadOnly(f"gh api graphql document whose brackets don't match: {token}")
            if not expected:
                return index + 1
    raise NotReadOnly("gh api graphql document with a bracket left open")


def _graphql_tokens(document: str) -> list[str]:
    r"""The tokens of a GraphQL document, a list of punctuators, names and marks.

    Each punctuator and name as written, ``GRAPHQL_STRING_MARK`` for a string and
    ``GRAPHQL_NUMBER_MARK`` for a number. Strict, so that it ends each string and comment where
    a server's lexer does: a character, an escape or a string the grammar doesn't define is
    refused, and so are a control character, a ``\r`` with no ``\n`` after it, and a block
    string a lexer may read another way (``GRAPHQL_CONTROL``, ``GRAPHQL_BLOCK_STRING``).
    """
    control = GRAPHQL_CONTROL.search(document)
    if control is not None:
        raise NotReadOnly(f"gh api graphql document with a control character: {control.group()!r}")
    tokens: list[str] = []
    index = 0
    while index < len(document):
        char = document[index]
        if char in GRAPHQL_IGNORED:
            index += 1
            continue
        if document.startswith("...", index):
            tokens.append("...")
            index += 3
            continue
        if char in GRAPHQL_PUNCTUATORS:
            tokens.append(char)
            index += 1
            continue
        if char == "#":
            match, token = GRAPHQL_COMMENT.match(document, index), None
        elif char == '"':
            block = document.startswith('"""', index)
            string = GRAPHQL_BLOCK_STRING if block else GRAPHQL_STRING
            match, token = string.match(document, index), GRAPHQL_STRING_MARK
        elif (match := GRAPHQL_NAME.match(document, index)) is not None:
            token = match.group()
        else:
            match, token = GRAPHQL_NUMBER.match(document, index), GRAPHQL_NUMBER_MARK
        if match is None:
            raise NotReadOnly(
                f"gh api graphql document this module doesn't read from: {document[index:]}"
            )
        if token is not None:
            tokens.append(token)
        index = match.end()
    return tokens


# The `gh` subcommands read by `_check_gh_read`, keyed by (group, verb). Each entry is the bare
# flags, the flags that take a value, and how many positional arguments the verb takes. Every
# bare flag is a pflag bool, which gh also takes as `--flag=true` or `--flag=false`: gh 2.103
# rejects `--flag=bogus` for each one with a `strconv.ParseBool` error. The
# lists are `gh <group> <verb> --help` as of gh 2.102, minus what opens a browser (`-w/--web`),
# blocks (`--watch`, `-i/--interval`, `--fail-fast`), formats with a template (`-t/--template`)
# or prints terminal escapes (`--allow-escape-sequences`). A flag that is not listed gives
# `NoOpinion`, so the operator's own rules can still grant it. `-w` is `--workflow` in
# `run list` and `--web` everywhere else, which is why the tables are per verb.
_GH_JSON_FLAGS = frozenset({"--json", "-q", "--jq", "-R", "--repo"})
# `gh search issues|prs` take their query as any number of words, which only filter what the
# API returns: `GH_SEARCH_QUERY` in place of an operand count says so, and lets a `--` end
# the flags, so that a word may start with `-`, as `-label:bug` does. Their lists are
# `gh search issues|prs --help` as of gh 2.103, minus `-w/--web` and `-t/--template`.
GH_SEARCH_QUERY = -1
_GH_SEARCH_BARE = frozenset({"--archived", "--locked", "--no-assignee", "--no-label"}) | {
    "--no-milestone",
    "--no-project",
}
_GH_SEARCH_VALUED = (
    _GH_JSON_FLAGS
    | {"--app", "--assignee", "--author", "--closed", "--commenter", "--comments"}
    | {"--created", "--interactions", "--involves", "--label", "--language", "-L"}
    | {"--limit", "--match", "--mentions", "--milestone", "--order", "--owner"}
    | {"--project", "--reactions", "--sort", "--state", "--team-mentions", "--updated"}
    | {"--visibility"}
)
GH_READ_SPECS: dict[tuple[str, str], tuple[frozenset[str], frozenset[str], int]] = {
    ("pr", "view"): (frozenset({"-c", "--comments"}), _GH_JSON_FLAGS, 1),
    ("pr", "list"): (
        frozenset({"-d", "--draft"}),
        _GH_JSON_FLAGS
        | {"--app", "-a", "--assignee", "-A", "--author", "-B", "--base", "-H", "--head"}
        | {"-l", "--label", "-L", "--limit", "-S", "--search", "-s", "--state"},
        0,
    ),
    ("pr", "diff"): (
        frozenset({"--name-only", "--patch"}),
        frozenset({"-R", "--repo", "--color", "-e", "--exclude"}),
        1,
    ),
    ("pr", "checks"): (frozenset({"--required"}), _GH_JSON_FLAGS, 1),
    ("run", "list"): (
        frozenset({"-a", "--all"}),
        _GH_JSON_FLAGS
        | {"-b", "--branch", "-c", "--commit", "--created", "-e", "--event", "-L", "--limit"}
        | {"-s", "--status", "-u", "--user", "-w", "--workflow"},
        0,
    ),
    ("run", "view"): (
        frozenset({"--exit-status", "--log", "--log-failed", "-v", "--verbose"}),
        _GH_JSON_FLAGS | {"-a", "--attempt", "-j", "--job"},
        1,
    ),
    ("issue", "view"): (frozenset({"-c", "--comments"}), _GH_JSON_FLAGS, 1),
    ("issue", "list"): (
        frozenset(),
        _GH_JSON_FLAGS
        | {"--app", "-a", "--assignee", "-A", "--author", "-l", "--label", "-L", "--limit"}
        | {"--mention", "-m", "--milestone", "-S", "--search", "-s", "--state", "--type"},
        0,
    ),
    ("repo", "view"): (frozenset(), frozenset({"-b", "--branch", "--json", "-q", "--jq"}), 1),
    ("search", "issues"): (
        _GH_SEARCH_BARE | {"--include-prs"},
        _GH_SEARCH_VALUED | {"--search-type"},
        GH_SEARCH_QUERY,
    ),
    ("search", "prs"): (
        _GH_SEARCH_BARE | {"--draft", "--merged"},
        _GH_SEARCH_VALUED
        | {"-B", "--base", "--checks", "-H", "--head", "--merged-at", "--review"}
        | {"--review-requested", "--reviewed-by"},
        GH_SEARCH_QUERY,
    ),
}

# `[HOST/]OWNER/REPO` is how gh names a repository; only the two-part form stays on the host the
# token belongs to, the same reason `gh api` refuses `--hostname` and a full URL.
GH_REPO_NAME = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
# A pull request, issue or run is a number or a branch; a URL carries a host of its own.
GH_REFERENCE = re.compile(r"^[A-Za-z0-9_./@#:+-]+$")


def _check_gh_filter(text: str, *, rewritten: bool) -> None:
    """Refuse a gh ``--jq`` filter that reads the environment, or that the shell rewrites.

    gh's own jq has ``env`` and ``$ENV``, so ``gh issue view 1 --jq '$ENV.GH_TOKEN'`` prints
    the token. The filter goes through ``_check_jq``, which raises ``NotReadOnly``: unlike
    ``NoOpinion`` that is not a verdict an operator's allow rule can overturn, so the hook does
    not approve it through a rule either. A filter the shell rewrites, ``--jq "$f"`` or an
    unquoted wildcard, is not the text this module read, and is refused the same way, as
    ``jq "$f"`` is. Where a loop over literals binds ``f``, `_gh_loop_turns` puts each value in
    its place, and each is read here as written out.
    """
    if rewritten:
        raise NotReadOnly(f"gh --jq filter the shell rewrites: {text}")
    _check_jq([text])


def _check_gh_jq(args: list[str], rewritten: list[bool]) -> None:
    """Refuse a ``--jq``/``-q`` filter as ``_check_gh_filter`` does, reading every word as a flag.

    Every spelling is read -- ``--jq F``, ``--jq=F``, ``-q F``, ``-qF`` and a cluster such as
    ``-dq F``. A filter the shell rewrites is refused only where the word is surely the
    filter, which a cluster's is not: another letter in it may take the word as its value.

    This scan knows neither where the flags end nor which short options take a value, so it
    reads a query word such as ``-label:sql-env``, or the value in ``-Hfeat/sql-env``, as a
    cluster ending in ``-q``. ``_check_gh_read`` therefore reads the filter itself, in its flag
    walk, and runs this scan only where no walk reads the words: on a subcommand
    ``GH_READ_SPECS`` doesn't list, and from the word a walk gave up at to the end.
    """
    for index, arg in enumerate(args):
        following = index + 1
        if arg.startswith("--jq="):
            _check_gh_filter(arg[len("--jq=") :], rewritten=rewritten[index])
        elif arg == "--jq" and following < len(args):
            _check_gh_filter(args[following], rewritten=rewritten[following])
        elif arg.startswith("-") and not arg.startswith("--") and "q" in arg[1:]:
            own = arg[1] == "q"  # `-qF` or `-q F`, not a cluster
            tail = arg[arg.index("q") + 1 :]
            if tail:
                _check_gh_filter(tail, rewritten=own and rewritten[index])
            elif following < len(args):
                _check_gh_filter(args[following], rewritten=own and rewritten[following])


def _rewritten_words(
    tokens: list[str], live_globs: list[bool], parts: list[tuple[str, str]]
) -> list[bool]:
    """Word by word, whether the shell rewrites or computes it before the program runs.

    For the validators that read every word whole and leave the rest to the operator's rules,
    ``gh`` and ``curl``: an unquoted wildcard, a tilde or zsh's ``=cmd``, a variable, a command
    substitution, or an arithmetic expansion, which ``_expand`` shows as ``0`` and the shell
    computes, so that ``https://docs$((1)).example.com/`` names another host than it reads as.
    """
    return [
        glob
        or _carries_tilde_or_equals(token)
        or _has_bare_variable(token, parts)
        or _carries_substitution(token, parts)
        or _carries_arithmetic(token, parts)
        for glob, token in zip(live_globs, tokens, strict=True)
    ]


def _carries_tilde_or_equals(token: str) -> bool:
    """Whether bash or zsh rewrites this word through a tilde, or zsh through ``=cmd``.

    Both shells expand ``~``, ``~+`` and ``~user`` at the start of a word, and bash expands one
    after the ``=`` of a word shaped like an assignment, so ``x=~`` reaches the program as
    ``x=$HOME``. zsh replaces a word that starts with ``=`` with the path of the command it
    names, ``=ls`` with ``/usr/bin/ls``. Any unquoted ``~`` counts, so that no spelling has to
    be listed. Only the reduced token is read, so a quoted ``'~+'`` or ``'=ls'`` is the literal
    it spells.
    """
    return "~" in PLACEHOLDER.sub("", token) or token.startswith("=")


def _check_gh_read(args: list[str], rewritten: list[bool]) -> None:
    """Validate a ``gh`` subcommand that ``GH_READ_SPECS`` lists, flag by flag.

    ``args`` start at the group, and ``rewritten`` says, word by word, whether the shell
    rewrites it before gh runs. A subcommand that is not in ``GH_READ_SPECS``, a flag that is
    not listed for it, or anything the shell still has to build -- an unquoted wildcard or
    tilde, zsh's ``=cmd``, an expansion, a substitution -- is ``NoOpinion``: the module cannot
    vouch for it, and the operator's rules decide, as they did before this existed. What is
    refused outright is a ``--jq`` that reads the environment, or that the shell rewrites: the
    walk below reads the filter, and ``_check_gh_jq`` scans the words no walk reads. The hook
    approves only what it can read in full:

    * the flags are the verb's own, each once spelled ``--flag V``, ``--flag=V`` or ``-fV``,
      and a bare one also ``--flag=true`` or ``--flag=false``; a cluster of short options, and
      a bare ``--`` outside a search query, are not guessed at
    * ``-R`` and a repository operand are ``OWNER/REPO``, and a pull request, issue or run is
      a plain reference; a ``HOST/OWNER/REPO`` or a URL would send the token to another host
    * a search query is any number of words, after a ``--`` too
    * ``--help`` prints help and sends nothing
    """
    spec = GH_READ_SPECS.get(tuple(args[:2]))
    if spec is None:
        _check_gh_jq(args, rewritten)
        raise NoOpinion(f"gh {' '.join(args[:2])} is left to the operator's rules")
    bare, valued, max_positionals = spec
    rest = args[2:]
    rest_rewritten = rewritten[2:]
    positionals: list[str] = []
    query_start = len(rest)  # where the words after a search's `--` begin
    # A `-R` the hook can't vouch for, left to the rules once the walk has read the words after
    # it: the walk reads a `--jq` there, and the `_check_gh_jq` scan would misread `-Hfeat/sql-env`
    repo_reason = ""
    index = 0
    while index < len(rest):
        start = index
        arg = rest[index]
        index += 1
        if not arg.startswith("-"):
            if rest_rewritten[start]:
                # The shell may make it a flag, so the words after it are not read either
                _gh_give_up(
                    rest, rest_rewritten, start, f"gh given a word the shell rewrites: {arg}"
                )
            positionals.append(arg)
            continue
        if arg == "--" and max_positionals == GH_SEARCH_QUERY:
            query_start = index
            positionals.extend(rest[index:])  # the rest of the query, `-` or not
            break
        if arg == "--help":
            continue
        if arg.startswith("--"):
            flag, equals, value = arg.partition("=")
            if flag in bare and (not equals or value in ("true", "false")):
                continue
            value_at = start if equals else None
        else:
            flag, value = arg[:2], arg[2:]
            if arg in bare:
                continue
            if value.startswith("="):
                _gh_give_up(
                    rest, rest_rewritten, start, f"gh short option with an attached '=': {arg}"
                )
            value_at = start if value else None
        if flag not in valued:
            _gh_give_up(
                rest,
                rest_rewritten,
                start,
                f"gh {args[0]} {args[1]} flag not known to be read-only: {arg}",
            )
        if value_at is None:
            if index == len(rest):
                raise NoOpinion(f"gh {flag} without a value")
            value, value_at = rest[index], index
            index += 1
        if flag in ("-q", "--jq"):
            # `$` is jq syntax here, not the shell's, unless the shell rewrites the word
            _check_gh_filter(value, rewritten=rest_rewritten[value_at])
            continue
        if rest_rewritten[value_at]:
            _gh_give_up(rest, rest_rewritten, start, f"gh given a word the shell rewrites: {value}")
        if _word_is_built(value):
            _gh_give_up(
                rest,
                rest_rewritten,
                start,
                f"gh given a word that is expanded or substituted: {value}",
            )
        if flag in ("-R", "--repo") and not GH_REPO_NAME.match(value):
            repo_reason = repo_reason or f"gh repository not in OWNER/REPO form: {value}"
    if repo_reason:
        raise NoOpinion(repo_reason)
    if any(rest_rewritten[query_start:]):
        raise NoOpinion("gh search query with a word the shell rewrites")
    if max_positionals != GH_SEARCH_QUERY and len(positionals) > max_positionals:
        raise NoOpinion(f"gh {args[0]} {args[1]} with more operands than it takes")
    for operand in positionals:
        if _word_is_built(operand):
            raise NoOpinion(f"gh given a word that is expanded or substituted: {operand}")
        if max_positionals == GH_SEARCH_QUERY:
            continue  # a word of the query, which only filters what the API returns
        pattern = GH_REPO_NAME if args[:2] == ["repo", "view"] else GH_REFERENCE
        if "://" in operand or not pattern.match(operand):
            raise NoOpinion(f"gh operand that is not a plain reference: {operand}")


# The values an unquoted whole-word `$n` hands gh as the one word they spell, under either shell
# and whatever options a startup file sets: no separator, which bash and zsh's `sh_word_split`
# split on, and no character that either shell's filename expansion reads, zsh's under
# `glob_subst` included: a wildcard, zsh's `<1-20>` and `(a|x)`, an `EXTENDED_GLOB` operator, `#`,
# `^` or `~`, or an `=` that starts the word, as in `=ls`. Listed by what a value may hold: a
# number, an `OWNER/REPO` and a search word.
UNQUOTED_LOOP_VALUE = re.compile(r"[A-Za-z0-9_.,:@%+/-]+")

# The marks `_loop_flag_values` puts in a value no one read, as for a header word zsh alone globs
LOOP_VALUE_MARKS = (UNREAD_VALUE, OPERATOR_VALUE, PICKED)


def _gh_loop_turns(
    args: list[str],
    arg_tokens: list[str],
    rewritten: list[bool],
    parts: list[tuple[str, str]],
    safe_names: frozenset[str],
    known_values: dict[str, list[str] | None],
) -> list[list[str]] | None:
    """The argument lists gh gets on the turns of the loops whose names its words use (#101).

    A name in ``safe_names`` is bound by `for` headers whose lists are literal words, none of
    which starts with `-`. Where one header is its one binding, ``known_values`` holds each value
    it takes, as `_loop_flag_values` reads them; two headers leave it unread. So does a value
    that holds one of `LOOP_VALUE_MARKS`: zsh under `EXTENDED_GLOB` binds `f` in
    `for f in .title^` to a file name, such as `.title,env`. Where each word the shell rewrites
    is a whole-word use of such a name, gh gets one list per combination of those values, each
    value in its uses' place: `for n in 72 69; do gh issue view $n; done` runs
    `gh issue view 72`, then `gh issue view 69`. A use is `"$n"` or `"${n}"`, the value as it
    is, or `$n` or `${n}` of a name whose every value is `UNQUOTED_LOOP_VALUE`, which neither
    shell splits or expands.

    None where a word the shell rewrites is anything else, such as a glued `o/$n`, where no word
    is a use, or past `MAX_WORD_SHAPES` lists: `_check_gh_read` then reads the command as
    written, and refuses a `--jq` that reads the environment wherever it stands.
    """
    readable = {
        name: values
        for name in safe_names
        if (values := known_values.get(name))
        and not any(mark in value for value in values for mark in LOOP_VALUE_MARKS)
    }
    uses: list[tuple[int, str]] = []
    for index, (token, was_rewritten) in enumerate(zip(arg_tokens, rewritten, strict=True)):
        if not was_rewritten:
            continue
        name = _quoted_splice_name(token, parts, readable)
        if name is None:
            # An unquoted use is the reduced token itself: a `\$n` keeps a placeholder for the `$`
            match = QUOTED_SPLICE_USE.fullmatch(token)
            name = (match.group(1) or match.group(2)) if match else None
            if name not in readable or not all(
                UNQUOTED_LOOP_VALUE.fullmatch(value) for value in readable[name]
            ):
                return None
        uses.append((index, name))
    if not uses:
        return None
    names = sorted({name for _, name in uses})
    if math.prod(len(readable[name]) for name in names) > MAX_WORD_SHAPES:
        return None
    turns: list[list[str]] = []
    for combination in itertools.product(*(readable[name] for name in names)):
        value = dict(zip(names, combination, strict=True))
        turn = list(args)
        for index, name in uses:
            turn[index] = value[name]
        turns.append(turn)
    return turns


def _check_gh_turns(turns: list[list[str]], deny: list[_GlobRule]) -> None:
    """Read each argument list `_gh_loop_turns` gives, as `_check_gh_read` reads one written out.

    A deny rule of the operator's that matches a turn, `gh` and the turn's words, refuses the
    command, as it refuses that turn written out: `_classify_with` matched the rules against
    the text as written, `gh issue view $n`, which names no value. A use after the loop's
    `done` has a turn for each value of the list, as a `break` can leave any of them.

    A refusal on any turn is the verdict: a `--jq` that reads the environment stays refused
    outright, whatever a rule says, so no other turn's `NoOpinion` may stand in front of it.
    Otherwise a turn the hook can't vouch for leaves the command to the operator's rules.
    """
    for turn in turns:
        text = " ".join(["gh", *turn])
        if any(pattern.match(text) for pattern in deny):
            raise NotReadOnly(f"a deny rule matches: {text}")
    unread: NoOpinion | None = None
    for turn in turns:
        try:
            _check_gh_read(turn, [False] * len(turn))
        except NotReadOnly as error:
            labelled = type(error)(f"{error}, with the values this command sets: {' '.join(turn)}")
            if not isinstance(error, NoOpinion):
                raise labelled from None
            unread = unread or labelled
    if unread is not None:
        raise unread


def _gh_give_up(words: list[str], rewritten: list[bool], start: int, reason: str) -> NoReturn:
    """Leave the subcommand to the rules, once ``_check_gh_jq`` has read the words from ``start``.

    The flag walk read the words before ``start``. Any word from it on may be a ``--jq`` the
    walk never reached, which the hook refuses whatever the operator's rules say.
    """
    _check_gh_jq(words[start:], rewritten[start:])
    raise NoOpinion(reason)


def _unread_words(
    tokens: list[str],
    live_globs: list[bool],
    spliced: list[bool],
    parts: list[tuple[str, str]],
    known_values: dict[str, list[str] | None],
) -> list[str]:
    """Word by word, what this module didn't read of the text the program gets, for ``gh api``.

    ``READ``, ``UNREAD_IN_A_PATH`` or ``UNREAD``. ``_rewritten_words``, save a value the command
    sets: ``_check_variants`` reads the word with each of them in its place, so
    ``for f in .a .b; do gh api r --jq "$f"; done`` is read as ``--jq .a`` and as ``--jq .b``. A
    word with a value it didn't read stays as spelled there, as ``_arg_variants`` says, so
    ``--jq ".x | $f"`` reads ``$f`` as jq's variable where gh gets the shell's value,
    ``| $ENV.GH_TOKEN`` among them. A word with more shapes than ``_word_shapes`` reads counts as
    unread. A ``~`` counts only where a shell may expand it, ``_tilde_may_start``, not as
    ``HEAD~1`` spells it.

    So do the words zsh rewrites where bash doesn't, which ``_word_shapes`` reads as bash does:
    one where zsh reads past a name, ``_zsh_reads_past_a_name``, and one that spells an
    operator of zsh's ``EXTENDED_GLOB`` unquoted where zsh reads it,
    ``_zsh_glob_operator_applies``, an option a startup file can set: zsh may then pass the
    name of a file the word matches, as for ``{a}#^b``, any number of ``}`` and then anything
    but ``b``, and for the endpoint ``g#raphql``, which zsh 5.9 made ``graphql`` beside a file of
    that name. A value an unquoted expansion puts in counts too, ``_zsh_globs_a_value``, where
    it spells such an operator, or the alternation or the numeric range ``GLOB_SUBST`` alone
    matches, or an ``=`` that ``MAGIC_EQUAL_SUBST`` may read as ``=cmd``, and so does a word of
    one spliced whole, as ``$q`` in ``q='query={a}#^b'; gh api graphql -f $q``: its token is the
    value's own word, which zsh's ``GLOB_SUBST`` makes eligible for filename generation and, as
    its manual reads, for the expansion of a ``~`` and of a leading ``=``, and which counts a
    ``|`` or a ``<`` as a glued value's does, though ``_literal_assignments`` splices no such
    value today, and a ``==`` or a ``:=``, as in ``.a==ls`` and ``.x=a:=ls``, which zsh 5.9 made
    ``.a=/usr/bin/ls`` and ``.x=a:/usr/bin/ls`` under ``MAGIC_EQUAL_SUBST``. A quoted splice's
    token is a placeholder.

    A word is ``UNREAD_IN_A_PATH`` where no shell rewrites it otherwise, it is one word whatever
    its expansions hold, ``_expands_to_one_word``, and each of its shapes starts as a path does,
    ``REST_PATH_START``, as ``"repos/o/r/commits/$sha"``.
    """
    unread = []
    for token, glob, from_splice in zip(tokens, live_globs, spliced, strict=True):
        if from_splice:
            rewritten = (
                ZSH_GLOB_OPERATOR.search(token) is not None
                or _carries_tilde_or_equals(token)
                or "==" in token
                or ":=" in token
                or not ZSH_PATTERN_IN_A_VALUE.isdisjoint(token)
            )
            unread.append(UNREAD if rewritten else READ)
            continue
        shapes = _word_shapes(token, parts, known_values)
        if (
            glob
            or _tilde_may_start(token, parts, known_values)
            or _carries_arithmetic(token, parts)
            or _zsh_glob_operator_applies(PLACEHOLDER.sub("x", token))
            or _zsh_globs_a_value(token, known_values)
            or _zsh_reads_past_a_name(token, parts)
            or shapes is None
        ):
            unread.append(UNREAD)
        elif not any(UNREAD_VALUE in shape or OPERATOR_VALUE in shape for shape in shapes):
            unread.append(READ)
        elif _expands_to_one_word(token, parts) and all(map(REST_PATH_START.match, shapes)):
            unread.append(UNREAD_IN_A_PATH)
        else:
            unread.append(UNREAD)
    return unread


# An expansion that is one word to both shells in double quotes, whatever the name holds, an array
# included: `$s`, `${s}`, a trim as `${s%%/*}` whose pattern holds no expansion, and a substring as
# `${s:0:7}`. Checked on bash 5.2.21, and on zsh 5.9 with `SH_WORD_SPLIT`, `RC_EXPAND_PARAM`,
# `KSH_ARRAYS` and `GLOB_SUBST` too. Others can be several words there, the later ones flags:
# `"$@"`, `"${a[@]}"` and bash's `"${!a@}"`, zsh's `"$=s"` and `"${=s}"`, which split a value at its
# blanks, and an operator whose word holds one, as `"${s:-$@}"`.
ONE_WORD_EXPANSION = re.compile(
    r"\$(?:[A-Za-z_][A-Za-z0-9_]*"
    r"|\{[A-Za-z_][A-Za-z0-9_]*(?:(?:%%?|##?)[^$`(){}<>\"'\\]*|:[0-9]+(?::[0-9]+)?)?\})"
)


def _expands_to_one_word(token: str, parts: list[tuple[str, str]]) -> bool:
    """Whether each expansion in this reduced word is an ``ONE_WORD_EXPANSION``.

    One the hook didn't read is in double quotes: ``_unclean_expansion`` refuses it elsewhere.
    """
    texts = [PLACEHOLDER.sub("", token)]
    for match in PLACEHOLDER.finditer(token):
        kind, value = parts[int(match.group(1))]
        if kind in RUNS_A_COMMAND:
            return False
        if kind == DOUBLE_QUOTED:
            texts.append(value)
    return all(
        ONE_WORD_EXPANSION.fullmatch(match.group())
        for text in texts
        for match in TEXT_EXPANSION.finditer(text)
    )


# A parameter expansion in a reduced word: a braced one up to its first `}`, or a name, a number or
# a special parameter, after any of zsh's flags `=`, `~`, `^`, `#` and `+`
PARAMETER_EXPANSION = re.compile(r"\$(?:\{[^}]*\}|[=~^#+]?(?:[A-Za-z_][A-Za-z0-9_]*|[0-9@*#?$!-]))")


def _tilde_may_start(
    token: str, parts: list[tuple[str, str]], known_values: dict[str, list[str] | None]
) -> bool:
    """Whether bash or zsh may rewrite this reduced word through a tilde, or zsh through ``=cmd``.

    Narrower than ``_carries_tilde_or_equals``, which counts any ``~``. Both shells expand one
    that starts the word, and one after its first ``=`` or a ``:`` after that, where the word is
    shaped like an assignment or under zsh's ``MAGIC_EQUAL_SUBST``. zsh expands them after the
    word's expansions, so also one with only an empty quote, or an expansion that may be empty
    or end with an ``=`` or a ``:``, between it and such a place: zsh 5.9 made ``""~/x``,
    ``$v~/x`` with ``v=``, and ``q=x$v~/y`` with ``v=a:``, the home directory's ``x`` and ``y``.
    So a ``~`` counts where only empty quotes and values stand between it and the start, an
    unquoted ``=``, a ``:``, which zsh reads at the end of a quote too, or an expansion other
    than a name whose values the command sets, none ending with an ``=`` or a ``:``. A double
    quote that holds an expansion counts as one. Any other ``~``, as in ``HEAD~1``,
    ``contents/~/x``, ``.a~b`` and ``x~$v``, starts no tilde-prefix: bash 5.2.21 and zsh 5.9
    passed those as written. Any ``=`` or ``:`` counts, which errs toward a rewrite: at a cost,
    ``q=a=~/c`` and ``a:~/x``, which neither shell expands. A wildcard beside a ``~`` is
    ``_zsh_glob_operator_applies``' to read.
    """
    if token.startswith("="):
        return True

    # Each quote and expansion as the character that stands in front of a `~` it ends at: `x` for
    # one, `:` for a place a tilde-prefix may start, and `PLACEHOLDER_MARK` for nothing
    def quote(match: re.Match) -> str:
        kind, value = parts[int(match.group(1))]
        if not value:
            return PLACEHOLDER_MARK
        if kind == LITERAL or (kind == DOUBLE_QUOTED and "$" not in value and "`" not in value):
            return ":" if value.endswith(":") else "x"
        return ":"

    def expansion(match: re.Match) -> str:
        plain = QUOTED_SPLICE_USE.fullmatch(match.group())
        values = known_values.get(plain.group(1) or plain.group(2)) if plain else None
        if not values or any(value[-1:] in ("=", ":") for value in values):
            return ":"
        return PLACEHOLDER_MARK if "" in values else "x"

    marked = PARAMETER_EXPANSION.sub(expansion, PLACEHOLDER.sub(quote, token))
    # Whether only empty quotes and values stand since the word's start or such a place. A `}`
    # past a braced expansion's first one closes an expansion too, as in `${v:-${w}}`.
    may_start = True
    for char in marked:
        if char == "~" and may_start:
            return True
        if char in "=:}":
            may_start = True
        elif char != PLACEHOLDER_MARK:
            may_start = False
    return False


def _zsh_glob_operator_applies(unquoted: str) -> bool:
    """Whether zsh's ``EXTENDED_GLOB`` may read an operator that ``unquoted`` spells.

    ``unquoted`` is a reduced word with each quote's placeholder replaced by a letter. ``#`` and
    ``^`` are pattern characters on their own: zsh 5.9 made ``q=a#b`` into ``q=b`` beside a
    file ``q=b``, and failed ``qa^b`` with ``no matches found``. A ``~`` after the start is the
    exclusion operator only in a word that holds a wildcard, ``_has_wildcard``, which makes the
    word one zsh matches against the directory: beside files ``d/HEAD`` and ``d/HEAD1``, zsh
    5.9 passed ``d/HEAD~1``, ``d/HEAD~d/HEAD1`` and ``d/HEAD1~x`` as written, and ``d/HEAD*~*1``
    as ``d/HEAD``. The other operators, ``(``, ``|`` and ``<``, end a word.
    """
    if "#" in unquoted or "^" in unquoted:
        return True
    return "~" in unquoted[1:] and _has_wildcard(unquoted)


# What zsh's `GLOB_SUBST` matches in a value with no other option, beside bash's wildcards and a
# group's parentheses, which `_unclean_expansion` refuses: an alternation, as in `x|y`, and a
# numeric range, as in `<->`.
ZSH_PATTERN_IN_A_VALUE = frozenset("|<")


def _zsh_globs_a_value(token: str, known_values: dict[str, list[str] | None]) -> bool:
    """Whether an unquoted expansion in ``token`` puts in a value that spells a zsh pattern.

    zsh's ``GLOB_SUBST`` matches such a value as a pattern, as bash matches its own wildcards,
    which ``_unclean_expansion`` refuses, and may pass the name of a file it matches: with
    ``EXTENDED_GLOB`` too, for ``x$q`` with ``q='#^b'``, and alone, for ``'.'$q`` with
    ``q='"x|env|y"'`` (``ZSH_PATTERN_IN_A_VALUE``). zsh splits a pattern at each ``/`` before it
    matches, and its manual gives ``x|y`` the lowest precedence, so the alternation splits the
    path component that holds it, its quoted text included: ``."x``, ``env`` or ``y"``, as zsh
    5.9 gave beside a file ``env``. Any ``~`` counts, since the text in front of the use decides
    whether it starts the word. A name whose values this module didn't read is unread already.

    So does a value where ``MAGIC_EQUAL_SUBST``, which a startup file can set, may read an
    ``=cmd``: zsh expands one that starts an expression, after a word's first unquoted ``=``, a
    value's own included, and after each ``:`` that follows it. On zsh 5.9, a value that starts
    with ``=`` or holds ``==`` or ``:=``, as ``.a=$v`` with ``v='=ls'``, ``x$v`` with
    ``v='a==ls'`` and ``.x=$v`` with ``v='a:=ls'``, which were ``.a=/usr/bin/ls``,
    ``xa=/usr/bin/ls`` and ``.x=a:/usr/bin/ls``; and one that holds ``=`` where the word holds
    another after it, which a ``:`` may start, as ``x$v=ls`` with ``v='a='``, and ``x$v=ls`` and
    ``x${v}:=ls`` with ``v='a=b:'`` and ``v='a=b'``, which were ``xa=/usr/bin/ls`` and
    ``xa=b:/usr/bin/ls``. At a cost: ``'.a='$v``, the quoted ``=`` starting no expression, and
    ``x${v}=ls`` with ``v='a=b'``, with no ``:`` before the second ``=``, which zsh 5.9 left as
    they were.
    """
    unquoted = PLACEHOLDER.sub("", token)
    return any(
        any(
            ZSH_GLOB_OPERATOR.search(value)
            or "~" in value
            or not ZSH_PATTERN_IN_A_VALUE.isdisjoint(value)
            or value.startswith("=")
            or "==" in value
            or ":=" in value
            or ("=" in value and "=" in unquoted[match.end() :])
            for value in values
        )
        for match in UNQUOTED_EXPANSION.finditer(unquoted)
        if (values := known_values.get(match.group(1)))
    )


# What zsh reads after an unbraced `$name`, where bash leaves it as text: a subscript, as in
# `$q[1]`, and a modifier, as in `$q:h` and `$q:s/x/@/`. Braces end the name for both shells, as
# in `${q}[1]`.
ZSH_NAME_SUFFIX = frozenset("[:")


def _zsh_reads_past_a_name(token: str, parts: list[tuple[str, str]]) -> bool:
    r"""Whether zsh reads a subscript or a modifier after an unbraced ``$name`` in ``token``.

    In unquoted text and in double quotes alike: with ``q='\\'``, zsh gives ``"$q[1]"`` the
    one backslash, where bash gives both and ``[1]``, and with ``n=x/f``, ``"$n:s/x/@/"`` is
    ``@/f``, a file a ``-F`` field reads. A quote between the name and the suffix ends the name
    for both, as in ``$q'[1]'`` and ``"$q"[1]``, so each piece is read alone.
    """
    pieces = PLACEHOLDER.split(token)
    texts = pieces[0::2]
    for index in pieces[1::2]:
        kind, value = parts[int(index)]
        if kind == DOUBLE_QUOTED:
            texts.append(value)
    return any(
        match.group(2) is not None and text[match.end() : match.end() + 1] in ZSH_NAME_SUFFIX
        for text in texts
        for match in TEXT_EXPANSION.finditer(text)
    )


def _word_is_built(word: str) -> bool:
    """Whether this word, as ``_expand`` gives it, still shows the shell building it.

    The text check that goes with ``_rewritten_words``, for ``gh`` and ``curl``: a ``$`` even in
    a quoted word, and what a substitution leaves.
    """
    return "$" in word or SUBSTITUTION_MARKER in word or PLACEHOLDER_MARK in word


# --------------------------------------------------------------------------------------
# curl
#
# The one approval that makes a network call: a GET of one URL, on a site the project lists,
# with every word of the command read. The list is the project's own `WebFetch(domain:HOST)`
# allow rules (`_curl_sites`), so a site is listed for `curl` where the project's settings already
# let Claude fetch it. Anything else -- a flag these tables leave out, a second URL, a host the
# list does not name -- is `NoOpinion`, as for `gh`: the operator's Bash rules decide, as they did
# before `curl` had a validator.
# --------------------------------------------------------------------------------------

# Flags that change what curl prints, or how long it waits, and nothing else. A long option is
# matched exactly: curl also takes any unambiguous prefix (`--sil` is `--silent`), and only the
# whole name is sure not to be the prefix of an option it reads instead, since curl prefers an
# exact match -- `--head` is `--head`, not `--header`.
CURL_BARE_SHORT = frozenset("sSfIi")
CURL_BARE_LONG = frozenset(
    {"--silent", "--show-error", "--fail", "--fail-with-body", "--head", "--include"}
    | {"--compressed"}
)
CURL_SECONDS_SHORT = frozenset("m")
CURL_SECONDS_LONG = frozenset({"--max-time", "--connect-timeout"})
CURL_SECONDS = re.compile(r"[0-9]+(?:\.[0-9]+)?")

# curl skips the curlrc only for these, and only as its first argument: curl(1), `-q, --disable`.
CURL_SKIPS_CURLRC = frozenset({"-q", "--disable"})

# Where curl looks for a curlrc, which can hold any option -- `output`, `upload-file` -- with
# nothing in the command to show it. curl(1), `-K, --config`, lists `$CURL_HOME/.curlrc`,
# `$XDG_CONFIG_HOME/curlrc`, `$HOME/.curlrc` and the home directory of the account. curl 8.5.0
# also reads `.config/curlrc` under `$CURL_HOME` and `$HOME` when `XDG_CONFIG_HOME` is unset
# (observed). The hook asks whether each exists, whatever the other variables say, and opens none.
CURLRC_LOCATIONS = (
    ("CURL_HOME", ".curlrc"),
    ("CURL_HOME", ".config/curlrc"),
    ("XDG_CONFIG_HOME", "curlrc"),
    ("HOME", ".curlrc"),
    ("HOME", ".config/curlrc"),
)

# A host as a list can name it and a URL can carry it: lowercase labels joined by dots, so no
# userinfo, port, percent-encoding or trailing dot, and no wildcard. A name whose last label is a
# number is an IPv4 address to a URL parser (`127.1`, `0x7f.1`), which is no site, so it is no
# host here either.
_HOST_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
CURL_HOST = re.compile(
    rf"(?=.{{1,253}}$)(?!.*\.(?:[0-9]+|0x[0-9a-f]*)$){_HOST_LABEL}(?:\.{_HOST_LABEL})+"
)

# A `WebFetch` permission rule, bare or with a specifier, and the one specifier a site comes from:
# how a deny or ask rule is read, broadly.
WEBFETCH_RULE = re.compile(r"WebFetch(?:\((.*)\))?", re.DOTALL)
WEBFETCH_DOMAIN = "domain:"
# An allow rule is read as written, with no whitespace or capital letter: Claude Code may forgive
# them in its own match, and a rule this reads as no site only costs a prompt.
WEBFETCH_ALLOW_RULE = re.compile(r"WebFetch\(domain:([a-z0-9.-]+)\)")

# Claude Code applies a deny or ask rule from every settings file, and none to a `curl`, so the
# hook reads the `WebFetch` ones beyond the project's files as well: the user's, in the directory
# `CLAUDE_CONFIG_DIR` (`CONFIG_DIR_ENV`) names or else `~/.claude`, and the managed file with the
# `*.json` files in the `managed-settings.d/` beside it. Managed settings that are no file on
# disk, from the server or a macOS configuration profile, are out of its view. Source: the
# settings and managed-settings pages of Claude Code's docs.
MANAGED_SETTINGS_DIRS = {
    "linux": "/etc/claude-code",
    "darwin": "/Library/Application Support/ClaudeCode",
}
# Set in managed settings, it makes Claude Code ignore the project's permission rules, the
# `WebFetch` allow rules the list comes from among them
MANAGED_RULES_ONLY = "allowManagedPermissionRulesOnly"


def _webfetch_allowed_host(rule: object) -> str | None:
    """The host a ``WebFetch`` allow rule lists for ``curl``, or ``None``.

    Only an exact host, written ``WebFetch(domain:HOST)`` with nothing more (``CURL_HOST``). A
    bare ``WebFetch`` and a wildcard such as ``*.github.io`` list nothing: the second would take in
    every user's site.
    """
    match = WEBFETCH_ALLOW_RULE.fullmatch(rule) if isinstance(rule, str) else None
    return match.group(1) if match and CURL_HOST.fullmatch(match.group(1)) else None


def _webfetch_domain(rule: object) -> str | None:
    """The domain a ``WebFetch`` deny or ask rule names, ``*`` for every domain, or ``None``.

    ``None`` is a rule for another tool, or not a string. A bare ``WebFetch``, and a specifier
    that is not ``domain:...``, apply to every fetch as far as this module can tell, hence ``*``.
    """
    match = WEBFETCH_RULE.fullmatch(rule.strip()) if isinstance(rule, str) else None
    if match is None:
        return None
    specifier = (match.group(1) or "").strip()
    if not specifier.startswith(WEBFETCH_DOMAIN):
        return "*"
    return specifier[len(WEBFETCH_DOMAIN) :].strip() or "*"


def _withholds(domain: str, host: str) -> bool:
    """Whether a deny or ask rule for ``domain`` covers ``host``.

    Read broadly, since a mistake costs a prompt: case and a trailing dot are ignored, ``*.x``
    covers ``x`` as well as its subdomains, and any other wildcard covers every host.
    """
    domain = domain.lower().rstrip(".")
    if domain.startswith("*.") and "*" not in domain[2:]:
        return host == domain[2:] or host.endswith(domain[1:])
    return "*" in domain or domain == host


def _curl_sites(
    settings: tuple[list[dict], bool], outside: tuple[list[object], list[object], bool]
) -> frozenset[str]:
    """The hosts ``curl`` may GET: the project's ``WebFetch(domain:HOST)`` allow rules.

    ``settings`` is the project's ``.claude/settings.json`` and ``.claude/settings.local.json``,
    where the operator's Bash rules come from, and ``outside`` is ``_outside_settings``. Claude
    Code treats ``.claude/`` as a protected directory: a session's ``Write`` or ``Edit`` there
    prompts unless the session runs with ``bypassPermissions``, and the hook approves no Bash
    command that writes there.

    - An allow rule lists a host only in the project's files, and only as ``_webfetch_allowed_host``
      reads it. One in the user's settings lets ``WebFetch`` fetch the site, and not ``curl``
    - ``settings`` holds no allow rule of a file Claude Code doesn't apply in the session, only
      its deny and ask rules (``_settings_permissions``)
    - A ``WebFetch`` deny or ask rule in any of the files withholds every host it covers
      (``_withholds``), since Claude Code would not fetch it unasked either
    - Nothing is listed when a file cannot be read, a deny or ask list is not a list, or managed
      settings set ``MANAGED_RULES_ONLY``
    """
    found, usable = settings
    user, managed, readable = outside
    if not usable or not readable or any(_managed_rules_only(document) for document in managed):
        return frozenset()
    listed: set[str] = set()
    for permissions in found:
        rules = permissions.get("allow")
        for rule in rules if isinstance(rules, list) else []:
            host = _webfetch_allowed_host(rule)
            if host is not None:
                listed.add(host)
    withheld: list[str] = []
    for permissions in [*found, *(_permissions_of(document) for document in user + managed)]:
        for key in ("deny", "ask"):
            rules = None if permissions is None else permissions.get(key, [])
            if not isinstance(rules, list):
                return frozenset()  # a list that cannot be read may withhold any host
            withheld += [domain for rule in rules if (domain := _webfetch_domain(rule))]
    return frozenset(
        host for host in listed if not any(_withholds(domain, host) for domain in withheld)
    )


def _permissions_of(document: object) -> dict | None:
    """A settings document's ``permissions``: ``{}`` when it has none, ``None`` when unreadable."""
    if not isinstance(document, dict):
        return None
    permissions = document.get("permissions", {})
    return permissions if isinstance(permissions, dict) else None


def _managed_rules_only(document: object) -> bool:
    """Whether a managed settings document sets ``MANAGED_RULES_ONLY``.

    At the top level or in ``permissions``: it is read as set wherever it is.
    """
    permissions = _permissions_of(document) or {}
    return isinstance(document, dict) and bool(
        document.get(MANAGED_RULES_ONLY) or permissions.get(MANAGED_RULES_ONLY)
    )


def _managed_settings_dir() -> str | None:
    """Where this platform keeps managed settings files, or ``None``."""
    return MANAGED_SETTINGS_DIRS.get(sys.platform)


def _outside_settings() -> tuple[list[object], list[object], bool]:
    """The user's settings document and the managed ones, and whether every one could be read.

    A missing file means nothing. A file that cannot be read may hold a deny rule, so the third
    value is then false, and so it is for a ``CLAUDE_CONFIG_DIR`` or home directory that is not
    absolute, or a ``managed-settings.d/`` that cannot be listed.
    """
    config = _config_dir()
    if not os.path.isabs(config):
        return [], [], False
    groups: tuple[list[Path], list[Path]] = ([Path(config, "settings.json")], [])
    managed = _managed_settings_dir()
    if managed:
        drop_ins = Path(managed, "managed-settings.d")
        try:
            names = sorted(os.listdir(drop_ins))
        except (FileNotFoundError, NotADirectoryError):
            names = []
        except OSError:
            return [], [], False
        groups[1].append(Path(managed, "managed-settings.json"))
        groups[1].extend(drop_ins / name for name in names if name.endswith(".json"))
    documents: tuple[list[object], list[object]] = ([], [])
    for paths, into in zip(groups, documents, strict=True):
        for path in paths:
            try:
                present, document = _load_settings_file(path)
            except (OSError, ValueError, RecursionError):
                return [], [], False
            if present:
                into.append(document)
    return documents[0], documents[1], True


# What `_outside_settings` read for the command being classified: the `Read()` grants and `curl`
# each ask. Reset by `_classify`.
_OUTSIDE_SETTINGS: tuple[list[object], list[object], bool] | None = None


def _outside_settings_once() -> tuple[list[object], list[object], bool]:
    """`_outside_settings`, read once per command."""
    global _OUTSIDE_SETTINGS  # noqa: PLW0603 - per command, as `_WALKS` is
    if _OUTSIDE_SETTINGS is None:
        _OUTSIDE_SETTINGS = _outside_settings()
    return _OUTSIDE_SETTINGS


def _check_curl(
    args: list[str], rewritten: list[bool], spliced: list[bool], scope: _ReadScope | None
) -> None:
    """Approve a ``curl`` GET of one URL on a site the project lists; no opinion on the rest.

    What leaves the machine is a GET with a URL Claude wrote, to a site the project lists, and
    what comes back is the page, into Claude's context. So the command is read whole:

    * every flag is one of the tables above, alone or bundled (``-sSf``), so nothing writes a
      file, reads one, sends a body or a header, changes the method, follows a redirect, or
      changes where the request goes or what it trusts
    * exactly one URL, which ``_check_curl_url`` reads
    * no word the shell still builds (``_rewritten_words``, ``_word_is_built``), and none spliced
      in from a variable: a URL in a variable gains nothing, and the splice reads a value that a
      later binding of the same name, in a ``for`` header or after ``do``, may have replaced
    * nothing the shell may not wait for, so that a ``curl`` cannot outlive the Bash call: no job
      behind ``&`` in the command, nor in one a substitution of it sits in, and no process
      substitution (``_ShellState``)
    * no curlrc, unless the command starts with ``curl -q``
    """
    sites = (
        _curl_sites(scope.settings, _outside_settings_once())
        if scope is not None and scope.settings is not None
        else frozenset()
    )
    if not sites:
        raise NoOpinion(
            "curl with no site listed: no WebFetch(domain:...) allow rule of the project lists "
            "one that no deny or ask rule withholds, or a settings file can't be read"
        )
    for arg, built, from_splice in zip(args, rewritten, spliced, strict=True):
        if from_splice:
            raise NoOpinion(f"curl given a word spliced in from a variable: {arg}")
        if built or _word_is_built(arg):
            raise NoOpinion(f"curl given a word the shell rewrites or builds: {arg}")
    if scope is not None and scope.backgrounds:
        raise NoOpinion("curl the shell may not wait for: behind `&`, or in a process substitution")

    skips_curlrc = bool(args) and args[0] in CURL_SKIPS_CURLRC
    rest = args[1:] if skips_curlrc else args
    urls: list[str] = []
    index = 0
    while index < len(rest):
        arg = rest[index]
        index += 1
        seconds = None
        if arg in CURL_BARE_LONG:
            continue
        if arg in CURL_SECONDS_LONG:
            seconds = rest[index] if index < len(rest) else ""
            index += 1
        elif arg.startswith("-") and not arg.startswith("--") and len(arg) > 1:
            # `after` is where the word goes on past `letter`
            for after, letter in enumerate(arg[1:], start=2):
                if letter in CURL_BARE_SHORT:
                    continue
                if letter not in CURL_SECONDS_SHORT:
                    raise NoOpinion(f"curl flag not known to be read-only: {arg}")
                # The value is the rest of the bundle, or the next word when nothing is left
                seconds = arg[after:]
                if not seconds:
                    seconds = rest[index] if index < len(rest) else ""
                    index += 1
                break
            if seconds is None:
                continue
        elif arg.startswith("-"):
            raise NoOpinion(f"curl flag not known to be read-only: {arg}")
        else:
            urls.append(arg)
            continue
        if not CURL_SECONDS.fullmatch(seconds):
            raise NoOpinion(f"curl timeout that is not a number of seconds: {seconds}")

    if len(urls) != 1:
        raise NoOpinion(f"curl given {len(urls)} URLs: one URL per curl")
    _check_curl_url(urls[0], sites)

    if not skips_curlrc:
        for path in _curlrc_paths():
            # A relative one is wherever the shell stands when curl runs, which a `cd` earlier
            # in the command moves, and not where the hook stands
            if not os.path.isabs(path):
                raise NoOpinion(f"curl reads a curlrc relative to the shell's directory: {path}")
            if _may_exist(path):
                raise NoOpinion(f"curl reads a curlrc, which the command does not show: {path}")


def _check_curl_url(url: str, sites: frozenset[str]) -> None:
    """An ``https`` URL whose authority is a listed host and nothing else.

    The authority ends at the first ``/``, ``?`` or ``#``, as curl's own parser ends it, so
    ``https://docs.python.org@example.com/`` names ``example.com`` and is refused, while
    ``https://docs.python.org/@x`` is a path. The path and the query are free. Refused anywhere
    in the URL:

    * ``{``, ``}``, ``[`` and ``]``: curl's globbing turns one URL into many requests
    * a backslash, which URL parsers disagree on
    * whitespace and control characters
    """
    scheme = "https://"
    if not url.startswith(scheme):
        raise NoOpinion(f"curl URL that does not start with {scheme}: {url}")
    if any(char in "{}[]" for char in url):
        raise NoOpinion(f"curl URL that curl would glob into several: {url}")
    if "\\" in url:
        raise NoOpinion(f"curl URL with a backslash: {url}")
    if any(char.isspace() or not char.isprintable() for char in url):
        raise NoOpinion(f"curl URL with whitespace or a control character: {url!r}")
    host = re.split(r"[/?#]", url[len(scheme) :], maxsplit=1)[0]
    if not CURL_HOST.fullmatch(host):
        raise NoOpinion(f"curl URL whose authority is not a host name alone: {host}")
    if host not in sites:
        raise NoOpinion(f"curl to a host not on the list of WebFetch(domain:...) sites: {host}")


def _curlrc_paths() -> list[str]:
    """Every file in ``CURLRC_LOCATIONS``, and the account's ``.curlrc`` and ``.config/curlrc``."""
    paths = [
        os.path.join(base, name)
        for variable, name in CURLRC_LOCATIONS
        if (base := os.environ.get(variable))
    ]
    account = _account_home()
    if account:
        paths += [os.path.join(account, ".curlrc"), os.path.join(account, ".config", "curlrc")]
    return paths


def _account_home() -> str | None:
    """The home directory of the account the hook runs as, as curl finds it without ``HOME``.

    ``pwd`` is imported here rather than at the top: it exists on Linux and macOS only, and
    elsewhere ``main`` returns before anything calls this.
    """
    try:
        import pwd  # noqa: PLC0415 - see the docstring

        return pwd.getpwuid(os.geteuid()).pw_dir
    except (ImportError, KeyError, OSError):
        return None


def _may_exist(path: str) -> bool:
    """Whether ``path`` exists, or cannot be shown not to: a stat that fails otherwise counts."""
    try:
        os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        return False
    except (OSError, ValueError):
        return True
    return True


def _check_find(args: list[str]) -> None:
    """Validate find: prevent root traversal, execution, deletion, and file writing.

    In Claude Code's Bash tool `find` is a function that runs the bfs embedded in Claude Code,
    which deletes with `-rm` as with `-delete`: bfs 4.1.1's `--help` lists them together.

    A wildcard inside `-name '*.md'` is an argument find matches for itself and the shell
    never touches. Refusing it cost every `-name` and `-path` pattern and bought nothing, so
    only a wildcard the shell will expand is refused, in `_check_command`.
    """
    if "/" in args:
        raise NotReadOnly("find root directory traversal")
    for index, arg in enumerate(args):
        if arg in ("-delete", "-exec", "-execdir", "-ok", "-okdir", "-fls") or arg.startswith(
            ("-exec", "-delete", "-ok", "-fprint", "-fprintf", "-fls")
        ):
            raise NotReadOnly(f"find writing flag: {arg}")
        if arg == "-rm":
            raise NotReadOnly("find writing flag: -rm, which bfs reads as -delete")
        if arg == "-printf" and _exceeds_width_cap(args[index + 1 : index + 2]):
            raise NotReadOnly(f"find -printf field wider than {PRINTF_WIDTH_CAP}")


# ugrep's options that run a program, write a file, or take options or the paths to search from
# a file, by their long names, from ugrep 7.8.4's `--help`. In Claude Code's Bash tool `grep` is
# a function that runs the ugrep embedded in Claude Code, and a startup file's alias can make it
# ugrep as well. The function hands each of them to GNU grep, where it fails, except `--from` and
# `--query`. GNU grep has none of them, and ugrep reads no abbreviation of a long option.
UGREP_REFUSED_OPTIONS = {
    "--config": "takes its options from a file",
    "--filter": "runs a program on each file it searches",
    "--filter-magic-label": "picks the files a --filter runs on",
    "--from": "searches each path a file lists, which no word of the command names",
    "--pager": "runs a program on its output",
    "--query": "starts an interactive search that can run --view",
    "--save-config": "writes a file",
    "--view": "names the program --query runs",
}

# The names a command may run ugrep by, for `_check_grep`
GREP_NAMES = frozenset({"grep", "egrep", "fgrep"})


def _check_grep(args: list[str]) -> None:
    """Refuse ugrep's options in `UGREP_REFUSED_OPTIONS`, and `-Q`, `--query` in short.

    `---FILE` is `--config=FILE`. A word that the flag before it takes, as in `-e --from`, is not
    read as an option, nor any word after `--`. A flag that takes a value only attached, such as
    `--group-separator` in ugrep, takes no word. `_check_command` reads each list again with the
    values the command sets in place, as written and unsplit. A word the shell builds is not read,
    as for any program `EXPANSION_UNSAFE` leaves out, nor an operation on a value, as `${a#x}`, nor
    a value bash splits: `PolicyStillUndecided` in the tests records that residual.
    """
    spec = READER_SPECS["grep"]
    values = spec["values"] | spec["files"]
    takes_next = False
    for arg in args:
        if takes_next:
            takes_next = False
            continue
        if arg == "--":
            return
        if not arg.startswith("-") or arg == "-":
            continue
        if arg.startswith("---"):
            raise NotReadOnly(f"ugrep's ---FILE, which is --config=FILE: {arg}")
        if arg.startswith("--"):
            name, equals, _ = arg.partition("=")
            if name in UGREP_REFUSED_OPTIONS:
                raise NotReadOnly(f"ugrep's {name}, which {UGREP_REFUSED_OPTIONS[name]}: {arg}")
            takes_next = not equals and name in values
            continue
        letters = _short_letters(arg, values)
        if "Q" in letters:
            raise NotReadOnly(f"ugrep's -Q, which {UGREP_REFUSED_OPTIONS['--query']}: {arg}")
        takes_next = len(letters) == len(arg) - 1 and f"-{letters[-1]}" in values


def _check_jq(args: list[str]) -> None:
    r"""Validate jq: a filter language with no write and no exec, given two restrictions.

    jq cannot create a file or run a program -- there is no `system`, no output
    redirection, and no shell-out anywhere in its grammar -- which is what makes it safe
    to add to a read-only set at all. Two things still need refusing:

    * `-f FILE` takes the program from a file this module never read, exactly as `sed -f`
      and `awk -f` do.
    * `$ENV` and `env` print the process environment, and this shell's environment is
      where the session's credentials live. That is not a write, but it puts a token in
      Claude's context, which under a poisoned prompt is the point of the exercise.

    String literals come out before the environment check, so a filter selecting a field
    named `"env"` is not mistaken for one reading it -- except a literal carrying `\(...)`,
    which is interpolation: code that runs, kept in so that `"\(env)"` is still seen.
    `import` and `include` load code from a file this module never read, which is `-f`
    under another name, and so does `-L`, which says where those files are looked for.
    """
    for arg in args:
        if (
            arg in ("-f", "--from-file", "-L", "--library-path")
            or arg.startswith(("-f", "--from-file=", "-L", "--library-path="))
            or _bundled_short(arg, "fL")
        ):
            raise NotReadOnly(f"jq program or library file argument: {arg}")
        filter_text = JQ_STRING.sub(
            lambda match: match.group(0) if "\\(" in match.group(0) else '""', arg
        )
        if re.search(r"\$ENV\b|\benv\b", filter_text):
            raise NotReadOnly("jq reads the process environment")
        if re.search(r"\b(?:import|include)\b", filter_text):
            raise NotReadOnly("jq loads a module from a file")


def _check_sort(args: list[str]) -> None:
    """Validate sort: prevent output redirection.

    An unquoted wildcard, which can expand into `-o` and turn a read into a write, is refused
    before this runs, in `_check_command`. A quoted one cannot.
    """
    for arg in args:
        if (
            arg in ("-o", "--output")
            or arg.startswith(("-o", "--output="))
            # `-k`, `-t`, `-S` and `-T` take a value, so `-to` is the separator `o`
            or _bundled_short(arg, "o", "ktST")
        ):
            raise NotReadOnly(f"sort output flag: {arg}")


def _check_uniq(args: list[str]) -> None:
    """Validate uniq: reject secondary output file operand."""
    operands = [a for a in args if not a.startswith("-") or a == "-"]
    if len(operands) > 1:
        raise NotReadOnly("uniq with output file operand")


def _check_xxd(args: list[str]) -> None:
    """Validate xxd: disallow reverse/write mode and secondary output file operand."""
    if any(a == "-r" or a.startswith("-r") or _bundled_short(a, "r") for a in args):
        raise NotReadOnly("xxd reverse mode")
    operands = [a for a in args if not a.startswith("-") or a == "-"]
    if len(operands) > 1:
        raise NotReadOnly("xxd with output file operand")


def _check_tail(args: list[str]) -> None:
    """Validate tail: prevent non-terminating follow modes."""
    if any(
        a in ("-f", "-F", "--follow")
        or a.startswith(("-f", "-F", "--follow="))
        or _bundled_short(a, "fF")
        for a in args
    ):
        raise NotReadOnly("tail non-terminating follow flag")


def _check_date(args: list[str]) -> None:
    """Validate date: prevent setting system clock."""
    if any(
        a in ("-s", "--set")
        or a.startswith(("-s", "--set="))
        # `-d`, `-f`, `-r` and `-I` take a value, `-I`'s attached as in `-Iseconds`
        or _bundled_short(a, "s", "dfrI")
        for a in args
    ):
        raise NotReadOnly("date sets system time")


def _check_file(args: list[str]) -> None:
    """Validate file: prevent arbitrary file opens or compilation."""
    for arg in args:
        if (
            arg in ("-m", "-f", "-C", "--magic-file", "--files-from", "--compile")
            or arg.startswith(("-m", "-f", "-C", "--magic-file=", "--files-from="))
            or _bundled_short(arg, "mfC")
        ):
            raise NotReadOnly(f"file path/compile flag: {arg}")


def _check_printf(args: list[str]) -> None:
    r"""Validate printf: no ``-v``, and a format the operator wrote rather than the shell.

    ``printf -v name ...`` assigns without an ``=`` anywhere in the command, which is the
    handover ``_strip_structure`` is looking for spelled so that it cannot find it.

    The format is argument one and nothing else can be a flag, so it is the only word
    checked for a leading expansion -- which is also what keeps the safe spelling working:
    ``printf '%s\n' "${var}"`` is approved, and ``printf "${var}"``, whose format the shell
    supplies, is not.
    """
    if any(arg == "-v" or _bundled_short(arg, "v") for arg in args):
        raise NotReadOnly("printf assigns to a variable with -v")

    # zsh's `printf` evaluates the argument of a numeric conversion -- and of a `*` width
    # -- as an arithmetic expression, after the shell's quoting is gone: `printf '%d' "$x"`
    # runs what `$((x))` runs, a quoted `'path[`cmd`1]'` runs `cmd`, and a bare name `x` is
    # evaluated as the value the command may have assigned it. Only a number spelled out is
    # read: each operand such a conversion consumes must be one.
    words = args[1:] if args[:1] == ["--"] else args
    if words:
        evaluated = _printf_evaluated_operands(words[0], len(words) - 1)
        if not all(PRINTF_NUMBER_ARGUMENT.fullmatch(words[1 + i]) for i in evaluated):
            raise NotReadOnly("printf evaluates an operand that is not a number as arithmetic")

    if _exceeds_width_cap(args) or (
        any(PRINTF_STAR.search(arg) for arg in args)
        and any(
            PRINTF_NUMBER_ARGUMENT.fullmatch(arg) and abs(float(arg)) > PRINTF_WIDTH_CAP
            for arg in args
        )
    ):
        raise NotReadOnly(f"printf field wider than {PRINTF_WIDTH_CAP}")


def _check_printf_unread_format(
    args: list[str],
    tokens: list[str],
    parts: list[tuple[str, str]],
    known_values: dict[str, list[str] | None],
) -> None:
    """Read a `printf` format that holds a value this module didn't read as an unknown conversion.

    Every operand must then be a number. `$_`, a name the command binds to values unread, or one
    it never binds, such as an environment variable, can be `%d`: in
    `true %d; printf "a$_" 'path[`cmd`1]'`, zsh runs `cmd`. A value the command sets is read by
    `_arg_variants` instead.
    """
    index = 1 if args[:1] == ["--"] else 0
    if index >= len(args):
        return
    shapes = _word_shapes(tokens[index], parts, known_values)
    if shapes is None:
        raise NoOpinion(TOO_MANY_SHAPES)
    for shape in shapes:
        if UNREAD_VALUE in shape or OPERATOR_VALUE in shape:
            unread = shape.replace(UNREAD_VALUE, "%?").replace(OPERATOR_VALUE, "%?")
            _check_printf([*args[:index], unread, *args[index + 1 :]])


def _printf_evaluated_operands(text: str, count: int) -> list[int]:
    r"""The indexes of the `count` operands that zsh's `printf` evaluates as arithmetic.

    `text` is the format. Each conversion consumes the next operand, and each `*` one before it;
    the format is reused while operands remain, as in both shells. A position (`%1$d`), or a
    letter neither table holds, is not mapped: every operand counts as evaluated then, if any
    conversion is numeric. An escaped `%`, such as `\045`, is literal text in both shells, so
    only a spelled `%` starts a conversion.
    """
    kinds: list[bool] = []
    unmapped = False
    for match in PRINTF_CONVERSION.finditer(text):
        if match.group(0) == "%%":
            continue
        position, width, width_position, precision, precision_position, letter = match.groups()
        if position or width_position or precision_position:
            unmapped = True
        if width and width.startswith("*"):
            kinds.append(True)
        if precision and precision.startswith("*"):
            kinds.append(True)
        if letter in PRINTF_NUMERIC_LETTERS:
            kinds.append(True)
        elif letter in PRINTF_TEXT_LETTERS:
            kinds.append(False)
        else:
            unmapped = True
            kinds.append(True)
    if not any(kinds):
        return []
    if unmapped:
        return list(range(count))
    return [i for i in range(count) if kinds[i % len(kinds)]]


def _exceeds_width_cap(formats: list[str]) -> bool:
    """Whether any conversion in these formats asks for a width or precision over the cap.

    Every argument is read as a format, which over-refuses a data argument that happens to
    look like one, rather than work out which arguments a format consumes.
    """
    return any(
        group and int(group) > PRINTF_WIDTH_CAP
        for text in formats
        for match in PRINTF_WIDTH.finditer(text)
        for group in match.groups()
    )


def _check_hostname(args: list[str]) -> None:
    """Validate hostname: allow read-only display, reject setting hostname."""
    if any(not a.startswith("-") for a in args):
        raise NotReadOnly("hostname modification")


def _check_command_builtin(args: list[str]) -> None:
    """Validate the ``command`` builtin: ``command -v NAME...`` and nothing else.

    ``-v`` prints how each name resolves, as ``which`` does. Without it ``command`` runs its
    operand with functions bypassed, so ``command rm -rf build/`` is ``rm``. ``command grep`` and
    ``command find`` never reach this: ``_check_command`` reads them as ``grep`` and ``find``.
    zsh reads ``command -v`` as ``whence``, which tells no more than zsh's own ``which``.

    ``-V`` is left out because it **prints a function's whole body**.
    """
    if args[:1] != ["-v"] or len(args) < 2 or any(arg.startswith("-") for arg in args[1:]):
        raise NotReadOnly("command other than `command -v NAME...` runs its operand")


# `base64` flags, GNU's and macOS's, that neither write nor take a file to write to. macOS has
# `-o FILE` and `--output=FILE`, which is why this is an allowlist. `-i` is GNU's `--ignore-garbage`
# and macOS's input file; `READER_SPECS` checks the word after it as a file either way.
# macOS's `--input=FILE` is not listed: adding it here means adding it to `READER_SPECS` as well,
# so that its file is checked.
BASE64_BARE_FLAGS = frozenset({"-d", "-D", "--decode", "-i", "--ignore-garbage"})
BASE64_VALUE_FLAGS = frozenset({"-w", "--wrap", "-b", "--break"})


def _check_base64(args: list[str]) -> None:
    """Validate base64: listed flags only, and one input at most.

    Decoding prints whatever bytes were encoded, terminal escapes included, which jq's
    ``@base64d`` and ``tr``'s octal escapes already do; see ``TERMINAL_CONTROL_BYTE``.
    """
    inputs = 0
    index = 0
    while index < len(args):
        arg = args[index]
        index += 1
        if arg == "-" or not arg.startswith("-"):
            inputs += 1
            continue
        name, equals, _ = arg.partition("=") if arg.startswith("--") else (arg, "", "")
        if arg in BASE64_BARE_FLAGS or arg in ("--help", "--version"):
            continue
        if name in BASE64_VALUE_FLAGS:
            index += 0 if equals else 1
            continue
        if arg[:2] in ("-w", "-b") and arg[2:].isdigit():
            continue
        if not arg.startswith("--") and set(arg[1:]) <= set("dDi"):
            continue
        raise NotReadOnly(f"base64 flag not known to be read-only: {arg}")
    if inputs > 1:
        raise NotReadOnly("base64 with more than one operand")


def _check_cd(args: list[str]) -> None:
    """Validate cd: one directory operand, resolving inside the project or the scratchpad.

    A command is better written from the project root with project-relative paths, since
    that is what permission rules are written against. What this accepts is the slip, so
    that it costs a refused approval rather than an approval the operator has to read.

    The target is measured from the project root rather than from the process's own
    working directory, which is the conservative reading: a session runs from the root, a
    relative target can only go deeper, and anything that climbs out is refused.

    It is measured with ``realpath`` rather than ``normpath``, because a textual prefix test
    answers "how is this path written" and the question is "where does it land". ``cd``
    follows a symlink by default, so a link inside the project pointing anywhere is a
    path that reads as internal and is not.

    The payload's ``scratchpad_dir`` is accepted as the project is, where the target stays in it
    once each link is resolved, `_resolves_into_scratch`, as a path an argument names there is
    (#100). Another session's is not, nor a link in this one that leads out of it. The reads
    after it are placed from there, as after a `cd` inside the project: `_working_directories`.
    """
    for arg in args:
        if arg.startswith("-") and arg not in ("-L", "-P", "-@", "--"):
            raise NotReadOnly(f"cd option: {arg}")

    operands = [arg for arg in args if not arg.startswith("-")]
    if len(operands) != 1:
        raise NotReadOnly("cd with no directory operand, or more than one")

    target = operands[0]
    if SUBSTITUTION_MARKER in target or "$" in target or "~" in target:
        raise NotReadOnly(f"cd to a path this module cannot resolve: {target}")

    root = os.path.realpath(REPO_ROOT)
    # Both readings of a `..` after a link: `cd -L`, the default, drops the link's own name, as
    # `normpath` does, and `cd -P`, or a startup file's `set -P` or zsh's `chase_dots`, climbs
    # from where the link leads, as `realpath` alone does. `realpath` resolves a link anywhere
    # along the way in either.
    joined = os.path.join(root, target)
    for reading in {os.path.normpath(joined), joined}:
        if _resolves_into_scratch(reading):
            continue
        if not all(_is_under(resolved, root) for resolved in _resolutions(reading)):
            raise NotReadOnly(f"cd outside the project and the scratchpad: {target}")


# The programs `_check_scratch_write` reads, each a write of a path the command names, contained
# where that path is in this session's scratchpad, as a redirection there is (#121):
# - `mkdir` makes an empty directory, and with `-p` each missing one above it; `-v` prints each.
#   Not `-m` or `-Z`, which no case needs
# - `touch` makes an empty file, or sets the times of one; `-a`, `-c` and `-m` choose which, and
#   the word after `-d`, `-t` or `-r` gives them: a date, a stamp, or a file whose times it takes
# A single-letter option may be bundled with the others of its program that take no value. Not
# `-h`, which sets the times of a link rather than of where it leads.
SCRATCH_WRITE_LETTERS = {"mkdir": frozenset("pv"), "touch": frozenset("acm")}
SCRATCH_WRITE_LONG_FLAGS = {"mkdir": frozenset({"--parents", "--verbose"}), "touch": frozenset()}
SCRATCH_WRITE_VALUE_FLAGS = {"mkdir": frozenset(), "touch": frozenset({"-d", "-t", "-r"})}


def _check_scratch_write(
    program: str,
    args: list[str],
    arg_tokens: list[str],
    parts: list[tuple[str, str]],
    scope: _ReadScope | None,
) -> None:
    """Approve `mkdir` or `touch` where each path it makes is in this session's scratchpad.

    Each operand has to be one `_scratch_write_problem` places there, and each option one of
    the `SCRATCH_WRITE_LETTERS`, `SCRATCH_WRITE_LONG_FLAGS` or `SCRATCH_WRITE_VALUE_FLAGS`, before
    the first operand: GNU's getopt reads `mkdir <dir> -p` as an option, and BSD's as a directory
    `-p`, made wherever the program runs. `touch -r` reads the times of its file, which the read
    scope places as any reader's file. A `-d` whose value holds `TZ=`, in any letter case, is left
    out: GNU's date parser loads the time zone file that names, and so is a value the shell fills
    in, which may. So is a value the shell matches against the directory: each match after the
    first is an operand, so `touch -r * <scratch>/x` sets the times of the project's files.

    `mkdir` only where the scratchpad is a directory on disk: `mkdir -p` makes each missing
    directory above it too, outside it, with the mode the umask leaves, where a cleanup of the
    temporary directory removed the tree Claude Code made private. Without `-p` it fails there.

    Anything else is no opinion, as before `mkdir` and `touch` had a validator, so that an
    operator's rule for either still decides it. Either marks the command as one that writes
    into the scratchpad, `_WRITES_SCRATCH`, where git may then find a repository it made: `mkdir`
    makes the `objects` and `refs` a git directory needs.
    """
    global _WRITES_SCRATCH  # noqa: PLW0603 - per command, as `_classify` resets it
    _WRITES_SCRATCH = True
    if scope is None:
        raise NoOpinion(f"{program} with no scope to place its paths in")
    root = _scratch_root()
    if program == "mkdir" and (root is None or not os.path.isdir(root)):
        raise NoOpinion("mkdir where the scratchpad isn't a directory, which -p would make")
    operands: list[int] = []
    options_end = False
    index = 0
    while index < len(args):
        arg = args[index]
        index += 1
        if options_end or arg == "-" or not arg.startswith("-"):
            operands.append(index - 1)
            continue
        if operands:
            raise NoOpinion(f"{program} option after an operand, which BSD's reads as one: {arg}")
        if arg == "--":
            options_end = True
        elif arg in SCRATCH_WRITE_VALUE_FLAGS[program] and index < len(args):
            value, token = args[index], arg_tokens[index]
            index += 1
            if _globbed(token, value):
                raise NoOpinion(
                    f"{program} {arg} given a wildcard, whose matches are operands: {value}"
                )
            if (
                "$" in value
                or SUBSTITUTION_MARKER in value
                or (arg == "-d" and "TZ=" in value.upper())
            ):
                raise NoOpinion(f"{program} {arg} given a value it may read a file by: {value}")
            if arg == "-r":
                problem = _read_scope_problem(token, value, parts, scope)
                if problem is not None:
                    raise NoOpinion(f"{program} reads {problem}")
        elif not (
            arg in SCRATCH_WRITE_LONG_FLAGS[program]
            or (not arg.startswith("--") and set(arg[1:]) <= SCRATCH_WRITE_LETTERS[program])
        ):
            raise NoOpinion(f"{program} option not known to write only what it names: {arg}")
    if not operands:
        raise NoOpinion(f"{program} with nothing to make")
    for position in operands:
        problem = _scratch_write_problem(arg_tokens[position], args[position], parts, scope)
        if problem is not None:
            raise NoOpinion(f"{program} writes {problem}")


def _scratch_write_problem(
    token: str, text: str, parts: list[tuple[str, str]], scope: _ReadScope
) -> str | None:
    """Why a path a program makes, ``text``, may be outside this session's scratchpad, or None.

    The path the program gets is placed as the read scope places a file operand: each reading of
    its tildes, each value the command gives a variable in it (`_resolve_variables`), and each
    field the shell splits it into, from each directory the command may run in. Each has to be in
    the scratchpad, `_in_scratchpad`. Not a path the shell matches against the directory, which
    names what the directory holds, nor `-`, which `touch` reads as its standard output and
    `mkdir` makes where it runs.

    Nor a path with a `..` anywhere, though one that stays in the scratchpad: `mkdir -p` makes
    each missing directory along the path as written, so `<scratch>/../x/../<scratch's name>/y`
    makes `x` beside the scratchpad, and ends in it.
    """
    if text == "-":
        return "`-`, which `touch` reads as its standard output and `mkdir` makes where it runs"
    if SUBSTITUTION_MARKER in text:
        return "a path produced by a command"
    for reading in _tilde_readings(token, parts):
        if UNREAD_VALUE in reading:
            return f"a path in a directory the shell picks: {text}"
        candidates = _resolve_variables(reading, scope)
        if candidates is None:
            return f"a path this module cannot resolve: {text}"
        for unpicked, picked in map(_unpicked, candidates):
            for field in _fields(token, unpicked):
                if picked or _globbed(token, field):
                    return f"the paths a wildcard matches: {field}"
                path = _expand_home(field, tilde=False)
                if ".." in path.split("/"):
                    return f"a path through a `..`: {field}"
                absolutes = (
                    [path] if path.startswith("/") else [os.path.join(b, path) for b in scope.bases]
                )
                for absolute in absolutes:
                    if not _in_scratchpad(absolute):
                        return f"outside this session's scratchpad: {field}"
    return None


def _strip_timeout(args: list[str]) -> list[str]:
    """The command ``timeout`` will run, with its own options and its duration removed.

    Claude Code strips the same wrapper before it matches a rule, so recognizing it here
    is parity rather than a widening -- and a ``timeout`` in front of a vendor call is the
    one thing that guarantees a command comes back.
    """
    index = 0
    while index < len(args) and args[index].startswith("-"):
        takes_value = args[index] in ("-k", "-s", "--kill-after", "--signal")
        index += 2 if takes_value else 1
    index += 1  # the duration
    if index >= len(args):
        raise NotReadOnly("timeout with no command")
    return args[index:]


# Programs that run the rest of the command line as a command of their own. `time`, the
# other common one, is a bash reserved word and is stripped as structure.
WRAPPERS = {
    "timeout": _strip_timeout,
}

# `timeout timeout timeout ...` parses; it just has nothing to say.
MAX_WRAPPER_DEPTH = 4

# The system's own `grep` and `find`, by the paths Linux and macOS install them at, read as the bare
# names. In Claude Code's Bash tool `grep` and `find` are functions that run the ugrep and bfs
# embedded in Claude Code, so a path, or `command`, is how a command reaches the system's. Any
# other program path stays the operator's rules' to grant.
SYSTEM_PROGRAM_PATHS = {
    f"{directory}/{name}": name for directory in ("/usr/bin", "/bin") for name in ("grep", "find")
}

# What `command NAME ...` may run, read as `NAME ...`: `command` skips the shell's functions, and so
# reaches the system's program as its path does
COMMAND_RUNS = frozenset({"grep", "find"})


def _refuse_denied_as(
    words: list[str], parts: list[tuple[str, str]], scope: _ReadScope | None
) -> None:
    """Refuse the command where an operator's deny rule matches it read as ``words``.

    `_classify_with` matches the deny rules against the command as written, which starts with
    `/usr/bin/grep`, `command` or a wrapper, so `Bash(grep *)` doesn't match it. Read as the
    bare name, as `SYSTEM_PROGRAM_PATHS` and `COMMAND_RUNS` read it, or as the command a wrapper
    runs, it is matched as that command is: `Bash(grep *)` stops `/usr/bin/grep x f` and
    `timeout 5 grep x f` as it stops `grep x f`.
    """
    _, deny = _operator_rules(scope.settings if scope is not None else None)
    text = " ".join(_expand(word, parts) for word in words)
    if any(pattern.match(text) for pattern in deny):
        raise NotReadOnly(f"a deny rule matches: {text}")


# Explicit dispatch table mapping programs to their dedicated validator functions
PROGRAM_VALIDATORS = {
    "aws": _check_aws,
    "awk": _check_awk,
    "base64": _check_base64,
    "cd": _check_cd,
    "command": _check_command_builtin,
    "date": _check_date,
    "file": _check_file,
    "find": _check_find,
    "gawk": _check_awk,
    "gcloud": _check_gcloud,
    "gh": _check_gh,
    "git": _check_git,
    "hostname": _check_hostname,
    "jq": _check_jq,
    "printf": _check_printf,
    "sed": _check_sed,
    "sort": _check_sort,
    "tail": _check_tail,
    "uniq": _check_uniq,
    "xxd": _check_xxd,
}

# Programs whose behavior turns on whether a word is a flag, so a word whose first
# character the shell supplies is a word this module has not read. Derived rather than
# listed, so a new validator is covered the day it is added.
#
# `printf` is the exception: its format is argument one and no later word can be an
# option, so `_check_printf` reads that one word and `printf '%s\n' "${var}"` keeps
# working. Everything without a validator is out by construction --
# a program in `READ_ONLY` has no flag worth forging.
EXPANSION_UNSAFE = frozenset(PROGRAM_VALIDATORS) - {"printf"}


def _check_command(
    words: list[str],
    parts: list[tuple[str, str]],
    depth: int = 0,
    safe_names: frozenset[str] = frozenset(),
    splice_vars: dict[str, list[str]] | None = None,
    scope: _ReadScope | None = None,
    known_values: dict[str, list[str] | None] | None = None,
    quoted_values: dict[str, str] | None = None,
) -> None:
    """Inspect simple command name and argument list with strict fail-closed dispatch.

    ``words`` are the reduced words; the program and its arguments are expanded back to
    what bash will hand over, so a validator reads ``s|a|b|`` and an ``awk`` program as the
    single words they are, and ``/tmp/'ls'`` as the path it is.
    """
    if depth > MAX_WRAPPER_DEPTH:
        raise NotReadOnly("wrapper nested too deeply")

    # A word the shell builds is a word this module did not read. As an operand that is
    # the accepted residual; as the program name it is the whole question, so
    # `$(echo rm) -rf .` must never reach the dispatch below -- and neither may `"ls"`,
    # `l''s` or `\ls`, which are the same lookup written so that the token the lexer
    # returns is one this module assembled rather than one the operator typed.
    if PLACEHOLDER.search(words[0]):
        raise NotReadOnly("the program name is quoted, escaped or produced by a substitution")

    program = _expand(words[0], parts)

    # Splice in the words of any `$name`/`${name}`/`${=name}` whose `name` was assigned a
    # fully literal value earlier in this same command. The value is resolved and its words
    # take the use's place, so a validator reads the flags the program will actually get --
    # `aws ... ${=_p} ...` becomes `aws ... --profile admin --region us-east-1 ...` and is
    # checked as that. `spliced` marks which resulting args came from a splice, so the
    # flag-position check below skips them: they are known literals, and the validator that
    # runs on the full list is what actually clears them. An argument that is not a splice
    # keeps its token, so quoting and placeholders are preserved for every other check.
    # A quoted `"$name"` or `"${name}"` of such a name is the value as one word, unsplit, and
    # is read as that value written out in single quotes: its token is a placeholder for a
    # literal part added here, so every check below reads the word as quoted text (#99).
    splice_vars = splice_vars or {}
    known_values = known_values or {}
    quoted_values = quoted_values or {}
    args: list[str] = []
    arg_tokens: list[str] = []
    live_globs: list[bool] = []
    spliced: list[bool] = []
    for word in words[1:]:
        name = _splice_name(word, splice_vars)
        # The value before any split, which `_literal_assignments` reads only where the commands
        # around this one bind the name nowhere, and `_classify_with` keeps only where the
        # shell holds it at the use
        quoted_name = _quoted_splice_name(word, parts, quoted_values)
        if name is not None:
            for value_word in splice_vars[name]:
                args.append(value_word)
                arg_tokens.append(value_word)
                live_globs.append(False)  # a resolved literal has no live glob
                spliced.append(True)
        elif quoted_name is not None:
            parts.append((LITERAL, quoted_values[quoted_name]))
            args.append(quoted_values[quoted_name])
            arg_tokens.append(f"{PLACEHOLDER_MARK}{len(parts) - 1}{PLACEHOLDER_MARK}")
            live_globs.append(False)
            spliced.append(True)
        else:
            args.append(_expand(word, parts))
            arg_tokens.append(word)
            live_globs.append(_carries_live_glob(word))
            spliced.append(False)

    # Path spoofing check: program must be a bare command name (e.g. 'ls', not './ls' or '/tmp/ls')
    # The exceptions are the system's `grep` and `find`, read as the bare names, deny rules too
    if program in SYSTEM_PROGRAM_PATHS:
        program = SYSTEM_PROGRAM_PATHS[program]
        _refuse_denied_as([program, *words[1:]], parts, scope)
    if "/" in program or "\\" in program:
        raise NoOpinion(f"non-bare program path: {program}")

    # bash opens a socket for one of these itself, with no program in the command to
    # refuse. A word naming one is refused wherever it sits.
    for word in args:
        if PSEUDO_DEVICE.search(word):
            raise NotReadOnly(f"network pseudo-device: {word}")

    # An unquoted brace expansion splits one word into several before the program sees it,
    # so an operand check that counted this as one word read the wrong command. Refused in
    # any position -- operand or program -- the way an unquoted glob is: the module reads
    # words, and this is a word the shell has not finished building. The reduced tokens are
    # tested so a quoted `'{a,b}'`, a single literal to bash, stays approved. A spliced
    # value was already cleared of braces when it was accepted as a literal assignment.
    for word in [words[0]] + [t for t, s in zip(arg_tokens, spliced, strict=True) if not s]:
        if _carries_brace_expansion(word):
            raise NotReadOnly(f"unquoted brace expansion: {_expand(word, parts)}")

    # Merge note: this sits below the brace check on purpose. "The word checks below" are
    # the flag-position checks; a brace is refused for every operator-rule program, `gh`
    # included, because it is a word the shell has not finished building.
    # `gh api` is read by its own validator, below. The subcommands `GH_READ_SPECS` lists are
    # read here, and every other one stays the operator's rules' to grant, as before `gh` had
    # a validator, so the word checks below must not refuse what those rules would. That is
    # why this returns: `EXPANSION_UNSAFE` would refuse `gh pr view "$n"` outright, where
    # `_check_gh_read` gives it no opinion and a rule can still grant it.
    if program == "gh" and args[:1] != ["api"]:
        # `_check_gh_read` reads the `--jq` filter on every subcommand: `gh issue view 1 --jq
        # '$ENV.GH_TOKEN'` prints the token, so the hook approves it neither by reading it nor
        # through a rule. A native `Bash(gh issue view *)` rule still lets Claude Code run it
        # without asking; only a native deny rule stops that.
        rewritten = _rewritten_words(arg_tokens, live_globs, parts)
        # A word that a loop over literals binds is read once for each value it takes (#101)
        turns = _gh_loop_turns(args, arg_tokens, rewritten, parts, safe_names, known_values)
        if turns is None:
            _check_gh_read(args, rewritten)
        else:
            _, deny = _operator_rules(scope.settings if scope is not None else None)
            _check_gh_turns(turns, deny)
        _check_where_git_runs(scope)
        return

    # `curl` returns here for the same reason: an operator's `Bash(curl ...)` rule granted it
    # before it had a validator, and still may, so the validator gives no opinion on what it
    # does not approve, and reads each word itself rather than leave it to the checks below,
    # which refuse outright. It is not in `PROGRAM_VALIDATORS` because it needs the scope: the
    # sites the project lists, and whether the shell may not wait for the command.
    if program == "curl":
        _check_curl(args, _rewritten_words(arg_tokens, live_globs, parts), spliced, scope)
        return

    # `mkdir` and `touch` return here for the same reason, and read each word themselves: they
    # are approved only where each path they make is in this session's scratchpad
    if program in SCRATCH_WRITE_LETTERS:
        _check_scratch_write(program, args, arg_tokens, parts, scope)
        return

    # `command grep` and `command find` run the system's program, as its path does: `command`
    # skips the shell's functions, Claude Code's `grep` and `find` among them. What it runs is
    # checked in its place, as a wrapper's command is, before the word checks below read the
    # words as `command`'s, and so are the deny rules, as for a path. Every other form of
    # `command` is `_check_command_builtin`'s.
    if program == "command" and words[1:2] and words[1] in COMMAND_RUNS:
        _refuse_denied_as(words[1:], parts, scope)
        _check_command(
            words[1:], parts, depth + 1, safe_names, splice_vars, scope, known_values, quoted_values
        )
        return

    # A wrapper's own arguments are not the command; what it runs is checked in its place.
    # The wrapper sees the pre-splice tokens, since its own argument parsing happens before
    # the inner program's; the inner `_check_command` splices again with the same vars.
    if program in WRAPPERS:
        inner = WRAPPERS[program](words[1:])
        # The wrapper's own words are read by position, so one the shell splits or globs
        # moves the command it runs: beside files `5` and `rm`, `timeout [5r]* cat README.md`
        # is `timeout 5 rm cat README.md`, and under bash `t='5 rm'; timeout $t cat README.md`
        # is too, with no file needed.
        for word in words[1 : len(words) - len(inner)]:
            if _word_the_shell_builds(word, parts):
                raise NotReadOnly(
                    f"{program} given a word the shell still builds: {_expand(word, parts)}"
                )
        # `_classify_with` matched the deny rules against the segment, which starts with the
        # wrapper: the command it runs is matched too, so `Bash(grep *)` stops `timeout 5 grep`
        _refuse_denied_as(inner, parts, scope)
        _check_command(
            inner, parts, depth + 1, safe_names, splice_vars, scope, known_values, quoted_values
        )
        return

    # Every flag test below reads a word that is already complete. One that begins with
    # an expansion is not: its leading `-` arrives after this module has finished, so the
    # word the validator cleared is not the word the program receives.
    # For `printf` only argument one can be an option, and it is the format, so that is
    # the one word read -- which is what leaves `printf '%s\n' "${var}"` alone.
    if program == "printf":
        suspect = list(zip(arg_tokens[:1], spliced[:1], strict=True))
    elif program in EXPANSION_UNSAFE:
        suspect = list(zip(arg_tokens, spliced, strict=True))
    else:
        suspect = []
    for word, was_spliced in suspect:
        # A spliced word is a resolved literal from a `name=<literal>` assignment in this
        # command: its text, leading `-` and all, is known, so it is not a word the shell
        # still decides. The validator below reads it as the flag it is.
        if was_spliced:
            continue
        if _word_the_shell_decides(word, parts):
            # A bare `"$f"` whose `f` a literal-list `for` header binds is the one word the
            # shell builds that the command still pins down: every value is spelled out to
            # the left and none is a flag. `"${f}-x"` and `"$f$g"` are not bare and are not
            # exempt -- `_is_bare_expansion_of` holds only for exactly `$f` or `${f}`.
            if _is_bare_expansion_of(word, parts, safe_names):
                continue
            raise NotReadOnly(
                f"an argument to {program} begins with an expansion: {_expand(word, parts)}"
            )
        shapes = _word_shapes(word, parts, known_values)
        if shapes is None:
            raise NoOpinion(TOO_MANY_SHAPES)
        if any(_flag_an_expansion_spells(shape) for shape in shapes):
            raise NotReadOnly(
                f"an argument to {program} is a flag a value it never read spells: "
                f"{_expand(word, parts)}"
            )

    # What these two print, a terminal interprets; see `TERMINAL_CONTROL_BYTE`. Read here,
    # past any wrapper, so `echo '=== EC ==='` beside a `sed` that strips colors stays approved.
    # Without a scope there is no command to have read the spelling from, so an expanded
    # value is refused rather than assumed clean -- the opposite of Layer A below, where no
    # scope means no roots to measure against, and the read is left to the validators.
    if program in INTERPRETS_ESCAPES:
        if any(TERMINAL_CONTROL_SPELLED.search(arg) for arg in args):
            raise NotReadOnly(f"{program} given a terminal escape")
        if (scope is None or scope.spells_escape) and any(
            "$" in arg or SUBSTITUTION_MARKER in arg for arg in args
        ):
            raise NotReadOnly(f"{program} expands a value in a command that spells an escape")

    # A wildcard the shell expands is a word, or several, that no validator reads: it gets the
    # spelling, and the program gets what the directory held. Beside a file named `-f`, `awk
    # [-]f x` is `awk -f x`; beside one named `x;BEGIN{system(...)}`, `awk x*` runs it as its
    # program; and `uniq *.txt` writes over the second file it matches. Every program with a
    # validator turns on its words, as `EXPANSION_UNSAFE` says, and so is refused one, the `-C`
    # directory of `git` included. A quoted wildcard is the program's own to match.
    # For `printf` only the first word can be an option, so it is the one read, as above:
    # beside a file named `-v`, `printf [-]v PATH .` sets `PATH`.
    # bash splits and globs a value where an unquoted `$q` glued to text uses it, so
    # `q='*'; awk x$q` is `awk x*`: such a use is refused too, unless `known_values` holds a
    # value for the name that bash can neither split nor glob.
    if program == "printf":
        globbed = list(zip(arg_tokens[:1], live_globs[:1], spliced[:1], strict=True))
    elif program in EXPANSION_UNSAFE:
        globbed = list(zip(arg_tokens, live_globs, spliced, strict=True))
    else:
        globbed = []
    for word, live, was_spliced in globbed:
        if live:
            raise NotReadOnly(f"unquoted glob operand in {program}")
        expansion = None if was_spliced else _unclean_expansion(word, known_values)
        if expansion is not None:
            raise NotReadOnly(
                f"bash may split or glob {expansion} where {program} gets it: "
                f"{_expand(word, parts)}"
            )

    # ugrep's options under each name `grep` may run ugrep by, see `_check_grep`: as written, and
    # with the values the command sets in place, as a validator's below, since `o=from; grep
    # --$o=- x` is `grep --from=- x`. Only where a value can start a word with `-`, the one case
    # that changes which words `_check_grep` reads as options: the lists multiply, so a loop
    # that uses its name twice would reach `MAX_WORD_SHAPES` at 9 values
    if program in GREP_NAMES:
        _check_grep(args)
        if _a_value_may_start_an_option(args, arg_tokens, spliced, parts, known_values):
            _check_variants(_check_grep, args, arg_tokens, spliced, parts, known_values)

    # Fail-closed dispatch: either a dedicated validator, a purely read-only program, or reject
    if program in PROGRAM_VALIDATORS:
        if program == "gh":
            # `gh api`, which refuses a `--jq` filter that holds a value this module didn't read
            _check_gh(args, _unread_words(arg_tokens, live_globs, spliced, parts, known_values))
        else:
            PROGRAM_VALIDATORS[program](args)
        # The validator read each word as spelled. With the values the command sets in place,
        # a word can be another flag: `q=o; sort -${q}ut in` is `sort -out in`, and
        # `q=''; r=-o; sort ${q}${r}ut in` is too. Each list the program can get is read again.
        if program in EXPANSION_UNSAFE or program == "printf":
            _check_variants(
                PROGRAM_VALIDATORS[program], args, arg_tokens, spliced, parts, known_values
            )
        if program == "printf":
            _check_printf_unread_format(args, arg_tokens, parts, known_values)
    elif program not in READ_ONLY:
        raise NoOpinion(f"unrecognized program: {program}")

    # `-C` points git at the repository there, and so at that repository's config, which
    # can name a program git runs: `core.fsmonitor` on `status`, `gpg.program` on a `log`
    # that shows signatures. That is `--git-dir` under another name, so a directory
    # outside the read roots is not this module's to approve. Read before the early return
    # below, and before `_check_git_remote_reach`, which runs git in that directory. A
    # `Read()` grant is a read, so `-C` is measured in git's scope, which vouches for one only
    # where git's config is in the roots (`_for_git`). The files git reads from there are reads.
    if program == "git":
        index, directories = _git_global_options(args)
        if len(directories) > 1:
            raise NoOpinion("git -C given more than once, each relative to the last")
        git_scope = _for_git(scope) if scope is not None else None
        for position in directories if git_scope is not None else []:
            problem = _read_scope_problem(arg_tokens[position], args[position], parts, git_scope)
            if problem is not None:
                raise NoOpinion(f"git -C points at {problem}")
        # Layer A, below, for the files git opens, which it resolves from the `-C` directory,
        # and for the paths it reads in a repository whose root is outside the read roots
        found = _git_file_operands(args, index)
        files_scope = scope
        if scope is not None:
            if directories:
                token = arg_tokens[directories[0]]
                files_scope = _directory_scope(token, parts, known_values, scope)
            if found:
                _check_read_scope(f"git {args[index]}", found, args, arg_tokens, parts, files_scope)
            _check_git_paths(args, index, arg_tokens, parts, files_scope)
        _check_git_remote_reach(args[index:], files_scope)
        _check_git_repository(args[index:], files_scope)

    # The read scope comes after the validator, so a write the validator found keeps its
    # verdict whatever a rule says: `sort -o out /etc/hostname` writes `out` wherever it reads.
    if scope is None:
        return

    # Layer A: a reader this module knows may only open files inside the working directories.
    # Outside them, or unresolvable, is not a verdict this module can give; the operator's
    # own allow rules decide, as they do for any program the module cannot read.
    if program in READER_SPECS:
        _check_read_scope(program, _file_operands(program, args), args, arg_tokens, parts, scope)
    # And for a link it follows while it recurses, wherever the link is (#63)
    if program in LINK_FOLLOWERS:
        values = {**known_values, **_picked_values(scope.loop_values)}
        links = _followed_links(program, args, arg_tokens, parts, scope.bases, values)
        # The link by its own path, which `_in_scope` resolves as the scratchpad is resolved:
        # its target alone is out of a scratchpad whose path goes through a link, as on macOS
        for link, _ in links:
            if not _in_scope(link, scope):
                raise NoOpinion(f"{program} follows the link {link} out of the working directories")
    # Last, as the check of where every program runs comes after its own (`_classify_with`): a
    # directory a `cd` or `pushd` moves git to, and `gh api`, which runs git there to fill in
    # `{owner}` and `{repo}`, measured in git's scope
    if program in ("git", "gh"):
        _check_where_git_runs(scope)


# The read subcommands whose operands include paths git resolves in its repository: pathspecs,
# and `<rev>:<path>` and `:<path>`, which it reads from the repository's root
GIT_PATH_SUBCOMMANDS = frozenset(
    {
        "blame",
        "cat-file",
        "check-ignore",
        "diff",
        "grep",
        "log",
        "ls-files",
        "ls-tree",
        "range-diff",
        "rev-list",
        "shortlog",
        "show",
        "stash",
        "status",
    }
)

# The options of `GIT_PATH_SUBCOMMANDS` whose value, the next word, is no path: a pattern, a
# string, a number or a name. `_check_git_paths` skips that word. Only a value spelled as its own
# word is listed: one attached, as `--author=x` or `-Sx`, is part of a word that starts with `-`.
# `--pretty`, whose value is optional, and `--format`, whose value git takes only after `=`, are
# not: the word after either is a path.
# `-L`, of `log`, is `<range>:<file>`, whose file is read from where git runs, so it is measured.
# `_git_file_operands` skips the same words after `diff`, where git opens its operands: an entry
# that took no next word would hide one. Each was run on git 2.48.1 in `diff` and `log`, where it
# takes the next word, and in `diff`, with a FIFO outside the repository as that word, which git
# never opened, `--no-index` or not: in that mode it rejects the revision options, and the rest
# take the word as their value. Left out: the options whose value git takes only attached, so
# that the next word is an operand, such as `-U`, `--unified`, `--relative`, `--word-diff` and
# `--abbrev`; and `-l`, which took its value only attached before git 2.22, as
# `GIT_DIFF_NEXT_WORD_VALUES` says. Its short options, `-G`, `-I` and `-S`, come from there, so
# that `diff` reads them the same, bare or at the end of a bundle.
GIT_REVISION_VALUES = GIT_DIFF_NEXT_WORD_VALUES | frozenset(
    {
        "-n",
        "--after",
        "--anchored",
        "--author",
        "--before",
        "--committer",
        "--date",
        "--diff-algorithm",
        "--diff-filter",
        "--diff-merges",
        "--dst-prefix",
        "--encoding",
        "--find-object",
        "--grep",
        "--ignore-matching-lines",
        "--inter-hunk-context",
        "--line-prefix",
        "--max-count",
        "--since",
        "--skip",
        "--src-prefix",
        "--stat-count",
        "--stat-graph-width",
        "--stat-name-width",
        "--stat-width",
        "--until",
        "--word-diff-regex",
    }
)
GIT_PATH_FLAG_VALUES = {
    "blame": frozenset({"-L", "--ignore-rev"}),
    "grep": frozenset({"-e", "-A", "-B", "-C", "-m", "--max-count", "--max-depth", "--threads"}),
    "ls-files": frozenset({"-x", "--exclude", "--format", "--exclude-per-directory"}),
    "ls-tree": frozenset({"--format"}),
    "diff": GIT_REVISION_VALUES,
    "log": GIT_REVISION_VALUES,
    # `range-diff` stops at its usage message on the options of `log` it doesn't take
    "range-diff": GIT_REVISION_VALUES | {"--creation-factor"},
    "rev-list": GIT_REVISION_VALUES,
    "shortlog": GIT_REVISION_VALUES,
    "show": GIT_REVISION_VALUES,
    "stash": GIT_REVISION_VALUES,
}

# Pathspec magic: `:(top,icase)path`, or the short `:/!path`, whose `/` is `top`
PATHSPEC_LONG_MAGIC = re.compile(r":\(([^)]*)\)(.*)", re.DOTALL)
PATHSPEC_SHORT_MAGIC = re.compile(r":([/!^]*):?(.*)", re.DOTALL)


def _check_git_paths(
    args: list[str],
    index: int,
    tokens: list[str],
    parts: list[tuple[str, str]],
    scope: _ReadScope,
) -> None:
    """Raise ``NoOpinion`` for a path git reads out of the working directories (#48).

    git resolves its paths in the whole repository it runs in, and stops at its root, so where
    that root is in the read roots, as the project's own is, no path git takes reaches out of
    them. Where it isn't, as for a project that is a package of a larger repository, or under
    a dotfiles repository at `~`, each operand of a subcommand in `GIT_PATH_SUBCOMMANDS` is
    measured from the directory git runs in: a pathspec, and before `--` any word, which git
    reads as a revision or a path. It has no opinion on magic that starts at the root, `:/` and
    `:(top)`, on a tree or index path git reads from the root, `<rev>:<path>` and `:<path>`,
    unless the path starts with `./` or `../`, and on `ls-tree --full-tree`.

    Not measured: what a subcommand reads with no path, as `git log -p` and `git diff` read the
    whole repository; `AGENTS.md` names that gap.
    """
    subcommand = args[index]
    if subcommand not in GIT_PATH_SUBCOMMANDS:
        return
    if not any(_repository_root_out_of_scope(base, scope) for base in scope.bases):
        return
    values = GIT_PATH_FLAG_VALUES.get(subcommand, frozenset())
    # `git grep`'s first operand is its pattern, unless an `-e` or `-f` gave one
    pattern_pending = subcommand == "grep" and not any(
        arg in ("-e", "-f") or (arg[:1] == "-" and arg[1:2] != "-" and set("ef") & set(arg))
        for arg in args[index + 1 :]
    )
    after_dashes = False
    skip = False
    for position in range(index + 1, len(args)):
        word, token = args[position], tokens[position]
        if skip:
            skip = False
            continue
        if word == "--" and not after_dashes:
            after_dashes = True
            continue
        if not after_dashes and word.startswith("-"):
            if word == "--full-tree" and subcommand == "ls-tree":
                raise NoOpinion(
                    "git ls-tree --full-tree reads the root of a repository out of scope"
                )
            if word == "-L" and subcommand == "log" and position + 1 < len(args):
                # `-L <range>:<file>`: the file, after the last `:`, is read from where git runs
                value, value_token = args[position + 1], tokens[position + 1]
                for reading in _git_readings(value_token, parts, value):
                    _check_git_path(reading.rpartition(":")[2], value_token, parts, scope, value)
                skip = True
            elif word.startswith("-L") and subcommand == "log":
                for reading in _git_readings(token, parts, word):
                    _check_git_path(reading.rpartition(":")[2], token, parts, scope, word)
            else:
                skip = word in values
            continue
        if position == index + 1 and subcommand == "stash":
            continue  # `show`
        if pattern_pending and not after_dashes:
            pattern_pending = False
            continue
        for reading in _git_readings(token, parts, word):
            path = _git_path_from_cwd(reading, after_dashes=after_dashes)
            _check_git_path(path, token, parts, scope, word)


def _git_readings(token: str, parts: list[tuple[str, str]], word: str) -> list[str]:
    """Each text git gets for ``word``, as each shell expands its tildes: `_tilde_readings`.

    Raises ``NoOpinion`` for one with a directory the shell picks, as `~-/x`.
    """
    readings = _tilde_readings(token, parts)
    if any(UNREAD_VALUE in reading for reading in readings):
        raise NoOpinion(f"git given a path in a directory the shell picks: {word}")
    return readings


def _check_git_path(
    path: str, token: str, parts: list[tuple[str, str]], scope: _ReadScope, word: str
) -> None:
    """Raise ``NoOpinion`` unless ``path``, which git reads from where it runs, is in ``scope``."""
    if _word_the_shell_builds(token, parts):
        raise NoOpinion(f"git given a path the shell builds: {word}")
    for base in scope.bases:
        if not _in_scope(os.path.join(base, path or "."), scope):
            raise NoOpinion(f"git reads out of the working directories: {word}")


def _git_path_from_cwd(word: str, *, after_dashes: bool) -> str:
    """The path in ``word`` that git resolves from its working directory.

    Raises ``NoOpinion`` for one it resolves from its repository's root, which
    `_check_git_paths` reads only where that root is out of scope.
    """
    root_reason = f"git reads {word} from the root of a repository out of the working directories"
    if word.startswith(":"):
        long_magic = PATHSPEC_LONG_MAGIC.fullmatch(word)
        if long_magic is not None:
            names = {name.strip().split(":")[0] for name in long_magic.group(1).split(",")}
            if "top" in names:
                raise NoOpinion(root_reason)
            return long_magic.group(2)
        short_magic = PATHSPEC_SHORT_MAGIC.fullmatch(word)
        magic, rest = short_magic.group(1), short_magic.group(2)
        if "/" in magic:
            raise NoOpinion(root_reason)
        # Before `--`, a word with no magic can be the index's `:<path>` or `:<stage>:<path>`
        if not after_dashes and not magic and not rest.startswith(("./", "../")):
            raise NoOpinion(root_reason)
        return rest
    if not after_dashes and ":" in word:
        _, _, path = word.partition(":")
        if path in (".", "..") or path.startswith(("./", "../")):
            return path
        raise NoOpinion(root_reason)
    return word


def _repository_root_out_of_scope(base: str, scope: _ReadScope) -> bool:
    """Whether git, run in ``base``, finds a repository whose root is out of ``scope``.

    The nearest directory with a `.git`, from ``base``'s real path up, as git looks for one.
    `GIT_DIR` or `GIT_WORK_TREE` in the environment the hook shares with the shell puts the
    repository anywhere, and so out of scope. No repository is none to read paths in.
    """
    if os.environ.get("GIT_DIR") or os.environ.get("GIT_WORK_TREE"):
        return True
    try:
        directory = os.path.realpath(base)
    except (OSError, ValueError):
        return True
    while True:
        if os.path.lexists(os.path.join(directory, ".git")):
            return not _in_scope(directory, scope)
        parent = os.path.dirname(directory)
        if parent == directory:
            return False
        directory = parent


def _check_read_scope(
    reader: str,
    found: list[tuple[int, int]],
    args: list[str],
    arg_tokens: list[str],
    parts: list[tuple[str, str]],
    scope: _ReadScope,
) -> None:
    """Raise ``NoOpinion`` unless each file ``reader`` opens is in ``scope``.

    ``found`` is where in ``args`` those files are, as ``_file_operands`` gives it, and
    ``arg_tokens`` the reduced words ``args`` were expanded from.
    """
    for index, start in found:
        token, text = arg_tokens[index], args[index]
        # A path attached to its flag: the flag must be written out, so that the token can be
        # cut where the text is. `'--from-file=/x'` quotes both together.
        if start and token[:start] != text[:start]:
            raise NoOpinion(f"{reader} given a file flag it cannot split: {text}")
        problem = _read_scope_problem(token, text, parts, scope, start)
        if problem is not None:
            raise NoOpinion(f"{reader} reads {problem}")


def _directory_scope(
    token: str,
    parts: list[tuple[str, str]],
    values: dict[str, list[str] | None],
    scope: _ReadScope,
) -> _ReadScope:
    """``scope``, with the directory ``token`` names joined to each of its bases and run bases.

    For the paths a program resolves from a directory it changes to, as ``git -C`` does:
    ``git -C sub diff --no-index ../x y`` reads the ``x`` beside ``sub``. The directory is read
    as the credential check reads a program's directory: `_directory_word`, then
    `_changed_directories`, with ``values`` as `_known_values` reads them.

    Raises ``NoOpinion`` for a directory below `UNREAD_VALUE` among the bases, where no path can
    be placed: a glob or a substitution, which ``_check_command`` has already refused in its
    place, a variable, which may still hold the value the shell had before, and a `cd` target
    `CDPATH` may redirect, `_cdpath_redirects`.
    """
    directory = _directory_word(token, parts)
    bases = _changed_directories(directory, values, scope.bases)
    if any(UNREAD_VALUE in base for base in bases):
        raise NoOpinion(
            f"a path relative to a directory this module cannot resolve: {_expand(token, parts)}"
        )
    # A copy, so that every other field carries over, the dict of what git said once per
    # command included, which `_check_git_remote_reach` reads through this scope
    joined = copy.copy(scope)
    joined.bases = bases
    joined.run_bases = _changed_directories(directory, values, scope.run_bases)
    return joined


class _GlobRule:
    """A ``Bash(...)`` rule body as an anchored ``*``-glob, matched without a regexp.

    ``"*x" * 12 + "y"`` translated to ``.*x.*x...y`` and matched against a four-hundred
    character command takes minutes: every star can give back, and the engine tries all
    of it before reporting no match. A hook that takes minutes is a Bash call that takes
    minutes, since the host waits for the decision.

    ``*`` is the only wildcard a Bash rule has, and for a pure-``*`` glob the leftmost match
    of each piece is always the right one -- taking more of the text can only make the
    rest harder to place. So a single forward scan decides it, in time proportional to
    the command length, with no backtracking to bound.
    """

    __slots__ = ("pieces", "source")

    def __init__(self, body: str) -> None:
        self.pieces = body.split("*")
        self.source = body

    def match(self, text: str) -> bool:
        """Whether the whole of ``text`` matches, which is the rule's own semantics."""
        first, last = self.pieces[0], self.pieces[-1]
        if len(self.pieces) == 1:
            return text == first
        if not text.startswith(first) or not text.endswith(last):
            return False
        position, limit = len(first), len(text) - len(last)
        if position > limit:
            return False
        for piece in self.pieces[1:-1]:
            found = text.find(piece, position, limit)
            if found < 0:
                return False
            position = found + len(piece)
        return True


def _rule_pattern(rule: str, *, blanket: bool = False) -> _GlobRule | None:
    """A ``Bash(...)`` permission rule as a pattern over one simple command's text.

    Quotes are dropped from both sides of the comparison, because the text a segment is
    matched against has already been through the lexer: the rule
    ``Bash(firebase database:get '/.settings/rules' *)`` and the command the operator wrote
    differ by the quotes alone. A rule for another tool matches nothing here and returns
    ``None``, and so does a blanket ``Bash(*)`` unless ``blanket`` is set: granting everything
    is a decision for the operator's own rule file to carry out, not for this hook to
    infer, while a blanket *deny* has to keep its reach.
    """
    if not rule.startswith("Bash(") or not rule.endswith(")"):
        return None
    body = rule[len("Bash(") : -1].strip().replace("'", "").replace('"', "")
    if not body or (not blanket and set(body) <= {"*"}):
        return None
    return _GlobRule(body)


def _operator_rules(
    settings: tuple[list[dict], bool] | None = None,
) -> tuple[list[_GlobRule], list[_GlobRule]]:
    """The allow and deny rules the operator has already written, as patterns.

    This is the second tier, and the whole of its safety argument: a command that matches
    an allow rule is one Claude Code would run with no prompt if it stood on its own. The
    host requires every sub-command of a compound to match a rule independently, which is
    exactly what the caller does with these -- so recognizing them here does not widen
    what the operator granted, it stops a pipeline losing the grant because one filter in
    the middle of it has no rule of its own. It holds only for a rule Claude Code applies,
    which is why ``_settings_permissions`` drops the allow rules of a file it doesn't.

    Nothing is cached: the file is small, it is read once per Bash call, and a rule the
    operator saved a moment ago through "yes, and don't ask again" applies immediately.

    A file that exists and cannot be used is a file whose rules this module cannot see
    (see ``_settings_permissions``), so the second tier is turned off for the call rather
    than run on a partial reading of what the operator wrote. Allow rules are what tier 2
    spends, and dropping them can only cost a prompt; deny rules that were read stay, and
    the host evaluates its own regardless of what this hook returns.
    """
    allow: list[_GlobRule] = []
    deny: list[_GlobRule] = []

    found, usable = settings or _settings_permissions()
    for permissions in found:
        for key, target, blanket in (("allow", allow, False), ("deny", deny, True)):
            for rule in permissions.get(key) or []:
                if not isinstance(rule, str):
                    continue
                pattern = _rule_pattern(rule, blanket=blanket)
                if pattern is not None:
                    target.append(pattern)

    return (allow if usable else []), deny


def _settings_permissions() -> tuple[list[dict], bool]:
    """The ``permissions`` object of each settings file, and whether every file there was usable.

    Only a regular file under ``SETTINGS_SIZE_CAP`` is opened, and the decision is made
    from ``stat`` so that a file failing either test costs nothing at all. A named pipe
    with no writer blocks in ``open`` forever, and the host's own hook timeout is ten
    minutes: that is not a bypass, but it is the whole Bash call spent waiting for a file
    that was never going to answer.

    A file that is missing is the ordinary case and means nothing. A file that exists and
    cannot be used -- wrong kind, too large, unreadable, not JSON, no ``permissions`` --
    makes the second value false, and each caller decides what that costs it.

    Of a project file Claude Code doesn't apply in this session (``_sources_in_force``), only
    the deny and ask rules are kept: they can only cost a prompt. The files ``SETTINGS_ENV``
    names instead stand for files Claude Code applies.
    """
    override = os.environ.get(SETTINGS_ENV)
    if override is None:
        files = [(REPO_ROOT / name, SETTING_SOURCE_OF[name]) for name in SETTINGS_FILES]
    else:
        files = [(Path(piece), None) for piece in override.split(os.pathsep) if piece]

    found: list[dict] = []
    usable = True
    in_force: frozenset[str] | None = None
    for path, source in files:
        try:
            present, document = _load_settings_file(path)
            if not present:
                continue  # a settings file that is simply absent, which is the normal case
            permissions = document["permissions"]
        except (OSError, ValueError, KeyError, TypeError, RecursionError):
            usable = False  # it is there and it cannot be read; see the docstring
            continue
        if not isinstance(permissions, dict):
            continue
        if source is not None:
            if in_force is None:
                in_force = _sources_in_force()
            if source not in in_force:
                kept = ("deny", "ask")
                permissions = {key: permissions[key] for key in kept if key in permissions}
        found.append(permissions)
    return found, usable


def _sources_in_force() -> frozenset[str]:
    """The project's setting sources whose allow rules and directories Claude Code applies.

    ``project`` is ``.claude/settings.json``, and ``local`` ``.claude/settings.local.json``.
    Claude Code applies them in a session that loaded their source, which ``--setting-sources``
    may leave out, and in a workspace it has a trust record for. Without one it ignores both
    and says so on stderr: "Ignoring 1 permissions.allow entry from .claude/settings.json: this
    workspace has not been trusted". An interactive session asks for that trust before it runs
    any hook, but ``claude -p`` and the SDK run hooks in a workspace that has none, so a
    repository's own file would otherwise get its commands approved here and nowhere else.

    The source of truth is Claude Code 2.1.322's own code: it applies both files once its
    global config holds a trust record for the workspace's key (``_trust_key``). It applies the
    local file without one too, where git doesn't track it and ``.claude`` is no link, while a
    folder above holds a record. This module asks for the record in that case as well, which
    costs a prompt there and nothing else.
    """
    if not _workspace_trusted():
        return frozenset()
    return _session_setting_sources() & frozenset(SETTING_SOURCE_OF.values())


def _session_setting_sources() -> frozenset[str]:
    """The setting sources the session loaded, read once from Claude Code's command line.

    None at all where the command line cannot be read: what it would have said is unknown.
    """
    if _SETTING_SOURCES is None:
        _read_command_line()
    return _SETTING_SOURCES or frozenset()  # set by now; an unset one loaded none


def _read_command_line() -> None:
    """Set `_SETTING_SOURCES` and `_UNSEEN_RULES` where unset, from Claude Code's command line.

    One read (`_claude_code_argv`) serves both: on macOS a read is a run of ``ps``, and a trusted
    project's `Read()` rule needs both. Where the command line can't be read, no source is
    loaded, and it may carry any rule.
    """
    global _SETTING_SOURCES, _UNSEEN_RULES  # noqa: PLW0603 - one process per call
    argv = _claude_code_argv()
    if _SETTING_SOURCES is None:
        _SETTING_SOURCES = frozenset() if argv is None else _setting_sources(argv)
    if _UNSEEN_RULES is None:
        _UNSEEN_RULES = argv is None or _carries_unseen_rules(argv)


def _setting_sources(argv: list[str]) -> frozenset[str]:
    """The setting sources a Claude Code command line loads.

    Every source without ``--setting-sources``, the ones it lists with it, spelled as
    ``--setting-sources user,project`` or ``--setting-sources=user,project``. Each time the
    flag appears narrows the set, though the last one counts: a prompt that spells the flag
    costs a prompt, never a source the session left out.
    """
    sources = set(SETTING_SOURCES)
    for index, word in enumerate(argv):
        if word == SETTING_SOURCES_FLAG:
            value = argv[index + 1] if index + 1 < len(argv) else ""
        elif word.startswith(SETTING_SOURCES_FLAG + "="):
            value = word[len(SETTING_SOURCES_FLAG) + 1 :]
        else:
            continue
        sources &= {piece.strip() for piece in value.split(",")}
    return frozenset(sources)


def _claude_code_argv() -> list[str] | None:
    """The command line of this process's parent, Claude Code, or None where it cannot be read.

    ``hooks/hooks.json`` runs the hook in exec form, with no shell between, as Claude Code
    2.1.322 does. Claude Code names its own process in ``CLAUDE_PID``, and a parent that is
    another is not read: its command line would say nothing of the session's sources.
    """
    parent = os.getppid()
    claimed = os.environ.get(CLAUDE_PID_ENV)
    if parent <= 1 or (claimed is not None and claimed != str(parent)):
        return None
    if sys.platform == "linux":
        try:
            with open(f"/proc/{parent}/cmdline", "rb") as stream:
                raw = stream.read()
        except OSError:
            return None
        # Each argument ends in a NUL, so an empty one, as in `--setting-sources ''`, stays one
        return [arg.decode("utf-8", "surrogateescape") for arg in raw.split(b"\0")[:-1]] or None

    # macOS has no /proc. `ps` joins the arguments with spaces, which only ever adds a word.
    import subprocess  # noqa: PLC0415 - as in `_run_git_uncached`, only where it is needed

    try:
        result = subprocess.run(  # noqa: S603 - the system's own `ps`, and arguments written here
            ["/bin/ps", "-ww", "-o", "args=", "-p", str(parent)],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=PARENT_COMMAND_LINE_TIMEOUT,
            check=False,
        )
        text = result.stdout.decode("utf-8", "surrogateescape")
    except (OSError, subprocess.SubprocessError):
        return None
    return text.split() if result.returncode == 0 and text.strip() else None


def _workspace_trusted() -> bool:
    """Whether Claude Code's global config holds a trust record for the workspace of the project.

    The record is ``projects[<key>].hasTrustDialogAccepted: true`` in ``.claude.json``, an
    internal format: whatever doesn't read as one is no trust. So is a key Claude Code never
    records, the home directory's, and every key while ``IGNORE_TRUST_ENV`` is set. Where a
    legacy ``.config.json`` is left, Claude Code may read that file instead, and this module
    doesn't guess which.
    """
    if os.environ.get(IGNORE_TRUST_ENV) or os.environ.get(CUSTOM_OAUTH_ENV):
        return False
    key = _trust_key(Path(REPO_ROOT))
    config_dir = os.environ.get(CONFIG_DIR_ENV) or None
    if (
        key is None
        or key == os.path.realpath(_home())
        or (config_dir is not None and not os.path.isabs(config_dir))
    ):
        return False
    legacy_dirs = set(_config_dirs())
    if any(os.path.lexists(os.path.join(d, ".config.json")) for d in legacy_dirs):
        return False
    path = Path(config_dir or _home(), ".claude.json")
    try:
        info = path.stat()
        if not S_ISREG(info.st_mode) or info.st_size > GLOBAL_CONFIG_SIZE_CAP:
            return False
        record = json.loads(path.read_text(encoding="utf-8"))["projects"][key]
        return record["hasTrustDialogAccepted"] is True
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        return False


def _trust_key(project: Path) -> str | None:
    """The key Claude Code records the trust of a session started in ``project`` under.

    The root of the git worktree around it, or the main worktree's for a linked worktree
    (``_main_worktree``), or else ``project`` itself, as Claude Code 2.1.322 works it out. A
    ``.git`` that is a link or that cannot be looked at leaves the key unknown, and None.
    """
    for directory in (project, *project.parents):
        try:
            mode = (directory / ".git").lstat().st_mode
        except FileNotFoundError:
            continue
        except OSError:
            return None
        if S_ISDIR(mode):
            return str(directory)
        if S_ISREG(mode):
            return _main_worktree(directory)
        return None
    return str(project)


def _main_worktree(root: Path) -> str | None:
    """The key for the trust of the worktree at ``root``, whose ``.git`` is a file.

    A linked worktree git made is keyed by its main worktree: ``root/.git`` names a git dir
    under ``<main>/.git/worktrees/``, whose ``commondir`` leads back to ``<main>/.git`` and whose
    own ``gitdir`` names ``root/.git``. A submodule's git dir has no ``commondir``, and Claude
    Code keys it by ``root``. Anything else is None, rather than a guess at which of the two
    Claude Code settles on.
    """
    line = _git_pointer(root / ".git")
    if line is None or not line.startswith("gitdir:"):
        return None
    gitdir = os.path.normpath(os.path.join(root, line[len("gitdir:") :].strip()))
    if not os.path.isdir(gitdir):
        return None
    if not os.path.lexists(os.path.join(gitdir, "commondir")):
        return str(root)
    common_line = _git_pointer(Path(gitdir, "commondir"))
    back_line = _git_pointer(Path(gitdir, "gitdir"))
    if common_line is None or back_line is None:
        return None
    common = os.path.normpath(os.path.join(gitdir, common_line))
    main = os.path.dirname(common)
    if (
        os.path.basename(common) != ".git"
        or os.path.dirname(gitdir) != os.path.join(common, "worktrees")
        or os.path.normpath(os.path.join(gitdir, back_line)) != os.path.join(root, ".git")
        or os.path.realpath(main) != main
    ):
        return None
    return main


def _git_pointer(path: Path) -> str | None:
    """The one line of a small regular file that holds a path, as git writes them, or None."""
    try:
        info = path.lstat()
        if not S_ISREG(info.st_mode) or info.st_size > GIT_POINTER_SIZE_CAP:
            return None
        line = path.read_text(encoding="utf-8").strip()
    except (OSError, ValueError):
        return None
    return line if line and not GIT_POINTER_CONTROL.search(line) else None


def _load_settings_file(path: Path) -> tuple[bool, object]:
    """Whether a settings file is there, and its document when it is.

    Raises ``OSError``, ``ValueError`` or ``RecursionError`` for a file that is there and cannot
    be read. A directory, a FIFO, a device or an oversized file is never opened: the first would
    block for the length of the Bash call and the last would be read on every one of them.
    """
    try:
        info = path.stat()  # follows a link, and raises for one that dangles
    except OSError:
        return False, None
    if not S_ISREG(info.st_mode) or info.st_size > SETTINGS_SIZE_CAP:
        raise ValueError("not a settings file this module will read")
    return True, json.loads(path.read_text(encoding="utf-8", errors="replace"))


def _read_roots(settings: tuple[list[dict], bool] | None = None) -> list[str]:
    """The directories a reader may read inside: the project and its ``additionalDirectories``.

    The entries come from the same two files as the operator's rules, and only from a file
    Claude Code applies (``_settings_permissions``): a directory there is one the operator
    already made a working directory. Claude Code also takes entries from the user's own
    settings file, which this module leaves alone as it does for their Bash rules (#203), and one
    added for the session with ``/add-dir`` is in no file and not in the hook's payload, so this
    module cannot see either.

    An entry is resolved the way a ``cd`` target is: ``~`` expanded, a relative entry taken
    from the project root, then ``realpath``. A settings file that cannot be read leaves the
    project alone, since what it would have added is unknown. An entry is dropped when:

    - it is not a directory
    - it is or contains the home directory, which ``_project_root`` refuses as a project
      for the same reason: every dotfile would be in scope
    - it is, contains or sits inside a credential store or ``/proc``. Layer B refuses a word
      that names a store, and a store's parent is not one: with ``~/.config`` as a root,
      ``grep -r token ~/.config`` reads ``~/.config/gh/hosts.yml`` and names nothing Layer B
      knows

    The ``Read()`` allow rules of the same files, and of the user's, widen the scope too:
    `_read_rule_grants`.
    """
    roots = [os.path.realpath(REPO_ROOT)]
    found, usable = settings or _settings_permissions()
    if not usable:
        return roots
    bounds = _secret_bounds()
    for permissions in found:
        entries = permissions.get("additionalDirectories")
        for entry in entries if isinstance(entries, list) else []:
            if not isinstance(entry, str) or not entry.strip():
                continue
            try:
                path = os.path.expanduser(entry) if entry.startswith("~") else entry
                path = os.path.realpath(os.path.join(str(REPO_ROOT), path))
                if _reaches_a_secret(path, bounds) or not os.path.isdir(path):
                    continue
            except (OSError, ValueError):
                continue
            roots.append(path)
    return roots


def _secret_bounds() -> tuple[str, list[str]]:
    """What `_reaches_a_secret` measures a root against, resolved once per caller.

    The real path of the home directory, and of each credential store and ``/proc``.
    """
    stores = [os.path.realpath(store) for store in _credential_roots()] + ["/proc"]
    return os.path.realpath(_home()), stores


def _reaches_a_secret(path: str, bounds: tuple[str, list[str]]) -> bool:
    """Whether a read root at ``path``, a real path, would take in a secret: `_read_roots`.

    It is or contains the home directory, or it is, contains or sits inside a credential store
    or ``/proc``, as ``bounds`` (`_secret_bounds`) names them.
    """
    home, stores = bounds
    return _is_under(home, path) or any(
        _is_under(store, path) or _is_under(path, store) for store in stores
    )


# A `Read` permission rule, bare or with a specifier: how a deny or ask rule is read, broadly
READ_RULE = re.compile(r"Read(?:\((.*)\))?", re.DOTALL)
# What an allow rule grants, read as written: an absolute path, `//<path>`, or one from the home
# directory, `~/<path>`, with no wildcard but a last `/**`, which takes in the whole directory.
# No control character, backslash, bracket or brace in the path, and no whitespace at its end,
# which Claude Code may trim (`_read_rule_grants`): a rule this reads as no grant only costs a
# prompt.
READ_ALLOW_RULE = re.compile(r"Read\(((?://|~/)[^\x00-\x1f\x7f*?\[\]{}\\]*?)(/\*\*)?\)")
# A character that makes a component of a deny or ask rule a pattern rather than a name. A
# bracket, a backslash and a brace each make it match every name (`_compiled`): Claude Code's
# docs name gitignore's syntax, which has the first two, and say nothing of braces either way.
READ_PATTERN_SPECIAL = re.compile(r"[*?\[\\{]")

# Claude Code's options that add permission rules from the command line, which the hook doesn't
# read: a deny or ask rule among them may withhold what a `Read()` allow rule grants
UNSEEN_RULE_FLAGS = ("--settings", "--disallowedTools", "--disallowed-tools")

# Whether the session's command line carries `UNSEEN_RULE_FLAGS`. `main()` sets it to None, so the
# first call that needs it reads Claude Code's command line, once for this and `_SETTING_SOURCES`
# (`_read_command_line`). In process, as `tools/explain.py` runs the module, it is false, as in a
# session started without them.
_UNSEEN_RULES: bool | None = False

# The `Read()` grants of the command being classified, read from the settings the first time a
# path outside the roots is asked about, and once per command however many times it is read
# (`_scope_grants`). Reset by `_classify`.
_READ_GRANTS: _ReadGrants | None = None

# A pattern's component, compiled: `**`, any name, a name, a name with one `*` and no `?`, or
# another with `*` or `?` in it
ANY_DEPTH, ANY_NAME, NAME, AFFIXES, WILDCARD = "**", "any", "name", "affixes", "wildcard"


class _ReadGrants:
    """What the ``Read()`` allow rules add to the read scope, and what holds it back.

    ``directories`` and ``files`` are pairs of the path a rule names and its real path, as
    `_read_rule_grants` builds them. ``withheld`` is every pattern of a ``Read()`` deny or ask
    rule, as `_withheld_patterns` builds them: the components of an absolute path, each a name or
    a pattern, and ``**`` for any number of them. Each is matched by the states it can be in
    after a path's components, one set of indexes into it per pattern, so that a walk advances
    them by one name per entry rather than matching each entry's whole path again.
    """

    __slots__ = ("directories", "files", "patterns", "plans", "start", "walks")

    def __init__(
        self,
        directories: list[tuple[str, str]],
        files: list[tuple[str, str]],
        withheld: list[tuple[str, ...]],
    ) -> None:
        self.directories = directories
        self.files = files
        self.patterns = tuple(dict.fromkeys(_compiled(pattern) for pattern in withheld))
        self.start = tuple(_star_closure({0}, pattern) for pattern in self.patterns)
        # What one more name does to each set of states a walk reaches: `_plan`
        self.plans: dict[tuple[frozenset[int], ...], tuple] = {}
        # What `_withheld_below` found, by the directory as spelled and the links the command
        # makes, for the command being classified
        self.walks: dict[tuple, bool] = {}

    def cover(self, absolute: str, resolved: str) -> bool:
        """Whether a rule grants the read of ``absolute``, which leads to ``resolved``.

        ``absolute`` is the path as the program gets it. As Claude Code applies an allow rule, it,
        normalized, and ``resolved`` both have to match it: a link in a granted directory that
        leads out of it is not covered. The path a rule names, and its real path, are both the
        directory or file it grants, as ``/tmp`` and ``/private/tmp`` are on macOS. As Claude Code
        applies a deny rule, no deny or ask rule may match either, nor a directory above them,
        nor, where ``resolved`` is a directory, anything below it: `_withheld_below`.
        """
        normal = os.path.normpath(absolute)
        if UNREAD_VALUE in normal or UNREAD_VALUE in resolved:
            return False
        if not any(
            (_is_under(normal, named) or _is_under(normal, real)) and _is_under(resolved, real)
            for named, real in self.directories
        ) and not any(normal in (named, real) and resolved == real for named, real in self.files):
            return False
        if any(self._run(_path_components(path))[1] for path in (normal, resolved)):
            return False
        return not (os.path.isdir(resolved) and self._withheld_below(absolute))

    def _run(
        self, components: Iterable[str], states: tuple[frozenset[int], ...] | None = None
    ) -> tuple[tuple[frozenset[int], ...], bool]:
        """The states after ``components``, from ``states`` or the start, and whether one matched.

        A match on the way counts: the path, or a directory above it, which takes in what it
        holds.
        """
        states = self.start if states is None else states
        for name in components:
            if self._matched(states):
                return states, True
            states = self._step(states, _fold(name))[0]
        return states, self._matched(states)

    def _step(
        self, states: tuple[frozenset[int], ...], folded: str
    ) -> tuple[tuple[frozenset[int], ...], bool, bool]:
        """The states after one more name, with whether they match and whether any can still.

        ``folded`` is the name after `_fold`, and ``states`` are short of a match. A name moves
        only the components `_plan` lists for it, a lookup for a plain name, and every other
        pattern stays where its ``**`` keeps it.
        """
        stay, matched, alive, by_name, others = self._plan(states)
        moves = [
            *by_name.get(folded, ()),
            *(
                (index, target)
                for index, kind, text, target in others
                if _component_matches(kind, text, folded)
            ),
        ]
        if not moves:
            return stay, matched, alive
        following = list(stay)
        for index, target in moves:
            following[index] = following[index] | _star_closure({target}, self.patterns[index])
        result = tuple(following)
        return result, self._matched(result), any(result)

    def _plan(self, states: tuple[frozenset[int], ...]) -> tuple:
        """What one more name does to ``states``, worked out once for each.

        Where each pattern stays whatever the name, through its ``**``, with whether that
        matches and whether any can still; the components a plain name moves, by the name; and
        every other component, which is matched against each name.
        """
        if states not in self.plans:
            stay: list[frozenset[int]] = []
            by_name: dict[str, list[tuple[int, int]]] = {}
            others: list[tuple[int, str, object, int]] = []
            for index, (pattern, current) in enumerate(zip(self.patterns, states, strict=True)):
                kept = {position for position in current if pattern[position][0] == ANY_DEPTH}
                stay.append(_star_closure(kept, pattern))
                for position in current:  # each short of the end: a match ends the walk
                    kind, text = pattern[position]
                    if kind == NAME:
                        by_name.setdefault(text, []).append((index, position + 1))
                    elif kind != ANY_DEPTH:
                        others.append((index, kind, text, position + 1))
            kept_states = tuple(stay)
            alive = any(kept_states)
            self.plans[states] = kept_states, self._matched(kept_states), alive, by_name, others
        return self.plans[states]

    def _matched(self, states: tuple[frozenset[int], ...]) -> bool:
        return any(
            len(pattern) in current for pattern, current in zip(self.patterns, states, strict=True)
        )

    def _withheld_below(self, absolute: str) -> bool:
        """Whether a deny or ask rule matches anything below ``absolute``, a directory.

        A read of the directory may read it: `grep -r`, `git -C`, `ls`. Read from the disk by
        `_walk_directories`, which a reader that follows links walks too, with the links the
        command makes, from where ``absolute`` leads: a link before the `..` after it, as the
        kernel resolves it. Each entry is matched as the reader spells it, below ``absolute``
        normalized, and where it resolves, as Claude Code applies a deny rule to either. A
        directory is listed again only where it is reached with other states, and not at all
        where no pattern can match below it. Raises `OSError` past `MAX_WALKED_ENTRIES` entries,
        which `_in_scope` reads as out of scope.

        Below a link only where it leads into a granted directory (`_leads_into_a_grant`), #136:

        - A reader that doesn't follow links below its operands, as `ls`, `grep -r` and `git -C`
          don't, reads nothing through one
        - A reader that does, one of `LINK_FOLLOWERS`, has each link it follows placed on its own
          (`_followed_links`): one that leads out of the grants is in scope only where it and
          where it leads are in one root, whose reads no rule withholds
        - Below a link into a grant, this walk reads each spelling such a reader does:
          `_walk_for_links` lists a directory once, by the first path it reaches it by, so under
          a rule for `<dir>/a*/c/secret`, with `<dir>/a` a link to `<dir>/b` and `<dir>/b/c` one
          to `<dir>/d`, it may place `c` as `<dir>/b/c`, which the rule doesn't match
        """
        key = (absolute, _planned_links_key())
        if key not in self.walks:
            self.walks[key] = self._withheld_below_uncached(absolute)
        return self.walks[key]

    def _withheld_below_uncached(self, absolute: str) -> bool:
        start = self._run(_path_components(os.path.normpath(absolute)))[0]
        if not any(start) and not any(
            any(self._run(_path_components(real))[0]) for real in _resolutions(absolute)
        ):
            return False  # no pattern can match below it, as spelled or where it leads
        # The states each directory is reached with, by the path the walk came by and by its own
        spelled = {absolute: start}
        real_states: dict[str, tuple[frozenset[int], ...]] = {}
        seen: set[tuple] = set()

        def visit(directory: str, real: str) -> bool:
            key = (real, spelled[directory])
            if key in seen:
                return False
            seen.add(key)
            return True

        def descend(path: str) -> bool:
            return path in spelled

        for directory, real, entries in _walk_directories([absolute], 0, visit, descend):
            if real not in real_states:
                states, matched = self._run(_path_components(real))
                if matched:
                    return True  # a link the walk came by leads to a directory a pattern names
                real_states[real] = states
            above, real_above = spelled[directory], real_states[real]
            # The one spelling, where no link is on the way
            same = above == real_above
            for name, is_link, is_directory in entries:
                folded = _fold(name)
                below, matched, alive = self._step(above, folded)
                real_below, real_matched, real_alive = (
                    (below, matched, alive) if same else self._step(real_above, folded)
                )
                if matched or real_matched:
                    return True
                if (alive or real_alive) and (
                    is_directory or (is_link and self._leads_into_a_grant(os.path.join(real, name)))
                ):
                    spelled[os.path.join(directory, name)] = below
                    if not is_link:
                        real_states[os.path.join(real, name)] = real_below
        return False

    def _leads_into_a_grant(self, link: str) -> bool:
        """Whether ``link``, by its real directory, leads to a directory in a granted one.

        Any of its `_resolutions` that is a directory, which the walk alone lists, below the real
        path of any of ``directories``: not the path of a link an `ln` in the command makes, which
        `_resolutions` gives where the `ln` fails. Raises `OSError` for one it can't resolve, which
        `_in_scope` reads as out of scope, as the walk would.
        """
        return any(
            os.path.isdir(target)
            for target in _resolutions(link)
            if any(_is_under(target, real) for _, real in self.directories)
        )


NO_READ_GRANTS = _ReadGrants([], [], [])


def _scope_grants(scope: _ReadScope) -> _ReadGrants:
    """``scope``'s grants: its own, or, where it has none of its own, the settings'.

    The settings' are read once per command (`_READ_GRANTS`), and only once a path outside the
    roots is asked about, so that a command that reads inside them reads no other settings file.
    """
    global _READ_GRANTS  # noqa: PLW0603 - per command, as `_WALKS` is
    if scope.grants is not None:
        return scope.grants
    if _READ_GRANTS is None:
        _READ_GRANTS = _read_rule_grants(scope.settings)
    return _READ_GRANTS


def _read_rule_grants(settings: tuple[list[dict], bool] | None = None) -> _ReadGrants:
    """What the ``Read()`` allow rules of the project's and the user's settings add to the scope.

    A rule there is a read the operator already granted Claude Code's own file tools:

    - from the same two project files as ``additionalDirectories``, and only from a file Claude
      Code applies (``_settings_permissions``)
    - from the user's own settings file (`_outside_settings`), and only where the session loaded
      its source (`_users_grants_apply`); not while ``SETTINGS_ENV`` names the operator's rule
      files instead of the project's, as for a test or `tools/explain.py`'s ``--settings`` and
      ``--no-rules``: the rules they read are then the ones those files hold
    - not from the managed files, whose allow rules this module leaves to Claude Code

    A rule grants:

    - ``Read(//<dir>/**)`` or ``Read(~/<dir>/**)``: the directory and everything below it, as an
      ``additionalDirectories`` entry does, and with the same exclusions (`_reaches_a_secret`)
    - ``Read(//<file>)`` or ``Read(~/<file>)``: that path alone, and not where it is a directory
      or a link, nor where it sits inside a credential store or ``/proc``
    - no other rule anything: one relative to the project or the working directory names a path
      already in scope, and one with any other wildcard is left to Claude Code

    A path the rule names has to be normal, with no ``.``, ``..`` or empty component, and the
    directories above it are resolved, so that it names what the read scope compares: real paths.
    One that can't be resolved, as with a lone surrogate, grants nothing.

    A ``Read()`` deny or ask rule withholds what it matches from these grants, from the project's
    files, whether or not Claude Code applies them, the user's, and the managed ones, as for
    `_curl_sites`; and so does a negated allow rule, ``Read(!...)``, read broadly though Claude
    Code's docs define the negation only for deny and ask rules. Nothing is granted:

    - while a file cannot be read, or a list in one
    - while a rule withholds every path (`_withheld_patterns`)
    - while managed settings set ``MANAGED_RULES_ONLY``
    - while Claude Code's command line carries rules this module doesn't read, or can't be read
      (`_session_has_unseen_rules`)

    The user's and the managed files are read once per command, and, while ``SETTINGS_ENV`` is
    set, only where a project allow rule grants something. Managed settings that are no file on
    disk, from the server or a macOS configuration profile, are out of this module's view, as for
    `curl`.
    """
    found, usable = settings or _settings_permissions()
    if not usable:
        return NO_READ_GRANTS
    allow_lists = [permissions.get("allow") for permissions in found]
    if os.environ.get(SETTINGS_ENV) is None:
        user, _, readable = _outside_settings_once()
        if not readable:
            return NO_READ_GRANTS
        # A document whose `permissions` can't be read withholds every path, further down
        users = [(_permissions_of(document) or {}).get("allow") for document in user]
        if _users_grants_apply(users):
            allow_lists += users
    bounds = _secret_bounds()
    directories: list[tuple[str, str]] = []
    files: list[tuple[str, str]] = []
    for rules in allow_lists:
        for rule in rules if isinstance(rules, list) else []:
            match = READ_ALLOW_RULE.fullmatch(rule) if isinstance(rule, str) else None
            if match is None:
                continue
            spec, whole = match.group(1), bool(match.group(2))
            if spec != spec.strip():
                continue
            # Joined as text, so that `~//etc` is the `//` it spells, and not normal
            path = spec[1:] if spec.startswith("//") else f"{_home().rstrip('/')}/{spec[2:]}"
            if os.path.normpath(path) != path or not os.path.isabs(path):
                continue
            try:
                if whole:
                    real = os.path.realpath(path)
                    if not _reaches_a_secret(real, bounds) and os.path.isdir(real):
                        directories.append((path, real))
                    continue
                # A link is granted nothing: it resolves elsewhere, and `cover` wants both
                parent = os.path.realpath(os.path.dirname(path))
                real = os.path.join(parent, os.path.basename(path))
                if not (_reaches_a_secret(real, bounds) or os.path.isdir(real)):
                    files.append((path, real))
            except (OSError, ValueError):
                continue  # a path this module can't resolve, as with a lone surrogate
    if not directories and not files:
        return NO_READ_GRANTS
    if _session_has_unseen_rules():
        return NO_READ_GRANTS
    user, managed, readable = _outside_settings_once()
    if not readable or any(_managed_rules_only(document) for document in managed):
        return NO_READ_GRANTS
    project_anchors = [str(REPO_ROOT)] + ([_SESSION_CWD] if _SESSION_CWD else [])
    config_dirs = _config_dirs()
    managed_dir = _managed_settings_dir()
    sources = (
        [(permissions, project_anchors) for permissions in found]
        + [(_permissions_of(document), config_dirs) for document in user]
        + [
            (_permissions_of(document), project_anchors + config_dirs + [managed_dir or "/"])
            for document in managed
        ]
    )
    withheld: list[tuple[str, ...]] = []
    for permissions, anchors in sources:
        if permissions is None:
            return NO_READ_GRANTS
        for key in ("deny", "ask", "allow"):
            rules = permissions.get(key, [])
            if not isinstance(rules, list):
                return NO_READ_GRANTS  # a list that cannot be read may withhold any path
            for rule in rules:
                negated = key == "allow"
                patterns = _withheld_patterns(rule, anchors, project_anchors, negated=negated)
                if patterns is None:
                    return NO_READ_GRANTS
                withheld += patterns
    return _ReadGrants(directories, files, withheld)


def _users_grants_apply(allow_lists: list[object]) -> bool:
    """Whether the user's settings file's ``allow`` lists, ``allow_lists``, grant reads.

    Where one holds a rule `READ_ALLOW_RULE` matches, and the session loaded the user's setting
    source (`_session_setting_sources`), which Claude Code applies in any workspace, trusted or
    not: its warning for an untrusted one says to put the rules "in user or managed settings
    instead". In that order: the source is read from Claude Code's command line, which on macOS
    costs a run of ``ps``, and a file with no such rule is spared it. `_read_rule_grants` reads
    the rules themselves.
    """
    return any(
        isinstance(rules, list)
        and any(isinstance(rule, str) and READ_ALLOW_RULE.fullmatch(rule) for rule in rules)
        for rules in allow_lists
    ) and (USER_SETTING_SOURCE in _session_setting_sources())


def _session_has_unseen_rules() -> bool:
    """Whether the session's command line carries rules this module doesn't read.

    Read once, from Claude Code's command line, with the sources `_session_setting_sources`
    reads (`_read_command_line`). One that can't be read may carry any.
    """
    if _UNSEEN_RULES is None:
        _read_command_line()
    return _UNSEEN_RULES is not False  # set by now; an unset one may carry any


def _carries_unseen_rules(argv: list[str]) -> bool:
    """Whether a Claude Code command line holds one of `UNSEEN_RULE_FLAGS`, alone or with ``=``.

    A word anywhere counts, a prompt's included: a mistake costs a prompt.
    """
    return any(
        word == flag or word.startswith(flag + "=") for word in argv for flag in UNSEEN_RULE_FLAGS
    )


def _config_dir() -> str:
    """Claude Code's config directory: the one `CONFIG_DIR_ENV` names, or else ``~/.claude``."""
    return os.environ.get(CONFIG_DIR_ENV) or os.path.join(_home(), ".claude")


def _config_dirs() -> list[str]:
    """Where a ``/<path>`` of the user's settings is anchored: their config directory.

    And ``~/.claude`` too, broadly.
    """
    return list(dict.fromkeys([_config_dir(), os.path.join(_home(), ".claude")]))


def _withheld_patterns(
    rule: object, anchors: list[str], relative_anchors: list[str], *, negated: bool
) -> list[tuple[str, ...]] | None:
    """The patterns a ``Read()`` rule withholds from `_read_rule_grants`, ``None`` for every path.

    A deny or ask rule's pattern, or an allow rule's negated one, ``Read(!<pattern>)``: with
    ``negated``, only that. Each is read broadly, since a mistake costs a prompt, from the forms
    of Claude Code's permissions docs:

    - ``//<path>`` from ``/``, and ``~/<path>`` from the home directory
    - ``/<path>`` from each of ``anchors``, where the settings file anchors it: the session's
      primary working directory for the project's files, the config directory for the user's
    - any other, ``./<path>`` included, from each of ``relative_anchors``, the project and the
      session's working directory, at any depth below it, as for a deny rule
    - a trailing ``/`` is dropped, and a ``!`` in a deny or ask rule too
    - a bare ``Read``, an empty, ``*`` or ``**`` pattern, one with a ``.``, ``..`` or empty
      component, and one whose literal start can't be resolved, as with a NUL, withhold every
      path

    Each is matched as written and with the directories its literal start names resolved, so
    that a rule written through a link withholds the real path it names.
    """
    match = READ_RULE.fullmatch(rule.strip()) if isinstance(rule, str) else None
    if match is None:
        return []
    spec = (match.group(1) or "").strip()
    if spec.startswith("!"):
        spec = spec[1:].strip()
    elif negated:
        return []
    if spec in ("", "*", "**"):
        return None
    if spec.startswith("//"):
        bases, rest = ["/"], spec[2:]
    elif spec == "~" or spec.startswith("~/"):
        bases, rest = [_home()], spec[2:]
    elif spec.startswith("/"):
        bases, rest = anchors, spec[1:]
    else:
        bases, rest = relative_anchors, "**/" + spec.removeprefix("./")
    components = tuple(rest.rstrip("/").split("/")) if rest.rstrip("/") else ()
    if any(component in ("", ".", "..") for component in components):
        return None
    patterns: list[tuple[str, ...]] = []
    for base in bases:
        pattern = _path_components(base) + components
        literal = 0
        while literal < len(pattern) and not READ_PATTERN_SPECIAL.search(pattern[literal]):
            literal += 1
        try:
            real = _path_components(os.path.realpath("/" + "/".join(pattern[:literal])))
        except (OSError, ValueError):
            return None  # a path the rule can't name, as with a NUL: any path
        patterns += list(dict.fromkeys([pattern, real + pattern[literal:]]))
    return patterns


def _path_components(path: str) -> tuple[str, ...]:
    """The names an absolute path is made of, from ``/``."""
    return tuple(component for component in path.split("/") if component)


@functools.cache
def _fold(name: str) -> str:
    """A name as a pattern's component is compared with it: composed and with case folded.

    Read broadly: macOS's APFS takes an NFC and an NFD spelling for one file, and Claude Code
    may ignore case.
    """
    return unicodedata.normalize("NFC", unicodedata.normalize("NFC", name).casefold())


def _compiled(pattern: tuple[str, ...]) -> tuple[tuple[str, object], ...]:
    """A ``Read()`` pattern's components as `_component_matches` matches them: a kind and a text.

    gitignore's grammar, read broadly: ``**`` matches any number of components, none included, a
    component with a bracket, a backslash or a brace matches every name, one with a single ``*``
    and no ``?`` matches by its start and its end, and any other with either as a wildcard
    (`_wildcard_matches`), all after `_fold`.
    """
    compiled: list[tuple[str, object]] = []
    for component in pattern:
        folded = _fold(component)
        if component == "**":
            compiled.append((ANY_DEPTH, ""))
        elif any(character in component for character in "[\\{"):
            compiled.append((ANY_NAME, ""))
        elif folded.count("*") == 1 and "?" not in folded:
            compiled.append((AFFIXES, tuple(folded.split("*"))))
        elif "*" in folded or "?" in folded:
            compiled.append((WILDCARD, folded))
        else:
            compiled.append((NAME, folded))
    return tuple(compiled)


def _component_matches(kind: str, text: object, folded: str) -> bool:
    """Whether a component `_compiled` made, other than a name or ``**``, matches ``folded``."""
    if kind == AFFIXES:
        start, end = text
        return (
            len(folded) >= len(start) + len(end)
            and folded.startswith(start)
            and folded.endswith(end)
        )
    return kind == ANY_NAME or _wildcard_matches(text, folded)


def _star_closure(states: set[int], pattern: tuple[tuple[str, object], ...]) -> frozenset[int]:
    """``states``, and each a ``**`` matching no component leads to."""
    closed = set(states)
    pending = list(states)
    while pending:
        index = pending.pop()
        if index < len(pattern) and pattern[index][0] == ANY_DEPTH and index + 1 not in closed:
            closed.add(index + 1)
            pending.append(index + 1)
    return frozenset(closed)


def _wildcard_matches(pattern: str, text: str) -> bool:
    """Whether ``pattern`` matches the whole of ``text``.

    ``*`` matches any run of characters and ``?`` one. The greedy scan with one point to go back to,
    the last ``*``, in time proportional to the product of the two lengths: a regular expression of
    many stars backtracks for much longer, as `_GlobRule` explains for the Bash rules.
    """
    p = t = 0
    star, mark = -1, 0
    while t < len(text):
        if p < len(pattern) and pattern[p] == "*":
            star, mark, p = p, t, p + 1
        elif p < len(pattern) and pattern[p] in ("?", text[t]):
            p, t = p + 1, t + 1
        elif star >= 0:
            p, mark = star + 1, mark + 1
            t = mark
        else:
            return False
    while p < len(pattern) and pattern[p] == "*":
        p += 1
    return p == len(pattern)


def _home() -> str:
    """The home directory, read at call time so a test can point it elsewhere."""
    return os.path.expanduser("~")


def _credential_roots() -> list[str]:
    home = _home()
    roots = [os.path.join(home, relative) for relative in CREDENTIAL_HOME_PATHS]
    return roots + _config_dir_secrets() + list(CREDENTIAL_SYSTEM_PATHS)


def _config_dir_secrets() -> list[str]:
    """Claude Code's own credentials in the directory `CONFIG_DIR_ENV` names, where it names one.

    Claude Code 2.1.334 keeps ``.credentials.json`` and ``.claude.json`` there, and in
    ``~/.claude`` and the home directory only where the variable is unset. Each is named as the
    variable spells it and as it resolves. A relative one is read from the project, the directory
    Claude Code started in; an empty one is unset, as `_config_dir` reads it.
    """
    config = os.environ.get(CONFIG_DIR_ENV)
    if not config:
        return []
    directory = os.path.normpath(os.path.join(str(REPO_ROOT), config))  # absolute stays as it is
    spellings = dict.fromkeys([directory, os.path.realpath(directory)])
    return [os.path.join(spelling, name) for spelling in spellings for name in CONFIG_DIR_SECRETS]


def _is_under(path: str, root: str) -> bool:
    return path == root or path.startswith(root.rstrip(os.sep) + os.sep)


def _in_a_store(absolute: str, roots: list[str]) -> bool:
    """Whether the literal path ``absolute`` is in a credential store, as spelled or where it leads.

    ``roots`` are `_credential_roots`; a process's secrets are `PROCESS_SECRETS`. Where it leads
    is each of its `_resolutions`, which raises `OSError` for a path it can't place.
    """
    return any(
        PROCESS_SECRETS.match(candidate) is not None
        or any(_is_under(candidate, root) for root in roots)
        for candidate in {os.path.normpath(absolute), *_resolutions(absolute)}
    )


def _expand_home(text: str, *, tilde: bool) -> str:
    """Replace a leading `~`, `$HOME` or `${HOME}` with the directory it names.

    Any other tilde prefix, as `~-` and `~name`, is `UNREAD_VALUE`: `_tilde_word`.
    """
    if tilde and text.startswith("~"):
        return _tilde_word(text)
    for spelling in ("${HOME}", "$HOME"):
        if text.startswith(spelling):
            return _home() + text[len(spelling) :]
    return text


def _names_a_credential(text: str, *, tilde: bool, bases: list[str], live_glob: bool) -> bool:
    try:
        return _names_a_credential_unguarded(text, tilde=tilde, bases=bases, live_glob=live_glob)
    except (OSError, ValueError):
        return True  # cannot be resolved, and this is the layer that refuses outright


def _names_a_credential_unguarded(
    text: str, *, tilde: bool, bases: list[str], live_glob: bool
) -> bool:
    """Whether this word reaches a credential store, however it is spelled.

    A word whose final text the shell still decides -- a glob, an expansion -- is judged by
    the literal part in front of the first special character: `~/.a*/cred*` and `/e*/shadow`
    could each expand into a credential store, so they are refused, while `/usr/share/*` could
    not and is left to the read scope. That literal part is resolved as a literal path is.

    A relative path, or literal part, is resolved from each of `bases`, the directories the
    command can run in, and through any symbolic link, so a link inside the project that
    points at `~/.ssh` is caught by its target. What a wildcard matches is read by
    `_refuse_wildcard_credentials`, so that `k*` is caught where it matches such a link (#54). A
    value this module didn't read, `UNREAD_VALUE`, in the word or as a base, is read by
    `_below_an_unread_value`.

    With `live_glob`, the shell expands a wildcard in the word, and a component that can
    match `..`, as `.*` does in a bash older than 5.2, is read as `..` too: `../.*/.ssh/x` can
    be `../../.ssh/x`. A `..` after the wildcard is refused before this, in
    `_refuse_credential_paths`.
    """
    text = REDIRECTION_PREFIX.sub("", text)
    if "=" in text and not text.startswith(("/", "~", "$", UNREAD_VALUE)):
        # The word whole, as `cat x=y` opens it, and its right-hand side, as `--file=y` and an
        # assignment do. bash expands a tilde after the `=` of a word shaped like an assignment,
        # so `x=~/.aws/credentials` puts the real path in `x`, and keeps the one in `--flag=~/x`,
        # which zsh expands under `magic_equal_subst`: the right-hand side's leading `~` is read
        # both ways. The caller reads one after a `:`, `_tilde_readings`.
        value = text.split("=", 1)[1]
        return any(
            _path_names_a_credential(path, tilde=path_tilde, bases=bases, live_glob=live_glob)
            for path, path_tilde in ((text, False), (value, True), (value, False))
        )
    return _path_names_a_credential(text, tilde=tilde, bases=bases, live_glob=live_glob)


def _path_names_a_credential(text: str, *, tilde: bool, bases: list[str], live_glob: bool) -> bool:
    """Whether ``text``, read as one path, reaches a credential store: `_names_a_credential`."""
    if not text:
        return False
    # `_expand_home` reads `~name` as `UNREAD_VALUE`, which zsh can take from a named directory;
    # bash takes the home directory of the user `name`, when there is one, read here
    if tilde and text.startswith("~") and _tilde_expansion(text) is None:
        user_home = os.path.expanduser(text)
        if user_home != text and _names_a_credential_unguarded(
            user_home, tilde=False, bases=bases, live_glob=live_glob
        ):
            return True
    text = _expand_home(text, tilde=tilde)
    if UNREAD_VALUE in text:
        unread = [text]
    elif text.startswith("/"):
        unread = []
    else:
        unread = [os.path.join(base, text) for base in bases if UNREAD_VALUE in base]
    if any(_below_an_unread_value(spelled, live_glob=live_glob) for spelled in unread):
        return True
    # Below, an unread value is an expansion: the text in front of it is the literal part
    text = text.replace(UNREAD_VALUE, "$")
    bases = [base for base in bases if UNREAD_VALUE not in base]
    roots = _credential_roots()
    spellings = [text] if text.startswith("/") else [os.path.join(base, text) for base in bases]

    special = PATH_SPECIAL.search(text)
    if special is None:
        return any(_in_a_store(absolute, roots) for absolute in spellings)

    if live_glob:
        components = text.split("/")
        climbing = [
            index
            for index, component in enumerate(components)
            if component != ".." and _may_match_dot_dot(component)
        ]
        # Each such component carries a wildcard or an expansion, so with two, the second
        # read as `..` climbs from whatever the first matched, as a `..` after a wildcard does
        if len(climbing) > 1:
            return True
        if climbing:
            variant = "/".join(
                ".." if index == climbing[0] else component
                for index, component in enumerate(components)
            )
            if _glob_may_climb(variant, dot_components=False) or _names_a_credential_unguarded(
                variant, tilde=False, bases=bases, live_glob=False
            ):
                return True

    relative_directory, _, relative_partial = text[: special.start()].rpartition("/")
    if not text.startswith("/") and not relative_partial and relative_directory in ("", "."):
        # The wildcard or expansion reads the base itself, as `*` and `"$f"` do: the read
        # scope's question. No base is in a credential store, `_working_directories` sees to
        # that. A link in one that the wildcard matches is `_refuse_wildcard_credentials`' (#54),
        # and one a reader follows while it recurses is `_refuse_followed_credential_links`'
        return False
    for absolute in spellings:
        prefix = absolute[: len(absolute) - len(text) + special.start()]
        directory, _, partial = prefix.rpartition("/")
        for resolved in {os.path.normpath(directory or "/"), *_resolutions(directory or "/")}:
            # `dir/` keeps its slash, so a root that starts with it is one the wildcard can
            # reach; `dir/.ss` is a root's own name in part. A `.` or `..` is a directory
            # too, as in `/..*`, which is `/` and every name under it.
            if partial in (".", ".."):
                candidate = os.path.normpath(os.path.join(resolved, partial)).rstrip("/") + "/"
            else:
                candidate = resolved.rstrip("/") + "/" + partial
            # A process's secrets are a name below its directory, which a wildcard anywhere
            # in `/proc` can reach: `/proc/*/environ` and `/proc/self/env*` are each of them
            if (
                any(root.startswith(candidate) or _is_under(candidate, root) for root in roots)
                or "/proc/".startswith(candidate)
                or _is_under(candidate, "/proc")
            ):
                return True
    return False


def _below_an_unread_value(path: str, *, live_glob: bool) -> bool:
    """Whether the text after the last value this module didn't read names a credential store.

    That value, an expansion, a command's output or a working directory, can be any directory,
    so the text after it is read below the home directory, and without a wildcard below `/`:
    after `$(pwd)`, `/.ssh/id_rsa` names a store, and `/etc/shadow` names one. Each `..` in
    front of it is a directory deeper in the value. Two things are left to the read scope: text
    glued to the value, which finishes a name the value starts, as `h` in `${d}h` does, and a
    wildcard right after it, which reads the value's own directory, as `"$d"/*` does.
    """
    tail = path.rpartition(UNREAD_VALUE)[2]
    if not tail.startswith("/"):
        tail = tail.partition("/")[2]
    components = os.path.normpath(tail.strip("/") or ".").split("/")
    while components and components[0] in (".", ".."):
        components.pop(0)
    rest = "/".join(components)
    special = PATH_SPECIAL.search(rest)
    if not rest or (special is not None and special.start() == 0):
        return False
    below_home = f"{_home().rstrip('/')}/{rest}"
    return _names_a_credential_unguarded(
        below_home, tilde=False, bases=[], live_glob=live_glob
    ) or (
        special is None
        and _names_a_credential_unguarded(f"/{rest}", tilde=False, bases=[], live_glob=False)
    )


# More directories than this that a relative word may be resolved from, and the command is
# refused: each costs a resolution of every word in it, and the credential check, which refuses
# outright, has to read the word from all of them
MAX_WORKING_DIRECTORIES = 64

# The programs that change the shell's working directory, and the options that leave their
# target the next word. `_check_cd` refuses any other option, and `pushd` has no opinion.
DIRECTORY_CHANGERS = frozenset({"cd", "pushd"})
DIRECTORY_CHANGER_OPTIONS = frozenset({"-L", "-P", "-e", "-@", "-n", "--"})


def _directory_targets(words: list[str], parts: list[tuple[str, str]]) -> list[str]:
    """The target of each `cd` and `pushd` in this segment, wherever it stands.

    The first word after it that isn't one of its options, as `_check_cd` reads it. A word
    `cd` that is no command, as in `echo cd x`, adds a target the shell never uses, which costs
    a refusal at most. A command's output is `UNREAD_VALUE`. A wildcard the shell expands
    refuses the command: it picks the directory, which can be a link out of the project, as
    `cd k*` can.

    Where the program spells no target, the shell picks it, and the target is `UNREAD_VALUE`:
    `pushd -` goes to `$OLDPWD`, `pushd +1` and `pushd -0` to an entry of the directory stack,
    and a bare `cd` to `$HOME`. So does a target `_tilde_expansion` doesn't read, as `pushd ~-`,
    and one with a second operand: zsh's `cd old new` and `pushd old new` go to the working
    directory with its first `old` replaced by `new`, which bash refuses.
    """
    targets = []
    program = _program_index(words)
    for index, word in enumerate(words):
        if _expand(word, parts) not in DIRECTORY_CHANGERS:
            continue
        spelled = None
        for position, following in enumerate(words[index + 1 :], start=index + 1):
            target = _expand(following, parts).replace(SUBSTITUTION_MARKER, UNREAD_VALUE)
            if target in DIRECTORY_CHANGER_OPTIONS:
                continue
            if not target.startswith(("-", "+")):
                # A tilde as each shell expands it, `_tilde_readings`: a target they read
                # differently, as `~"/x"`, is one the shell picks
                readings = _tilde_readings(following, parts)
                if len(readings) > 1:
                    target = UNREAD_VALUE
                elif following.startswith("~"):
                    target = (
                        UNREAD_VALUE
                        if UNREAD_VALUE in readings[0]
                        else readings[0].replace(SUBSTITUTION_MARKER, UNREAD_VALUE)
                    )
                if _carries_live_glob(following):
                    raise NotReadOnly(f"cd to a directory a wildcard picks: {target}")
                if index != program or position == len(words) - 1:
                    spelled = target
            break
        if spelled is not None:
            targets.append(spelled)
        elif index == program:
            targets.append(UNREAD_VALUE)
    return targets


# The options that run a program in another directory, which it resolves a relative word from:
# `git -C`, `make -C`, `tar -C` and `--directory`, `env -C` and `--chdir`
DIRECTORY_OPTIONS = frozenset({"-C", "--directory", "--chdir"})


def _program_directories(tokens: list[str], parts: list[tuple[str, str]]) -> list[str]:
    """The directory each `DIRECTORY_OPTIONS` option in these tokens names.

    Whatever program it belongs to: `grep -C 3` adds `3`, which costs a refusal at most.
    """
    directories = []
    for index, token in enumerate(tokens):
        word = _expand(token, parts).replace(SUBSTITUTION_MARKER, UNREAD_VALUE)
        name, equals, value = word.partition("=")
        following = tokens[index + 1 : index + 2]
        if equals and name in DIRECTORY_OPTIONS:
            directories.append(value)
        elif word.startswith("-C") and word != "-C":
            directories.append(word[2:])
        elif word in DIRECTORY_OPTIONS and following and not set(following[0]) <= PUNCTUATION_CHARS:
            directories.append(_directory_word(following[0], parts))
    return directories


def _directory_word(token: str, parts: list[tuple[str, str]]) -> str:
    """The directory ``token``, a word of its own, names for a program that changes to it.

    A command's output, and a wildcard the shell expands, which picks the directory, are
    `UNREAD_VALUE`, and so is a word bash and zsh read differently, `_tilde_readings`. A variable
    stays as spelled, for `_spellings`.
    """
    if _carries_live_glob(token):
        return UNREAD_VALUE
    readings = _tilde_readings(token, parts)
    if len(readings) > 1:
        return UNREAD_VALUE
    return readings[0].replace(SUBSTITUTION_MARKER, UNREAD_VALUE)


def _changed_directories(
    directory: str, values: dict[str, list[str] | None], bases: list[str]
) -> list[str]:
    """Each directory a program that changes to ``directory`` may run in, from each of ``bases``.

    ``directory`` is read as each of its `_spellings`, as a `cd` target is, so one the shell
    supplies gives a directory below `UNREAD_VALUE`. The program changes to it through the
    kernel, which climbs a `..` after a link from where the link leads: `_joined_physically`.
    Once each, since an absolute directory is the same one from every base.
    """
    changed = [
        _joined_physically(base, spelled)
        for spelled in _spellings(directory, values, bases)
        for base in bases
    ]
    return list(dict.fromkeys(changed))


# The most spellings of a word the credential check reads; past it, the variables still in it
# are read as values it didn't read, which each of them could be anyway
MAX_SPELLINGS = 64


def _spellings(
    word: str,
    values: dict[str, list[str] | None],
    bases: list[str],
    *,
    before: bool = True,
    picks: bool = False,
) -> list[str]:
    """The texts this word can be, for the credential check.

    `$HOME` is the home directory and `$PWD` each working directory. Any other variable is each
    value `_known_values` read for it, and a value this module didn't read, `UNREAD_VALUE`, for
    the one the shell had before; so is a name whose values are unread, every other expansion,
    and a command's output.

    Without ``before``, a variable `_known_values` read values for is those values alone, as
    the read scope resolves it, `_resolve_variables`, and as `_check_cd` reads a `cd $d`.

    With ``picks``, for Layer B, a name still in the word past `MAX_SPELLINGS` refuses it
    outright where one of its values is a wildcard: `_refuse_unread_picks`.

    An operation on a name, as `${f%/}`, `${f#./}` or `${f:-x}`, is a value this module didn't
    read, and each of the name's values that is a wildcard or `PICKED` too, which it can leave as
    it is: under `Bash(cat *)`, `for f in d1*; do cat "${f%/}/k/id_rsa"; done` read
    `d1/k/id_rsa`, with `d1/k -> ~/.ssh`, where the loop's `$f` is refused.
    """
    texts = [word.replace(SUBSTITUTION_MARKER, UNREAD_VALUE)]
    for _ in range(8):
        expanded: list[str] = []
        for text in texts:
            match = TEXT_EXPANSION.search(text)
            if match is None:
                expanded.append(text)
                continue
            name = match.group(1) or match.group(2)
            if name == "HOME":
                choices = [_home()]
            elif name == "PWD":
                choices = bases
            elif name:
                known = values.get(name) or []
                choices = [*known, UNREAD_VALUE] if before or not known else known
            else:
                operand = _operand_name(match)
                matched = [value for value in values.get(operand) or [] if _wildcard_value(value)]
                choices = [*matched, UNREAD_VALUE]
            expanded += [text[: match.start()] + choice + text[match.end() :] for choice in choices]
        if len(expanded) > MAX_SPELLINGS or expanded == texts:
            break
        texts = expanded
    if picks:
        _refuse_unread_picks(texts, values)
    return list(dict.fromkeys(TEXT_EXPANSION.sub(UNREAD_VALUE, text) for text in texts))


def _refuse_unread_picks(texts: list[str], values: dict[str, list[str] | None]) -> None:
    """Refuse outright where a name `_spellings` leaves in ``texts`` has a wildcard for a value.

    Such a name is read as a value this module didn't read, and a path below one is the residual
    `_below_an_unread_value` leaves to the rules. So padding a `for` list past `MAX_SPELLINGS`
    turned its `PICKED` values back into it: under `Bash(cat *)`, `for f in d1* a0 ... a69; do
    cat $f/k/id_rsa; done` read `d1/k/id_rsa`, with `d1/k -> ~/.ssh`, where the loop over `d1*`
    alone is refused. A wildcard the shell matches where an unquoted `$f` uses it, as an
    assignment's `f='k*'`, is one too. A word that reads no store is refused with them, at a
    cost: `for f in s* a0 ... a69; do echo $f; done`. A name an operation reads, as in `${f%/}`,
    is one too.
    """
    for text in texts:
        for match in TEXT_EXPANSION.finditer(text):
            name = match.group(1) or match.group(2) or _operand_name(match)
            if any(_wildcard_value(value) for value in values.get(name) or []):
                raise NotReadOnly(f"more spellings than this module reads, of a wildcard: ${name}")


# The name a parameter expansion's operation reads, at the start of its braces: `f` in `${f%/}`
OPERAND_NAME = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)")


def _operand_name(match: re.Match[str]) -> str | None:
    """The name the operation a `TEXT_EXPANSION` match spells reads, as `f` in `${f%/}`, if any.

    None for a form that reads no name's value as it is, as `${#f}` and `${!f}` do, and for any
    other `$` form.
    """
    found = OPERAND_NAME.match(match.group(3) or "")
    return found.group(1) if found else None


def _wildcard_value(value: str) -> bool:
    """Whether the shell may match ``value`` against the directory: `PICKED`, or a wildcard.

    An operator of zsh's `EXTENDED_GLOB` is one, which `GLOB_SUBST` matches in a value, as
    `_globbed` reads it: `f=x; f='^x'; cat $f/id_rsa` reads `k/id_rsa`.
    """
    return PICKED in value or _has_wildcard(value) or ZSH_GLOB_OPERATOR.search(value) is not None


class _ShellState:
    """What the words of a command are read against.

    ``bases`` are the directories a relative word may be resolved from, ``shell_bases`` those and
    the ones `CDPATH` may take the shell to, and ``run_bases`` the ones a program may run in,
    `_working_directories`; ``values`` are the ones its variables may
    hold, as `_known_values` reads them; ``bindings`` how many times it binds each name,
    `_bindings`, with the bindings of the commands around it; ``backgrounds`` whether the shell
    may not wait for it, which ``curl`` reads: it runs a job behind `&`, or sits in a process
    substitution or in a command that does. A substitution's body runs in the shell around it,
    so it is read against that one's. ``picked`` holds the `PICKED` values of each name a `for`
    list binds to the paths a glob or `$(ls)` gives, `_picked_values`, this command's and those
    of the command around it for a name this one doesn't bind, which ``values`` holds as unread:
    only the path checks read them. ``globbed`` holds the value of each assignment that holds a
    wildcard, `_wildcard_assignments`, and the `PICKED` values of each loop wherever its header
    stands, `_wildcard_loop_values`, this command's and those around it, which only the
    credential check reads, `_credential_values`. ``safe`` holds the names a `for` loop over
    literal words binds, none starting with `-`, `_safe_loop_names`, where they hold their
    values, so that `for n in 72 69; do echo "$(gh issue view $n)"; done` is read once for
    each value in the substitution's body too (#178).
    """

    __slots__ = (
        "backgrounds",
        "bases",
        "bindings",
        "globbed",
        "picked",
        "run_bases",
        "safe",
        "shell_bases",
        "values",
    )

    def __init__(
        self,
        bases: list[str],
        shell_bases: list[str],
        values: dict[str, list[str] | None],
        bindings: dict[str, int],
        *,
        run_bases: list[str],
        backgrounds: bool = False,
        picked: dict[str, list[str]] | None = None,
        globbed: dict[str, list[str]] | None = None,
        safe: frozenset[str] = frozenset(),
    ) -> None:
        self.bases = bases
        self.shell_bases = shell_bases
        self.run_bases = run_bases
        self.values = values
        self.bindings = bindings
        self.backgrounds = backgrounds
        self.picked = picked or {}
        self.globbed = globbed or {}
        self.safe = safe


def _credential_values(state: _ShellState) -> dict[str, list[str] | None]:
    """The values the credential check reads a name as: `_known_values`', and those it adds.

    The `PICKED` ones a glob or `$(ls)` list gives, and those in `_ShellState.globbed`: an
    assignment's that holds a wildcard, and a list's wherever its header stands. Each is one more
    spelling, which only adds a path to refuse; `_spellings` adds the value the shell had before.
    """
    values = {**state.values, **state.picked}
    for name, more in state.globbed.items():
        # Once each: a spelling twice is one more combination `MAX_SPELLINGS` counts
        values[name] = list(dict.fromkeys([*(values.get(name) or []), *more]))
    return values


def _wildcard_assignments(
    segments: list[list[str]], parts: list[tuple[str, str]]
) -> dict[str, list[str]]:
    """The value of each assignment in these segments that holds a wildcard, for Layer B.

    A wildcard as `_wildcard_value` reads it, an operator of zsh's `EXTENDED_GLOB` included.

    `_literal_assignments` reads none of them: bash globs the value where an unquoted `$f` uses
    it, so `f='k*'; cat $f/id_rsa` reads `k/id_rsa`. The credential check reads each as one more
    spelling of the name, which `_globbed` matches where it is unquoted. Each assignment the walk
    to a segment's command steps past is read, `_command_index`, so one after `do`, `then`, `{`
    or `!` too, however many times its name is bound, since a spelling only adds a path to
    refuse. An append, `f+='k*'`, is read as its own text, the value it gives a name that was
    unset; the value it adds to, as a copy's, `g=$f`, is one this module didn't read. A value
    with an expansion, a substitution or a brace is left out, as `_literal_assignments` leaves it.
    """
    assigned: dict[str, list[str]] = {}
    for segment in segments:
        words: list[str] = []
        _command_index(segment, refuse=False, assignments=words)
        for word in words:
            name, _, value_token = word.partition("=")
            value = _expand(value_token, parts)
            if (
                not _wildcard_value(value)
                or _has_bare_variable(value_token, parts)
                or _carries_substitution(value_token, parts)
                or _carries_brace_expansion(value_token)
            ):
                continue
            if value_token.startswith("~"):
                directory = _tilde_expansion(value)
                if directory is None:
                    continue
                value = directory
            assigned.setdefault(name.removesuffix("+"), []).append(value)
    return assigned


def _wildcard_loop_values(
    segments: list[list[str]], parts: list[tuple[str, str]]
) -> dict[str, list[str]]:
    """The `PICKED` values each `for` list in these segments gives its names, for Layer B.

    `_literal_loop_values` reads a list only where its header starts a segment and is its name's
    one binding, and `_classify_with` drops a name the shell may not hold its values for where a
    word uses it: under `Bash(cat *)`, `{ for f in d1*; do cat $f/k/id_rsa; done; }` read through
    `d1/k -> ~/.ssh`, and so did the same loop after `then` or `do`, after `f=x`, or followed by
    `echo $f`. The credential check reads each such value as one more spelling of each name the
    header binds, wherever the header stands, `_loop_headers`, however many times the name is
    bound, and for each word of the list that gives one, since a spelling only adds a path to
    refuse, as for `_wildcard_assignments`.
    """
    picked: dict[str, list[str]] = {}
    for segment in segments:
        for names, words in _loop_headers(segment):
            values = [
                shape
                for word in words
                for shape in _loop_value_shapes(word, parts) or []
                if PICKED in shape
            ]
            for name in names if values else []:
                picked.setdefault(_expand(name, parts), []).extend(values)
    return picked


def _working_directories(
    segments: list[list[str]],
    parts: list[tuple[str, str]],
    inherited: _ShellState | None,
    values: dict[str, list[str] | None],
) -> tuple[list[str], list[str], list[str]]:
    """The directories a relative word may be resolved from, with `CDPATH`, and where programs run.

    The project and the session's working directory, or for a substitution's body the
    directories of the command it sits in, then each `cd` or `pushd` target from each of those,
    in turn: after `cd a && cd b`, `a`, `b` and `a/b` too. That is more than the shell uses,
    since a `cd` in a pipeline or after `||` may never move it, and the read scope and the
    credential check read a relative word from each, which costs a no-opinion or a refusal.
    The second list adds the directories `CDPATH` may take the shell to, which only the
    credential check reads. The third starts from `_run_bases` instead, the directory the shell
    is in, and takes each target as the first does, with `$PWD` each of its own: where a program
    may run. A target `CDPATH` may redirect adds a directory below `UNREAD_VALUE` to the first
    and the third, `_cdpath_redirects`, since `CDPATH` can lead anywhere.

    A target is read as each of its `_spellings`, so one the shell supplies, such as `"$d"`,
    gives a directory below `UNREAD_VALUE`, and so does a target the shell picks, as `pushd -`
    does: `_unvouched_directory` vouches for neither, nor for any program run after it. For the
    read scope a variable whose values the command sets is those values alone, as
    `_resolve_variables` reads a path, so after `d=src; pushd $d` a relative word is placed in
    `src`, and the credential check reads it from the value the shell had before too.

    A target with a `..` after a link is placed both ways from each base, `_placements`:
    `_check_cd` reads it both ways too, but only from the project root.

    Either shell may look a target up in a directory `CDPATH` lists, unless it starts with `/`,
    `./` or `../`: with a `sub` in both, bash 5.2.37 took `CDPATH`'s, and zsh 5.9 (`-f`) the
    current directory's. A startup file the hook can't read sets it, and the credential stores
    are in the home directory, so for the credential check each such target is read from there
    too.
    A directory that is in a store, as `cd .ssh` can be, refuses the command outright.
    For the read scope and where programs run, each such target leads below `UNREAD_VALUE`, where
    no path is placed: `_unvouched_directory` leaves every program in the command to the rules,
    as after `cd "$d"` (#118). `cd ./sub` is the spelling `CDPATH` never redirects.
    """
    if inherited is not None:
        bases, shell_bases = list(inherited.bases), list(inherited.shell_bases)
        run_bases = list(inherited.run_bases)
    else:
        bases = _session_bases()
        shell_bases = list(bases)
        run_bases = _run_bases()
    for segment in segments:
        for target in _directory_targets(segment, parts):
            spellings = _spellings(target, values, shell_bases)
            placed = _spellings(target, values, shell_bases, before=False)
            bases = list(dict.fromkeys(_and_moved(bases, placed) + _cdpath_redirects(placed)))
            # `$PWD` is where the shell is, one of the run bases, and not the project as well
            run_placed = _spellings(target, values, run_bases, before=False)
            run_bases = list(
                dict.fromkeys(_and_moved(run_bases, run_placed) + _cdpath_redirects(run_placed))
            )
            moved = [
                placement
                for path in spellings
                for base in shell_bases + ([_home()] if _searches_cdpath(path) else [])
                for placement in _placements(base, path)
            ]
            added = [base for base in dict.fromkeys(moved) if base not in shell_bases]
            if len(shell_bases) + len(added) > MAX_WORKING_DIRECTORIES:
                raise NotReadOnly(f"more working directories than this module reads: {target}")
            for base in added:
                if UNREAD_VALUE not in base and _names_a_credential(
                    base, tilde=False, bases=[], live_glob=False
                ):
                    raise NotReadOnly(f"cd into a credential store, through CDPATH: {target}")
            shell_bases += added
    return bases, shell_bases, run_bases


def _cdpath_redirects(placed: list[str]) -> list[str]:
    """Where `CDPATH` may take a `cd` to each of ``placed``: below `UNREAD_VALUE`, as anywhere.

    Each starts with `UNREAD_VALUE`, where every other base is absolute, which is how
    `_unvouched_directory` tells it.
    """
    return [_joined(UNREAD_VALUE, path) for path in placed if _searches_cdpath(path)]


def _and_moved(bases: list[str], placed: list[str]) -> list[str]:
    """``bases``, and each of them joined to each path a `cd` target is placed at, once each."""
    moved = [
        placement for path in placed for base in bases for placement in _placements(base, path)
    ]
    return list(dict.fromkeys(bases + moved))


def _placements(base: str, path: str) -> list[str]:
    """Where a `cd` to ``path`` from ``base`` may land: both readings of a `..` after a link.

    `cd -L`, the default, drops the link's own name, as `_joined` does. `cd -P`, or a startup
    file's `set -P` or zsh's `chase_links` or `chase_dots`, climbs from where the link leads, as
    the kernel does: `_joined_physically`.
    """
    return list(dict.fromkeys([_joined(base, path), _joined_physically(base, path)]))


def _session_bases() -> list[str]:
    """The directories a command starts in: the project, and the session's working directory."""
    bases = [str(REPO_ROOT)]
    if _SESSION_CWD and os.path.isabs(_SESSION_CWD) and bases[0] != _SESSION_CWD:
        bases.append(_SESSION_CWD)
    return bases


def _run_bases() -> list[str]:
    """The directory a command runs in: the session's working directory, the shell's.

    The last of `_session_bases`, so that both read the payload's ``cwd`` by one rule. The
    project stands in for it only when the payload gives none: a relative word has to be
    in scope from each of `_session_bases`, but a program runs in one directory, which is what
    `_check_git_remote_reach` asks git from (#75).
    """
    return _session_bases()[-1:]


def _unvouched_directory(bases: list[str], scope: _ReadScope) -> str | None:
    """A directory the shell may move to that the read scope doesn't vouch for, or None.

    A program reads where it runs with no operand to say so: `grep -r` with no file reads the
    whole directory, and `git status` runs the `core.fsmonitor` of the repository it is in. So
    every program after such a `cd` or `pushd` runs somewhere this module didn't read, as after
    `pushd ~`, `pushd ..`, `pushd "$d"` and `pushd -`. The directories a command starts in are
    the session's, which it doesn't judge: what the repository there has git run is
    `_check_git_repository`'s to read.

    A directory `CDPATH` may take a `cd` to, `_cdpath_redirects`, is shown below `$CDPATH`, with
    the spelling `CDPATH` never redirects.
    """
    session = _session_bases()
    for base in bases:
        if base not in session and (UNREAD_VALUE in base or not _in_scope(base, scope)):
            if base.startswith(UNREAD_VALUE):
                return (
                    f"{_shown(base, first='$CDPATH')}, where CDPATH may take a cd; "
                    "a cd target spelled ./<dir> is never looked up in CDPATH"
                )
            return _shown(base)
    return None


def _shown(directory: str, *, first: str = "$") -> str:
    """``directory`` as a reason names it.

    Each value this module didn't read is `$`, but the first, which is ``first``, such as the
    `$CDPATH` a `cd` may be redirected below.
    """
    return directory.replace(UNREAD_VALUE, first, 1).replace(UNREAD_VALUE, "$")


def _check_where_it_runs(unvouched: str | None) -> None:
    """Leave a program to the rules where it may run in ``unvouched``, `_unvouched_directory`."""
    if unvouched is not None:
        raise NoOpinion(f"runs in a directory this module can't vouch for: {unvouched}")


def _check_where_git_runs(scope: _ReadScope | None) -> None:
    """`_check_where_it_runs` for git, and for `gh`, which runs git there to find its repository.

    In git's scope (`_for_git`): git runs what the config of the repository it stands in names,
    which a grant vouches for only where that config is in the roots.
    """
    if scope is not None:
        _check_where_it_runs(_unvouched_directory(scope.bases, _for_git(scope)))


def _searches_cdpath(target: str) -> bool:
    """Whether `cd` looks ``target`` up in `CDPATH`: unless it starts with `/`, `./` or `../`."""
    return not target.startswith(("/", "./", "../", UNREAD_VALUE)) and target not in (".", "..")


def _joined(base: str, path: str) -> str:
    """``path`` from ``base``, normalized.

    Not where it holds a value this module didn't read, whose `..` climbs out of the value
    rather than cancel it.
    """
    joined = os.path.join(base, path)
    return joined if UNREAD_VALUE in joined else os.path.normpath(joined)


def _joined_physically(base: str, path: str) -> str:
    """``path`` from ``base``, where the kernel lands.

    As `_joined` puts it, unless a `..` there follows a link, which the kernel climbs from where
    the link leads, as `_resolutions` does. Such a path is left as given, for each reader to
    resolve as the kernel does: `_in_scope` reads it both ways, and git, given it as ``-C``,
    lands where the kernel does. Where both readings land in the same place, `_joined`'s
    spelling is the one kept.
    """
    joined = os.path.join(base, path)
    normal = _joined(base, path)
    if UNREAD_VALUE in joined or ".." not in joined.split(os.sep):
        return normal
    try:
        apart = _resolutions(joined) != _resolutions(normal)
    except OSError:
        apart = True  # more links the command makes than this module follows
    return joined if apart else normal


def _refuse_credential_paths(
    reduced: str, parts: list[tuple[str, str]], state: _ShellState
) -> None:
    """Layer B: refuse the command if any word in it names a credential store.

    Reads the reduced command, its redirections included, so a `< ~/.ssh/id_rsa` target is a
    word here like any other. Every word of every segment is checked, whichever program it
    belongs to, because the operator tier never sees what a word *opens*. A relative word is
    read from each directory the shell may be in, `CDPATH` included, and each one a program's
    `DIRECTORY_OPTIONS` names; and each word as each of its `_spellings`.

    A wildcard the shell expands, followed by a `..`, can land anywhere, credential stores
    included, and is refused for that. Only a live wildcard counts: a quoted one is the
    program's pattern, as in `sed 's|.*/../||'`. Each path a wildcard matches is read as well,
    `_refuse_wildcard_credentials`, wherever the shell expands one: `_globbed`.
    """
    lines = [_tokenize(line) for line in reduced.split("\n")]
    bases = list(state.shell_bases)
    for tokens in lines:
        for directory in _program_directories(tokens, parts):
            bases += _changed_directories(directory, state.values, state.shell_bases)
    bases = list(dict.fromkeys(bases))
    if len(bases) > MAX_WORKING_DIRECTORIES:
        raise NotReadOnly("more working directories than this module reads, with each -C")
    for tokens in lines:
        for token in tokens:
            if set(token) <= PUNCTUATION_CHARS:
                continue
            word = _expand(token, parts)
            live_glob = _carries_live_glob(token)
            if live_glob and _glob_may_climb(word, dot_components=False):
                raise NotReadOnly(f"a glob that climbs past its wildcard can land anywhere: {word}")
            # A tilde as each shell expands it, `_tilde_readings`: a quoted `'~/x'` is the
            # literal path it spells, and `~"/x"` is that to bash and the home directory's `x` to
            # zsh. A redirection's target is read after its operator. The word as spelled is read
            # too, its leading `~` as `_names_a_credential` reads it, which reads `~name` as the
            # home directory of a user `name`, where there is one. Each is a pattern too, in which
            # a quote's glob characters are literal: `_glob_word`.
            operator = REDIRECTION_PREFIX.match(token)
            prefix = operator.group(0) if operator else ""
            target = token[len(prefix) :]
            readings = [(_glob_word(token, parts), target.startswith("~") or bool(prefix))] + [
                (prefix + reading, False) for reading in _tilde_readings(target, parts, marked=True)
            ]
            # A name a glob or `$(ls)` list binds is each path it gives, and as unread too, as is
            # an assignment's value that holds a wildcard: `_credential_values`
            values = _credential_values(state)
            for reading, tilde in readings:
                for marked in _spellings(reading, values, state.shell_bases, picks=True):
                    unpicked, picked = _unpicked(marked)
                    # Each field the shell splits it into is a word. A tilde starts the whole
                    # word, and its first field, which is the whole word where there's no other
                    for index, pattern in enumerate(_fields(token, unpicked)):
                        spelled = _plain(pattern)
                        globbed = picked or _globbed(token, spelled)
                        starts = tilde and index <= 1
                        if _names_a_credential(
                            spelled, tilde=starts, bases=bases, live_glob=globbed
                        ):
                            raise NotReadOnly(f"names a credential store: {word}")
                        # And a path glued to an option or after an `@`, which no word spells
                        # alone
                        for glued in _glued_paths(REDIRECTION_PREFIX.sub("", spelled)):
                            if _names_a_credential(
                                glued, tilde=False, bases=bases, live_glob=globbed
                            ):
                                raise NotReadOnly(f"names a credential store: {word}")
                        if globbed:
                            _refuse_wildcard_credentials(pattern, tilde=starts, bases=bases)
                        # A list's `PICKED` value is a path the shell matched there, which it
                        # glues whole where the word puts it: `--file=$f/k/id_rsa` is
                        # `--file=d1/k/id_rsa`, though no name starts with `--file=`
                        if picked:
                            for piece, piece_tilde in _glued_pieces(pattern):
                                _refuse_wildcard_credentials(piece, tilde=piece_tilde, bases=bases)


def _glued_pieces(pattern: str) -> list[tuple[str, bool]]:
    """Each path ``pattern``, a word `_glob_word` built, glues to an option, and its tilde reading.

    `_glued_paths`', and the text after an `=`, read with its tilde and without, as
    `_names_a_credential` reads `--file=y`. A quote's `GLOB_LITERAL` marks stand only in front of
    `GLOB_CHARACTERS`, which end a short-option cluster, so the pieces start where the word's do.
    """
    text = REDIRECTION_PREFIX.sub("", pattern)
    pieces = [(piece, False) for piece in _glued_paths(text)]
    if "=" in text and not text.startswith(("/", "~", "$", UNREAD_VALUE)):
        value = text.split("=", 1)[1]
        pieces += [(value, True), (value, False)]
    return pieces


# The letters and digits of a short-option cluster that starts a word, as `-hf` in `-hf/x`
SHORT_OPTION_CLUSTER = re.compile(r"-[A-Za-z0-9]*")

# The longest cluster `_glued_paths` reads: past it, a word is refused rather than read at each
# of its letters
MAX_GLUED_CLUSTER = 64


def _glued_paths(text: str) -> list[str]:
    """The paths a program may open from ``text``, a word, other than the word itself.

    A short option's value attached to it, which can start after any letter of the cluster, as
    `-T<path>` and `-hf<path>` do; and a file a leading `@` names, as curl reads it for `-d`,
    `--data-binary` and `-F`: `@<path>`, `-d@<path>` and `name=@<path>`. A path after a long
    option's `=` is read by `_names_a_credential`.
    """
    paths: list[str] = []
    if text.startswith("@"):
        paths.append(text[1:])
    _, equals, value = text.partition("=")
    if equals and value.startswith("@"):
        paths.append(value[1:])
    if text.startswith("-") and not text.startswith("--"):
        end = SHORT_OPTION_CLUSTER.match(text).end()
        if end > MAX_GLUED_CLUSTER:
            raise NotReadOnly(f"a short-option cluster too long to read: {text[:end]}")
        for start in range(2, min(end, len(text) - 1) + 1):
            paths.append(text[start:])
            if text[start] == "@":
                paths.append(text[start + 1 :])
    return [path for path in paths if path]


def _refuse_wildcard_credentials(spelled: str, *, tilde: bool, bases: list[str]) -> None:
    """Layer B, for each path a wildcard the shell expands in ``spelled`` reaches (#54).

    ``spelled`` is a pattern `_glob_word` built. Each path it matches is read as the literal path
    it is, through its links, so `k*/id_rsa` is refused where `k` leads to `~/.ssh`, as
    `k/id_rsa` is. The whole word is matched, as the shell matches it: `--file=k*` matches a name
    that starts with `--file=`. A pattern that can match at any depth, as `**` can, reaches each
    link below its literal directory, and is refused where one leads to a store or to a directory
    that holds one, as for a reader that follows links: `_wildcard_reach`. A value this module
    didn't read is any name below what the wildcard in front of it matches,
    `_refuse_a_wildcard_before_an_unread_value`, and the text after it is
    `_below_an_unread_value`'s.
    """
    text = REDIRECTION_PREFIX.sub("", spelled)
    patterns = [_expand_home(text, tilde=tilde)]
    # bash reads `~name` as the home directory of the user `name`, and as the text it is when
    # there is none, which `_expand_home` reads as `UNREAD_VALUE`
    if tilde and text.startswith("~") and _tilde_expansion(text) is None:
        patterns.append(os.path.expanduser(text))
    roots = _credential_roots()
    stores = [os.path.realpath(store) for store in roots]
    shown = _plain(spelled)
    for pattern in dict.fromkeys(patterns):
        if UNREAD_VALUE in pattern:
            _refuse_a_wildcard_before_an_unread_value(pattern, bases, stores, shown)
            continue
        matches, links = _wildcard_reach(pattern, bases)
        for match in matches:
            try:
                in_a_store = _in_a_store(match, roots)
            except (OSError, ValueError):
                in_a_store = True  # cannot be resolved, and this is the layer that refuses outright
            if in_a_store:
                raise NotReadOnly(f"a wildcard matches a credential store: {shown} is {match}")
        for link, target in links:
            if _leads_to_a_store(target, stores):
                raise NotReadOnly(
                    f"a wildcard reaches a credential store through the link {link}: {target}"
                )


def _leads_to_a_store(target: str, stores: list[str]) -> bool:
    """Whether a link that leads to ``target`` leads into a credential store, or to one's parent.

    A directory that holds a store, as `~` does, is one for a read that follows the link down.
    ``stores`` are the `_credential_roots`, each where it resolves.
    """
    return _names_a_credential(target, tilde=False, bases=[], live_glob=False) or any(
        _is_under(store, target) for store in stores
    )


def _refuse_a_wildcard_before_an_unread_value(
    pattern: str, bases: list[str], stores: list[str], shown: str
) -> None:
    """Layer B, for a wildcard in the components in front of a value this module didn't read.

    The value can be any name below each directory they match: with `d1/k -> ~/.ssh`, `cat
    d1*/k/$g` reads `~/.ssh/id_rsa` where `$g` is `id_rsa`. So a match that leads into a store,
    or to a directory that holds one, refuses the command, as `_names_a_credential` refuses a
    literal part that is a store's or its parent's. Text glued in front of the value is part of
    its component, and a value that spells a `/` or a `..` itself is the residual of any value
    this module didn't read.
    """
    head = pattern.split(UNREAD_VALUE, 1)[0]
    directory = head.rpartition("/")[0] if "/" in head else ""
    if not GLOB_SPECIAL.search(directory):
        return  # a literal part, `_names_a_credential`'s
    matches, links = _wildcard_reach(directory, bases)
    for match in matches:
        try:
            targets = _resolutions(match)
        except (OSError, ValueError):
            raise NotReadOnly(f"a path this module can't resolve: {match}") from None
        for target in targets:
            if _leads_to_a_store(target, stores):
                raise NotReadOnly(
                    f"a wildcard in front of a value this module didn't read reaches a credential "
                    f"store: {_shown(shown)}, through {match}"
                )
    for link, target in links:
        if _leads_to_a_store(target, stores):
            raise NotReadOnly(
                f"a wildcard reaches a credential store through the link {link}: {target}"
            )


# What the shell splits an unquoted value at, with the default `IFS`, and then matches against the
# directory: a name that holds one is more than one path, or another one. With the wildcards,
# bash's `extglob` groups, and what zsh rewrites in a value with `GLOB_SUBST`, which a startup
# file can set: a `~`, the operators of `EXTENDED_GLOB`, and a `\` that quotes the next character.
SPLIT_OR_GLOBBED = FIELD_SEPARATORS | frozenset("*?[(|^#<>~\\")


def _refuse_picks_the_shell_splits(
    segments: list[list[str]], parts: list[tuple[str, str]], state: _ShellState
) -> None:
    """Layer B, for a name a glob or `$(ls)` list gives that the shell reads as another path.

    bash splits an unquoted `$(ls)` in the list, and an unquoted `$f` where it is used, at a
    blank, and matches each piece that holds a wildcard against the directory: with a file `x k`,
    `for f in x*; do cat $f/id_rsa; done` reads `k/id_rsa`; and zsh with `GLOB_SUBST` reads a
    file `~` as the home directory. `PICKED` reads each name whole, so a name that holds such a
    character, `SPLIT_OR_GLOBBED`, refuses the command outright: one a `$(ls)` lists, and one a
    glob matches where the command uses the name unquoted, in a substitution's body included. A
    glob that can match at any depth, as `**` can, gives each name below its literal directory,
    `_names_a_pattern_gives`. A glob is each list word `_loop_value_shapes` reads as one, an
    operator of zsh's `EXTENDED_GLOB` included: `for f in ^z` gives `x ..` too.

    Each such word of each header is read, wherever the header stands, `_loop_headers`, and
    however many times its name is bound, since the check only adds a name to refuse.
    """
    unquoted: set[str] | None = None
    bases = [base for base in state.shell_bases if UNREAD_VALUE not in base]
    for segment in segments:
        for header_names, words in _loop_headers(segment):
            bound = [_expand(token, parts) for token in header_names]
            for word in words:
                shapes = _loop_value_shapes(word, parts)
                if shapes is None or not any(PICKED in shape for shape in shapes):
                    continue  # no glob or listing, or one the read scope doesn't resolve
                whole = PLACEHOLDER.fullmatch(word)
                names: list[str] = []
                if whole is not None and parts[int(whole.group(1))][0] == SUBSTITUTION:
                    listing = LISTING_BODY.match(parts[int(whole.group(1))][1])
                    directory = (listing.group(1) if listing else None) or "."
                    for base in bases if listing else []:
                        names += _directory_names(os.path.join(base, directory))
                else:
                    if unquoted is None:
                        unquoted = _names_used_unquoted(segments, parts)
                    if not unquoted.intersection(bound):
                        continue
                    # Each pattern the read scope reads it as, its tildes expanded: a list that
                    # starts with `~` gives the paths below the home directory
                    for pattern in _tilde_readings(word, parts, marked=True):
                        names += _names_a_pattern_gives(pattern, bases)
                for entry in names:
                    if SPLIT_OR_GLOBBED & set(entry):
                        raise NotReadOnly(
                            f"the shell splits or matches again a name ${bound[-1]} takes: {entry}"
                        )


def _names_a_pattern_gives(pattern: str, bases: list[str]) -> list[str]:
    """The text each path ``pattern`` matches puts in a word, from each of ``bases``.

    A relative match is the part after its base and the `/` that follows it, which a base of `/`
    ends with; an absolute one is whole. A pattern `GLOB_AT_ANY_DEPTH` holds is its literal
    directory and each entry name below it, at any depth, which a walk finds as for a reader that
    follows links: `**` gives `x ..` from a file of that name anywhere below. Raises
    `NotReadOnly` past `MAX_WALKED_ENTRIES`.
    """
    if not GLOB_AT_ANY_DEPTH.search(pattern):
        return [
            match if pattern.startswith("/") else match[len(base.rstrip("/")) + 1 :]
            for base in (["/"] if pattern.startswith("/") else bases)
            for match in _glob_matches(pattern, [base])
        ]
    directory = _literal_directory(pattern)
    if directory.startswith("/"):
        roots = [directory]
    else:
        roots = [base if directory == "." else os.path.join(base, directory) for base in bases]
    names = [directory]
    seen: set[str] = set()

    def visit(_directory: str, real: str) -> bool:
        if real in seen:
            return False
        seen.add(real)
        return True

    try:
        for _, _, entries in _walk_directories(roots, 0, visit, lambda _: True):
            names += [name for name, _, _ in entries]
    except _WalkTooLargeError:
        raise NotReadOnly(
            f"a wildcard that matches below more than {MAX_WALKED_ENTRIES} entries"
        ) from None
    except _WalkUnresolvableError as error:
        raise NotReadOnly(str(error)) from None
    return names


def _names_used_unquoted(segments: list[list[str]], parts: list[tuple[str, str]]) -> set[str]:
    """Each name an unquoted expansion in these segments uses, or one in a substitution's body.

    A body is read whole, its quoted expansions included, which errs toward more names.
    """
    names = {
        match.group(1)
        for segment in segments
        for word in segment
        for match in UNQUOTED_EXPANSION.finditer(PLACEHOLDER.sub("", word))
    }
    for kind, value in parts:
        if kind in RUNS_A_COMMAND:
            names |= {match.group(1) for match in UNQUOTED_EXPANSION.finditer(value)}
    return names


class _ReadScope:
    """Where a reader may read from, and what is known about the command's variables."""

    __slots__ = (
        "assigned",
        "backgrounds",
        "bases",
        "git",
        "git_runs",
        "grants",
        "loop_values",
        "roots",
        "run_bases",
        "settings",
        "spells_escape",
    )

    def __init__(
        self,
        roots: list[str],
        bases: list[str],
        assigned: dict[str, str],
        loop_values: dict[str, list[str]],
        *,
        run_bases: list[str],
        spells_escape: bool = False,
        settings: tuple[list[dict], bool] | None = None,
        backgrounds: bool = False,
        grants: _ReadGrants | None = NO_READ_GRANTS,
    ) -> None:
        self.roots = roots
        # What `Read()` allow rules add to ``roots``, and None for the settings', which
        # `_scope_grants` reads only once a path outside the roots is asked about
        self.grants = grants
        # Whether the scope is git's, under which a grant vouches only for a path whose
        # repository's config the scope holds without it: `_for_git`
        self.git = False
        self.bases = bases
        # The directories a program may run in: the session's working directory and each `cd`
        # target from it, and a directory below `UNREAD_VALUE` for a target `CDPATH` may
        # redirect; see `_working_directories`. No default: `bases` would put the project back,
        # where the session's working directory is another (#75)
        self.run_bases = run_bases
        # Each value as the command assigns it, the blanks at its edges included, which `_fields`
        # splits an unquoted use at and a quoted one keeps in the path
        self.assigned = assigned
        self.loop_values = loop_values
        # Whether any word of the command spells a terminal escape, which makes every value
        # `echo` or `printf` expands one that may carry it; see `TERMINAL_CONTROL_BYTE`.
        self.spells_escape = spells_escape
        # What git said when asked, once per command however many git calls it makes; see
        # `_run_git`
        self.git_runs: dict[tuple[str, ...], tuple[int, str] | None] = {}
        # The project's settings, which list the hosts `curl` may GET; see `_curl_sites`
        self.settings = settings
        # Whether the shell may not wait for the command, which `curl` may not be part of; see
        # `_ShellState`
        self.backgrounds = backgrounds


def _in_scope(absolute: str, scope: _ReadScope) -> bool:
    try:
        return _in_scope_unguarded(absolute, scope)
    except (OSError, ValueError):
        return False  # a path that cannot be resolved is not one to vouch for


def _in_scope_unguarded(absolute: str, scope: _ReadScope) -> bool:
    normal = os.path.normpath(absolute)
    if normal in DEVICE_READS:
        return True
    if _in_scratchpad(absolute):
        return True
    # Resolved as given, not as `normpath` reads it: the kernel resolves a link before the `..`
    # after it, so `l/../x` is the `x` beside where `l` leads, and `realpath` does the same.
    # The scratchpad's check above is given the path as it is for the same reason.
    resolutions = _resolutions(absolute)
    return all(
        any(_is_under(normal, root) and _is_under(resolved, root) for root in scope.roots)
        or (
            (not scope.git or _git_config_trusted(resolved, scope))
            and _scope_grants(scope).cover(absolute, resolved)
        )
        for resolved in resolutions
    )


def _in_scratchpad(absolute: str) -> bool:
    """Whether ``absolute`` is in this session's scratchpad, by its path and where it leads.

    The scratchpad holds a path as a root does, by the path: ``absolute`` is the text the program
    gets, which the callers have already expanded, so `<scratch>/HEAD~1` and `<scratch>/a b` are
    the files they name. `SCRATCH_COMPONENT`'s characters are for the redirection, which reads
    the command's own text. A directory below a value this module didn't read is none to place
    a path in: `UNREAD_VALUE`, #72.
    """
    scratch = _scratch_root()
    normal = os.path.normpath(absolute)
    return (
        scratch is not None
        and _is_under(normal, scratch)
        and UNREAD_VALUE not in normal
        and _resolves_into_scratch(absolute)
    )


def _for_git(scope: _ReadScope) -> _ReadScope:
    """``scope``, as git's: a grant vouches only where `_git_config_trusted` says."""
    git = copy.copy(scope)
    git.git = True
    return git


def _git_config_trusted(path: str, scope: _ReadScope) -> bool:
    """Whether git, in ``path`` or reading it, takes its config only from the scope's roots.

    That is ``scope`` without its ``Read()`` grants. A grant is a read, and git runs what its
    repository's config names: `core.fsmonitor` on `status`, `diff.external` on `diff`,
    `gpg.program` on a `log` that shows signatures. So under a grant git is vouched for only in a
    repository whose git directory and common directory, where that config is, are in the scope
    without grants: a worktree of the project's own repository in another session's scratchpad is, a
    repository unpacked in a granted directory isn't. Its objects are then ones git already reads
    for the project, so that a deny rule's path in its history is no new read.

    The repository is the one git finds from ``path`` up (`_git_dir_at`); none is no config to
    read. `GIT_DIR` or `GIT_WORK_TREE` in the environment puts it anywhere, and so is not trusted.
    Nor is git in a command that makes a link (`_PLANNED_LINKS`): it may be the `.git`, `HEAD` or
    `commondir` git reads, which isn't on the disk yet for this module to read. A pointer is
    placed as git places it, a link before the `..` after it, which `_in_scope` resolves.
    """
    if os.environ.get("GIT_DIR") or os.environ.get("GIT_WORK_TREE") or _PLANNED_LINKS:
        return False
    directory = path if os.path.isdir(path) else os.path.dirname(path)
    while (git_dir := _git_dir_at(directory)) is None:
        parent = os.path.dirname(directory)
        if parent == directory:
            return True
        directory = parent
    if not git_dir:
        return False
    common = git_dir
    if os.path.lexists(os.path.join(git_dir, "commondir")):
        line = _git_pointer(Path(git_dir, "commondir"))
        if line is None:
            return False
        common = os.path.join(git_dir, line)
    trusted = copy.copy(scope)
    trusted.grants, trusted.git = NO_READ_GRANTS, False
    return _in_scope(git_dir, trusted) and _in_scope(common, trusted)


def _git_dir_at(directory: str) -> str | None:
    """The git directory git may find in ``directory``, None for none, and "" for one it can't read.

    Its `.git` directory, the one its `.git` file names, or ``directory`` itself where it holds a
    `HEAD`, as a bare repository or a worktree's git directory does. git decides by what `HEAD`
    holds, a link into `refs/` included, and by the `objects` and `refs` of the common directory
    `commondir` names: any `HEAD` is one here, which only costs a prompt where git disagrees.
    """
    dot_git = os.path.join(directory, ".git")
    if os.path.isdir(dot_git):
        return dot_git
    if os.path.lexists(dot_git):
        line = _git_pointer(Path(dot_git))
        if line is None or not line.startswith("gitdir:"):
            return ""
        return os.path.join(directory, line[len("gitdir:") :].strip())
    if os.path.lexists(os.path.join(directory, "HEAD")):
        return directory
    return None


VARIABLE_REFERENCE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)")


def _resolve_variables(text: str, scope: _ReadScope) -> list[str] | None:
    """Every text this word can become, or None when one reference cannot be resolved.

    `$HOME`, a name assigned a literal value in this command, and a `for` variable whose list
    is all literals are resolved; `${x%%:*}`, `$1`, a `read` variable and every other form
    are not. The fan-out is capped, because a word built from three loop variables of twenty
    values each is not something to enumerate on every Bash call.
    """
    texts = [text]
    for _ in range(8):
        if not any("$" in candidate for candidate in texts):
            return texts
        expanded: list[str] = []
        for candidate in texts:
            match = VARIABLE_REFERENCE.search(candidate)
            if match is None:
                return None  # a `$` in some other form
            name = match.group(1) or match.group(2)
            if name == "HOME":
                values = [_home()]
            elif name in scope.assigned:
                values = [scope.assigned[name]]
            elif name in scope.loop_values:
                values = scope.loop_values[name]
            else:
                return None
            expanded.extend(
                candidate[: match.start()] + value + candidate[match.end() :] for value in values
            )
        if len(expanded) > 64:
            return None
        texts = expanded
    return None


def _read_scope_problem(
    token: str, text: str, parts: list[tuple[str, str]], scope: _ReadScope, start: int = 0
) -> str | None:
    """Why a reader's file operand is not in scope, or None when it is.

    The operand is ``text`` from ``start``, where a path attached to its flag begins, and
    ``token`` the whole word, which `_check_read_scope` has checked spells the flag out: a tilde is
    read where each shell expands it in the word, `_tilde_readings`, and each reading measured.
    """
    path = text[start:]
    cut = token[start:]
    whole = PLACEHOLDER.fullmatch(cut)
    if whole is not None and parts[int(whole.group(1))][0] == PROCESS_SUBSTITUTION:
        return None  # `<(...)`: a pipe whose body was classified, not a path on disk
    if path == "-":
        return None
    if SUBSTITUTION_MARKER in path:
        return "a path produced by a command"
    # Each reading of the word's tildes as a pattern too, in which a quote's glob characters are
    # literal: `_tilde_readings` with their marks
    for reading in _tilde_readings(token, parts, marked=True):
        if reading[:start] != text[:start]:
            return f"a file flag a tilde rewrites: {text}"
        problem = _reading_scope_problem(reading[start:], path, scope, token=cut)
        if problem is not None:
            return problem
    return None


def _reading_scope_problem(text: str, path: str, scope: _ReadScope, *, token: str) -> str | None:
    """Why ``text``, a reading of the file operand ``path``, is not in scope, or None when it is.

    ``text`` is a pattern `_glob_word` built, of the operand's word ``token``.
    """
    if UNREAD_VALUE in text:
        return f"a path in a directory the shell picks: {path}"
    candidates = _resolve_variables(text, scope)
    if candidates is None:
        return "a path this module cannot resolve"
    # A value a glob or `$(ls)` list gave is matched, quoted or not, as the paths it can be; and
    # each field the shell splits an unquoted expansion into is a path of its own
    fields = [
        (field, picked)
        for unpicked, picked in map(_unpicked, candidates)
        for field in _fields(token, unpicked)
    ]
    for spelled, picked in fields:
        candidate = _expand_home(_plain(spelled), tilde=False)
        if picked or _globbed(token, candidate):
            if _glob_may_climb(candidate):
                return f"a glob that may climb out of its directory: {candidate}"
            # Each path it matches, through its links, as a literal path is measured (#54)
            pattern = _expand_home(spelled, tilde=False)
            matches, links = _wildcard_reach(pattern, scope.bases)
            for match in matches:
                if not _in_scope(match, scope):
                    return f"outside the working directories: {candidate} matches {match}"
            for link, _ in links:
                if not _in_scope(link, scope):
                    return f"outside the working directories: {candidate} reaches the link {link}"
            # And the directory the glob runs in, which a match is below
            candidate = _literal_directory(pattern)
        absolutes = (
            [candidate]
            if candidate.startswith("/")
            else [os.path.join(base, candidate) for base in scope.bases]
        )
        for absolute in absolutes:
            if not _in_scope(absolute, scope):
                return f"outside the working directories: {candidate}"
    return None


# How each known reader takes its arguments.
# - `pattern` is a first operand that is a pattern, script or filter rather than a file -- unless
#   a flag in `script_flags` supplied it
# - `values` take a following argument that is not a file
# - `files` take a following argument that is a file
# - `file_lists` take a file that names the files to read, which the command never shows, so no path
#    is there to check: `sort --files0-from=list` prints whatever `list` names
# - `pairs` take two, of which the second is a file when the flag is in `pair_files`
# - `attached_values` take a value only when it is attached (`--color=auto`, `-w16`), so the word
#   after one is not its value
# - A flag missing from every set is treated as taking nothing, so its neighbour is checked as
#   a file, and so is a value attached to it with `=`: a mistake in this table costs a prompt,
#   never a skipped path
# - `no_bundles` marks a program whose single-dash options are whole words (`xxd -cols`),
#   not bundles of letters (`grep -rf`)
READER_SPECS = {
    "cat": {},
    "tac": {"values": {"-s", "--separator"}},
    "rev": {},
    "head": {"values": {"-n", "-c", "--lines", "--bytes"}},
    "tail": {"values": {"-n", "-c", "--lines", "--bytes", "-s", "--sleep-interval", "--pid"}},
    "grep": {
        "pattern": True,
        "script_flags": {"-e", "--regexp", "-f", "--file"},
        "values": {
            "-e",
            "--regexp",
            "-m",
            "--max-count",
            "-A",
            "-B",
            "-C",
            "--after-context",
            "--before-context",
            "--include",
            "--exclude",
            "--exclude-dir",
            "--label",
            "-d",
            "-D",
            "--devices",
            "--directories",
            "--binary-files",
        },
        # GNU grep takes the next word for `--context` and `--group-separator`, but macOS's grep
        # takes a `--context` value only after `=`, and the ugrep that Claude Code's `grep`
        # function runs a `--group-separator` one, so the word after either may be a file
        "attached_values": {"--color", "--colour", "--context", "--group-separator"},
        "files": {"-f", "--file", "--exclude-from"},
    },
    "sed": {
        "pattern": True,
        "script_flags": {"-e", "--expression", "-f", "--file"},
        "values": {"-e", "--expression", "-l", "--line-length"},
        "files": {"-f", "--file"},
    },
    "awk": {
        "pattern": True,
        "script_flags": {"-f", "--file"},
        "values": {"-v", "-F", "--assign", "--field-separator"},
        "files": {"-f", "--file"},
    },
    "jq": {
        "pattern": True,
        "script_flags": {"-f", "--from-file"},
        "values": {"--indent"},
        "files": {"-f", "--from-file", "-L"},
        "pairs": {"--arg", "--argjson", "--slurpfile", "--rawfile"},
        "pair_files": {"--slurpfile", "--rawfile"},
        "positional_stop": {"--args", "--jsonargs"},
    },
    "wc": {"files": {"--files0-from"}, "file_lists": {"--files0-from"}},
    "sort": {
        "values": {
            "-k",
            "--key",
            "-t",
            "--field-separator",
            "-S",
            "--buffer-size",
            "-T",
            "--temporary-directory",
            "--parallel",
            "--batch-size",
        },
        "files": {"--files0-from"},
        "file_lists": {"--files0-from"},
    },
    "uniq": {"values": {"-f", "-s", "-w", "--skip-fields", "--skip-chars", "--check-chars"}},
    "cut": {
        "values": {
            "-f",
            "-d",
            "-c",
            "-b",
            "--fields",
            "--delimiter",
            "--characters",
            "--bytes",
            "--output-delimiter",
        }
    },
    "diff": {
        "values": {
            "-U",
            "-C",
            "--label",
            "-I",
            "--ignore-matching-lines",
            "-x",
            "--exclude",
            "-W",
            "--width",
        },
        "attached_values": {"--unified", "--context"},
        "files": {"-X", "--exclude-from", "--from-file", "--to-file"},
    },
    "cmp": {"values": {"-i", "--ignore-initial", "-n", "--bytes"}},
    "comm": {"values": {"--output-delimiter"}},
    "join": {"values": {"-1", "-2", "-j", "-t", "-o", "-e"}},
    "paste": {"values": {"-d", "--delimiters"}},
    "nl": {"values": {"-b", "-d", "-f", "-h", "-i", "-l", "-n", "-s", "-v", "-w"}},
    "od": {
        "values": {
            "-A",
            "-j",
            "-N",
            "-t",
            "--address-radix",
            "--skip-bytes",
            "--read-bytes",
            "--format",
        },
        "attached_values": {"-w", "--width"},
    },
    "xxd": {
        "values": {"-c", "-g", "-l", "-s", "-o", "-cols", "-len", "-seek"},
        "no_bundles": True,
    },
    "base64": {"values": {"-w", "--wrap", "-b", "--break"}, "files": {"-i"}},
    "md5sum": {},
    "sha1sum": {},
    "sha256sum": {},
    "shasum": {"values": {"-a", "--algorithm"}},
    "stat": {"values": {"-c", "--format", "--printf"}},
    "file": {
        "values": {"-F", "--separator", "-e", "--exclude", "-P", "--parameter"},
        "files": {"-m", "--magic-file", "-f", "--files-from"},
        "file_lists": {"-f", "--files-from"},
    },
    "du": {
        "values": {
            "-d",
            "--max-depth",
            "-B",
            "--block-size",
            "-t",
            "--threshold",
            "--exclude",
            "--time-style",
        },
        "files": {"--files0-from", "-X", "--exclude-from"},
        "file_lists": {"--files0-from"},
    },
    "ls": {
        "values": {
            "-I",
            "--ignore",
            "-w",
            "--width",
            "--format",
            "--sort",
            "--time",
            "-T",
            "--tabsize",
            "--block-size",
            "--hide",
            "--indicator-style",
            "--quoting-style",
            "--time-style",
        },
        "attached_values": {"--color"},
    },
    "column": {
        "values": {
            "-s",
            "-c",
            "-o",
            "-N",
            "-R",
            "-H",
            "-W",
            "--separator",
            "--output-separator",
            "--table-columns",
        }
    },
    "date": {
        "operands_are_not_files": True,
        "values": {"-d", "--date", "--rfc-3339"},
        "attached_values": {"-I", "--iso-8601"},
        "files": {"-r", "--reference", "-f", "--file"},
    },
}
READER_SPECS["egrep"] = READER_SPECS["fgrep"] = READER_SPECS["grep"]
READER_SPECS["gawk"] = READER_SPECS["awk"]


def _long_flag(name: str, listed: set[str], files: set[str]) -> str:
    """The listed flag that the long option ``name`` stands for, or ``name`` itself.

    ``getopt_long`` accepts any unambiguous prefix, so ``diff --from-f=X`` reads ``X`` as
    ``--from-file=X`` does. A prefix of several listed flags is ambiguous, and the program
    rejects it, but if one of them takes a file it is read as that one, so the path is checked
    either way.
    """
    if name in listed:
        return name
    candidates = sorted(flag for flag in listed if flag.startswith(name))
    for flag in candidates:
        if flag in files:
            return flag
    return candidates[0] if len(candidates) == 1 else name


def _short_flag(arg: str, takes_value: set[str], *, bundles: bool) -> tuple[str, int]:
    """The flag in the single-dash word ``arg`` that takes a value, and where that value starts.

    getopt reads ``-rfX`` as ``-r -f X``: the first letter that takes a value takes the rest of
    the word, or the next word when nothing is left, so the start is 0 then. A word with no
    such letter is a bundle of flags that take nothing, returned whole. Without ``bundles``
    only the first letter is read: ``xxd -ps`` is one option, not ``-p -s``.
    """
    if arg in takes_value:
        return arg, 0
    for position in range(1, len(arg) if bundles else 2):
        flag = "-" + arg[position]
        if flag in takes_value:
            rest = position + 1
            return flag, rest if rest < len(arg) else 0
    return arg, 0


def _file_operands(
    program: str, args: list[str], spec: dict | None = None, *, unlisted: bool = True
) -> list[tuple[int, int]]:
    """Where in `args` the words this reader will open as files are.

    Each entry is an index into `args`, and where the path starts in that word: past
    `--from-file=` or `-rf` when it is attached to its flag, 0 when the word is all path.
    Raises `NoOpinion` for a flag in `file_lists`, whose files no word names. `spec` is the
    reader's `READER_SPECS` entry, unless given. With `unlisted`, a value attached to a long flag
    the table lacks counts as a file too, as `--color=always`, so that the read scope checks it.
    """
    spec = READER_SPECS[program] if spec is None else spec
    values = spec.get("values", set())
    attached_values = spec.get("attached_values", set())
    files = spec.get("files", set())
    file_lists = spec.get("file_lists", set())
    pairs = spec.get("pairs", set())
    pair_files = spec.get("pair_files", set())
    script_flags = spec.get("script_flags", set())
    stop_flags = spec.get("positional_stop", set())
    operands_are_files = not spec.get("operands_are_not_files", False)
    bundles = not spec.get("no_bundles", False)
    listed = values | attached_values | files | pairs | script_flags | stop_flags

    found: list[tuple[int, int]] = []
    pattern_pending = bool(spec.get("pattern"))
    positional_stop = False
    options_done = False
    index = 0
    while index < len(args):
        arg = args[index]
        if not options_done and arg == "--":
            options_done = True
            index += 1
            continue
        if not options_done and arg.startswith("-") and arg != "-":
            if arg.startswith("--"):
                name, equals, _ = arg.partition("=")
                flag = _long_flag(name, listed, files)
                start = len(name) + 1 if equals else 0
                if start and flag not in listed:
                    if unlisted:
                        found.append((index, start))  # a value attached to a flag the table lacks
                    index += 1
                    continue
            else:
                flag, start = _short_flag(arg, values | attached_values | files, bundles=bundles)
            if flag in script_flags:
                pattern_pending = False
            if flag in stop_flags:
                positional_stop = True
            if flag in pairs:
                if flag in pair_files and index + 2 < len(args):
                    found.append((index + 2, 0))
                index += 3
                continue
            if flag in file_lists:
                raise NoOpinion(f"{program} {flag} reads the files another file names")
            if flag in files:
                if start:
                    found.append((index, start))
                    index += 1
                else:
                    if index + 1 < len(args):
                        found.append((index + 1, 0))
                    index += 2
                continue
            if flag in values and not start:
                index += 2
                continue
            index += 1
            continue
        if pattern_pending:
            pattern_pending = False
        elif operands_are_files and not positional_stop:
            found.append((index, 0))
        index += 1
    return found


# The readers that follow a link they meet while they recurse, and so read wherever it leads
# from a directory that is in scope: `grep -R x .` with `k -> ~/.ssh` in it prints the key (#63).
# `grep -r`, `rg`, `find`, `ls -R` and `du` without these follow only a link the command line
# names, which both layers resolve. Each with the spec its operands are read by, and:
# - `short` and `long`: the flags that make it follow; a long one by any prefix of at least
#   `long_prefix` letters, as getopt_long reads it
# - `recursive`: the flags it needs as well, unless it always recurses
# - `stop`: the long flags that stop it, `diff --no-dereference`
# - `default`: whether no operand is the working directory
# - `pattern_free`: the flags that leave no pattern operand, as `rg --files` does
RG_SPEC = {
    "pattern": True,
    "script_flags": {"-e", "--regexp", "-f", "--file", "--files", "--type-list"},
    "values": {
        "-A",
        "-B",
        "-C",
        "-E",
        "-M",
        "-T",
        "-d",
        "-e",
        "-f",
        "-g",
        "-j",
        "-m",
        "-r",
        "-t",
        "--after-context",
        "--before-context",
        "--color",
        "--colors",
        "--context",
        "--context-separator",
        "--dfa-size-limit",
        "--encoding",
        "--engine",
        "--field-context-separator",
        "--field-match-separator",
        "--file",
        "--glob",
        "--hostname-bin",
        "--hyperlink-format",
        "--iglob",
        "--ignore-file",
        "--max-columns",
        "--max-count",
        "--max-depth",
        "--max-filesize",
        "--path-separator",
        "--pre",
        "--pre-glob",
        "--regex-size-limit",
        "--regexp",
        "--replace",
        "--sort",
        "--sortr",
        "--threads",
        "--type",
        "--type-add",
        "--type-clear",
        "--type-not",
    },
}
LINK_FOLLOWERS = {
    "grep": {
        "spec": READER_SPECS["grep"],
        "short": "RS",  # `-S` is ugrep's, which Claude Code's `grep` runs: links to files
        "long": ("--dereference-recursive", "--dereference-files"),
        # `--der`: `--de` is ambiguous with `--devices` and `--directories`, `--der` is not
        "long_prefix": 5,
        "default": True,
    },
    "rg": {"spec": RG_SPEC, "short": "L", "long": ("--follow",), "default": True},
    "diff": {
        "spec": READER_SPECS["diff"],
        "follows_by_default": True,
        "stop": ("--no-dereference",),
        "long_prefix": 5,
    },
    "find": {"short": "L", "default": True},
    "ls": {
        "spec": READER_SPECS["ls"],
        "short": "L",
        "long": ("--dereference",),
        "recursive": ("R", "--recursive"),
        "default": True,
    },
    "du": {"spec": READER_SPECS["du"], "short": "L", "long": ("--dereference",), "default": True},
}
for _name in ("egrep", "fgrep", "ugrep", "ug"):
    LINK_FOLLOWERS[_name] = LINK_FOLLOWERS["grep"]

# Programs that hand the program after them operands no word of the command spells: from the
# input, or each file a search finds
OPERANDS_FROM_ELSEWHERE = frozenset({"find", "parallel", "xargs"})

# The most directory entries the walk for `LINK_FOLLOWERS` reads for one command. Past it, the
# command is refused outright: a link it didn't reach could lead into a credential store, and
# an operator's rule for the reader would approve it.
MAX_WALKED_ENTRIES = 50000


def _short_letters(word: str, values: set[str]) -> str:
    """The flag letters a single-dash ``word`` sets, up to the first that takes a value."""
    letters = ""
    for letter in word[1:]:
        letters += letter
        if "-" + letter in values:
            break
    return letters


def _follow_depth(program: str, args: list[str]) -> int | None:
    """How deep the reader `program` follows the links in its directory operands.

    None where it doesn't follow one, 0 where it follows them all the way down, and 1 where it
    reads only a directory's own entries, as `diff` without `-r` does.
    """
    follower = LINK_FOLLOWERS[program]
    spec = follower.get("spec", {})
    values = spec.get("values", set()) | spec.get("files", set())
    long_prefix = follower.get("long_prefix", 0)
    follows = recursive = False
    stopped = False
    always_recursive = "recursive" not in follower and program != "diff"

    def long_match(name: str, flags: tuple[str, ...]) -> bool:
        return any(
            name == flag or (long_prefix and len(name) >= long_prefix and flag.startswith(name))
            for flag in flags
        )

    expression = False
    for index, arg in enumerate(args):
        if arg == "--":
            break
        if program == "find":
            # Its options come before the paths; `-follow` is an expression anywhere after them
            if arg == "-follow":
                follows = True
            elif not expression and arg.startswith("-") and arg not in ("-H", "-L", "-P"):
                expression = True
            elif not expression and arg == "-L":
                follows = True
            continue
        if not arg.startswith("-") or arg == "-":
            continue
        if index and args[index - 1] in values:
            continue  # the value of the flag before it
        if arg.startswith("--"):
            name = arg.partition("=")[0]
            follows = follows or long_match(name, follower.get("long", ()))
            stopped = stopped or long_match(name, follower.get("stop", ()))
            recursive = recursive or long_match(name, follower.get("recursive", ("",))[1:])
            if program == "diff":
                recursive = recursive or long_match(name, ("--recursive",))
        else:
            letters = _short_letters(arg, values)
            follows = follows or any(letter in letters for letter in follower.get("short", ""))
            recursive = recursive or any(
                letter in letters for letter in follower.get("recursive", ("",))[0]
            )
            if program == "diff":
                recursive = recursive or "r" in letters
    if program == "diff":
        if stopped:
            return None
        return 0 if recursive else 1
    if not follows or not (always_recursive or recursive):
        return None
    return 0


def _follower_operands(program: str, args: list[str]) -> list[tuple[int, int]]:
    """Where in `args` the directories a `LINK_FOLLOWERS` reader reads are.

    As `_file_operands` gives them: an index, and where the path starts in that word, past
    `--from-file=` where it is attached to its flag, as diff's `--from-file=<dir>` is. Only for a
    flag its table lists as taking a file: a value attached to one it lacks, as diff's
    `--color=always`, names nothing the reader reads.
    """
    if program == "find":
        operands = []
        for index, arg in enumerate(args):
            if arg in ("-H", "-L", "-P"):
                continue
            if arg.startswith(("-", "(", "!")):
                break
            operands.append((index, 0))
        return operands
    spec = LINK_FOLLOWERS[program].get("spec", {})
    return _file_operands(program, args, spec, unlisted=False)


def _followed_links(
    program: str,
    args: list[str],
    tokens: list[str],
    parts: list[tuple[str, str]],
    bases: list[str],
    values: dict[str, list[str] | None],
    *,
    operands_elsewhere: bool = False,
) -> list[tuple[str, str]]:
    """Each link a `LINK_FOLLOWERS` reader follows in its directory operands, and where it leads.

    Each place it leads to is one of its `_resolutions`, and the links the command makes count,
    `_PLANNED_LINKS`. An operand is each of its `_spellings`, with ``values`` as `_known_values`
    reads them and the `PICKED` ones a glob or `$(ls)` list gives, and a wildcard the shell
    expands is each name it matches. An operand, or a working directory, below a value this
    module didn't read is the residual a recursive read of it is, as `grep -r x "$d"`: not
    walked. An operand attached to its flag, as `--from-file=<dir>`, is cut where
    `_check_read_scope` cuts it. Raises `NotReadOnly` for operands that come from elsewhere, as
    `xargs grep -R x` takes them, for one attached to a flag it can't cut there, and for a walk
    past `MAX_WALKED_ENTRIES`.

    The walk reads every entry, ignore files or not, and follows each link into where it leads
    as the reader does, so a link in a directory outside the project is found too.
    """
    depth = _follow_depth(program, args)
    if depth is None:
        return []
    if operands_elsewhere:
        raise NotReadOnly(f"{program} follows links below directories no word of the command names")
    operands = _follower_operands(program, args)
    directories: list[str] = []
    for index, start in operands:
        token, text = tokens[index], args[index]
        # A directory attached to its flag: the flag must be written out, so that the token can
        # be cut where the text is, as `_check_read_scope` cuts it
        if start and token[:start] != text[:start]:
            raise NotReadOnly(f"{program} follows links below a flag's value it can't cut: {text}")
        cut = token[start:]
        whole = PLACEHOLDER.fullmatch(cut)
        if whole is not None and parts[int(whole.group(1))][0] == PROCESS_SUBSTITUTION:
            continue  # `<(...)`: a pipe, not a directory
        # Each reading of the word's tildes, `_tilde_readings`, is a directory it may name, as a
        # pattern in which a quote's glob characters are literal. A wildcard is matched once the
        # shell has put each value in place: `d=a/b; ... "$d"/*`, and so is one a value puts
        # there, where the shell globs it, `_globbed`, and one a glob or `$(ls)` list gave,
        # `PICKED`; each field the shell splits a value into is an operand
        fields: list[tuple[str, bool]] = []
        for reading in _tilde_readings(token, parts, marked=True):
            if reading[:start] != text[:start]:
                raise NotReadOnly(f"{program} follows links below a flag a tilde rewrites: {text}")
            fields += [
                (field, picked)
                for unpicked, picked in map(
                    _unpicked, _spellings(reading[start:], values, bases, before=False, picks=True)
                )
                for field in _fields(cut, unpicked)
            ]
        for pattern, picked in fields:
            spelled = _plain(pattern)
            if not (picked or _globbed(cut, spelled)):
                directories.append(spelled)
                continue
            if UNREAD_VALUE in spelled:
                directories.append(spelled)  # the residual: see the docstring
                continue
            if GLOB_AT_ANY_DEPTH.search(pattern) and depth:
                depth = 0  # the literal directory holds the matches at any depth
            directories += _glob_matches(pattern, bases)
    # With no operand of its own, the reader reads `.`: a value attached to a flag, as grep's
    # `--file=<patterns>`, is none
    if not any(start == 0 for _, start in operands) and LINK_FOLLOWERS[program].get("default"):
        directories.append(".")
    roots: list[str] = []
    for directory in directories:
        for base in bases if not directory.startswith("/") else [""]:
            if UNREAD_VALUE in base or UNREAD_VALUE in directory:
                continue  # the residual: see the docstring
            if directory in ("", "."):
                roots.append(base)
            else:
                roots.append(os.path.join(base, directory) if base else directory)
    return _walk_for_links(roots, depth)


# A wildcard that can match at any depth, which `_glob_matches` doesn't match by its parts: `**`,
# which zsh, and bash with `globstar`, read as any depth, and zsh's `***`, which follows links as
# it recurses; and a group, which zsh's `(*/)#` repeats across directories, as bash's `extglob`
# groups may, both of which a startup file can turn on. Such a pattern is walked from the
# directory its literal part names instead, which holds every name it matches: the walk follows
# each link below it anyway. A character a quote made literal, `GLOB_LITERAL`, is none.
GLOB_AT_ANY_DEPTH = re.compile(r"(?<!\x05)\*\*|(?<!\x05)[()|]")

# The operators of zsh's `EXTENDED_GLOB`, which a startup file can set, that match within one
# component: `^x`, anything but `x`; `x#`, any run of `x`; and `<1-9>`, a number. bash reads each
# as the character it is. Outside a set, `_glob_component_pattern` reads `#` as the run it is,
# and each other one as any name that starts with the text in front of it.
GLOB_COMPONENT_OPERATORS = frozenset("#^<>")

# Where the literal part of a pattern ends: an expansion, a wildcard, or an operator above, which
# a quote didn't make literal
GLOB_SPECIAL = re.compile(r"(?<!\x05)[$*?\[{`()|#^<>~]")

# How many bytes of UTF-8 a character can take: in the C locale, `?` and `[...]` match one byte
MAX_CHARACTER_BYTES = 4


def _glob_matches(pattern: str, bases: list[str]) -> list[str]:
    """Each path a wildcard the shell expands may match, from each of ``bases``: more, never fewer.

    Every reading a startup file can choose is taken at once, so that none is missed: dot files
    match, as with `dotglob` or zsh's `GLOB_DOTS`; a name matches whatever its case, as with
    `nocaseglob` or zsh's `NO_CASE_GLOB`, which reads a literal component that way too; and a run
    of `?` and `[...]`, each a byte in the C locale, matches from a quarter as many characters to
    as many. A set, `[[:alpha:]]` and `[!x]` included, is any one of them. A component is also
    the name it spells, where one is there: bash leaves a word that matches nothing as it is, so
    `[k]` names the entry `[k]`, and a directory that can't be listed can still be passed
    through. A directory's names include each link the command makes there, `_PLANNED_LINKS`.
    zsh's `x~y`, with `EXTENDED_GLOB`, matches what `x` matches, across components, and bash's the
    `~` it spells: both are read. A pattern `GLOB_AT_ANY_DEPTH` holds is its literal directory
    instead, which a recursive walk covers. ``pattern`` is one `_glob_word` built, in which a
    character a quote made literal is that character. Past `MAX_WALKED_ENTRIES` names,
    `NotReadOnly`.
    """
    if GLOB_AT_ANY_DEPTH.search(pattern):
        return [_literal_directory(pattern)]
    readings = [pattern]
    exclusion = next(
        (index for index, character in _outside_sets(pattern) if character == "~" and index), None
    )
    if exclusion is not None:
        readings.append(pattern[:exclusion])
    matches: list[str] = []
    for reading in readings:
        matches += _glob_reading_matches(reading, bases, len(matches))
    return list(dict.fromkeys(matches))


def _outside_sets(text: str) -> Iterator[tuple[int, str]]:
    """Each character of ``text`` that an operator can be, with its index.

    That is, each one no bracket set holds, nor a quote made literal: a set ends where
    `_bracket_end` says, and a `[` it doesn't close is the character itself; a character
    `GLOB_LITERAL` marks is skipped with its mark.
    """
    index = 0
    while index < len(text):
        if text[index] == GLOB_LITERAL:
            index += 2
            continue
        if text[index] == "[":
            end = _bracket_end(text, index)
            if end is not None:
                index = end + 1
                continue
        yield index, text[index]
        index += 1


def _glob_reading_matches(pattern: str, bases: list[str], found_before: int) -> list[str]:
    """`_glob_matches` for one reading of ``pattern``, with ``found_before`` matches already."""
    components = [component for component in pattern.split("/") if component]
    starts = ["/"] if pattern.startswith("/") else [b for b in bases if UNREAD_VALUE not in b]
    matches: list[str] = []
    for start in starts:
        current = [start]
        for index, marked in enumerate(components):
            matcher = _glob_component_pattern(marked)
            component = _plain(marked)
            last = index == len(components) - 1
            found: list[str] = []
            for directory in current:
                names = _directory_names(directory)
                if matcher is None:
                    chosen = [name for name in names if _same_name(name, component)]
                else:
                    chosen = [name for name in names if matcher.fullmatch(name)]
                    # bash before 5.2 matches `.` and `..` with a pattern that starts with `.`
                    if component.startswith("."):
                        chosen += [name for name in (".", "..") if matcher.fullmatch(name)]
                if (
                    component in (".", "..")
                    or component in names
                    or os.path.lexists(os.path.join(directory, component))
                ):
                    chosen.append(component)
                for name in dict.fromkeys(chosen):
                    path = os.path.join(directory, name)
                    if last or _is_directory(path):
                        found.append(path)
                if len(found) + len(matches) + found_before > MAX_WALKED_ENTRIES:
                    raise NotReadOnly(
                        f"a wildcard that matches more than {MAX_WALKED_ENTRIES} names"
                    )
            current = found
        matches += current
    return matches


def _literal_directory(pattern: str) -> str:
    """The directory the literal part of ``pattern`` names, in front of its first wildcard.

    Or in front of its first expansion or operator, `GLOB_SPECIAL`: `.` where that part names
    none, and `/` for a wildcard in a component at the root, as in `/u*/share`. A character a
    quote made literal in ``pattern``, `GLOB_LITERAL`, is part of it, and the directory is plain.
    """
    head = _plain(GLOB_SPECIAL.split(pattern, 1)[0])
    if "/" not in head:
        return "."
    return head.rsplit("/", 1)[0] or "/"


def _directory_names(directory: str) -> list[str]:
    """The names in ``directory``, wherever it resolves, and each link the command makes there.

    Those are `_PLANNED_LINKS`, placed as `_walk_directories` places them. What can't be listed
    holds no name here: the shell can't list it either. Raises `NotReadOnly` for a directory
    whose `_resolutions` this module can't tell, and for a name that holds one of
    `RESERVED_BYTES`.
    """
    names: list[str] = []
    if not _PLANNED_LINKS:
        try:
            names = os.listdir(directory)
        except (OSError, ValueError):
            return []
    else:
        try:
            reals = _resolutions(directory)
        except (OSError, ValueError):
            raise NotReadOnly(f"a directory this module can't resolve: {directory}") from None
        for real in sorted(reals):
            try:
                names += os.listdir(real)
            except (OSError, ValueError):
                continue
        names += [
            os.path.basename(link) for link in _PLANNED_LINKS if os.path.dirname(link) in reals
        ]
    if any(RESERVED_BYTES & set(name) for name in names):
        raise NotReadOnly(f"a name in {directory} holds a byte this module reserves")
    return list(dict.fromkeys(names))


def _is_directory(path: str) -> bool:
    """Whether ``path`` is a directory, there or once the links the command makes are made.

    Raises `NotReadOnly` for a path whose `_resolutions` this module can't tell.
    """
    if os.path.isdir(path):
        return True
    if not _PLANNED_LINKS:
        return False
    try:
        return any(os.path.isdir(real) for real in _resolutions(path))
    except (OSError, ValueError):
        raise NotReadOnly(f"a path this module can't resolve: {path}") from None


def _wildcard_reach(pattern: str, bases: list[str]) -> tuple[list[str], list[tuple[str, str]]]:
    """What a wildcard the shell expands in ``pattern`` reaches, from each of ``bases``.

    The paths it matches, `_glob_matches`, each to be read as the literal path it is. A pattern
    `GLOB_AT_ANY_DEPTH` holds can match at any depth, as bash's `**` does with `globstar`, and
    through a link, as zsh's `***` does: it matches none here, and reaches instead
    each link a walk of its literal directory finds, as a reader that follows links does,
    `_walk_for_links`, with the place each leads to. A base below `UNREAD_VALUE` holds nothing
    to read here. Raises `NotReadOnly` past `MAX_WALKED_ENTRIES`, of matches or of entries
    walked.
    """
    if not GLOB_AT_ANY_DEPTH.search(pattern):
        return _glob_matches(pattern, bases), []
    directory = _literal_directory(pattern)
    if directory.startswith("/"):
        roots = [directory]
    else:
        roots = [
            base if directory == "." else os.path.join(base, directory)
            for base in bases
            if UNREAD_VALUE not in base
        ]
    return [], _walk_for_links(roots, 0)


# The steps of a `_ComponentPattern`: one character, compared whatever its case (`_case_forms`);
# any one character; at most one; any run of characters; and any run of one unit, a character or
# `ANY_ONE`
ONE_CHARACTER, ANY_ONE, AT_MOST_ONE, ANY_RUN, RUN_OF = range(5)


def _case_forms(character: str) -> tuple[str, str]:
    """The forms by which `_ComponentPattern` matches a character with another, whatever its case.

    Its casefold, and its lowercase alone, as a shell's `towlower` gives it. They differ for
    U+0130, a capital I with a dot: its casefold is `i` and a combining dot, as its lowercase is,
    and bash 5.2 and zsh 5.9, matching whatever the case, match it to `i`, both ways. It is the
    one character whose lowercase is more than one, so its first is the one `towlower` gives.
    """
    return character.casefold(), character.lower()[0]


def _same_name(name: str, component: str) -> bool:
    """Whether ``name`` is the literal ``component``, whatever its case.

    Casefolded whole, or character by character as `_ComponentPattern` compares them.
    """
    if name.casefold() == component.casefold():
        return True
    return len(name) == len(component) and all(
        _case_forms(a)[1] == _case_forms(b)[1] for a, b in zip(name, component, strict=True)
    )


class _ComponentPattern:
    """The names one component of a wildcard may match, as a list of steps.

    `fullmatch` runs the steps as a set of states, one character of the name at a time, in time
    linear in the name, however the steps repeat: a regex of `*a*a*a*b`, or of zsh's `k###`,
    backtracks exponentially on a long name of `a`s or `k`s, which a planted file would hold.
    """

    __slots__ = ("steps",)

    def __init__(self, steps: list[tuple]) -> None:
        self.steps = steps

    def _closure(self, states: set[int]) -> set[int]:
        """``states``, and each a step that may match nothing lets the name reach without one."""
        pending = list(states)
        while pending:
            state = pending.pop()
            if (
                state < len(self.steps)
                and self.steps[state][0] in (AT_MOST_ONE, ANY_RUN, RUN_OF)
                and state + 1 not in states
            ):
                states.add(state + 1)
                pending.append(state + 1)
        return states

    def fullmatch(self, name: str) -> bool:
        """Whether the whole of ``name`` matches, whatever its case."""
        states = self._closure({0})
        for character in name:
            folded, lowered = _case_forms(character)
            following: set[int] = set()
            for state in states:
                if state == len(self.steps):
                    continue
                kind, unit = self.steps[state]
                if kind in (ANY_ONE, AT_MOST_ONE) or (
                    kind == ONE_CHARACTER and (unit[0] == folded or unit[1] == lowered)
                ):
                    following.add(state + 1)
                elif kind == ANY_RUN or (
                    kind == RUN_OF
                    and (unit[0] == ANY_ONE or unit[1][0] == folded or unit[1][1] == lowered)
                ):
                    following.add(state)
            if not following:
                return False
            states = self._closure(following)
        return len(self.steps) in states


def _glob_component_pattern(component: str) -> _ComponentPattern | None:
    """The names one component of a wildcard may match, as `_glob_matches` reads them.

    None for a component with no wildcard. A character a quote made literal, which `GLOB_LITERAL`
    marks, is that character. A set that holds a collating element, `[[.ch.]]`, is any run of
    characters. Outside a set, zsh's `x#` and `x##` are any run of the unit `x`, and any other
    operator of `GLOB_COMPONENT_OPERATORS` any name that starts with the text in front of it.
    """
    steps: list[tuple] = []
    singles = 0
    wildcard = False

    def flush() -> None:
        nonlocal singles
        least = -(-singles // MAX_CHARACTER_BYTES)
        steps.extend([(ANY_ONE, None)] * least + [(AT_MOST_ONE, None)] * (singles - least))
        singles = 0

    def any_run() -> None:
        flush()
        if not steps or steps[-1][0] != ANY_RUN:
            steps.append((ANY_RUN, None))

    index = 0
    while index < len(component):
        character = component[index]
        if character == GLOB_LITERAL and index + 1 < len(component):
            flush()
            steps.append((ONE_CHARACTER, _case_forms(component[index + 1])))
            index += 2
            continue
        if character == "#" and (singles or steps):
            # `x#` is any run of `x`, none included, and `x##` one or more: the unit in front
            # of it, repeated, and the rest of the component after it
            if singles:
                singles -= 1
                any_run()
            elif steps[-1][0] == ONE_CHARACTER:
                steps.append((RUN_OF, steps.pop()))
            elif steps[-1][0] != RUN_OF:
                steps.pop()
                any_run()
            wildcard = True
            index += 2 if component.startswith("##", index) else 1
            continue
        if character in GLOB_COMPONENT_OPERATORS:
            any_run()
            wildcard = True
            break
        if character == "*":
            any_run()
            wildcard = True
            index += 1
        elif character == "?":
            singles += 1
            wildcard = True
            index += 1
        elif character == "[":
            end = _bracket_end(component, index)
            wildcard = True
            if "[." in component[index + 1 : len(component) if end is None else end]:
                # A collating element can be several characters, and `_bracket_end` doesn't
                # read one: the rest of the component is any run of characters
                any_run()
                break
            singles += 1  # a set is one character; an unmatched `[` is the character itself
            index = index + 1 if end is None else end + 1
        else:
            flush()
            steps.append((ONE_CHARACTER, _case_forms(character)))
            index += 1
    flush()
    return _ComponentPattern(steps) if wildcard else None


def _bracket_end(text: str, start: int) -> int | None:
    """The index of the `]` that ends the set opening at ``start``, or None for a literal `[`.

    A `]` right after the `[`, or after its `!` or `^`, is a member, and so is each `[:...:]`
    and `[=...=]` class whole, and a character a quote made literal, `GLOB_LITERAL`.
    """
    index = start + 1
    if index < len(text) and text[index] in "!^":
        index += 1
    if index < len(text) and text[index] == "]":
        index += 1
    while index < len(text):
        if text[index] == GLOB_LITERAL:
            index += 2
            continue
        if text[index] == "]":
            return index
        if text.startswith(("[:", "[="), index):
            close = text.find(text[index + 1] + "]", index + 2)
            if close < 0:
                return None
            index = close + 2
            continue
        index += 1
    return None


# The walks `_walk_for_links` made for the command being classified, by roots, depth and the
# links the command makes: Layer B and Layer A each ask, and `_classify` may read a command more
# than once. Reset by `_classify`.
_WALKS: dict[tuple, list[tuple[str, str]]] = {}


def _walk_for_links(roots: list[str], depth: int) -> list[tuple[str, str]]:
    """`_followed_links`' walk, from each of ``roots``, to ``depth`` levels, or all with 0.

    A root is each of its `_resolutions`, so one an `ln` in the command makes, or one whose
    path goes through a link, is walked where it leads, and reported as a link to there.
    """
    key = (tuple(roots), depth, _planned_links_key())
    if key not in _WALKS:
        _WALKS[key] = _walk_for_links_uncached(roots, depth)
    return _WALKS[key]


def _planned_links_key() -> tuple:
    """`_PLANNED_LINKS`, as a key for a cache of what a walk found under them."""
    return tuple(sorted((link, tuple(sorted(targets))) for link, targets in _PLANNED_LINKS.items()))


def _walk_for_links_uncached(roots: list[str], depth: int) -> list[tuple[str, str]]:
    """`_walk_for_links`, without the cache.

    Each directory is listed where it resolves, and its entries are named below the path the walk
    came by, so that a link is reported by a path the read scope places as the shell does: one in
    a scratchpad under macOS's `/tmp -> /private/tmp` is in the scratchpad. A directory is listed
    once, by where it resolves.
    """
    found: list[tuple[str, str]] = []
    for root in roots:
        try:
            resolutions = _resolutions(root)
        except (OSError, ValueError):
            raise NotReadOnly(f"a directory this module can't resolve: {root}") from None
        found += [
            (root, resolved) for resolved in resolutions if resolved != os.path.normpath(root)
        ]
    seen: set[str] = set()

    def visit(_directory: str, real: str) -> bool:
        if real in seen:
            return False
        seen.add(real)
        return True

    try:
        for directory, _, entries in _walk_directories(roots, depth, visit, lambda _: True):
            for name, is_link, _ in entries:
                if not is_link:
                    continue
                path = os.path.join(directory, name)
                try:
                    targets = _resolutions(path)
                except (OSError, ValueError):
                    raise NotReadOnly(f"a link this module can't resolve: {path}") from None
                found += [(path, target) for target in targets]
    except _WalkTooLargeError:
        raise NotReadOnly(
            f"a read that follows links below more than {MAX_WALKED_ENTRIES} entries"
        ) from None
    except _WalkUnresolvableError as error:
        raise NotReadOnly(str(error)) from None
    return found


class _WalkTooLargeError(OSError):
    """A walk past `MAX_WALKED_ENTRIES` entries: `_walk_directories`."""


class _WalkUnresolvableError(OSError):
    """A directory whose `_resolutions` a walk can't tell: `_walk_directories`."""


def _walk_directories(
    roots: list[str],
    depth: int,
    visit: Callable[[str, str], bool],
    descend: Callable[[str], bool],
) -> Iterator[tuple[str, str, list[tuple[str, bool, bool]]]]:
    """Each directory a reader that follows links lists below ``roots``.

    To ``depth`` levels, or all with 0, each as the path the walk came by, where it resolves, and
    its entries. The one walk both checks that read below a directory make: the links a reader
    follows (`_walk_for_links`), and what a ``Read()`` deny rule matches
    (`_ReadGrants._withheld_below`).

    - A directory is listed where it resolves, at each of its `_resolutions`, where
      ``visit(directory, real)`` says
    - An entry is its name, whether it is a link, and whether a directory, with each link the
      command makes there (`_PLANNED_LINKS`)
    - A link or a directory below is walked by the path the walk came by, where
      ``descend(path)`` says, asked once the caller has read the entries
    - What can't be listed is skipped: the reader can't list it either

    Raises `_WalkTooLargeError` past `MAX_WALKED_ENTRIES` entries, and `_WalkUnresolvableError` for
    a directory whose resolutions it can't tell, or whose entry holds one of `RESERVED_BYTES`,
    each an `OSError`.
    """
    count = 0
    stack = [(root, 1) for root in roots]
    while stack:
        directory, level = stack.pop()
        try:
            reals = _resolutions(directory)
        except (OSError, ValueError):
            raise _WalkUnresolvableError(
                f"a directory this module can't resolve: {directory}"
            ) from None
        for real in sorted(reals):
            if not os.path.isdir(real) or not visit(directory, real):
                continue
            try:
                with os.scandir(real) as listing:
                    entries = [
                        (entry.name, entry.is_symlink(), entry.is_dir(follow_symlinks=False))
                        for entry in listing
                    ]
            except (OSError, ValueError):
                continue  # what the walk can't list, the reader can't either
            entries += [
                (os.path.basename(link), True, False)
                for link in _PLANNED_LINKS
                if os.path.dirname(link) == real
            ]
            if any(RESERVED_BYTES & set(name) for name, _, _ in entries):
                raise _WalkUnresolvableError(
                    f"a name in {directory} holds a byte this module reserves"
                )
            count += len(entries)
            if count > MAX_WALKED_ENTRIES:
                raise _WalkTooLargeError(
                    f"more than {MAX_WALKED_ENTRIES} entries below {directory}"
                )
            yield directory, real, entries
            if depth and level >= depth:
                continue
            for name, is_link, is_directory in entries:
                path = os.path.join(directory, name)
                if (is_link or is_directory) and descend(path):
                    stack.append((path, level + 1))


def _refuse_followed_credential_links(
    segments: list[list[str]], parts: list[tuple[str, str]], state: _ShellState
) -> None:
    """Layer B, for the links a reader follows while it recurses.

    Refuses the command outright if one leads into a credential store, or to a directory that
    holds one, as `~` does.

    Every segment, whatever tier approves it: under `Bash(grep *)`, `grep -R x .` reads `~/.ssh`
    through `k -> ~`, and no word names it. The reader is the program, or any word after one
    that runs another, `RUNS_ANOTHER_PROGRAM`. A reader behind a program that gives it operands
    of its own, as `xargs grep -R x` is, is refused: no word names what it reads.
    """
    stores = [os.path.realpath(store) for store in _credential_roots()]
    for segment in segments:
        start = _command_index(segment, refuse=False)
        if start is None:
            continue
        tokens = segment[start:]
        words = [_expand(token, parts) for token in tokens]
        # The program, or any word after one that runs another, as `timeout 5 grep -R` does
        wrapper = os.path.basename(words[0]) if words else ""
        runs_another = wrapper in RUNS_ANOTHER_PROGRAM or wrapper in OPERANDS_FROM_ELSEWHERE
        for index, word in enumerate(words if runs_another else words[:1]):
            program = os.path.basename(word)
            if program not in LINK_FOLLOWERS:
                continue
            elsewhere = index > 0 and wrapper in OPERANDS_FROM_ELSEWHERE
            links = _followed_links(
                program,
                words[index + 1 :],
                tokens[index + 1 :],
                parts,
                state.shell_bases,
                _credential_values(state),
                operands_elsewhere=elsewhere,
            )
            for link, target in links:
                if _leads_to_a_store(target, stores):
                    raise NotReadOnly(
                        f"{program} follows the link {link} to a credential store: {target}"
                    )


def _scratch_directory() -> str | None:
    """This session's scratch directory, as a pattern; `None` when there is none.

    The payload's `scratchpad_dir`, exactly: another session's scratchpad is no more in reach
    than any other directory, since a session that could write into one could rewrite a script
    that session is about to run. Without a `scratchpad_dir`, or with one `SCRATCH_DIRECTORY`
    does not match, there is none.

    Built per call rather than at import, from `_SCRATCHPAD_DIR`, which `main` sets per call.
    `re.compile` caches, so the patterns built from it cost nothing after the first.
    """
    directory = _scratch_root()
    return None if directory is None else re.escape(directory)


def _scratch_root() -> str | None:
    """This session's scratch directory, as the path `_scratch_directory` matches."""
    if _SCRATCHPAD_DIR is None:
        return None
    directory = _SCRATCHPAD_DIR.rstrip("/")
    if SCRATCH_DIRECTORY.fullmatch(directory) is None:
        return None
    # A scratchpad whose own path is a link takes in wherever the link leads, as one an earlier
    # command replaced with `ln -s ~` would (#79). A link above it, as macOS's `/tmp` is, is not
    # its own path.
    try:
        if S_ISLNK(os.lstat(directory).st_mode):
            return None
    except FileNotFoundError:
        pass
    except (OSError, ValueError):
        return None
    return directory


def _scratch_redirect() -> re.Pattern[str] | None:
    """The redirection shape that writes into this session's scratch directory.

    The group ``target`` is the path written. A descriptor before the `>`, as in `2>`, writes
    the same file from another stream (#94). Only a single digit, a word of its own: zsh's manual
    (Redirection) takes a redirection "preceded by a digit" to name that descriptor, and so reads
    `10>` as the argument `10` and a `>`, where bash reads descriptor 10. Either way the file is
    the same, but a word the shell passes to the program would be gone from the words this module
    reads.
    """
    directory = _scratch_directory()
    if directory is None:
        return None
    path = directory + SCRATCH_COMPONENT + "+"
    return re.compile(r"(?<![^\s;|&(])(?:&|[0-9])?>>?\s*(?P<target>" + path + r")(?=[\s;|&)]|$)")


def _strip_scratch_redirect(match: re.Match[str]) -> str:
    """A redirection `_scratch_redirect` matched, as nothing where it writes into the scratchpad.

    Such a write marks the command as one that writes there, `_WRITES_SCRATCH`.
    """
    global _WRITES_SCRATCH  # noqa: PLW0603 - per command, as `_classify` resets it
    if not _resolves_into_scratch(match["target"]):
        return match.group(0)
    _WRITES_SCRATCH = True
    return " "


def _writes_into_scratch(path: str) -> bool:
    """Whether a redirection that writes ``path`` writes into this session's scratch directory.

    By the rules `_scratch_redirect` holds a target written out to: its text is one
    `SCRATCH_COMPONENT` or more below the directory, and it stays there through each link.
    """
    directory = _scratch_directory()
    return (
        directory is not None
        and re.fullmatch(directory + SCRATCH_COMPONENT + "+", path) is not None
        and _resolves_into_scratch(path)
    )


def _resolves_into_scratch(path: str) -> bool:
    """Whether ``path`` is under this session's scratch directory once each link is resolved.

    ``path`` is under it by its text, and a link in the scratch directory leads wherever it
    points: ``<scratch>/home-link/`` may be the home directory. The scratch directory is
    resolved too, since its own path may go through a link, as ``/tmp`` does on macOS.
    ``realpath`` resolves the part of the path that exists, so a file a redirection is about to
    create is placed by the links in the directories above it. ``path`` is to be given as the
    program gets it, not normalized: a link resolves before the ``..`` after it.
    """
    root = _scratch_root()
    if root is None:
        return False
    try:
        resolved_root = os.path.realpath(root)
        return all(_is_under(resolved, resolved_root) for resolved in _resolutions(path))
    except (OSError, ValueError):
        return False  # a path that cannot be resolved is not one to vouch for


# The links one `ln` makes, and all of a command's, past which it is one this module doesn't
# read: each is a branch of every path resolved through it
MAX_PLANNED_LINKS = 32

# The most places one path can lead to through the planned links, and the most links one
# resolution follows, as the kernel's own limit on a path is 40
MAX_RESOLUTIONS = 64
MAX_LINK_HOPS = 40

# `ln`'s options, GNU's and BSD's: those that take nothing, and those that take the next word
LN_FLAG_LETTERS = frozenset("bdfFhiLnPrsTvw")
LN_VALUE_LETTERS = frozenset("St")
LN_LONG_FLAGS = frozenset(
    {
        "--backup",
        "--directory",
        "--force",
        "--interactive",
        "--logical",
        "--no-dereference",
        "--no-target-directory",
        "--physical",
        "--relative",
        "--symbolic",
        "--verbose",
    }
)
LN_LONG_VALUES = frozenset({"--suffix", "--target-directory"})

# Programs that run the program their words name, `ln` among them, where its operands are not
# words this module reads in order: from the input, as `xargs ln`, or among others, as
# `find -exec ln`
RUNS_ANOTHER_PROGRAM = frozenset(
    {
        "busybox",
        "command",
        "doas",
        "env",
        "exec",
        "find",
        "nice",
        "nohup",
        "setsid",
        "stdbuf",
        "sudo",
        "time",
        "timeout",
        "xargs",
    }
)


def _resolutions(path: str) -> set[str]:
    """Where ``path`` leads, through the links on disk and those the command makes.

    `os.path.realpath`, when the command makes none. Otherwise each planned link is taken and
    not taken, since an `ln` may fail and leave what was there, and each target it may have, so
    a path through one is each place it may be once the command has run. A branch that follows
    more than `MAX_LINK_HOPS` links is a loop, through which the kernel opens nothing. Raises
    `OSError` past `MAX_RESOLUTIONS`, which each caller reads as a path it can't place.
    """
    if not _PLANNED_LINKS:
        return {os.path.realpath(path)}
    if not os.path.isabs(path):
        path = os.path.join(os.getcwd(), path)
    found: set[str] = {os.path.realpath(path)}
    _resolve_planned("/", path.split("/"), 0, found)
    return found


def _resolve_planned(resolved: str, pending: list[str], hops: int, found: set[str]) -> None:
    """`_resolutions`, from ``resolved``, a directory with no link in it, with ``pending`` left.

    As the kernel resolves: a link before the `..` after it, and a relative target from the
    directory that holds the link.
    """
    while pending:
        component, pending = pending[0], pending[1:]
        if component in ("", "."):
            continue
        if component == "..":
            resolved = os.path.dirname(resolved)
            continue
        candidate = os.path.join(resolved, component)
        if hops >= MAX_LINK_HOPS:
            return  # the kernel's `ELOOP`: no file is opened through it
        for target in _PLANNED_LINKS.get(candidate, ()):
            _resolve_planned("/", target.split("/") + pending, hops + 1, found)
        if os.path.islink(candidate):
            target = os.readlink(candidate)
            start = "/" if target.startswith("/") else resolved
            _resolve_planned(start, target.split("/") + pending, hops + 1, found)
            return
        resolved = candidate
    found.add(resolved)
    if len(found) > MAX_RESOLUTIONS:
        raise OSError("too many places one path can lead")


def _record_planned_links(
    segments: list[list[str]], parts: list[tuple[str, str]], bases: list[str]
) -> None:
    """Add to `_PLANNED_LINKS` each link an `ln` in these segments makes, from each of ``bases``.

    An `ln` whose operands this module can't place, or one that another program runs, as
    `xargs ln` does, leaves the command to the user: no rule approves a read through a link it
    can't see. Other programs make links too, `tar x`, `unzip`, `cp -s` and `git worktree add`
    among them; they are the gap `AGENTS.md`'s threat model names.
    """
    for segment in segments:
        start = _command_index(segment, refuse=False)
        if start is None:
            continue
        words = segment[start:]
        if not words:
            continue
        program = os.path.basename(_expand(words[0], parts))
        if program in RUNS_ANOTHER_PROGRAM and any(
            os.path.basename(_expand(word, parts)) == "ln" for word in words[1:]
        ):
            raise NotReadOnly(f"{program} runs ln, which makes a link this module can't place")
        if program != "ln":
            continue
        for key, target in _ln_links(words[1:], parts, bases):
            _PLANNED_LINKS.setdefault(key, set()).add(target)
    if sum(len(targets) for targets in _PLANNED_LINKS.values()) > MAX_PLANNED_LINKS:
        raise NotReadOnly("more links than this module reads")


def _ln_links(
    tokens: list[str], parts: list[tuple[str, str]], bases: list[str]
) -> list[tuple[str, str]]:
    """Each link these `ln` arguments make, as the path it will be at and the one it leads to.

    Read from each of ``bases``. Its forms: `ln T` makes `./basename(T)`, `ln T... DIR` and
    `ln -t DIR T...` make `DIR/basename(T)`, and `ln -T T L` makes `L`. `ln T L` makes `L`, or
    `L/basename(T)` when `L` is a directory, and both are read. A symbolic link leads where its
    text does from the directory that holds it, or with `-r` where `T` does from the working
    directory, as a hard link does. A hard link of a symbolic link is a copy of that link with
    `-P`, GNU's default, whose text then leads from the new link's directory, and of where it
    leads with `-L`, BSD's: without either, both are read.
    """
    symbolic = relative = no_target_directory = logical = physical = False
    directory: str | None = None
    operands: list[str] = []
    words = [_ln_word(token, parts) for token in tokens]
    index = 0
    options = True
    while index < len(words):
        word = words[index]
        index += 1
        if options and word == "--":
            options = False
        elif options and word.startswith("--"):
            name, equals, value = word.partition("=")
            if name in LN_LONG_VALUES:
                if not equals:
                    if index >= len(words):
                        raise NotReadOnly(f"ln option without its value: {word}")
                    value, index = words[index], index + 1
                if name == "--target-directory":
                    directory = value
            elif name == "--backup" or (name in LN_LONG_FLAGS and not equals):
                symbolic = symbolic or name == "--symbolic"
                relative = relative or name == "--relative"
                no_target_directory = no_target_directory or name == "--no-target-directory"
                logical = logical or name == "--logical"
                physical = physical or name == "--physical"
            else:
                raise NotReadOnly(f"ln option this module doesn't read: {word}")
        elif options and word.startswith("-") and word != "-":
            for position, letter in enumerate(word[1:], start=1):
                if letter in LN_VALUE_LETTERS:
                    value = word[position + 1 :]
                    if not value:
                        if index >= len(words):
                            raise NotReadOnly(f"ln option without its value: {word}")
                        value, index = words[index], index + 1
                    if letter == "t":
                        directory = value
                    break
                if letter not in LN_FLAG_LETTERS:
                    raise NotReadOnly(f"ln option this module doesn't read: {word}")
                symbolic = symbolic or letter == "s"
                relative = relative or letter == "r"
                no_target_directory = no_target_directory or letter == "T"
                logical = logical or letter == "L"
                physical = physical or letter == "P"
        else:
            operands.append(word)
    if not operands:
        return []
    places: list[tuple[str, str]] = []  # (where the link goes, what it is made from)
    if directory is not None:
        places = [(os.path.join(directory, os.path.basename(t.rstrip("/"))), t) for t in operands]
    elif len(operands) == 1:
        places = [(os.path.basename(operands[0].rstrip("/")) or ".", operands[0])]
    elif len(operands) == 2 and no_target_directory:
        places = [(operands[1], operands[0])]
    elif len(operands) == 2:
        made_from, name = operands
        places = [
            (name, made_from),
            (os.path.join(name, os.path.basename(made_from.rstrip("/"))), made_from),
        ]
    else:
        *sources, last = operands
        places = [(os.path.join(last, os.path.basename(t.rstrip("/"))), t) for t in sources]
    links: list[tuple[str, str]] = []
    for base in bases:
        for place, made_from in places:
            parent, name = os.path.split(os.path.join(base, place).rstrip("/"))
            if name in ("", ".", ".."):
                continue  # a directory's own entry, which `ln` fails to replace
            for resolved_parent in _resolutions(parent or "/"):
                key = os.path.join(resolved_parent, name)
                if symbolic and not relative:
                    links.append((key, os.path.join(resolved_parent, made_from)))
                elif symbolic:
                    links.append((key, os.path.join(base, made_from)))
                else:
                    targets = _hard_link_targets(
                        os.path.join(base, made_from),
                        resolved_parent,
                        logical=logical,
                        physical=physical,
                    )
                    links += [(key, target) for target in targets]
    if len(links) > MAX_PLANNED_LINKS:
        raise NotReadOnly("more links than this module reads")
    return links


def _hard_link_targets(source: str, parent: str, *, logical: bool, physical: bool) -> list[str]:
    """Where a hard link of ``source``, made in ``parent``, leads; see `_ln_links`.

    A source that is a link this command makes is one whose text this module didn't keep, so
    `NotReadOnly` unless `-L` makes the hard link of where it leads.
    """
    directory, name = os.path.split(source)
    planned = any(
        os.path.join(resolved, name) in _PLANNED_LINKS for resolved in _resolutions(directory)
    )
    if planned and not (logical and not physical):
        raise NotReadOnly(f"ln hard-links a link this command makes: {source}")
    targets = []
    if os.path.islink(source) and not (logical and not physical):
        text = os.readlink(source)
        targets.append(text if text.startswith("/") else os.path.join(parent, text))
    if not os.path.islink(source) or not (physical and not logical):
        targets.append(source)
    return targets


def _ln_word(token: str, parts: list[tuple[str, str]]) -> str:
    """An `ln` argument as the program gets it, or `NotReadOnly` for one the shell decides."""
    if _word_the_shell_builds(token, parts):
        raise NotReadOnly(f"ln given a word the shell builds: {_expand(token, parts)}")
    readings = _tilde_readings(token, parts)
    if len(readings) > 1:
        raise NotReadOnly(f"ln given a word bash and zsh read differently: {_expand(token, parts)}")
    word = readings[0]
    if UNREAD_VALUE in word:
        raise NotReadOnly(f"ln given a directory the shell picks: {token}")
    return word


def _zsh_equals_expansion(token: str, parts: list[tuple[str, str]]) -> bool:
    """Whether zsh replaces part of this word with the path of a command, `=ls` with `/usr/bin/ls`.

    zsh does so for an unquoted `=` that starts a word and has more after it, and in an
    assignment's value for one that starts the value or follows a `:`, as in `x==ls` and
    `x=a:=ls`. With `magic_equal_subst`, which a startup file can set, every word with a `=` is
    read as an assignment is, as `--file==ls` is. A quoted part or an expansion can supply the
    `:`, or nothing at all: `x=a':'=ls` and `p=; x=$p=ls` each expand. A `=` on its own, as in
    `test a = b`, is left as it is. ``token`` is a reduced word, so a quoted `=` is in ``parts``,
    and expands nothing. An empty quote in front of the `=` is gone when zsh reads it, as
    `_tilde_reading` says for a `~`: zsh 5.9 made `""=ls` and `''=ls` the path of `ls` (#229).
    """
    start = 0
    while (quote := PLACEHOLDER.match(token, start)) is not None:
        kind, value = parts[int(quote.group(1))]
        if value or kind in RUNS_A_COMMAND:
            break
        start = quote.end()
    if token.startswith("=", start) and len(token) > start + 1:
        return True
    _, equals, value = token.partition("=")
    if not equals:
        return False
    for index, char in enumerate(value):
        if char != "=":
            continue
        before = _expand(value[:index], parts).rpartition(":")[2]
        if not before or "$" in before or SUBSTITUTION_MARKER in before:
            return True
    return False


# A name's use, as zsh reads it, for `_value_leaves_a_zsh_start`: `${name}` and `$name`, each
# with zsh's `=`, `^` and `~` flags in front of the name, `ZSH_GLOB_SUBST` refusing the `~` alone
# or first, and `${name[...]}`, then the `}`, or none where an operator follows, as in
# `${name:-x}`; then zsh's nested substitution, a `${` with an expansion in place of the name, as
# in `${${v}}`, or a command's output, which ends the text; then any other `$` form, as
# `TEXT_EXPANSION` takes it, `${$}` included
ZSH_NAME_USE = re.compile(
    r"\$(?:\{([=^~]*)([A-Za-z_][A-Za-z0-9_]*)(\[[^]{}]*\])?(\}?)"
    r"|([=^~]*)([A-Za-z_][A-Za-z0-9_]*)|(\{[=^#+~]*)(?=\$(?!\})|\Z)|\{[^}]*\}|.?)"
)

# What zsh reads after an unbraced name, where bash reads text: a subscript, and a modifier, the
# letters zsh's manual lists, as in `$v[1]` and `$v:t`. `$r:README.md` is text to zsh too.
ZSH_UNBRACED_SUFFIX = re.compile(r"\[|:[aAcefFghlpPqQrsStuwWx&]")


# The operators bash's manual page names "Use Default Values", `:-` and `-`, which give the value or
# the word, and "Use Alternate Value", `:+` and `+`, which give the word or nothing: `${v:-x}` gives
# the value unless it's empty, and `${v-x}` unless it's unset
DEFAULT_OR_ALTERNATE_OPERATOR = re.compile(r"(:?)([-+])(.*)", re.DOTALL)


def _operator_results(operand: str, held: list[str]) -> list[str] | None:
    """What `${v<operand>}` can give with ``held`` the values of `v`, or None where it isn't read.

    `:-` and `-` give the value or the word, `:+` and `+` the word or nothing. A word that holds
    an expansion isn't read, and nor is any other operator: a trim, as `#a`, or an offset.

    `+` gives nothing where the name isn't set, which a name the command binds may not be where
    the word uses it: zsh 5.9 read the home directory's `notes` for
    `false && v=; cat ${v+x}~/notes`. So it may give nothing for any name.
    """
    match = DEFAULT_OR_ALTERNATE_OPERATOR.fullmatch(operand)
    if match is None or "$" in operand:
        return None
    colon, sign, word = match.groups()
    if sign == "-":
        return [one if one or not colon else word for one in held]
    results = [word if one or not colon else "" for one in held]
    return results if colon else ["", *results]


def _braces_end(chunk: str, start: int) -> int | None:
    """Where the expansion whose `${` is before ``start`` ends in ``chunk``, past its `}`.

    None where its `}` isn't in ``chunk``, as for `${v:-"x"}`, whose quote ends the chunk.
    """
    depth, index = 1, start
    while index < len(chunk):
        if chunk.startswith("${", index):
            depth, index = depth + 1, index + 2
            continue
        if chunk[index] == "}":
            depth -= 1
            if not depth:
                return index + 1
        index += 1
    return None


# A use `_value_leaves_a_zsh_start` reads as one of a value no reader resolved: a command's output
UNREAD_USE = "\x00"

# What `_value_leaves_a_zsh_start` reads a value no reader resolved as: it may be empty, or end
# with a blank or a `:`. A name a glob or `$(ls)` list picks is a file's, which isn't empty.
UNREAD_START_VALUES = ("", " ", ":")
PICKED_START_VALUES = ("a", "a ", "a:")


def _unread_start_values(loop: list[str] | None) -> list[str]:
    """What `_value_leaves_a_zsh_start` reads a name as whose values no reader resolved.

    ``loop`` holds the values its `for` list gives it, `_literal_loop_values`, if any. A copy,
    as `w=$v`, a command's output, as `v=$(true)`, and any other binding the readers don't read
    may hold any text. A `for` list's `PICKED` value is a file's name.
    """
    if loop is None or any(UNREAD_VALUE in one or OPERATOR_VALUE in one for one in loop):
        return list(UNREAD_START_VALUES)
    return [one for value in loop for one in (PICKED_START_VALUES if PICKED in value else (value,))]


def _value_leaves_a_zsh_start(
    token: str, parts: list[tuple[str, str]], values: dict[str, list[str] | None]
) -> bool:
    """Whether a value this command sets may put a `~`, or an `=cmd`, where zsh expands it.

    zsh expands both after the word's expansions, `_tilde_reading`, so with only empty text in
    front of one since the word's start, it reads it there: with `v=`, zsh 5.9 read `$v~/x` and
    `"$v"~/x` as the home directory's `x`, and `$v=ls` as the path of `ls`, where bash 5.2 kept
    each (#229). The readers put a value the command sets in its place only after
    `_tilde_readings` has read the word, so they read `~/x` in the working directory.

    A value can make the start too: one that ends with a `:` in a value, as `$v` in `q=x$v~/y`
    with `v=a:`, which zsh 5.9 expanded in an assignment and under `MAGIC_EQUAL_SUBST`, and one
    that ends with a blank in an unquoted use, as `$v~/x` with `v='a '`, which zsh 5.9 split
    into `a` and the home directory's `x` under `SH_WORD_SPLIT`. A startup file can set both
    options. A value starts there after the word's first unquoted `=` past its start, and
    after each `:` since, quoted or not, as `_tilde_reading` reads it for zsh.

    zsh's flags in front of a name, and a subscript inside its braces, leave a use of it, which
    the readers can't resolve: `$=v`, `$^v`, `${=v}` and `${^v}` are uses of `v`, the `=`
    splitting the value even in double quotes, and `${v[1]}` one that may be empty, or any one
    character of the value. With `v=`, zsh 5.9 read the home directory's `x` for each of
    `$=v~/x`, `$^v~/x` and `${v[1]}~/x` (#234), and for `${=~v}~/x`, `$=~v~/x` and `${^~v}~/x`,
    whose `~` flag `ZSH_GLOB_SUBST` refuses only alone or first. An operator in the braces can
    leave nothing too: zsh 5.9 read the same for `${v:-}~/x`, and for `${v#a}~/x` with `v=a`.
    `_operator_results` reads the defaults and the alternates, `:-`, `-`, `:+` and `+`, and any
    other operator may give nothing. Past a quote or a command's output in the braces this
    doesn't find their end, so any `~` or `=` after them counts, as for `${v:-""}~/x`.

    zsh applies a subscript or a modifier after an unbraced name too, `ZSH_UNBRACED_SUFFIX`, in
    double quotes as well, and bash reads it as text: with `v=`, zsh 5.9 read the home
    directory for `$v[1]~` and `"$v:t"~`, and with `v=a`, for `$v:e~` (#232). A modifier's end is
    hard to find, as in `$v:s/a//`, so any `~` or `=` after either counts, as after an operator
    whose end isn't found.

    zsh's nested substitution, as `${${v}}`, uses a value as well, which bash refuses as a bad
    substitution: with `v=`, zsh 5.9 read the home directory's `notes` for `${${v}}~/notes`, and
    for `${${v#a}}~/notes` with `v=a`. It is read as a value no reader resolved, whatever it
    holds, and past a quote or a command's output its end isn't found, as an operator's.

    ``values`` holds each name the command binds, with its values, or `_unread_start_values`
    where no reader resolved them: a copy, as `w=$v`, may be empty, as can a command's output,
    as `v=$(true)`, and one in the word, as `$(true)~/x`. With `v=`, zsh 5.9 read the home
    directory's `notes` for `w=$v; cat $w~/notes`, and with `v=$(true)` for `$v~/notes` (#237).
    A name the command doesn't bind is left out: the readers take it as a value they cannot
    resolve, as `cat $v~/x` reads it. An `=` counts at a word's start alone, with more after
    it: `_zsh_equals_expansion` refuses one in a value after any expansion.
    """
    # Whether a word or a value may start here, with only empty text since, and whether a value
    # this command sets stands in that text
    word, value, bound = True, False, False
    # Whether the word's first `=` past its start opened a value, and whether a `:` starts one
    opened = colons = False
    # A character or a name, its quoting, and how zsh reads the name: `=` splits the value, `[`
    # takes one character of it, or none, `%` is an operator's, whose text `operands` holds, and
    # `?` an operator, a subscript or a modifier whose end isn't found
    pieces: list[tuple[str, bool, str | None, str]] = []
    operands: dict[int, str] = {}

    def text(chunk: str, *, quoted: bool) -> None:
        index = 0
        while (match := ZSH_NAME_USE.search(chunk, index)) is not None:
            pieces.extend((char, quoted, None, "") for char in chunk[index : match.start()])
            flags = (match.group(1) or match.group(5) or "") + ("[" if match.group(3) else "")
            index = match.end()
            if match.group(2) is not None and not match.group(4):
                end = _braces_end(chunk, index)
                if end is None:
                    flags, index = flags + "?", len(chunk)
                else:
                    flags, operands[len(pieces)], index = flags + "%", chunk[index : end - 1], end
            elif match.group(6) is not None and ZSH_UNBRACED_SUFFIX.match(chunk, index):
                flags += "?"  # whose end this doesn't find: its text stays in the pieces after
            elif match.group(7) is not None:
                end = _braces_end(chunk, index)
                if end is None:
                    flags, index = "?", len(chunk)
                else:
                    index = end
                pieces.append(("", quoted, UNREAD_USE, flags))
                continue
            pieces.append(("", quoted, match.group(2) or match.group(6) or "", flags))
        pieces.extend((char, quoted, None, "") for char in chunk[index:])

    index = 0
    for match in PLACEHOLDER.finditer(token):
        text(token[index : match.start()], quoted=False)
        kind, content = parts[int(match.group(1))]
        if kind in RUNS_A_COMMAND:
            # A command's output, which may be split, as an unquoted one is: one in double quotes
            # is a part beside the quoted text, as unquoted text beside a quote is
            pieces.append(("", False, UNREAD_USE, ""))
        elif kind == DOUBLE_QUOTED:
            text(content, quoted=True)
        else:
            pieces.extend((char, True, None, "") for char in content)
        index = match.end()
    text(token[index:], quoted=False)

    for position, (char, quoted, name, flags) in enumerate(pieces):
        if name is not None:
            if name == UNREAD_USE:
                held = list(UNREAD_START_VALUES)
            else:
                held = values.get(name) if name else None
                if held is None:
                    continue  # a name the command doesn't bind, which the readers read as unread
            if "?" in flags:
                # A suffix whose end isn't found: any `~` or `=` after it may be at a start
                rest = pieces[position + 1 :]
                if any(one in ("~", "=") and not inside for one, inside, *_ in rest):
                    return True
                word = value = bound = False
                continue
            held = held or [""]
            if "[" in flags:
                held = ["", *held, *(one for each in held for one in each)]
            if "%" in flags:
                # What an operator leaves: `_operator_results`, or else what may be empty, and
                # ends with a character of the value or of the operator's own text, unless that
                # text holds an expansion, which can give any text
                operand = operands[position]
                results = _operator_results(operand, held)
                if results is not None:
                    held = results
                elif "$" in operand:
                    held = ["", " ", ":"]
                else:
                    held = ["", *held, *(one for each in (*held, operand) for one in each)]
            blank = (not quoted or "=" in flags) and any(
                one[-1:] in FIELD_SEPARATORS for one in held
            )
            colon = colons and any(one.endswith(":") for one in held)
            word = (word and "" in held) or blank
            value = (value and "" in held) or colon
            bound = word or value
            if blank:
                opened = False  # a word of its own, whose first `=` opens a value
            continue
        if not quoted and bound:
            if char == "~" and (word or value):
                return True
            if char == "=" and word and position + 1 < len(pieces):
                return True
        if char == "=" and not quoted and not opened and position:
            opened = colons = value = True
            word = bound = False
        elif char == ":" and colons:
            value, word, bound = True, False, False
        else:
            word = value = bound = False
    return False


def _input_target(target: str, parts: list[tuple[str, str]]) -> str | None:
    """The file ``< target`` reads, when the operator wrote it out, not the shell; else None.

    The pseudo-device check in ``_classify`` reads literal text, so a target assembled at
    runtime -- ``"$x$y"``, ``"/dev/"'tcp/h/80'``, a glob -- is exactly what it cannot see.
    Such a target is left in place, as are a relative one with a ``..`` and one below a
    directory the shell picks, as ``~-/x``: one that uses a variable, `_has_bare_variable`,
    goes to `_check_spliced_redirections`, which reads each path it spells (#128), and only the
    rest reaches ``_segments``, which refuses it as an unaccounted ``<``. Whether the file is in
    the working directories is `_check_input_targets`'s, once they are known.

    A glob includes an operator of zsh's `EXTENDED_GLOB` spelled unquoted, `ZSH_GLOB_OPERATOR`,
    which a startup file can set: `cat < ^x/f` reads `d/f` where `d` leads out, as `_globbed`
    reads it for the credential check.
    """
    if re.search(r"[$*?\[\]{}`\\]", PLACEHOLDER.sub("", target)):
        return None
    if ZSH_GLOB_OPERATOR.search(PLACEHOLDER.sub("x", target)):
        return None
    for index in PLACEHOLDER.findall(target):
        kind, value = parts[int(index)]
        if kind == SUBSTITUTION or (kind == DOUBLE_QUOTED and "$" in value):
            return None
    expanded = PLACEHOLDER.sub(lambda match: parts[int(match.group(1))][1], target)
    if NETWORK_DEVICE.search(expanded) is not None:
        return None
    # A tilde as each shell expands it, `_tilde_readings`: a target they read differently, as
    # `~"/x"`, or one in a directory the shell picks, is left in place too
    readings = _tilde_readings(target, parts)
    if len(readings) > 1 or UNREAD_VALUE in readings[0]:
        return None
    expanded = readings[0]
    if not expanded.startswith("/") and ".." in Path(expanded).parts:
        return None
    return expanded


def _check_input_targets(targets: list[str], scope: _ReadScope) -> None:
    """Refuse the command where a file a ``<`` reads, `_input_target`, is outside ``scope``.

    The read scope applies to ``<`` as it does to an operand: an absolute file is measured as
    it is, and a relative one from each directory the shell may be in, through the links on
    disk, so ``sub/out/x`` is outside where ``sub/out`` leads out (#77). A directory below a
    value this module didn't read is none to place it in. Refused outright, as a target left
    in place is: an allow rule matches the command with the redirection stripped.
    """
    for target in targets:
        paths = (
            [target]
            if target.startswith("/")
            else [os.path.join(base, target) for base in scope.bases]
        )
        for path in paths:
            if UNREAD_VALUE in path or not _in_scope(path, scope):
                raise NotReadOnly(f"< reads outside the working directories: {target}")


def _spliced_targets(
    target: str, parts: list[tuple[str, str]], values: dict[str, list[str] | None]
) -> list[str] | None:
    """Each path a spliced redirection's ``target`` can be, its names' values put in, or None.

    ``target`` is the reduced word after the operator, its unquoted text and double-quoted spans
    read alike: each expansion has to be a plain `$name` or `${name}`, whose values ``values``
    holds, as `_classify_with` reads them once `_unsettled_names` has dropped those the shell may
    not hold where the word uses them. The text and each value have to be `SPLICED_TARGET_TEXT`,
    and each value not empty, so the shells read the word as the one path each combination
    spells: neither splits nor matches it, which bash does for an unquoted `$s` where a value
    asks for it. None for any other word, as `"$s"'/x'`, `${s%/}/x`, `$s*` and `$1/x`, and past
    `MAX_WORD_SHAPES` combinations.
    """
    pieces: list[str] = []
    index = 0
    for match in PLACEHOLDER.finditer(target):
        pieces.append(target[index : match.start()])
        kind, text = parts[int(match.group(1))]
        if kind != DOUBLE_QUOTED or isinstance(text, _EscapedDollar):
            return None
        pieces.append(text)
        index = match.end()
    pieces.append(target[index:])
    paths = [""]
    for piece in pieces:
        start = 0
        for match in TEXT_EXPANSION.finditer(piece):
            name = match.group(1) or match.group(2)
            choices = values.get(name) if name else None
            text = piece[start : match.start()]
            if (
                not choices
                or not SPLICED_TARGET_TEXT.fullmatch(text)
                or not all(choice and SPLICED_TARGET_TEXT.fullmatch(choice) for choice in choices)
            ):
                return None
            paths = [path + text + choice for path in paths for choice in choices]
            if len(paths) > MAX_WORD_SHAPES:
                return None
            start = match.end()
        if not SPLICED_TARGET_TEXT.fullmatch(piece[start:]):
            return None
        paths = [path + piece[start:] for path in paths]
    return paths


def _check_spliced_redirections(
    redirections: list[tuple[str, str]],
    parts: list[tuple[str, str]],
    values: dict[str, list[str] | None],
    scope: _ReadScope,
) -> None:
    """Refuse the command where a spliced redirection's target is no path it approves written out.

    Each path `_spliced_targets` reads the target as is held to the rule for the path written
    out: a `<` reads it where `_input_target` and `_check_input_targets` would let it, and any
    other operator writes it where `_scratch_redirect` would, and marks the command as one that
    writes there, `_WRITES_SCRATCH`, as `_strip_scratch_redirect` does. Refused outright, as such
    a redirection was where it stood: a rule matches the command with the redirection stripped.
    """
    global _WRITES_SCRATCH  # noqa: PLW0603 - per command, as `_classify` resets it
    for operator, target in redirections:
        paths = _spliced_targets(target, parts, values)
        if paths is None:
            raise NotReadOnly(
                f"a redirection's target this module cannot read: {operator} "
                f"{_expand(target, parts)}"
            )
        for path in paths:
            if operator == "<":
                if _input_target(path, []) is None:
                    raise NotReadOnly(f"< reads a socket, or a relative path with `..`: {path}")
                _check_input_targets([path], scope)
            elif not _writes_into_scratch(path):
                raise NotReadOnly(f"{operator} writes outside this session's scratchpad: {path}")
            else:
                _WRITES_SCRATCH = True


# How many times `_classify` reads a command again for the links it found it makes
MAX_LINK_PASSES = 3


def _classify(command: str, depth: int = 0) -> None:
    """Raise ``NotReadOnly`` with the reason, or return having found none.

    A link an `ln` in the command makes is known only once that `ln` is read, which can be after
    a word the link leads through, as in a substitution's body, read last. So the command is
    read again with the links the last pass found, until a pass finds no new one. A write into
    the scratchpad is known the same way, once it is read, which can be after a git command a
    loop runs again after it: `_WRITES_SCRATCH`. Only where git was asked before the write was
    known, `_GIT_ASKED_UNWRITTEN`: a redirection marks it before any segment is read.
    """
    global _PLANNED_LINKS, _READ_GRANTS, _OUTSIDE_SETTINGS, _WRITES_SCRATCH  # noqa: PLW0603
    global _GIT_ASKED_UNWRITTEN  # noqa: PLW0603
    _PLANNED_LINKS = {}
    _READ_GRANTS = _OUTSIDE_SETTINGS = None
    _WRITES_SCRATCH = False
    _WALKS.clear()
    try:
        for _ in range(MAX_LINK_PASSES):
            known = {key: set(targets) for key, targets in _PLANNED_LINKS.items()}
            writes = _WRITES_SCRATCH
            _GIT_ASKED_UNWRITTEN = False
            _classify_with(command, depth, None)
            late_write = _WRITES_SCRATCH and not writes and _GIT_ASKED_UNWRITTEN
            if known == _PLANNED_LINKS and not late_write:
                return
        raise NotReadOnly("links that make further links, past what this module reads")
    finally:
        _PLANNED_LINKS = {}
        _READ_GRANTS = _OUTSIDE_SETTINGS = None
        _WRITES_SCRATCH = False
        _WALKS.clear()


def _classify_with(command: str, depth: int, inherited: _ShellState | None) -> None:
    """`_classify`, for a command that inherits the shell state of the command around it.

    A substitution's body runs where the command around it does, and sees what that command
    binds: in `q=--; echo "$(git log "${q}output=x")"` it is `git log --output=x`, and in
    `cd src && x=$(cat ../x)` it reads `src/../x`. ``inherited`` is that command's
    `_ShellState`, or None for a whole command.
    """
    if depth > MAX_SUBSTITUTION_DEPTH:
        raise NotReadOnly("substitution nested too deeply")

    # Enforce host length cap
    if len(command) > HOST_COMMAND_LENGTH_CAP:
        raise NotReadOnly("command exceeds length cap")

    # A placeholder has to be unforgeable for the reduced command to mean anything
    if PLACEHOLDER_MARK in command:
        raise NotReadOnly("control character in command")

    # Bash ends a string at a NUL byte, so a command containing one is a different command
    # to bash than to this module; and no path containing one can be resolved to check it.
    # `UNREAD_VALUE`, `PICKED`, `GLOB_LITERAL` and `REDIRECTION_MARK` have to be unforgeable for
    # the words read with them to mean anything.
    if any(
        byte in command for byte in ("\x00", UNREAD_VALUE, PICKED, GLOB_LITERAL, REDIRECTION_MARK)
    ):
        raise NotReadOnly("NUL or reserved control byte in command")

    # See `TERMINAL_CONTROL_BYTE`; the spelled forms are read in `_check_command`.
    if TERMINAL_CONTROL_BYTE.search(command):
        raise NotReadOnly("terminal control byte in command")

    reduced, parts = _scan(command)

    # bash and zsh end a word at a space, a tab or a newline, and `shlex` at a carriage return
    # too: `<CR>d=src` is a program's name to both shells, which leaves `d` unset, and an
    # assignment to the readers (#227). A quoted one is in its quote's placeholder here, and a
    # substitution's body is read on its own.
    if "\r" in reduced:
        raise NotReadOnly("a carriage return outside quotes, where no shell ends a word")

    # `/dev/tcp/host/port` opens a socket with no program involved, so it is refused
    # wherever it appears -- as an operand, behind `<`, and inside a quoted word -- rather
    # than left to a per-program validator that would never see it.
    for text in [reduced] + [value for _, value in parts]:
        if NETWORK_DEVICE.search(text):
            raise NotReadOnly("network pseudo-device")

    # `${var@P}` and the Bash 5.3 `${ ...; }` forms substitute without spelling `$(`,
    #  so they are looked for everywhere the shell would still expand: the unquoted command,
    # and inside every `"..."`. A copy inside `'...'` is the inert text bash treats it as.
    # `${name:=value}` is the third: it runs nothing, and it hands the *next* command a
    # value -- a writing flag, or a new `PATH` -- with no `name=` anywhere to be found.
    # The rest re-evaluate a value the module never read; see `SUBSCRIPT` and
    # `ZSH_PARAMETER_FLAGS` for what each one runs. The last gives a word only zsh reads; see
    # `ZSH_NAMELESS_PARAMETER`.
    for text in [reduced] + [value for kind, value in parts if kind == DOUBLE_QUOTED]:
        if PARAMETER_TRANSFORM.search(text) or BRACE_SUBSTITUTION.search(text):
            raise NotReadOnly("deferred command substitution")
        if PARAMETER_ASSIGN.search(text):
            raise NotReadOnly("assignment inside a parameter expansion")
        if (
            ARITHMETIC_BRACKET.search(text)
            or SUBSCRIPT.search(text)
            or SUBSTRING.search(text)
            or INDIRECT.search(text)
        ):
            raise NotReadOnly("arithmetic over a value the module did not read")
        if ZSH_PARAMETER_FLAGS.search(text) or ZSH_GLOB_SUBST.search(text):
            raise NotReadOnly("zsh expansion that re-evaluates a value")
        if ZSH_NAMELESS_PARAMETER.search(text):
            raise NotReadOnly("zsh expansion with no parameter name")

    # zsh replaces `=ls` with the path of `ls`, a file on `PATH` that neither layer reads, and
    # bash leaves it as it is. Read before the redirections are stripped, so that a `<` target
    # is a word here too.
    for line in reduced.split("\n"):
        for token in _tokenize(line):
            if _zsh_equals_expansion(token, parts):
                raise NotReadOnly(
                    f"zsh replaces a word with the path of a command: {_expand(token, parts)}"
                )

    # Read once, for both tiers: the read roots below and the operator's rules further down.
    settings = _settings_permissions()
    roots = _read_roots(settings)

    # A body's opener after a redirection is a program's name to bash, which the stripping below
    # would leave first in its segment, the opener the readers take it for (#178)
    if REDIRECTED_OPENER.search(reduced):
        raise NotReadOnly("a `{`, `do` or `then` after a redirection, which bash runs as a program")

    # Normalize stream discards before tokenization, then the two redirections that are
    # reads or contained writes. Everything `_segments` still meets after this is a `>` at
    # a path this module could not account for, which is the one it has to refuse.
    stripped = SAFE_REDIRECTS.sub(" ", reduced)
    scratch_redirect = _scratch_redirect()
    if scratch_redirect is not None:
        stripped = scratch_redirect.sub(_strip_scratch_redirect, stripped)
    # Each `<` target stripped here is checked once the working directories are known
    input_targets: list[str] = []

    def strip_input(match: re.Match) -> str:
        target = _input_target(match.group(1), parts)
        if target is None:
            return match.group(0)
        input_targets.append(target)
        return " "

    stripped = FILE_INPUT_REDIRECT.sub(strip_input, stripped)

    # Each operator and target of a redirection whose target uses a variable: `SPLICED_REDIRECTION`
    redirections: list[tuple[str, str]] = []

    def mark_redirection(match: re.Match) -> str:
        if not _has_bare_variable(match["target"], parts):
            return match.group(0)
        redirections.append((match["operator"], match["target"]))
        return f" {REDIRECTION_MARK}{len(redirections) - 1}{REDIRECTION_MARK} "

    stripped = SPLICED_REDIRECTION.sub(mark_redirection, stripped)

    # A newline separates commands exactly as `;` does, but shlex counts it as
    # whitespace and glues `ls\nrm` into one word, so the split happens here. A newline
    # inside a quoted string is in the table by now, so it no longer reaches this.
    marked: list[list[str]] = []
    # The separator before and after each segment, for `_unsettled_names`
    separators: list[tuple[str, str]] = []
    carried = "\n"
    # A substitution's body inherits the `&` of the command it sits in: in `echo "$(curl x)" &`,
    # the `curl` runs in the job
    backgrounds = inherited is not None and inherited.backgrounds
    for line in stripped.split("\n"):
        tokens = _tokenize(line)
        # A `&` token is the separator: `&&`, `|&` and a redirection's `&` are tokens of their own
        backgrounds = backgrounds or "&" in tokens
        marked.extend(_segments(tokens))
        line_separators, carried = _segment_separators(tokens, carried)
        separators.extend(line_separators)
    if len(separators) != len(marked):
        raise NotReadOnly("segments this module could not place in the command")
    # A spliced redirection is no word of its command, which every reader below takes as if it
    # were spelled out and stripped. `_unsettled_names` alone reads its target, as a word that
    # uses each name it expands, in the segment where it stands: with `echo x > $s/f; s=d`, `$s`
    # is the value `s` had before.
    segments = [
        words
        for segment in marked
        if (words := [word for word in segment if not REDIRECTION_WORD.fullmatch(word)])
    ]
    if not segments:
        raise NotReadOnly("no command")

    def used_word(word: str) -> str:
        found = REDIRECTION_WORD.fullmatch(word)
        return redirections[int(found.group(1))][1] if found else word

    used_segments = [[used_word(word) for word in segment] for segment in marked]

    allow, deny = _operator_rules(settings)

    # Every binding of every name, wherever it stands, and those of the commands around this
    # one: a substitution's body runs in their shell, so `o=-x; echo "$(sort $o; o=-u)"` binds
    # `o` twice. Each reader below takes a name's values only where the bindings it read are
    # all of these, so that one it doesn't read, such as `{ p=x; }` after `p=y`, leaves the name
    # unread rather than read as the other value. `_known_values` reads the body's own, and
    # the values of the commands around it are added after.
    own_bindings = _bindings(segments, parts)
    bindings = dict(own_bindings)
    for name, count in (inherited.bindings if inherited else {}).items():
        bindings[name] = bindings.get(name, 0) + count

    # Variables assigned a fully literal value in this command. A `$name`/`${name}`/`${=name}`
    # that uses one is spliced into its words and checked as the flags it is, which is how a
    # `_p='--profile x --region y'` hoisted out of repeated vendor calls stops prompting. A
    # `"$name"` is read as the value itself, one that keeps a tilde included; an unquoted use of
    # that one is not, as zsh's `glob_subst` expands the tilde there: `LITERAL_TILDE`.
    assigned = _literal_assignments(segments, parts, bindings)
    splice_vars = {
        name: value.split() for name, value in assigned.items() if not LITERAL_TILDE.search(value)
    }
    loop_values = _literal_loop_values(segments, parts, bindings)
    known_values = _known_values(segments, parts, splice_vars, loop_values, own_bindings)
    # A value the shell may not hold where a word uses it is no value to read: every reader
    # takes the name as unread, the value it had before, as for `cd $d; d=src`. `assigned`
    # holds one that keeps a tilde too, which `splice_vars` leaves out and a `"$name"` reads.
    read = {name for name, values in known_values.items() if values is not None}
    unsettled = _unsettled_names(
        used_segments, separators, parts, read | set(assigned) | set(loop_values)
    )
    for name in unsettled:
        known_values[name] = None
        assigned.pop(name, None)
        splice_vars.pop(name, None)
        loop_values.pop(name, None)
    for name, values in (inherited.values if inherited else {}).items():
        if name not in known_values:
            known_values[name] = values
        elif values is None or known_values[name] is None:
            known_values[name] = None
        else:
            known_values[name] = [*values, *known_values[name]]

    # Each reader puts a value the command sets in its place, which can leave a `~` or an `=cmd`
    # where zsh expands it, after `_tilde_readings` and `_zsh_equals_expansion` read the word. A
    # value no reader resolved may be any text, `_unread_start_values`
    start_values: dict[str, list[str] | None] = {
        name: values if values is not None else _unread_start_values(loop_values.get(name))
        for name, values in known_values.items()
    }
    for line in reduced.split("\n"):
        for token in _tokenize(line):
            if _value_leaves_a_zsh_start(token, parts, start_values):
                raise NotReadOnly(
                    f"a value may leave a `~` or `=` zsh expands: {_expand(token, parts)}"
                )

    # Loop variables whose `in` list is all literal non-flag words, with the values the command
    # sets in place. Collected across every segment first, because the header that binds a name
    # and the body that uses it are separate segments, and `_strip_structure` discards the
    # header. A bare `"$name"` of one of these is exempt from the flag check inside
    # `_check_command`; nothing else is. An unsettled name is none: where a word uses it, it holds
    # a value no header spells. Those of the command around this one too, for a name this one
    # doesn't bind, as for `picked` below: that one counts a use in a body, so each is settled
    # there, and `known_values` holds its values from there too (#178)
    safe_names = (_safe_loop_names(segments, parts, bindings, known_values) - unsettled) | {
        name for name in (inherited.safe if inherited else ()) if name not in own_bindings
    }

    # The paths a glob or `$(ls)` list gives a name, its own, and those of the command around it
    # for a name this one doesn't bind: that one counts a use in a body, so each is settled there
    picked = {
        name: values
        for name, values in (inherited.picked if inherited else {}).items()
        if name not in own_bindings
    }
    picked.update(_picked_values(loop_values))
    # Where a relative word may be resolved from, worked out once for the credential check, the
    # read scope and each substitution's body. A name such a list binds is unread there, though
    # the flag checks read a word zsh alone globs as bash does, `_loop_flag_values`: zsh's `cd $d`
    # goes to a match
    bases, shell_bases, run_bases = _working_directories(
        segments, parts, inherited, {**known_values, **dict.fromkeys(picked)}
    )
    # An assignment's value that holds a wildcard, and what each loop's glob or `$(ls)` gives,
    # wherever its header stands, for the credential check alone, which adds a path to refuse:
    # the command's own, and all of those around it
    globbed = {
        name: list(values) for name, values in (inherited.globbed if inherited else {}).items()
    }
    for found in (_wildcard_assignments(segments, parts), _wildcard_loop_values(segments, parts)):
        for name, values in found.items():
            globbed[name] = [*globbed.get(name, []), *values]
    state = _ShellState(
        bases,
        shell_bases,
        known_values,
        bindings,
        backgrounds=backgrounds,
        run_bases=run_bases,
        picked=picked,
        globbed=globbed,
        safe=safe_names,
    )

    # The links an `ln` here makes, which every path below is resolved through as if they were
    # there already: `ln -s ~ k && cat k/.ssh/id_rsa` reads a credential store (#79)
    _record_planned_links(segments, parts, shell_bases)

    # Layer B: no word may name a credential store, whatever program it belongs to and
    # whatever tier would otherwise approve it, nor may a link a reader follows lead to one.
    _refuse_credential_paths(reduced, parts, state)
    _refuse_followed_credential_links(segments, parts, state)
    _refuse_picks_the_shell_splits(segments, parts, state)

    # Where readers may read. A relative path must be in scope from each working directory: a
    # `cd` inside a pipeline does not move the shell that runs the next command, so the module
    # does not guess which one applies.
    scope = _ReadScope(
        roots=roots,
        bases=state.bases,
        assigned={name: assigned[name] for name in splice_vars},
        loop_values={**picked, **loop_values},
        spells_escape=bool(TERMINAL_CONTROL_SPELLED.search(command)),
        settings=settings,
        backgrounds=backgrounds,
        run_bases=state.run_bases,
        grants=None,
    )
    _check_input_targets(input_targets, scope)
    _check_spliced_redirections(redirections, parts, known_values, scope)

    # A substitution runs a command wherever it sits, so each body is classified by these
    # same rules before the word it produces is looked at, in this command's shell state.
    # Everything above refuses outright or not at all, and the segments below can have no
    # opinion, so a body's refusal still comes first. The shell runs a process substitution
    # without waiting for it, as it runs a job behind `&`: `true <(curl x)` returns at once.
    detached = _ShellState(
        bases,
        shell_bases,
        known_values,
        bindings,
        backgrounds=True,
        run_bases=run_bases,
        picked=picked,
        globbed=globbed,
        safe=safe_names,
    )
    for kind, value in parts:
        if kind in RUNS_A_COMMAND:
            _classify_with(value, depth + 1, detached if kind == PROCESS_SUBSTITUTION else state)

    # A move to a directory the read scope doesn't vouch for leaves every program to the rules,
    # wherever it stands, since a program reads where it runs (#72). What a validator refuses
    # stays refused: the check comes after it. git and `gh` are held to git's scope as well, at
    # the end of `_check_command`: `_check_where_git_runs`.
    unvouched = _unvouched_directory(state.bases, scope)

    # A substitution body is work that was inspected, so `x=$(grep -c . AGENTS.md)` has
    # something to show for itself even though the assignment it sits in is skipped.
    checked = sum(1 for kind, _ in parts if kind in RUNS_A_COMMAND)
    for segment in segments:
        words = _strip_structure(segment)
        if not words:
            continue
        text = " ".join(_expand(word, parts) for word in words)
        if any(pattern.match(text) for pattern in deny):
            raise NotReadOnly(f"a deny rule matches: {text}")
        try:
            _check_command(
                words,
                parts,
                safe_names=safe_names,
                splice_vars=splice_vars,
                scope=scope,
                known_values=known_values,
                quoted_values=assigned,
            )
            _check_where_it_runs(unvouched)
        except NoOpinion:
            # The module cannot read this one. It can still be something the operator has
            # already granted in this exact shape, which is the second tier.
            if not any(pattern.match(text) for pattern in allow):
                raise
        checked += 1

    if checked == 0:
        raise NotReadOnly("nothing to check")


def is_read_only(command: str) -> bool:
    """Whether every command in ``command`` is provably read-only."""
    try:
        _classify(command)
    except NotReadOnly:
        return False
    except RecursionError:
        return False
    return True


def _project_root(cwd: str | None) -> Path | None:
    """The project this session works in, or ``None`` when there is none to vouch for.

    ``$CLAUDE_PROJECT_DIR`` first, because it does not follow a ``cd``. Without it, the
    worktree enclosing the session's directory, found by looking for a ``.git`` entry
    rather than by running ``git``, which would read that repository's config. The home
    directory and ``/`` are refused even when they qualify: a dotfiles repository makes
    ``$HOME`` a worktree, and every read beneath it would be in scope.
    """
    candidate = os.environ.get(PROJECT_DIR_ENV) or None
    if candidate is None and cwd:
        here = Path(cwd)
        candidate = next(
            (str(p) for p in (here, *here.parents) if os.path.lexists(p / ".git")), None
        )
    if candidate is None or not os.path.isabs(candidate):
        return None
    root = Path(os.path.realpath(candidate))
    if not root.is_dir() or root == Path(root.anchor) or root == Path.home().resolve():
        return None
    return root


def main() -> int:
    """Claude Code PreToolUse hook entry point."""
    if sys.version_info < MINIMUM_PYTHON or sys.platform not in SUPPORTED_PLATFORMS:
        return 0
    try:
        payload = json.load(sys.stdin)
        if payload.get("tool_name") != "Bash":
            return 0
        command = payload.get("tool_input", {}).get("command", "")
        if not isinstance(command, str) or not command.strip():
            return 0
        # Claude Code's shell keeps its working directory between calls, so a relative path
        # is read from wherever the session last stood. The payload says where that is.
        # The session's, set once: there is one process per call
        global _SESSION_CWD, _SCRATCHPAD_DIR, REPO_ROOT  # noqa: PLW0603
        global _SETTING_SOURCES, _UNSEEN_RULES  # noqa: PLW0603
        # Read from Claude Code's command line, once, when a settings file needs them
        _SETTING_SOURCES = _UNSEEN_RULES = None
        cwd = payload.get("cwd")
        _SESSION_CWD = os.path.realpath(cwd) if isinstance(cwd, str) and cwd else None
        # This session's scratchpad; see `_scratch_directory`
        scratchpad_dir = payload.get("scratchpad_dir")
        _SCRATCHPAD_DIR = scratchpad_dir if isinstance(scratchpad_dir, str) else None
        root = _project_root(_SESSION_CWD or os.getcwd())
        if root is None:
            return 0
        REPO_ROOT = root
        if not is_read_only(command):
            return 0

        json.dump(
            {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "allow",
                    "permissionDecisionReason": (
                        "every command only reads, or already matches an allow rule"
                    ),
                }
            },
            sys.stdout,
        )
    except Exception:  # noqa: BLE001 - fail closed, whatever the error
        # Fall back to silence on any unexpected error or malformed input
        return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
