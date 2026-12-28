# ttk-sh-auto-approve

Claude Code plugin:

- A `PreToolUse` hook that auto-approves Bash commands it can prove are read-only, so they don't
  raise a permission prompt, and `curl` GETs of the documentation sites a project lists
- A `PostToolUse` hook that restores the final newline a `Write` or `Edit` left out

Distributed through the `things-to-know` plugin catalog.

This file is canonical and tool-agnostic. `CLAUDE.md` imports it. If your tool
insists on its own filename, symlink to this file rather than copying it.

## Layout

- `plugin/` is the plugin root and the **only directory that ships** to users.
  Tests, CI, this file, `CLAUDE.md` and `.claude/` stay in the repo.
- `plugin/hooks/hooks.json` runs
  `python3 -I ${CLAUDE_PLUGIN_ROOT}/scripts/sh_auto_approve.py` on every Bash tool call,
  and `.../scripts/ensure_final_newline.py` after every `Write` and `Edit` (exec form, so the path
  needs no quoting)
- `tests/test_hook_contract.py` runs both hooks exactly as `hooks.json` defines them
- `ci/validate_plugin.py` wraps `claude plugin validate` (see "No `version`").
- `tools/explain.py` prints the hook's verdict and reason for each command, for a given
  session (see [Develop](#develop))
- `tools/synthetic_transcript.py` made `tests/fixtures/transcript.jsonl` out of a real
  transcript, every value replaced; its docstring says what it keeps
- `tools/verdict_diff.py` lists the commands the hook's tests ask whose verdict differs between
  an earlier hook and the working copy's, each asked in its test's context
- `tools/tests_against.py` runs chosen tests of `tests/test_sh_auto_approve.py` against the
  working copy's hook and against another, a revision's or a file, and prints each result, such as
  a finding's test failing on the hook a review read
- `tools/transcript_calls.py` counts the Bash calls whose command matches a regular expression, in
  every transcript on the machine, by session and by how Claude Code decided each
- `pyproject.toml` and `uv.lock` pin the dev tools (`coverage`, `ruff`), which `uv` installs
  into `.venv`; neither ships
- `docs/` holds the guides that would grow `README.md` too long: installing from a clone, and
  releasing

## Rules for the approval hook

- **Threat model:** the hook may run while Claude's context is poisoned. An
  approval for a command that isn't read-only is the failure to avoid.
  - Known gap: a read-only command can still print a secret
    - The hook approves reading a `.env` file inside the project, an `additionalDirectories`
      entry or the session's scratchpad, `grep -r` included
    - And one a `Read()` allow rule of the project or the user names, unless a `Read()` deny or
      ask rule matches it; see `Read()` below
    - The README's section "Secrets inside your project" tells users what still stops it
  - Known gap: a link a command makes before it reads through it
    - Both layers resolve a path through the links on disk, and through each link an `ln` in
      the same command makes (`_record_planned_links`)
    - Not through one that another program makes, under an operator's rule for it: `tar x`,
      `unzip`, `cp -s`, `git worktree add` or a script
    - A scratchpad whose own path is a link is none: no command reaches it
  - Known gap: git in a repository whose root is out of the read roots, as for a project that
    is a package of a larger repository
    - The hook measures each path git takes, but not what a subcommand reads with none:
      `git log -p` and `git diff` read the whole repository
  - git runs what its repository names: a program in its config, as `core.fsmonitor` on
    `git status`, or a hook
    - A repository gets there with no prompt: as an archive that holds its `.git`, or file by
      file through the `Write` tool, into the scratchpad too (#104)
    - So before approving a git command the hook asks git, from each directory the command may
      run in, which keys the repository sets and where its hooks are (`_check_git_repository`)
      - `git config --list --show-scope` and `git rev-parse --git-path hooks`, which start no
        program the config names: `test_asking_git_runs_no_program_the_config_names`
    - A key `GIT_CONFIG_KEYS` lacks is no opinion, for every git command
      - An allowlist: a key a later git adds prompts
      - At a cost: in a repository with LFS's local filters, a partial clone or `core.worktree`,
        which a submodule's own git directory sets, the hook approves no git command, so those
        Claude Code doesn't run itself prompt
      - A submodule's keys in the superproject's config are on the list, but not `update`, which
        `git submodule update` runs as a command
    - `core.sshCommand`, `core.gitProxy` and `remote.<name>.uploadpack` are no opinion only for
      a command that contacts a remote
    - A hook a read runs, `post-index-change`, is no opinion where the hooks directory holds it
      (`GIT_READ_HOOKS`)
    - The system's config, the user's and the environment's are the operator's own, and so is a
      hooks directory they name by an absolute path
      - A relative one names a directory of each repository, which decides what it holds
    - In a command that writes into the scratchpad, git is no opinion where it may find its
      repository there: where it runs there, or through a `.git` that leads there
      (`_check_git_beside_a_scratch_write`)
      - git reads its repository when it runs, after a write the command makes first: with
        `.git/objects` and `.git/refs` there, a redirection of `.git/HEAD` and of a `.git/config`
        that sets `core.fsmonitor` made git 2.43.0 run the program on a `git status`
      - Through any directory git may take for a git directory, from where it runs up to `/`,
        valid now or not (`_git_directory_into_scratch`)
        - git skips one that isn't valid yet and reports the repository above it, which the
          write can then make valid: a `commondir` into the scratchpad, whose `objects` and
          `refs` a `mkdir` there makes
        - Its `.git`, a `gitdir:` that file names, the directory itself as a bare repository, and
          their `HEAD`, `objects`, `refs`, `config` and `commondir`, by text and through links
        - A `.git` file and a `commondir` read as git reads them (`_git_file_as_git_reads`): the
          whole file, less its trailing line endings, up to a NUL, a leading space included
          - One past `GIT_FILE_SIZE_CAP`, or not a regular file, is no opinion
      - And where the repository's config sets `include.path`, wherever it points: git lists
        the keys of a file an include names only once the file is there, and reads it when it
        runs, after the write
        - At a cost: an include out of the scratchpad is no opinion beside such a write too
      - Wherever the write stands, as `_PLANNED_LINKS` for a link: a loop can run git after it
        - The command is read again only where git was asked before the write was read
          (`_GIT_ASKED_UNWRITTEN`): a redirection is read before any segment
      - At a cost: `git -C <scratchpad>/<worktree> log -1 > <scratchpad>/x` is no opinion
    - A directory the command may run in that isn't there is no opinion: git can't be asked
      there, and a program before git in the command may make it, as `tar x` under a rule
      - At a cost: the directories are an over-approximation, so a `cd` target the shell never
        stands in counts too, as `./scripts` in `cd ./plugin && cd ./scripts && git log -1`, and
        `./build` in `git log -1; cd ./build && ls`
    - Known gap: a nested repository the index holds as a gitlink, an initialized submodule
      among them, where `git status` and `git diff` run git under its config (#179)
    - Known gap: a key the operator's scope lists is trusted wherever its file is, as a file in
      the read roots that `~/.gitconfig` links to or includes, which a session can write
    - Known gap: Claude Code 2.1.334 runs `git status`, `git log -1` and `git diff` through its
      own read-only set, with no hook and no rule, whether the hook approves them or says nothing
      (#206)
      - So the check decides what Claude Code would prompt for, such as `git -C <dir> status`,
        and what the hook approves by an operator's rule beside its own reads
    - A directory `CDPATH` may take a `cd` to is no opinion, as for every program: see Shell
      below (#118)
    - `gh` isn't held to it: the git commands gh 2.104.0 ran to find its repository started
      neither a `core.fsmonitor` nor a `post-index-change`
  - A reader that follows links while it recurses, such as `grep -R`, reads where they lead
    - Both layers walk its directory operands for links (`LINK_FOLLOWERS`), every entry,
      ignore files or not
      - And one attached to its flag, as diff's `--from-file=<dir>`, cut where the read scope
        cuts it
        - Only for a flag the reader's table lists as taking a file: a value attached to another,
          as `--color=always`, names nothing it reads
        - At a cost: a file flag the shell rewrites, as `'--from-file=<dir>'`, can't be cut there,
          and is refused outright
    - Past `MAX_WALKED_ENTRIES` the command is refused outright, under any rule
    - Behind `xargs`, `find -exec` or `parallel`, no word names what it reads: refused outright
    - An operand below a value the hook didn't read isn't walked: the residual of `grep -r x "$d"`
    - A wildcard operand is matched every way a startup file can make the shell read it
      (`_glob_matches`); one it can't bound, such as `**`, is walked from its literal directory
  - An assigned value stands in a path as the command assigns it, the blanks at its edges included
    (`_ReadScope`)
    - Unquoted, the shell splits the word there: `d='. '; cat $d/etc/hostname` reads `.` and
      `/etc/hostname`
    - Quoted, the blank is part of the path: `"$d/x"` with `d='<scratchpad> '` is in a directory
      beside the scratchpad
  - A wildcard the shell expands reads what it matches, which can be a link out, as `k*` is
    with `k -> ~/.ssh`
    - Both layers read each path it may match, `_glob_matches`' way, as a literal path is read,
      through its links (`_wildcard_reach`)
      - One in a credential store is refused outright
    - So is a wildcard an unquoted expansion puts in a word from a value the hook reads, as `$f`
      after `for f in 'k*'` (`_globbed`)
    - So is a variable a `for` list binds to a wildcard's matches or to a `$(ls)`, read as each
      path the list can give it (`PICKED`), in a substitution's body too
      - And each path a word glues to an option, as in `--file=$f/k/id_rsa` (`_glued_pieces`)
      - And a name an operation reads, as in `${f%/}` or `${f:-x}`, which can leave the value as
        it is (`_operand_name`)
        - A trim that changes the name, as `${f%1}` makes `d1` into `d`, is the residual of a
          value the hook doesn't read, as for any other variable (#172)
      - A name with a wildcard among its values, past `MAX_SPELLINGS` spellings of a word,
        refuses the word outright (`_refuse_unread_picks`)
        - At a cost: `for f in s* a0 ... a69; do echo $f; done` is refused
      - The credential check reads each list wherever its header stands, however often the
        name is bound, as for an assignment below (`_wildcard_loop_values`)
    - So is a wildcard in front of a value the hook didn't read, as in `d1*/k/$g`, where a match
      leads into a store or to a directory that holds one
    - An assignment's value that holds a wildcard, as in `f='k*'`, only the credential check
      reads (`_wildcard_assignments`)
      - The read scope and the flag check read `$f` as unread
      - Wherever the structure puts it, as after `do` or `!`
      - An append, `f+='k*'`, as the text it adds
        - The value it adds to is one the hook doesn't read, as in `f=d; f+='1*/k'`
      - A copy, `g=$f`, is a value the hook doesn't read
        - The residual of `cat $g/id_rsa` under `Bash(cat *)`
    - And a word that spells an operator of zsh's `EXTENDED_GLOB` unquoted, `^`, `#` or a `~`
      after its start (`ZSH_GLOB_OPERATOR`), for the path checks alone
      - And a value that spells one, as `f=x; f='^x'` assigns, which `GLOB_SUBST` matches where
        `$f` is unquoted (`_wildcard_value`)
      - The flag checks read `HEAD~1` as bash does, and as zsh may, the text in front of the
        operator followed by any other (`_zsh_glob_prefix`)
        - So a loop over `HEAD~1` gives no flag
        - A loop over `^x` or `a#-o`, which zsh 5.9 matched against a file `-o`, gives one, as in
          `git diff $r..HEAD`
        - Not where a quoted `"$r"` is the whole word, which the flag check exempts
          (`_safe_loop_names`): the residual #147 tracks
    - One it can't bound, `**` or a group, reaches each link below its literal directory, walked
      as for a reader that follows links (`GLOB_AT_ANY_DEPTH`)
      - zsh's `***` matches through a link
      - bash's `**` with `globstar`, and zsh's `**` and `(*/)#`, match a link by its name but
        nothing below it
        - A reader that follows links still reads below it
      - Each is read as `***`
        - At a cost: `grep -r PRIVATE **/d1` is refused where a link below the literal
          directory leads to a store
    - An operator that matches within one component, such as `[^.]` or zsh's `^x`, is matched
      there
    - A glob character a quote holds is the character it is (`_glob_word`)
    - Past `MAX_WALKED_ENTRIES` matches, or entries walked, the command is refused outright, under
      any rule, in any program
    - Each match costs a resolution in each layer, in time linear in each name it compares
      (`_ComponentPattern`)
  - One approval makes a network call: a `curl` GET of one URL on a listed site
    - What leaves the machine is a URL Claude wrote, which a poisoned context can put a secret in
      - So the request goes to an exact listed host, with no userinfo, redirect, proxy or
        `--resolve`
    - What comes in is the page, into Claude's context
      - The README says what to leave out of the list
    - Only the project's settings files widen it, through the list; see `curl` below
  - Some approvals write, each only into the session's scratchpad: a redirection there, such as
    `>`, `>>` or `2>`, and `mkdir` and `touch` (`_check_scratch_write`)
    - Each path written resolves there through each link, as a read's does
      (`_resolves_into_scratch`)
    - A write there can build a repository that git then runs in: see git above
      (`_check_git_beside_a_scratch_write`)
    - `mkdir` and `touch` are read flag by flag; any other form is no opinion, so an operator's
      rule still decides it
      - Not `mkdir -m`, `touch -h`, or a `..` in a path: `mkdir -p` makes each directory along
        the path as written
      - Nor `mkdir` where the scratchpad isn't a directory on disk: `mkdir -p` would make the
        tree above it too, which a cleanup of the temporary directory may have removed, with the
        mode the umask leaves rather than the private one Claude Code made
- **Shell**:
  - The `Bash` tool runs bash or zsh: the user's `$SHELL` when it is one of them, or the one
    `CLAUDE_CODE_SHELL` names. Every rule has to hold under both grammars.
  - When only one shell expands a construct (zsh's `${(e)x}`, `$~x`, glob qualifiers, `=(...)`,
    `echo` escapes without `-e`), refuse it wherever it is spelled.
    - And zsh's braces with no name, as `${:-x}`, which gives the word, and `${:+x}`, which gives
      nothing (`ZSH_NAMELESS_PARAMETER`): bash rejects them as a bad substitution
      - zsh 5.9 printed a fake key for `cat ${:-~/.ssh/id_rsa}`, and the bytes of `/usr/bin/ls`
        for `cat ${:-=ls}`
      - Behind zsh's `=`, `^` and `~` flags too, and with a quoted name or a command's output,
        which zsh takes for no name where it's empty, as in `${"":-x}`
      - Not `${#:-x}`: `$#` with a default to bash, and the word's length to zsh, a number in both
      - Not `"${"":-x}"`, which the hook reads as 2 quoted words: zsh expands no `~` or `=` in
        double quotes
      - At a cost: `echo ${:-x}` is refused
    - Except a tilde, which the hook reads as each shell expands it (`_tilde_readings`): zsh's
      `~"/x"` and `""~/x`, and bash's `x=~/y` in an argument
      - A word is approved only where every reading is, and Layer B reads each of them
      - A value the two shells store differently, as `x=~"/y"`, is not read
      - zsh reads a `~`, and an `=cmd`, once the word's quotes are gone, so an empty quote in
        front of either is none to zsh, and keeps it to bash (#229)
        - zsh 5.9 printed a fake key for `cat ""~/.ssh/id_rsa`, and the size of `/usr/bin/ls`
          for `cat ""=ls | wc -c`
        - Not with `SH_FILE_EXPANSION`, which a startup file can set: zsh 5.9 then kept both
      - A value the command sets that may leave a `~` or an `=cmd` where zsh expands it, as `$v`
        in `$v~/x` with `v=`, refuses the command outright (`_value_leaves_a_zsh_start`)
        - The readers put the value in after `_tilde_readings` has read the word: they read
          `~/x` in the working directory
        - And one that makes a start:
          - One ending with a `:` in a value, under `MAGIC_EQUAL_SUBST`
          - One ending with a blank where an unquoted use splits it, under `SH_WORD_SPLIT`
        - And a use the readers can't resolve: zsh's `=` and `^` flags, as `$=v`, and a subscript
          in braces, as `${v[1]}` (#234)
          - And the `~` flag behind either, as `${=~v}`, which `ZSH_GLOB_SUBST` refuses only alone
            or first
          - And an operator in braces, as `${v:-}` and `${v#a}` with `v=a`:
            - The defaults `:-` and `-` give the value or the word
            - The alternates `:+` and `+` give the word or nothing
              - And `+` may give nothing whatever the value: a name the command binds may be unset
                where the word uses it, as `v` in `false && v=; cat ${v+x}~/x`
            - Any other operator may give nothing
          - Past a quote or a command's output in the braces, as `${v:-""}`, the hook doesn't
            find the end: any `~` or `=` after it refuses the word
        - And a subscript or a modifier after an unbraced name, as `$v[1]` and `$v:t`, which zsh
          applies to the value, in double quotes too (#232): any `~` or `=` after one refuses the
          word, as a modifier's end is hard to find
          - What zsh reads there otherwise, as an absolute path, is #231's and #212's
        - And a value no reader resolves, as a copy in `w=$v` or a command's output in
          `v=$(true)`, read as one that may be empty or end with a blank or a `:` (#237)
          - And a command's output in the word, as `$(true)~/x`
          - And zsh's nested substitution, as `${${v}}`, whatever name it holds
          - And a name zsh's short `for` binds, as in `for v in '' a; cat $v~/x`
          - A name a glob or `$(ls)` list picks is a file's, which isn't empty
          - At a cost: `n=$(wc -l < f); echo $n=lines` is refused
        - A name the command doesn't set is left to the readers, which can't resolve it
  - A carriage return outside quotes, `<CR>` here, is refused outright, under any rule: bash
    and zsh end no word there, and `shlex` did, so the hook read `<CR>d=<s>` as an assignment,
    where both shells ran a program of that name and left `d` unset (#227)
    - A quoted one stays approved, as in `grep -c '<CR>' f`
    - At a cost: a harmless one too, as in `<CR>cat README.md`, which runs no program
  - Aliases and functions from the user's shell startup file apply as well, and the hook can't
    see them. The module docstring of `sh_auto_approve.py` has the sources.
  - A `cd` or `pushd` target `CDPATH` may redirect, one that doesn't start with `/`, `./` or
    `../`, leaves every program in the command to the rules, wherever it stands (#118)
    - A startup file the hook can't read may set `CDPATH`: with a `sub` in both, bash 5.2.37
      took `CDPATH`'s
    - The read scope places it below `UNREAD_VALUE` (`_cdpath_redirects`), as for `cd "$d"`
    - At a cost: `cd docs && ls` is no opinion, where `cd ./docs && ls` is approved
      - And `cd docs && wc -l < f` is refused outright, under any rule, as an input redirection
        after `pushd "$d"` is
    - And for a word `cd` that is no command, which `_directory_targets` reads as a move too, as
      in `grep -w cd README.md`
  - A `{`, `do` or `then` after a redirection on its line is refused outright
    (`REDIRECTED_OPENER`): bash runs it as a program of that name, and the hook strips the
    redirection before it reads a body's opener (#178)
    - At a cost: `echo x 2>/dev/null do` too
- **Fail closed.** Print nothing unless the command is proven read-only. On
  any error, exit 0 with no output. Never exit 2: that blocks the call instead
  of handing it to the user. A crash or timeout also falls back to the normal
  permission prompt, but shows the user a hook error.
- **`gh`**
  - The hook reads `gh api` GETs itself
  - And `gh api graphql`, a POST of a document that only queries (`_check_gh_graphql`): a
    document can hold a mutation
    - Each definition has to be a query or a fragment, read by GraphQL's grammar: a `mutation`
      in a string, a comment or a selection set is data
    - The lexer is strict, so that it ends a string or a comment where a server's lexer does:
      no control character, escape the grammar doesn't list, or block string holding `"` or `\`
      - Nor a `\r` with no `\n` after it: Ruby 3.3's `/#.*$/` ran past one to the `\n`
    - No field with a value the hook didn't read: the shell's value can close a string and add
      a mutation, and in a `-F` field, `@path` reads the file
      - A value the command sets is read in its place (`_unread_words`): inside the document, or
        as a variable's value
        - At a cost: a document a value holds whole, as in `-f query="$q"`, is refused: the
          document is read as written, `$q`
    - No `-F` document with a placeholder gh fills in from the repository
      (`GH_FIELD_PLACEHOLDER`): git lets a branch's name hold `"` and `}`
  - No word after `gh` binds a name of the shell (`_bindings`): a field's key is often the name of
    its value, as in `-f q="$q"`
    - Any other program's `name=` argument still counts as a binding, as in `make q=1`, which
      leaves `q` a value the hook doesn't read
    - At a cost: `gh`'s own behind a wrapper, as in `timeout 5 gh api ... -f q="$q"`
  - `gh api` refuses a word that holds a value the hook didn't read, save past the start of a GET's
    path, which no rule overturns (`_check_gh`)
    - In bash, the value is any text:
      - The rest of a URL in the endpoint `"http$s"`: gh requests an endpoint that holds `://` from
        the host it names
        - With a file's text in `s`, as in `s=$(printf '://<host>/'; cat f)`, gh 2.89.0 sent it to
          that host, without the token
      - `raphql` in the endpoint `"g$v"`, for which gh 2.89.0 built a GET to `/graphql`
      - `@path` in `-F "q=$q"`, which gh reads and sends
    - Under zsh's `GLOB_SUBST`, a `|` in an unquoted value alternates within a path component,
      and the matches can be several words: beside files `+5m` and `-XDELETE`, `--cache 1h$v`
      with `v='x|+5m|-XDELETE'` was `--cache +5m -XDELETE`, for which gh 2.89.0 built a DELETE
    - A value the command sets is read in its place, as for `--jq` below (`_unread_words`)
    - Past the start of a path it is read as any text, as `$sha` in
      `"repos/o/r/commits/$sha/check-runs"` (`UNREAD_IN_A_PATH`)
      - Only where the command spells the start, `repos/` or `/repos/` (`REST_PATH_START`): Go reads
        a URL's scheme only in front of the first `/`, so gh made no request for `"repos/o/$s"`
        with `s=x://127.0.0.1:<port>/`
        - Not after any `/`: `"http:/$s"` reached the host in `s`
      - Only where the value is one word whatever it holds (`ONE_WORD_EXPANSION`): a quoted `$s`,
        `${s%%/*}` or `${s:0:7}`
        - Not `"repos/$@"` or `"repos/${a[@]}"`, nor zsh's `"repos/$=s"`: several words, where a
          later `-XDELETE` is a flag
      - At a cost: a file's text, or a secret the environment holds, can reach the API's host in the
        path, as it can through a path Claude writes
    - At a cost: a value from a substitution or the environment anywhere else, as in
      `-f "q=$q"`, which gh sends as it is, and an operator in a path, as `${s:-x}`
    - And a word a shell may rewrite through a tilde, or through an operator of zsh's
      `EXTENDED_GLOB`
      - A `~` where a shell may expand it (`_tilde_may_start`): with only text that may be empty
        between it and the start, an `=` or a `:`
        - zsh expands it after the word's expansions: zsh 5.9 made `""~/x`, and `$v~/x` with
          `v=`, the home directory's `x`
        - And so after a value that may end with an `=` or a `:`: zsh 5.9 made `q=x$v~/y` with
          `v=a:` the home directory's `y`
        - Not `HEAD~1` or `contents/~/x`, which bash 5.2.21 and zsh 5.9 passed as written
        - At a cost: `q=a=~/c` and `a:~/x`, which neither shell expands
      - A `#` or a `^`, and a `~` after the start beside a wildcard
        (`_zsh_glob_operator_applies`): zsh 5.9 made the endpoint `g#raphql` into `graphql`
        beside a file of that name
  - It reads these subcommands itself, flag by flag (`GH_READ_SPECS`): `pr view|list|diff|checks`,
    `run list|view`, `issue view|list`, `repo view` and `search issues|prs`
    - With a whole-word `$n` or `"$n"` that a `for` loop over literal words binds, once for each
      value (`_gh_loop_turns`)
      - A header after `do`, `then` or `{` too, as in a nested loop (#178)
        - Only where every use is in the body that holds it (`_body_end`)
        - At a cost: `for x in a; do for n in 1 2; do true; done; done; gh issue view $n` is
          read as written
      - And a loop around a substitution, in the substitution's body, as in
        `for n in 72 69; do echo "$(gh issue view $n)"; done` (#178)
        - Not where the body binds the name again
      - Only where every word the shell rewrites is such a use
        - Beside a `$x` no loop binds, the command is read as written
          - So a `--jq "$f"` there is refused outright
      - An unquoted `$n` only where every value is one word under both shells
        (`UNQUOTED_LOOP_VALUE`): `for q in 'a b' c` is not read
      - Not where a header word is one zsh may glob, as `.title^` with `EXTENDED_GLOB`
      - Nor past `MAX_WORD_SHAPES` turns, where the command is read as written
      - A deny rule that matches a turn, `gh` and its words, refuses the command, as it refuses
        the turn written out (`_check_gh_turns`)
        - Only a deny rule in the project's 2 settings files: the hook reads no Bash rule from
          the user's or the managed settings (#181)
        - No ask rule: the hook leaves a Bash ask rule to Claude Code, which has the text as
          written (#181)
        - Not one that spells a wrapper in front of `gh`, such as `timeout 5` (#181)
        - Not in a loop the hook reads as written, as past `MAX_WORD_SHAPES` turns (#181)
        - Not one that matches a value an assignment sets, as in `n=72; gh issue view $n`: a
          deny rule is matched against the text as written (#181)
        - After the loop's `done`, each value of its list is matched, though the name holds one
          - A `break` can leave any of them
          - At a cost: `for r in o/secret o/a; do true; done; gh repo view $r` is refused under
            a deny rule for `o/secret`
  - It leaves any other subcommand, and a flag the table doesn't list, to the operator's rules
    - Read-only ones too, such as `gh pr status`, `gh repo list` and `gh search code`
  - A `--jq` that reads the environment, or that the shell rewrites, is refused, which no rule
    overturns
    - Except a loop variable it reads as above, within those limits: each value is read as the
      filter
    - On `gh api`, a value the command sets, an assignment's or a loop's, is read in its place,
      as for any other validator (`_unread_words`)
      - As bash puts it in: a word zsh rewrites otherwise is refused, as for a subscript or a
        modifier after an unbraced `$a`, in `"$a[1]"` or `"$a:h"`, or an operator of
        `EXTENDED_GLOB`, unquoted or in a value an unquoted expansion puts in
        - And in such a value, an alternation or a numeric range, which `GLOB_SUBST` alone
          matches (`ZSH_PATTERN_IN_A_VALUE`): `'.'$q` with `q='"x|env|y"'` is `."x`, `env` or
          `y"`, so zsh may pass `--jq env`
        - And a value where `MAGIC_EQUAL_SUBST` may read an `=cmd`: zsh expands one that starts
          an expression, after a word's first unquoted `=`, a value's own included, and after
          each `:` that follows it
          - A value that starts with `=`, or holds `==` or `:=`: `.a=$v` with `v='=ls'` is
            `.a=/usr/bin/ls`, and `.x=$v` with `v='a:=ls'` is `.x=a:/usr/bin/ls`
          - A value that holds `=` where the word holds another after it, which a `:` may
            start: `x${v}:=ls` with `v='a=b'` is `xa=b:/usr/bin/ls`
          - At a cost: `'.a='$v`, and `x${v}=ls` with `v='a=b'`, which zsh 5.9 left as they were
        - Spliced whole too, as `$q` in `q=.x#^b; gh api repos/o/r --jq $q`: `GLOB_SUBST` makes
          the value's word eligible for filename generation, and for the expansion of a `~` and
          of a leading `=`
          - A `|` or a `<` too, though `_literal_assignments` splices no value that holds one
          - And a `==` or a `:=`, as in `q='.a==ls'` and `q='.x=a:=ls'`
  - Operators can drop native `Bash(gh ... view|list *)` allow rules for the subcommands the hook
    reads
    - A native rule still approves `--jq '$ENV.GH_TOKEN'`, and only a native deny rule stops that
- **`curl`**
  - The list of sites is the project's `WebFetch(domain:HOST)` allow rules (`_curl_sites`)
    - In the files the operator's Bash rules come from: `.claude/settings.json` and
      `.claude/settings.local.json`
    - Only from a file Claude Code applies, as for the Bash allow rules: see "Audit an allow rule"
    - Claude Code protects `.claude/`: a session's `Write` or `Edit` there is never auto-approved
      outside `bypassPermissions`
    - A repository commits `.claude/settings.json`, so a cloned one can list sites, as it can
      allow a Bash command
  - An allow rule lists a host only as written: an exact host, with no whitespace or capital
    letter
  - A `WebFetch` deny or ask rule withholds the hosts it covers
    - From the project's settings, the user's and the managed ones: Claude Code applies all of
      them, and none to a `curl`
  - Nothing is listed while a settings file the hook reads can't be read
    - Nor while managed settings set `allowManagedPermissionRulesOnly`
  - A call the validator doesn't approve is `NoOpinion`, as for `gh`
    - So an operator's `Bash(curl ...)` rule still decides it
    - That includes `-L`, a word spliced in from a variable, a command with a job behind `&`
      (in its substitutions too), a process substitution, and any curlrc unless the command
      starts with `curl -q`
- **`Read()`**
  - The read scope takes in what the `Read()` allow rules of the project and the user name
    (`_read_rule_grants`)
    - `Read(//<dir>/**)` or `Read(~/<dir>/**)`: the directory, as an `additionalDirectories`
      entry, with its exclusions (`_reaches_a_secret`)
    - `Read(//<file>)` or `Read(~/<file>)`: that file alone, not a directory or a link
    - No other form: a relative one names a path in scope already, and any other wildcard is
      left to Claude Code
    - From the 2 files the Bash rules come from, only where Claude Code applies them
    - From the user's `settings.json`, in `CLAUDE_CONFIG_DIR` or `~/.claude`, only where the
      session loaded the `user` setting source (`_users_grants_apply`)
      - In a workspace with no trust record too: Claude Code's warning for one says to put the
        rules "in user or managed settings instead"
      - Claude Code's command line, where the source is read, only where the user's file holds
        a rule the hook takes: on macOS, reading it is a run of `ps`
      - Not while `SH_AUTO_APPROVE_SETTINGS` names the rule files instead, as for the tests and
        `tools/explain.py`'s `--settings` and `--no-rules`
    - Not from the managed settings, whose allow rules the hook leaves to Claude Code
  - A grant is a read, and git runs what its repository's config names: under a grant, git is
    vouched for only where the repository's git directory and common directory are in the roots
    (`_git_config_trusted`)
    - So in a worktree of the project's repository, in another session's scratchpad
    - Not in a repository whose config is its own, unpacked in a granted directory
    - Any directory holding a `HEAD` is a git directory to the hook (`_git_dir_at`): git may
      take one for it by what `HEAD` holds, a link into `refs/` included
    - Not in a command that makes a link (`_PLANNED_LINKS`): it may be the `.git` git reads,
      which isn't on the disk yet
    - For `-C`, from which git finds the repository, and for a directory a `pushd` moves git or
      `gh` to (`_check_where_git_runs`)
      - `gh` runs git there to find its repository
      - Nor does the hook run git there itself, to ask where a remote leads
        (`_check_git_remote_reach`)
      - Any other program reads there under the grant alone
    - Known gap: a deny rule doesn't stop git printing a path from history, in objects the
      project's git already reads
  - A `Read()` deny or ask rule withholds what it matches, read broadly (`_withheld_patterns`)
    - A negated allow rule, `Read(!...)`, withholds too, though Claude Code's docs define the
      negation only for deny and ask rules
    - From the project's settings, the user's and the managed ones, as for `curl`
    - From those grants only: not from the project, its `additionalDirectories` or the
      scratchpad, which the README's section "Secrets inside your project" covers
    - A directory is withheld where a rule matches anything below it, read from the disk
      (`_withheld_below`)
      - Past `MAX_WALKED_ENTRIES` entries, it is withheld
      - Through the walk a reader that follows links walks (`_walk_directories`)
        - Below a link, as below a directory, only where a rule can still match there
        - And only where it leads to a directory in a grant (`_leads_into_a_grant`), #136
          - A reader that doesn't follow links reads nothing through one
          - One that does is refused a link out of its grant (`_followed_links`), unless a root
            holds both the link and where it leads, whose reads no rule withholds
          - Into any grant, not only one that holds the link: with grants for `<dir>` and
            `<dir>/b`, and `<dir>/b` a link out of `<dir>`, a link below it into `<dir>` is read
            as a path below `<dir>`, which the grant for `<dir>` takes
        - Below a link into a grant, for every reader: the walk for the links a reader follows
          lists a directory once, by the first path it reaches it by
          - So in `grep -R x <dir> <dir>/b`, where `<dir>/a` is a link to `<dir>/b` and
            `<dir>/b/c` one to `<dir>/d`, it places `c` as `<dir>/b/c` alone, and misses a rule
            for `<dir>/a*/c/secret`, which this walk matches
          - At a cost: under a rule such as `Read(//**/.env)`, a link to a large tree in a grant
            withholds the directory from `ls` and `grep -r` too, a cost the README's "`Read()`
            rules" section names
      - From where the path leads, a link before the `..` after it
      - Not at all where no rule can match below the directory
  - Nothing is granted while a settings file the hook reads can't be read
    - Nor while managed settings set `allowManagedPermissionRulesOnly`
    - Nor while Claude Code's command line carries `--settings` or `--disallowedTools`, which add
      rules the hook doesn't read, or can't be read
  - Out of the hook's view: managed settings from the server or a macOS configuration profile,
    as for `curl`
- **Widening**: a change that approves more records where it stops, as
  `TheWideningsHaveAnEdge` does for the loop and splice widenings
  - Each new approval comes with its paired refusals
  - Each refusal sits beside a control approved under the same setup, so a setup that silently
    does nothing fails instead of passing
  - For a path-based widening, the refusals include a recursive read, such as `grep -r`, of the
    directory holding each credential store: Layer B refuses a word that names a store, not one
    that names its parent
  - git's quoted pathspecs, such as `'../*'`, reach no further than a literal `..`
    - Where the repository's root is in the read roots, git stops both there:
      `test_git_refuses_a_pathspec_above_its_repository` pins that stop
    - Where it isn't, the hook measures each path git takes (`_check_git_paths`), with
      `RefusesGitPathsInAnEnclosingRepository`'s refusals
- **Stdlib only, isolated interpreter.** `-I` ignores `PYTHONPATH` and user
  site-packages, and keeps the script's own directory off `sys.path`. If the
  hook is split into modules, add its directory explicitly:
  `sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))`.
- **Paths.** Never write under `${CLAUDE_PLUGIN_ROOT}`; it changes with every
  release. Persistent state goes in `${CLAUDE_PLUGIN_DATA}`. Per-project rules
  are found through `${CLAUDE_PROJECT_DIR}`, e.g.
  `$CLAUDE_PROJECT_DIR/.claude/settings.local.json`. Both are exported to the
  hook's environment.
- **Python version**:
  - The hook runs on whatever `python3` is first on the user's `PATH`, and stays silent below
    `MINIMUM_PYTHON` (3.12) or outside Linux and macOS
  - Keep `MINIMUM_PYTHON` in the CI matrix, and in the Makefile's `TEST_PYTHON_VERSIONS`

## Rules for the newline hook

- **One write**:
  - `ensure_final_newline.py` appends a single line ending, the one the file uses, to the file
    a `Write` or `Edit` named, and only inside the directories its docstring lists
  - It changes nothing else
- **Errors exit 1, never 2**: For a `PostToolUse` hook, exit 2 hands stderr to Claude as feedback;
  exit 1 only shows the user an error
- **The approval hook's last 3 rules hold for it too**:
  - stdlib only and `-I`
  - the paths
  - the Python version (tested to keep its `MINIMUM_PYTHON` and platforms in sync with the
    other hook's)

## No `version`

`plugin/.claude-plugin/plugin.json` deliberately has no `version`. The version
users get is derived from the commit sha pinned in the catalog entry, so a
release is a catalog change. A `version` field would override the pin, and a
sha bump without a version bump would then leave users on the old copy.
Consequence: `claude plugin validate --strict` always fails on the missing
version, so CI runs `ci/validate_plugin.py`, which fails on every other warning, as `--json`
reports them, and on a `version` that `plugin.json` sets, which `claude plugin validate` doesn't
warn about.

## Develop

- Run your working copy over the installed one:
  `claude --plugin-dir ./plugin` from the repo root, then `/reload-plugins`
  after edits. A `--plugin-dir` plugin with the same manifest name replaces the
  installed one for that session; `claude plugin list` still shows the
  installed one as enabled.
- Verify with `make check`, or with one target such as `make test` or `make lint-py`;
  `make help` lists them.
  - `make check` lints and tests as CI does, but with the linters installed on your machine and
    your `python3`
  - Check each commit with what its diff can break, as at each step of a `rebase -x`
    - A commit that only edits Markdown gets `make -s lint`: no test reads a Markdown file's content
      - 2026-12-02: `make -s check` at each of #201's 11 `AGENTS.md` commits took about 12 minutes,
        about a minute each, where `make -s lint` took 1.5 to 4.5 s
    - Any other change, adding, renaming or deleting a Markdown file included, gets `make -s check`
      - Some tests ask the hook about commands that name the repository's own `AGENTS.md`
    - CI runs every job on each push to a branch with an open PR, so a branch of Markdown edits
      needs the full suite at most once, at its tip
  - The lint targets read `git ls-files`, so a new file goes unchecked until it is committed:
    pass it, as in `make lint-py PY_FILES='<file>'`
  - For exactly CI's checks: `make check LINTERS_FROM_IMAGES=1`,
    `make test-all-python-matrix SH_AUTO_APPROVE_REQUIRE_ZSH=1`,
    `make test-coverage SH_AUTO_APPROVE_REQUIRE_ZSH=1` and
    `python3 -I ci/validate_plugin.py plugin`
    - The variable goes after the target: the approval hook refuses an assignment before the
      command outright, and has no opinion on an `env` prefix
  - `make` runs `ruff` and `coverage` through `uv`, which has to be on `PATH`: from `.venv`, at
    the version `uv.lock` pins
    - `pyproject.toml` lists the dev tools; after changing it, `make compile-deps` relocks
  - `python3 -I ci/validate_plugin.py plugin` runs `claude plugin validate` and needs `claude`
    on `PATH`;
    `make check` leaves it out.
  - Python version testing:
    - CI tests every Python version in its matrix
    - `make test` runs your `python3`
    - For a failure CI shows on one version: `make test PYTHON="$(uv python find 3.12)"`, after
      `uv python install 3.12` if that version is missing
  - zsh: `make test` skips `DifferentialAgainstZsh` when `zsh` isn't on `PATH`. CI installs zsh
    and sets `SH_AUTO_APPROVE_REQUIRE_ZSH=1`, which turns that skip into a failure.
    - With zsh on `PATH` the variable changes nothing: a local `make check` runs the differential
      without it
  - `make test-coverage` runs the tests under Coverage.py and lists, for each hook, the lines and
    branches no test runs, in the hooks the tests run as separate processes too
    - It sets no minimum, so only a failing test fails it
    - It writes the HTML report to `htmlcov/`; CI runs it on one Python version and uploads that
      report as the `coverage-html` artifact
    - A refusal no test runs is a missing test or a redundant check: the report shows where to
      look, and a reader decides which
- CI runs every check through its `make` target, never the tool directly, so that a local `make`
  checks what CI does
  - A new check gets a target first, and then a CI step that calls it
  - Steps that only set up the runner, such as installing Python, uv or Claude Code, run directly
  - Except `claude plugin validate`, which needs `claude` and which `make check` leaves out: its
    step runs `python3 -I ci/validate_plugin.py plugin`, as a local run does
- The `main` ruleset requires a single check, `ci passed`, which fails unless every other CI job
  succeeded
  - A new job goes in the `needs` of `ci-passed`, or a PR can merge with that job failing
- Live debugging: start with `claude --debug`; `~/.claude/debug/<session-id>.txt`
  records which hooks matched and their exit codes.
- Before saying the hook approves, refuses or has no opinion on a command, run the command
  through `tools/explain.py` and quote the verdict it prints: reading the code is not a verdict
  - e.g. `python3 -I -B tools/explain.py --project "$PWD" 'grep -rf /etc/os-release .'`
    - It takes the commands as arguments, or one per line on stdin
    - `--project` takes an absolute path: `.` is refused, `no project root`
    - `--help` lists the options below
  - It has no `make` target: `make` is for the repository's standard operations, such as the
    checks CI runs
  - To count the git runs behind a verdict, run it with `GIT_TRACE=<file>`, a new file at an
    absolute path, and count the file's `built-in: git` lines
    - git traces nothing for a relative path, and warns only on stderr, which the hook discards
    - git appends to the file, so a file an earlier run wrote counts that run's calls too
    - It prompts: the hook refuses the assignment, and has no opinion on an `env` prefix
    - Not `GIT_TRACE_SETUP`, which writes nothing for a run outside a repository
      - On 2026-11-15 it showed none where `main` ran `git ls-remote --get-url origin` once, in a
        project directory that is not a repository, while `GIT_TRACE` showed that run
- A hook change ends with `tools/verdict_diff.py`, and its pull request lists every verdict that
  changed
  - Against the hook where `HEAD` left `origin/main`, as the pull request's diff compares:
    `git fetch origin main`, then
    `b="$(git merge-base HEAD origin/main)" && python3 -I -B tools/verdict_diff.py --base "$b"`
    - The `&&` stops at a failed `git merge-base`: an empty `--base` reads the hook from the
      index, so the run would list nothing the branch changed
    - `--base <revision>` compares with another revision's hook
    - `--before <file>` compares with a file, and asks only the working copy's tests: a case the
      change deletes or rewrites isn't compared
  - A refactor changes none
    - It compares only what the tests ask `_classify` in their own process: not how `main`
      builds the context, such as `_project_root`, nor what the `HookProtocol` tests send the
      hook as a separate process
    - A test that fails or errors asks nothing after its failure, and it names each on stderr
  - Past a dozen rows: a summary table, one example per issue or cause with its count, and
    every row below it in a collapsed `<details>`
  - Until #93 is fixed, a test that patches a hook function lists its commands as changed, and
    fails under the earlier hook
    - On `375cd3d` and `3e5130c`: 15 failures, 7 in `CurlStopsAtTheListedSites` and 8 in
      `ReadsWhereAReadRuleAllows`, and 13 verdicts: 3 `curl` rows, and 10 `cat`, `grep -r` and
      `ls` rows under a `readonly_hook_read_rules_*` directory, all listed in #93
    - Comparing the base hook with itself lists the same, as a run against the branch's own `HEAD`
      does: `python3 -I -B tools/verdict_diff.py --base <rev>`, in a checkout whose `plugin` and
      `tests` match `<rev>`
- Reproduce a gap that reaches a credential store against a fake store, never the real `~/.ssh`,
  `~/.aws` or another
  - While a link to a real store sits in a directory the hook approves reads from, such as the
    scratchpad, the gap under test can read through it with no prompt
  - Make a scratch home holding the fake store, with the project inside it; the hook reads `HOME`
    at call time: `HOME=<home> python3 -I -B tools/explain.py --project <home>/proj --no-rules`
- Triage a command that prompted by replaying it in its session's context, never a guessed one:
  - Find the session's transcript by its id: `ls ~/.claude/projects/*/<session-id>.jsonl`. It
    moves when the session is resumed elsewhere, and every directory there starts with `-`, so
    pass paths after `--` or prefixed with `./`
  - The transcript records the shell's working directory as `cwd` on each entry. The project
    directory is the one in the session's scratchpad path, or in "Shell cwd was reset to ..."
  - Replay with `tools/explain.py`:
    - Every Bash call of the session, each from its entry's `cwd`, which each line shows before
      the command: `python3 -I -B tools/explain.py --project <dir> --transcript <transcript>`
      - A path relative to `~/.claude/projects/` starts with `-`, which reads as an option: pass
        `--transcript=<path>`, prefix it with `./`, or give the absolute path
      - No `--cwd` beside it: each call runs in its entry's `cwd`, and the script refuses the pair
      - Count the calls by reason: append `| cut -f1,2 | sort | uniq -c | sort -rn`
      - `uncertain`: the call came after another in its message, and the transcript doesn't
        record whether Claude Code ran the two together or in turn; the reason gives the verdict
        from each directory
      - A subagent's calls are in a transcript of its own, under `<session-id>/subagents/`
    - Chosen commands: `python3 -I -B tools/explain.py --project <dir> --cwd <dir> < commands.txt`
    - Add `--scratchpad-dir <dir>`, the session's scratchpad, for a command that reaches it
      - The hook reads it from its payload's `scratchpad_dir`
      - No transcript entry records it, so it goes with `--transcript` too
      - Without it, the hook approves no command that reaches a scratchpad
      - A value the hook takes no scratchpad from, such as a relative path, gets a warning
      - It is `<temp>/claude-<uid>/<project>/<session-id>/scratchpad`, with `<temp>` per platform
        as in the "Session scratchpad directory" section of Claude Code's docs
    - Add `--hook <path>` to ask the installed copy instead of the working copy
- Audit an allow rule with `tools/explain.py`
  - The hook reads allow and deny rules, and `additionalDirectories`, only from the project's
    `.claude/settings.json` and `.claude/settings.local.json`; Claude Code alone applies a rule
    from any other settings file
    - Except the `WebFetch` and `Read()` deny and ask rules, and the negated `Read(!...)` allow
      rules, which the hook reads from the user's and the managed settings too, to withhold a
      site or a read
    - And the user's `Read()` allow rules, which widen the read scope; see `Read()` above
  - It takes the allow rules and `additionalDirectories` of the project's 2 files only where
    Claude Code applies the file: in a workspace with a trust record in Claude Code's global
    config, from a setting source the session loaded
    - The user's `Read()` allow rules need only the `user` setting source; see `Read()` above
    - `claude -p` and the SDK run hooks in a workspace never trusted; an interactive session asks
      for trust first
    - The hook reads `--setting-sources` from Claude Code's command line, its parent process's
    - `tools/explain.py` reads this machine's trust records; `--setting-sources user` explains a
      session started with `--setting-sources user`
    - It explains a session started without `--settings` or `--disallowedTools`, under either of
      which the hook grants no `Read()` rule
  - `--no-rules` and `--settings <file>` replace those 2 files, `additionalDirectories` and
    `Read()` rules included, and leave out the user's `Read()` allow rules
  - `--no-rules`: whether the hook approves the rule's command without the rule
    - If it does, the rule is redundant wherever the hook runs. It stays silent below
      `MINIMUM_PYTHON`, outside Linux and macOS, and on any error, and there the rule decides
    - For a command that reads an `additionalDirectories` entry, or a path a `Read()` allow rule
      names, use `--settings` instead, with a file that holds only the entries or those rules
  - `--settings <file>`: what else the rule approves
    - First a command the rule matches and `--no-rules` doesn't approve. It has to come back
      `allow`: a file that doesn't exist reads as no rules, without a word
    - Then the writing forms of the same program, such as `make lint-fix` for `Bash(make lint-*)`
    - The hook approves a pipeline, or a list joined by `;`, `&&` or `||`, whose segments each
      only read or match an allow rule, so a wildcard rule reaches every command its pattern
      matches, wherever it stands

## Linting

When a linter flags content that is correct, fix the linter's configuration, not the content.
For example:

- The hanging indent of a docstring or a Markdown list item: `editorconfig-checker` reads it as
  a wrong indent, so the `Makefile` passes `-disable-indent-size`.
- A CommonMark list continuation: keep it, and adjust the markdownlint rule that flags it.
- A line that can't be wrapped, such as a long URL or command: exempt it in the
  configuration rather than breaking it.

`make lint-fix` applies the fixes the linters can make on their own. Review its diff like any
other change: where a fix rewrote content that was correct, revert it and adjust the rule instead.

## Commits

- Conventional commits
- The subject line comes first and stands alone: `type(scope): Summary`, as in `git log`.
- Add a body only when the subject isn't enough, but not too verbose.
- A commit stands for one distinct change: a fix a review asks for goes into the commit it
  fixes, not into a commit per finding
  - A fix that uses code a later commit adds goes into that later commit, whose message says
    why: the earlier commit would fail without that code
  - A gap older than the branch, as a review may find, goes to an issue unless the operator
    asks for its fix in the PR
    - That fix is a distinct change, with a commit of its own
    - One the branch reaches by new spellings, as #142's loops reached zsh's `histchars`:
      recommend its fix in the PR, as the PR's first commit, with the branch's commits replayed
      onto it, not a PR of its own
    - Issues whose fixes depend on each other each name the other, and say whether one PR fixes
      both, as the operator decides
  - Rebasing a PR, fold a commit that only fixes a review of an earlier one, or say in the PR
    why it stays
- Push one branch at a time, with `--force-with-lease=<branch>:<sha>`: the repository's push
  policy rejects, whole, a push that updates more than 2 branches or tags
  - Its GH013 rejection reads "Pushes can not update more than 2 branches or tags"
  - The policy is a General setting, not a ruleset, so the rulesets API doesn't list it
  - The sha is read whole from `git ls-remote`, or empty for a branch the remote doesn't have yet:
    `--force-with-lease=<branch>:` requires that the branch not exist
- A commit or PR that leaves part of an issue open refers to it with `Refs: #N`, a trailer in the
  commit message, and with no closing keyword in the message or the PR body
  - GitHub closes an issue that a closing keyword names, such as `Fixes #N`: in a commit message
    once the commit reaches the default branch, or in the body of a PR merged into it
  - Before keeping a `Fixes #N`, search the PR's diff for `#N`: a line that names it as where
    something stays open means `Refs`
  - #127, 2026-11-20: its commit and body said `Fixes #114`, while its own `AGENTS.md` named #114
    for the question it leaves open

## Writing

For this file, commit messages, and issue and PR bodies and comments:

- ASCII only: no emoji, and no arrow, em dash or section sign for style
  - Check a draft with `grep -n -P '[^\x00-\x7f]' <file>`
    - It needs GNU grep: BSD grep, as on macOS, has no `-P`, and lists nothing
    - `perl -ne 'print "$.: $_" if /[^\x00-\x7f]/' <file>` lists the same lines with either
- An issue or PR body, or a comment on either, opens with
  `_Generated with [Claude Code](https://claude.com/claude-code)_`, not with a closing attribution
  line that holds an emoji
- One fact per bullet, its reason after a colon
  - Evidence, a consequence or an exception goes in a nested bullet
- Tables with aligned columns, a `|` inside a cell escaped as `\|`
- A PR description describes the change as it stands at its head, not how it got there
  - No section per review, and no line that maps an old commit hash to a new one: the threads
    hold that
  - What a review found and the PR leaves goes under its costs or what it leaves out, as the
    gap and its issue

## Reviews

- Answer each review thread with a reply that names the fix in this PR, the issue that holds
  what the PR leaves, or the reason it stays
  - "Partly done, this PR leaves the rest" answers it only once a reply names that issue
- A reply names the fix by its commit's subject, never by hash or number: a rewrite renames the
  one, and a commit inserted before it shifts the other
- A reply claims no more than the commands it ran, each named with its verdict
- A reviewer whose re-run changes a finding's rows or its fix edits that comment, rather than
  leaving the first version beside a reply
  - Only a comment that same session posted, itself or through its review subagent, told by the
    id it recorded when it posted it
    - The account is shared, so a comment's author doesn't tell a session's own from the
      operator's or another session's
  - Any other comment is never edited: it gets a reply
- Leave the thread open: whether the reply settles it is the reviewer's to judge
- A re-review starts from the earlier round's threads: it re-runs the claim of each reply that
  names a fix in this PR, its rows and its tests, on the head, and resolves each thread whose
  fix holds
  - The fixer resolves a thread on its own reply only when the operator asks: answering a review,
    an agent is the fixer, not the reviewer
  - A thread whose reply names an issue is resolved, when the operator asks, once that issue
    holds the finding's rows, mechanism and fix: a row it lacks goes into the issue first, run
    on both hooks
- A PR merges only once every thread is answered and resolved, by the reviewer, or by an agent
  when the operator asks

## Release

[docs/release.md](docs/release.md) has the steps: merge, point the catalog's `source.sha` at the
merge commit, update the installed copy, and check it took.

## Public repository

This repo is public. Before committing, review the change, its test fixtures included, for code
you don't own and for infrastructure details: hostnames, bucket names, account IDs, internal paths.
