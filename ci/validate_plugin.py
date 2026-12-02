#!/usr/bin/env python3
"""Run `claude plugin validate`, failing on its errors and on every warning but one.

The one is the manifest's missing `version`: it is absent on purpose (see "No `version`" in
`AGENTS.md`), so `--strict` would always fail here. A `version` that `plugin.json` sets fails too,
though no warning reports it.

The report is read as JSON (`--json`, Claude Code 2.1.259 and later), in which each error and
warning names its field as `path`, for the manifest and for each hooks file, skill, agent or
command under `contents`. The plugin directory's checks, under `directory`, are not read: they
don't change the result. Nor is the text report: the glyph that starts a warning there depends
on `TERM`, U+276F or `> ` under `TERM=linux`, and starts other lines too, so a filter on it
matched no warning in CI and failed on lines that are none under `TERM=linux` (#197).

Usage: python3 -I ci/validate_plugin.py [<plugin directory>], `plugin` by default
"""

import json
import subprocess
import sys
from pathlib import Path

# The `path` of the one warning allowed, and only in the manifest's report
ALLOWED_MANIFEST_WARNING = "version"


def version_set(report: dict) -> list[str]:
    """A line to print if the manifest ``report`` names sets `version`, and none otherwise.

    The field overrides the catalog's sha pin (see "No `version`" in `AGENTS.md`), and once it is
    set, `claude plugin validate` gives no warning about it, so it is read from the file. A
    manifest with errors is left to them: its JSON may not parse.
    """
    manifest = report["manifest"]
    if manifest["errors"]:
        return []
    if "version" not in json.loads(Path(manifest["file"]).read_text(encoding="utf-8-sig")):
        return []
    return [f"error: {manifest['file']}: version: set, which overrides the catalog's sha pin"]


def findings(report: dict) -> tuple[list[str], list[str]]:
    """The findings that fail ``report``, and the allowed one, each as a line to print.

    A report of another shape raises `KeyError`, so that the script fails rather than passes.
    """
    failing, allowed = [], []
    manifest = report["manifest"]
    for part in [manifest, *report["contents"]]:
        for kind in ("errors", "warnings"):
            for item in part[kind]:
                line = f"{kind[:-1]}: {part['file']}: {item['path']}: {item['message']}"
                exempt = (
                    kind == "warnings"
                    and part is manifest
                    and item["path"] == ALLOWED_MANIFEST_WARNING
                )
                (allowed if exempt else failing).append(line)
    return failing, allowed


def main(argv: list[str] | None = None) -> int:
    """Validate the plugin directory ``argv`` names, and return the exit status."""
    args = sys.argv[1:] if argv is None else argv
    plugin_dir = args[0] if args else "plugin"
    result = subprocess.run(  # noqa: S603 - fixed arguments, the directory last
        ["claude", "plugin", "validate", "--json", plugin_dir],  # noqa: S607 - `claude` on PATH
        capture_output=True,
        text=True,
        check=False,
    )
    try:
        report = json.loads(result.stdout)
    except json.JSONDecodeError:
        print(result.stdout + result.stderr, end="")
        print(f"--- no JSON report from claude plugin validate, exit {result.returncode}")
        return 1
    failing, allowed = findings(report)
    failing += version_set(report)
    for line in allowed:
        print(f"allowed {line}")
    for line in failing:
        print(line)
    if result.returncode != 0 or failing:
        print(f"--- failed: {len(failing)} findings, exit {result.returncode} from claude")
        return 1
    print("--- passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
