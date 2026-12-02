"""`ci/validate_plugin.py` passes on the manifest's missing `version` alone, and fails on any other
warning or error, as a fake `claude` on `PATH` reports them, and on a `version` that `plugin.json`
sets."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "ci" / "validate_plugin.py"
# Where a report names the manifest; `validate` puts the path of a `plugin.json` it writes there
MANIFEST = "MANIFEST_PATH"
NO_VERSION = '{"name": "x"}\n'
VERSION = {"path": "version", "message": "No version specified.", "code": None}
UNKNOWN = {"path": "unknownField", "message": "Unknown field 'unknownField'.", "code": None}
# As Claude Code 2.1.334 reports this plugin: the plugin directory's checks, which the script
# doesn't read, a blocking error among them
DIRECTORY = {
    "profile": None,
    "findings": [
        {"code": "LICENSE_MISSING", "severity": "error", "blocking": True},
        {"code": "ICON_MISSING", "severity": "warning", "blocking": False},
    ],
}

# Records its arguments, prints the report beside it, and exits with the status beside it
FAKE_CLAUDE = """#!{python}
import pathlib, sys
here = pathlib.Path(__file__).parent
(here / "argv").write_text("\\n".join(sys.argv[1:]))
sys.stdout.write((here / "report").read_text())
sys.exit(int((here / "status").read_text()))
"""


def report(warnings=(), errors=(), contents=()):
    return json.dumps(
        {
            "success": not errors,
            "manifest": {"file": MANIFEST, "errors": list(errors), "warnings": list(warnings)},
            "contents": list(contents),
            "directory": DIRECTORY,
        }
    )


def skill(*warnings):
    return {"type": "skill", "file": "plugin/skills/x/SKILL.md", "errors": [], "warnings": warnings}


def hooks(*warnings):
    return {"type": "hooks", "file": "plugin/hooks/hooks.json", "errors": [], "warnings": warnings}


class ValidatePlugin(unittest.TestCase):
    def validate(self, stdout, status=0, plugin_json=NO_VERSION):
        """Run the script against a fake `claude` that prints ``stdout`` and exits ``status``,
        with a `plugin.json` that holds ``plugin_json`` where the report names the manifest."""
        with tempfile.TemporaryDirectory(prefix="validate_plugin_") as directory:
            here = Path(directory)
            claude = here / "claude"
            claude.write_text(FAKE_CLAUDE.format(python=sys.executable))
            claude.chmod(0o755)
            self.manifest = here / "plugin.json"
            self.manifest.write_text(plugin_json)
            (here / "report").write_text(stdout.replace(MANIFEST, str(self.manifest)))
            (here / "status").write_text(str(status))
            env = {**os.environ, "PATH": f"{here}{os.pathsep}{os.environ['PATH']}"}
            result = subprocess.run(
                [sys.executable, "-I", str(SCRIPT), "some/plugin"],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            argv = (here / "argv").read_text().splitlines()
        return result, argv

    def test_the_missing_version_alone_passes(self):
        result, argv = self.validate(report(warnings=[VERSION]))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(argv, ["plugin", "validate", "--json", "some/plugin"])
        self.assertIn(f"allowed warning: {self.manifest}: version:", result.stdout)
        self.assertIn("--- passed", result.stdout)

    def test_another_manifest_warning_fails(self):
        """The case of #197: claude exits 0 on a warning, and the script must not."""
        result, _ = self.validate(report(warnings=[VERSION, UNKNOWN]))
        self.assertEqual(result.returncode, 1)
        self.assertIn(f"warning: {self.manifest}: unknownField: Unknown field", result.stdout)

    def test_a_skill_warning_fails_even_on_version(self):
        """Only the manifest's `version` warning is allowed, not one a skill's report names so."""
        result, _ = self.validate(report(warnings=[VERSION], contents=[skill(VERSION)]))
        self.assertEqual(result.returncode, 1)
        self.assertIn("warning: plugin/skills/x/SKILL.md: version:", result.stdout)

    def test_a_hooks_warning_fails(self):
        """A hooks file's report is a part under `contents` too, as for this plugin's own."""
        unknown_event = {
            "path": "hooks",
            "message": "hooks.PostToolUsee: unknown hook event; entry ignored at runtime",
            "code": None,
        }
        result, _ = self.validate(report(warnings=[VERSION], contents=[hooks(unknown_event)]))
        self.assertEqual(result.returncode, 1)
        self.assertIn("warning: plugin/hooks/hooks.json: hooks: hooks.PostToolUsee", result.stdout)

    def test_the_plugin_directorys_findings_are_not_read(self):
        """A blocking error under `directory` passes: those checks don't change the result."""
        result, _ = self.validate(report(warnings=[VERSION]))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("LICENSE_MISSING", result.stdout)

    def test_a_version_in_plugin_json_fails(self):
        """`claude plugin validate` gives no warning once `version` is set: the script reads it."""
        result, _ = self.validate(report(), plugin_json='{"name": "x", "version": "1.0.0"}\n')
        self.assertEqual(result.returncode, 1)
        self.assertIn(f"error: {self.manifest}: version: set, which overrides", result.stdout)

    def test_a_plugin_json_with_a_byte_order_mark_is_read(self):
        """`claude plugin validate` accepts a `plugin.json` that starts with a UTF-8 BOM, and so
        does the script, which still reads a `version` there."""
        bom = chr(0xFEFF)
        result, _ = self.validate(report(warnings=[VERSION]), plugin_json=f'{bom}{{"name": "x"}}\n')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        set_version = f'{bom}{{"name": "x", "version": "1.0.0"}}\n'
        result, _ = self.validate(report(), plugin_json=set_version)
        self.assertEqual(result.returncode, 1)
        self.assertIn(f"error: {self.manifest}: version: set", result.stdout)

    def test_an_error_fails(self):
        """A manifest with errors is left to them: the script doesn't parse it."""
        errors = [{"path": "json", "message": "Invalid JSON syntax", "code": None}]
        result, _ = self.validate(report(errors=errors), status=1, plugin_json="# not JSON\n")
        self.assertEqual(result.returncode, 1)
        self.assertIn(f"error: {self.manifest}: json: Invalid JSON syntax", result.stdout)
        self.assertNotIn("Traceback", result.stderr)

    def test_a_failing_status_alone_fails(self):
        result, _ = self.validate(report(warnings=[VERSION]), status=1)
        self.assertEqual(result.returncode, 1)

    def test_a_text_report_fails(self):
        result, _ = self.validate("Validation passed with warnings\n")
        self.assertEqual(result.returncode, 1)
        self.assertIn("no JSON report", result.stdout)

    def test_a_report_of_another_shape_fails(self):
        result, _ = self.validate(json.dumps({"success": True}))
        self.assertNotEqual(result.returncode, 0)


if __name__ == "__main__":
    unittest.main()
