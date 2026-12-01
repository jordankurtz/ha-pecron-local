"""Standalone guarantee: the tool never imports Home Assistant.

The shippable artifact is ``tools/pecron_provision`` and must run from a
plain Python venv with only ``tools/requirements.txt`` installed. These
tests assert the two halves of that guarantee: no HA/integration import
*statements* anywhere under ``tools/``, and a subprocess that imports the
whole package and runs the CLI with those modules confirmed absent from
``sys.modules``.
"""
from pathlib import Path
import re
import subprocess
import sys
import unittest

import pecron_provision

TOOLS_DIR = Path(pecron_provision.__file__).resolve().parent.parent

# Only static import statements are forbidden. The optional in-repo drift
# test resolves the integration protocol with importlib (a runtime string,
# not an import statement) and skips when the source tree is absent.
_FORBIDDEN_IMPORT = re.compile(
    r"^\s*(?:import|from)\s+(homeassistant|custom_components)\b", re.MULTILINE
)

_IMPORT_SNIPPET = """
import sys
import pecron_provision
import pecron_provision.ble
import pecron_provision.cli
import pecron_provision.cloud
import pecron_provision.const
import pecron_provision.modes
import pecron_provision.output
import pecron_provision.provision
import pecron_provision.protocol
import pecron_provision.protocol.crypto
import pecron_provision.protocol.fields
import pecron_provision.protocol.framing
import pecron_provision.protocol.report
import pecron_provision.store
assert "homeassistant" not in sys.modules, "homeassistant import leaked"
for name in list(sys.modules):
    assert not name.startswith("custom_components"), f"component import leaked: {name}"
print("standalone-ok")
"""


def _run(args: list[str]) -> subprocess.CompletedProcess[str]:
    """Run a subprocess from the tools directory with captured output."""
    return subprocess.run(
        args, cwd=TOOLS_DIR, capture_output=True, text=True, check=False
    )


class StandaloneGuarantee(unittest.TestCase):
    """The tools tree has no Home Assistant dependency at all."""

    def test_no_ha_import_statements_anywhere_under_tools(self) -> None:
        """Every ``.py`` under tools/ is free of HA/integration imports."""
        offending = [
            f"{path.relative_to(TOOLS_DIR)}: {match.group(0).strip()!r}"
            for path in sorted(TOOLS_DIR.rglob("*.py"))
            for match in _FORBIDDEN_IMPORT.finditer(
                path.read_text(encoding="utf-8")
            )
        ]
        assert offending == [], offending

    def test_requirements_do_not_pull_in_home_assistant(self) -> None:
        """The tool's own dependency list stays minimal and HA-free."""
        requirements = (TOOLS_DIR / "requirements.txt").read_text(
            encoding="utf-8"
        ).lower()
        assert "homeassistant" not in requirements
        assert "custom_components" not in requirements

    def test_package_imports_without_ha_in_a_subprocess(self) -> None:
        """A fresh interpreter imports every module with HA absent."""
        result = _run([sys.executable, "-c", _IMPORT_SNIPPET])
        assert result.returncode == 0, result.stderr
        assert result.stdout.strip() == "standalone-ok"

    def test_cli_help_runs_in_a_subprocess(self) -> None:
        """``python -m pecron_provision --help`` works and lists commands."""
        result = _run([sys.executable, "-m", "pecron_provision", "--help"])
        assert result.returncode == 0, result.stderr
        assert "scan" in result.stdout
        assert "EXPERIMENTAL" in result.stdout


if __name__ == "__main__":
    unittest.main()
