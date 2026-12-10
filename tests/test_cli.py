"""The documented ``archerysec`` command dispatches to the management commands."""

import json
import os
import subprocess
import sys
from pathlib import Path

from django.test import SimpleTestCase

ROOT = Path(__file__).resolve().parent.parent
CLI = ROOT / "bin" / "archerysec"


class ArcheryCliTest(SimpleTestCase):
    def _run(self, *args):
        env = dict(os.environ, DJANGO_SETTINGS_MODULE="archerysecurity.settings.test")
        return subprocess.run(
            [sys.executable, str(CLI), *args],
            capture_output=True, text=True, env=env, cwd=ROOT, timeout=120,
        )

    def test_help_lists_commands(self):
        result = self._run("--help")
        self.assertEqual(result.returncode, 0)
        self.assertIn("archerysec import", result.stdout)

    def test_unknown_command_fails(self):
        self.assertEqual(self._run("nope").returncode, 2)

    def test_importers_lists_sarif(self):
        result = self._run("importers", "--json")
        self.assertEqual(result.returncode, 0, result.stderr)
        names = {row["name"] for row in json.loads(result.stdout)}
        self.assertIn("sarif", names)


class ImporterPurityTest(SimpleTestCase):
    def test_importers_load_without_django_app_registry(self):
        """Importers must be importable and runnable with no Django setup."""
        code = (
            "import sys\n"
            "from findings.importers.registry import all_importers\n"
            "import django.apps\n"
            "assert not django.apps.apps.ready, 'app registry was initialised'\n"
            "assert len(all_importers()) >= 20\n"
            "print('ok')\n"
        )
        env = {k: v for k, v in os.environ.items() if k != "DJANGO_SETTINGS_MODULE"}
        result = subprocess.run(
            [sys.executable, "-c", code],
            capture_output=True, text=True, env=env, cwd=ROOT, timeout=60,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("ok", result.stdout)
