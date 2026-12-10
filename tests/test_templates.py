"""Every checked-in Django template must compile."""

import os
from pathlib import Path

from django.conf import settings
from django.template.loader import get_template
from django.test import SimpleTestCase


class TemplateCompileTest(SimpleTestCase):
    def test_all_templates_compile(self):
        root = Path(settings.BASE_DIR) / "templates"
        failures = []
        for path in sorted(root.rglob("*.html")):
            relative = os.path.relpath(path, root)
            try:
                get_template(relative)
            except Exception as exc:  # noqa: BLE001 - report every template
                failures.append(f"{relative}: {exc}")
        self.assertEqual(failures, [], "\n".join(failures))
