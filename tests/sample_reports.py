"""Offline access to the checked-in sample scanner reports.

The legacy parser tests used to download these files from GitHub on every
run, which made the suite network-dependent and flaky. They are now stored
gzipped under ``tests/fixtures/legacy_reports/`` (same relative layout as the
upstream ``report-sample`` repository).
"""

import gzip
from pathlib import Path

SAMPLES_DIR = Path(__file__).parent / "fixtures" / "legacy_reports"


class SampleReport:
    """Minimal stand-in for the ``requests.Response`` the tests relied on."""

    def __init__(self, content):
        self.content = content
        self.text = content.decode("utf-8")


def sample_report(relative_path):
    path = SAMPLES_DIR / f"{relative_path}.gz"
    if not path.is_file():
        raise FileNotFoundError(f"missing sample report fixture: {path}")
    with gzip.open(path, "rb") as handle:
        return SampleReport(handle.read())
