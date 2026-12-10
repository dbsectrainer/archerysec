"""Golden-fixture conformance tests for the importer SDK."""

import concurrent.futures
from pathlib import Path

from django.test import SimpleTestCase

from findings.importers import IMPORTERS, importer_metadata
from findings.importers.base import FindingDTO, ImportContext

FIXTURES = Path(__file__).parent / "fixtures"


class ImporterConformanceTest(SimpleTestCase):
    def test_twenty_one_importers_registered(self):
        names = {importer.name for importer in IMPORTERS}
        self.assertEqual(len(names), 21)
        self.assertIn("sarif", names)
        self.assertIn("gitlab_dependency_scanning", names)

    def test_every_importer_has_metadata(self):
        for metadata in importer_metadata():
            self.assertTrue(metadata["name"])
            self.assertTrue(metadata["display_name"])
            self.assertTrue(metadata["version"])
            self.assertTrue(metadata["file_types"])
            self.assertIn("critical", metadata["supported_severities"])

    def test_every_importer_parses_its_golden_fixture(self):
        for importer_cls in IMPORTERS:
            directory = FIXTURES / importer_cls.name
            files = sorted(path for path in directory.iterdir() if path.is_file())
            self.assertTrue(files, f"missing fixture for {importer_cls.name}")
            payload = files[0].read_bytes()
            context = ImportContext(
                organization_id=1,
                scanner=importer_cls.scanner or importer_cls.name,
                asset_identifier="golden-asset",
                source_name=files[0].name,
            )
            findings = list(importer_cls().parse(payload, context))
            self.assertGreaterEqual(
                len(findings), 1, f"{importer_cls.name} produced no findings"
            )
            for finding in findings:
                self.assertIsInstance(finding, FindingDTO)
                self.assertTrue(finding.title, f"{importer_cls.name} title missing")
                self.assertIn(
                    finding.severity,
                    {"critical", "high", "medium", "low", "info", "unknown"},
                    f"{importer_cls.name} returned an unknown severity",
                )

    def test_parsers_are_thread_safe(self):
        payloads = {}
        for importer_cls in IMPORTERS:
            directory = FIXTURES / importer_cls.name
            payloads[importer_cls.name] = (
                importer_cls,
                sorted(directory.iterdir())[0].read_bytes(),
            )

        def parse(name):
            importer_cls, payload = payloads[name]
            context = ImportContext(
                organization_id=1,
                scanner=name,
                asset_identifier="threaded-asset",
            )
            return [
                (finding.title, finding.severity, finding.location)
                for finding in importer_cls().parse(payload, context)
            ]

        expected = {name: parse(name) for name in payloads}
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            futures = {
                pool.submit(parse, name): name for name in payloads for _ in range(3)
            }
            for future in concurrent.futures.as_completed(futures):
                name = futures[future]
                self.assertEqual(future.result(), expected[name])


class RealWorldFixtureTest(SimpleTestCase):
    """Sanity-check importers against unmodified public scanner reports."""

    REAL = Path(__file__).parent / "fixtures" / "real"

    def test_representative_real_reports_parse(self):
        expectations = {
            "bandit": 1,
            "burp": 1,
            "gitlab_dependency_scanning": 1,
            "gitlab_sast": 1,
            "grype": 10,
            "npm_audit": 1,
            "openvas": 10,
            "semgrep": 1,
            "trivy": 10,
            "tfsec": 1,
        }
        total = 0
        for name, minimum in expectations.items():
            files = list(self.REAL.glob(f"{name}.*"))
            self.assertTrue(files, f"missing real fixture for {name}")
            importer_cls = __import__(
                "findings.importers", fromlist=[name]
            ).get_importer(name)
            findings = list(
                importer_cls().parse(
                    files[0].read_bytes(),
                    ImportContext(
                        organization_id=1,
                        scanner=name,
                        asset_identifier="real-world",
                    ),
                )
            )
            self.assertGreaterEqual(
                len(findings), minimum, f"{name} parsed too few real findings"
            )
            total += len(findings)
        self.assertGreaterEqual(total, 100)
