"""Supported importers.

Add a new importer to ``IMPORTERS`` (and its fixture) to make it available.
This is intentionally an explicit list: no filesystem globbing, no global
mutable parser state.
"""

from findings.importers.bandit import BanditImporter
from findings.importers.burp import BurpImporter
from findings.importers.checkov import CheckovImporter
from findings.importers.dependency_check import DependencyCheckImporter
from findings.importers.gitlab_sast import GitlabSastImporter
from findings.importers.gitlab_sca import GitlabDependencyScanningImporter
from findings.importers.gitleaks import GitleaksImporter
from findings.importers.grype import GrypeImporter
from findings.importers.kics import KicsImporter
from findings.importers.nessus import NessusImporter
from findings.importers.nmap import NmapImporter
from findings.importers.npm_audit import NpmAuditImporter
from findings.importers.nuclei import NucleiImporter
from findings.importers.openvas import OpenvasImporter
from findings.importers.registry import (all_importers, get_importer,
                                         importer_metadata, register)
from findings.importers.sarif import SarifImporter
from findings.importers.scoutsuite import ScoutSuiteImporter
from findings.importers.semgrep import SemgrepImporter
from findings.importers.snyk import SnykImporter
from findings.importers.tfsec import TfsecImporter
from findings.importers.trivy import TrivyImporter
from findings.importers.zap import ZapImporter

IMPORTERS = [
    SarifImporter,
    ZapImporter,
    TrivyImporter,
    SemgrepImporter,
    GitleaksImporter,
    BanditImporter,
    CheckovImporter,
    GrypeImporter,
    NpmAuditImporter,
    GitlabSastImporter,
    GitlabDependencyScanningImporter,
    DependencyCheckImporter,
    BurpImporter,
    NessusImporter,
    OpenvasImporter,
    NmapImporter,
    SnykImporter,
    TfsecImporter,
    KicsImporter,
    NucleiImporter,
    ScoutSuiteImporter,
]

for _importer in IMPORTERS:
    register(_importer)

__all__ = [
    "IMPORTERS",
    "all_importers",
    "get_importer",
    "importer_metadata",
    "register",
]
