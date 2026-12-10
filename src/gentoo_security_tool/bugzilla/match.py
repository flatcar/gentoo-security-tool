"""Turn Bugzilla security reports into candidate package matches.

A report's title names the package it is about; versions aren't checked,
so every match is a candidate for triage.
"""

import logging
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from gentoo_security_tool.bugzilla import snapshot as snapshots
from gentoo_security_tool.bugzilla.snapshot import (
    COMPONENT,
    DEFAULT_BASE_URL,
    PRODUCT,
    QUALIFIED_PACKAGE_PATTERN,
    Bug,
    BugzillaError,
    Snapshot,
    format_time,
)
from gentoo_security_tool.findings import (
    OSV_SCHEMA_VERSION,
    TOOL,
    Findings,
    Match,
    MatchType,
    Status,
    package_reference,
)
from gentoo_security_tool.sbom import Package, Sbom
from gentoo_security_tool.versions import is_valid

log = logging.getLogger(__name__)

MAX_DUPLICATE_REPORTS = 32

_CVE_ALIAS = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}\Z")
_CVE_SCOPE = re.compile(
    r"\bcve-[0-9]{4}-[0-9]{4,}\W+(?:is\W+)?(?:only\W+)?(?:in|for)\b", re.ASCII
)
_PACKAGE_NAME = re.compile(rf"{QUALIFIED_PACKAGE_PATTERN}\Z")
_TITLE_DELIMITER = re.compile(r":\s+|:\Z", re.ASCII)
_SLOT_SUFFIX = re.compile(r"[a-zA-Z0-9+_.-]+(?:/[a-zA-Z0-9+_.-]+)?[=*]?\Z|[=*]\Z")
_PACKAGE_MENTION = re.compile(rf"\b{QUALIFIED_PACKAGE_PATTERN}", re.ASCII)
_DESCRIPTION_WORD = re.compile(r"[a-z0-9+_-]+")


class SnapshotCoverageError(BugzillaError):
    def __init__(self, sbom_name: str, missing: list[str]) -> None:
        self.missing = missing
        super().__init__(
            f"Bugzilla snapshot does not cover SBOM {sbom_name!r}: {len(missing)} "
            f"missing packages (including {missing[0]}); sync it with every release "
            "you match"
        )


def scan(sbom: Sbom, snapshot_path: str | Path) -> Findings:
    """Match an SBOM against a saved Bugzilla snapshot.

    Raises SnapshotCoverageError unless the snapshot searched every SBOM
    package, since a missing search would look like a clean result.
    """
    snapshot, digest = snapshots.load(snapshot_path)
    installed = sbom.by_name()
    missing = snapshot.missing_packages(sorted(installed))
    if missing:
        raise SnapshotCoverageError(sbom.name, missing)
    matcher = Matcher(snapshot)
    if matcher.unresolved:
        log.warning(
            "%d Bugzilla reports have unresolved package identities",
            len(matcher.unresolved),
        )
    source = {
        "name": "bugzilla",
        "tool": TOOL,
        "base_url": snapshot.base_url,
        "product": PRODUCT,
        "component": COMPONENT,
        "fetched_at": format_time(snapshot.fetched_at),
        "snapshot_sha256": digest,
        "packages_searched": len(snapshot.packages),
        "unresolved": [
            {"bug_id": report.bug_id, "reason": report.reason}
            for report in matcher.unresolved
        ],
    }
    return Findings(source, matcher.advisories(), matcher.match(installed))


@dataclass(frozen=True)
class Unresolved:
    bug_id: int
    reason: str


@dataclass(frozen=True)
class Report:
    bug: Bug
    package: str
    advisory_ids: tuple[str, ...]  # CVEs, or GENTOO-BUG-<id> without any


class Matcher:
    def __init__(self, snapshot: Snapshot) -> None:
        base_url = snapshot.base_url.rstrip("/")
        self._report_url_prefix = (
            f"{base_url}/"
            if base_url == DEFAULT_BASE_URL
            else f"{base_url}/show_bug.cgi?id="
        )
        self.unresolved: list[Unresolved] = []
        packages: dict[int, str] = {}
        for bug in snapshot.bugs:
            name, reason = package_from_summary(bug.summary)
            if reason:
                self.unresolved.append(Unresolved(bug.id, reason))
            packages[bug.id] = name
        direct_cves = {bug.id: _direct_cves(bug) for bug in snapshot.bugs}
        bugs_by_id = {bug.id: bug for bug in snapshot.bugs}

        self.reports: list[Report] = []
        for bug in snapshot.bugs:
            if not packages[bug.id]:
                continue
            cves = _report_cves(bug, packages, direct_cves, bugs_by_id)
            self.reports.append(
                Report(bug, packages[bug.id], cves or (bug_advisory_id(bug),))
            )

    def report_url(self, bug: Bug) -> str:
        return f"{self._report_url_prefix}{bug.id}"

    def match(self, installed: dict[str, list[Package]]) -> list[Match]:
        matches = []
        for report in self.reports:
            for package in installed.get(report.package, []):
                matches.append(
                    Match(
                        package=package,
                        advisory_id=bug_advisory_id(report.bug),
                        match_type=MatchType.CANDIDATE,
                        status=Status.UNDER_INVESTIGATION,
                        note=(
                            f"{self.report_url(report.bug)}: Gentoo security report for "
                            f"{report.package}; version applicability is unverified"
                        ),
                    )
                )
        return matches

    def advisories(self) -> dict[str, dict[str, Any]]:
        return {
            bug_advisory_id(report.bug): self._to_osv(report) for report in self.reports
        }

    def _to_osv(self, report: Report) -> dict[str, Any]:
        return {
            "schema_version": OSV_SCHEMA_VERSION,
            "id": bug_advisory_id(report.bug),
            "modified": format_time(report.bug.last_change_time),
            "aliases": [id for id in report.advisory_ids if _CVE_ALIAS.match(id)],
            "summary": report.bug.summary,
            "affected": [{"package": package_reference(report.package)}],
            "references": [{"type": "REPORT", "url": self.report_url(report.bug)}],
        }


def bug_advisory_id(bug: Bug) -> str:
    return f"GENTOO-BUG-{bug.id}"


def _direct_cves(bug: Bug) -> tuple[str, ...]:
    return tuple(sorted({alias for alias in bug.alias if _CVE_ALIAS.match(alias)}))


def _report_cves(
    start: Bug,
    packages: dict[int, str],
    direct_cves: dict[int, tuple[str, ...]],
    bugs_by_id: dict[int, Bug],
) -> tuple[str, ...]:
    """Return a report's CVEs, inheriting them through its duplicate chain.

    Inheritance needs every CVE-carrying report in the chain to agree, the
    chain to stay within the same package and end within a bounded number
    of reports; otherwise the report keeps no CVEs.
    """
    if direct_cves[start.id]:
        return direct_cves[start.id]
    current = start
    cves: tuple[str, ...] = ()
    for _ in range(MAX_DUPLICATE_REPORTS):
        if direct_cves[current.id]:
            if cves and cves != direct_cves[current.id]:
                return ()
            cves = direct_cves[current.id]
        if current.dupe_of is None:
            return cves
        target = bugs_by_id.get(current.dupe_of)
        if target is None or packages[target.id] != packages[start.id]:
            return ()
        current = target
    return ()


def package_from_summary(summary: str) -> tuple[str, str]:
    """Return the package a report title is about, or a reason it is unclear."""
    delimiter = _TITLE_DELIMITER.search(summary)
    if delimiter is None:
        return "", "expected a qualified package followed by colon and whitespace"
    name, reason = _package_from_prefix(summary[: delimiter.start()].strip())
    if reason:
        return "", reason
    reason = _ambiguous_scope_reason(summary[delimiter.end() :], name)
    if reason:
        return "", reason
    return name, ""


def _package_from_prefix(prefix: str) -> tuple[str, str]:
    token = prefix.lstrip("<>=~")
    has_operator = token != prefix
    if any(space in token for space in " \t\r\n"):
        return "", "multiple or unsupported package tokens in the prefix"
    token, colon, slot = token.partition(":")
    if colon and not _SLOT_SUFFIX.match(slot):
        return "", "unsupported slot suffix"
    name = token
    if "-{" in token:
        name, _, versions = token.partition("-{")
        if not versions.endswith("}") or not all(
            is_valid(version) for version in versions.removesuffix("}").split(",")
        ):
            return "", "unsupported version list"
    else:
        for index, character in enumerate(token):
            if character == "-" and is_valid(token[index + 1 :]):
                name = token[:index]
                break
    has_version = name != token
    if not _PACKAGE_NAME.match(name) or (has_operator and not has_version):
        return "", "unsupported package identity or version"
    return name, ""


def _ambiguous_scope_reason(description: str, name: str) -> str:
    description = description.lower()
    base_name = name.partition("/")[2].lower()
    if (
        _PACKAGE_MENTION.search(description)
        or "://" in description
        or _CVE_SCOPE.search(description)
    ):
        return "additional package, link or CVE scope requires review"
    for word in _DESCRIPTION_WORD.findall(description):
        if word == "affects" or word == base_name or word.startswith(base_name + "-"):
            return "additional package or scope text requires review"
    return ""
