"""Findings document: matched advisories in OSV schema plus a match envelope.

The format is provisional until the shared findings schema exists in
flatcar/security-schemas.
"""

from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from gentoo_security_tool import __version__
from gentoo_security_tool.sbom import Package, ebuild_purl

FINDINGS_SCHEMA_VERSION = "0.1.0"
OSV_SCHEMA_VERSION = "1.9.3"
OSV_ECOSYSTEM = "Gentoo"
TOOL = f"gentoo-security-tool {__version__}"


class Status(StrEnum):
    AFFECTED = "affected"
    FIXED = "fixed"
    NOT_AFFECTED = "not_affected"
    UNDER_INVESTIGATION = "under_investigation"


class MatchType(StrEnum):
    EVALUATED = "evaluated"
    CANDIDATE = "candidate"


@dataclass(frozen=True)
class Match:
    package: Package
    advisory_id: str
    match_type: MatchType
    status: Status
    note: str = ""

    def to_json(self, release: str) -> dict[str, Any]:
        envelope: dict[str, Any] = {
            "release": release,
            "package": {
                "name": self.package.name,
                "purl": self.package.purl,
                "spdx_id": self.package.spdx_id,
            },
            "installed_version": self.package.version,
            "advisory_id": self.advisory_id,
            "match_type": self.match_type.value,
            "status": self.status.value,
        }
        if self.note:
            envelope["note"] = self.note
        return envelope

    def sort_key(self) -> tuple[str, ...]:
        return (
            self.package.name,
            self.package.version,
            self.package.spdx_id,
            self.advisory_id,
        )


@dataclass(frozen=True)
class Findings:
    """What one source found for one SBOM."""

    source: dict[str, Any]
    advisories: dict[str, dict[str, Any]]
    matches: list[Match]

    def document(self, release: str) -> dict[str, Any]:
        """Build the findings document, holding only the advisories that matched."""
        if not release:
            raise ValueError("release must not be empty")
        matched_ids = {match.advisory_id for match in self.matches}
        return {
            "schema_version": FINDINGS_SCHEMA_VERSION,
            "source": self.source,
            "advisories": [self.advisories[id] for id in sorted(matched_ids)],
            "matches": [
                match.to_json(release)
                for match in sorted(self.matches, key=Match.sort_key)
            ],
        }


def package_reference(name: str) -> dict[str, str]:
    return {"ecosystem": OSV_ECOSYSTEM, "name": name, "purl": ebuild_purl(name)}
