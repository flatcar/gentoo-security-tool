"""Match SBOM packages against GLSAs and describe GLSAs in OSV schema."""

import logging
from collections.abc import Callable
from pathlib import Path
from typing import Any

from gentoo_security_tool.errors import GentooSecurityError
from gentoo_security_tool.findings import (
    OSV_SCHEMA_VERSION,
    TOOL,
    Findings,
    Match,
    MatchType,
    Status,
    package_reference,
)
from gentoo_security_tool.glsa import advisory, ca_certificates
from gentoo_security_tool.glsa.advisory import (
    AffectedPackage,
    Glsa,
    GlsaLoadError,
    VersionRange,
)
from gentoo_security_tool.glsa.evaluate import Verdict, evaluate
from gentoo_security_tool.glsa.sync import head_commit
from gentoo_security_tool.sbom import Package, Sbom
from gentoo_security_tool.versions import VersionError

log = logging.getLogger(__name__)

DEFAULT_ARCH = "amd64"

Translator = Callable[[str, AffectedPackage], tuple[str, AffectedPackage]]

# Packages Flatcar versions differently from Gentoo.
VERSION_SCHEMES: dict[str, Translator] = {
    ca_certificates.PACKAGE: ca_certificates.translate,
}


class InvalidGlsaFiles(GentooSecurityError):
    def __init__(self, errors: list[GlsaLoadError]) -> None:
        self.errors = errors
        listed = "; ".join(f"{error.path}: {error.message}" for error in errors[:3])
        super().__init__(f"{len(errors)} GLSA files failed to parse ({listed})")


class NoUsableGlsaFiles(GentooSecurityError):
    """Every GLSA file failed to parse, so skipping them would hide every match."""


def scan(
    sbom: Sbom,
    glsa_dir: str | Path,
    arch: str = DEFAULT_ARCH,
    *,
    skip_invalid: bool = False,
) -> Findings:
    """Match an SBOM against every GLSA in a local mirror.

    Raises InvalidGlsaFiles if a GLSA file can't be parsed, unless
    skip_invalid is set, in which case the source lists the skipped files.
    Raises NoUsableGlsaFiles if none can be parsed.
    """
    glsas, errors = advisory.load_dir(glsa_dir)
    if errors and not skip_invalid:
        raise InvalidGlsaFiles(errors)
    if not glsas:
        raise NoUsableGlsaFiles(f"no GLSA file under {glsa_dir} could be parsed")
    for error in errors:
        log.warning("skipping %s: %s", error.path, error.message)
    source: dict[str, Any] = {
        "name": "glsa",
        "tool": TOOL,
        "arch": arch,
        "glsa_commit": head_commit(glsa_dir),
        "advisories_loaded": len(glsas),
    }
    if errors:
        source["skipped_advisories"] = [
            {"file": str(error.path), "error": error.message} for error in errors
        ]
    return Findings(
        source=source,
        advisories={advisory_id(glsa): to_osv(glsa) for glsa in glsas},
        matches=match(sbom.by_name(), glsas, arch),
    )


def advisory_id(glsa: Glsa) -> str:
    return f"GLSA-{glsa.id}"


def match(
    installed: dict[str, list[Package]], glsas: list[Glsa], arch: str
) -> list[Match]:
    """Evaluate every installed package each GLSA names for arch.

    A version that can't be evaluated is reported as under investigation
    rather than dropped.
    """
    matches = []
    for glsa in glsas:
        for affected in glsa.packages:
            if not affected.matches_arch(arch):
                continue
            for package in installed.get(affected.name, []):
                verdict = evaluate_package(package.version, affected)
                if verdict.status is Status.UNDER_INVESTIGATION:
                    log.debug(
                        "cannot evaluate GLSA %s for %s-%s: %s",
                        glsa.id,
                        package.name,
                        package.version,
                        verdict.note,
                    )
                matches.append(
                    Match(
                        package=package,
                        advisory_id=advisory_id(glsa),
                        match_type=MatchType.EVALUATED,
                        status=verdict.status,
                        note=verdict.note,
                    )
                )
    return matches


def evaluate_package(version: str, affected: AffectedPackage) -> Verdict:
    translate = VERSION_SCHEMES.get(affected.name)
    if translate is None:
        return evaluate(version, affected)
    try:
        version, affected = translate(version, affected)
    except VersionError as error:
        return Verdict(Status.UNDER_INVESTIGATION, f"{affected.name}: {error}")
    return evaluate(version, affected)


def to_osv(glsa: Glsa) -> dict[str, Any]:
    osv: dict[str, Any] = {
        "schema_version": OSV_SCHEMA_VERSION,
        "id": advisory_id(glsa),
        "modified": _timestamp(glsa.revised),
        "published": _timestamp(glsa.announced),
        "aliases": list(glsa.cves),
        "summary": glsa.title,
        "details": glsa.synopsis,
        "affected": [_osv_affected(affected) for affected in glsa.packages],
        "references": [
            {"type": "ADVISORY", "url": f"https://security.gentoo.org/glsa/{glsa.id}"}
        ]
        + [
            {"type": "REPORT", "url": f"https://bugs.gentoo.org/{bug}"}
            for bug in glsa.bugs
        ],
    }
    return osv


def _osv_affected(affected: AffectedPackage) -> dict[str, Any]:
    # OSV range events can't express GLSA revision ranges, globs or slots,
    # so the GLSA ranges are carried verbatim.
    return {
        "package": package_reference(affected.name),
        "ecosystem_specific": {
            "arch": affected.arch,
            "vulnerable": [_osv_range(r) for r in affected.vulnerable],
            "unaffected": [_osv_range(r) for r in affected.unaffected],
        },
    }


def _osv_range(version_range: VersionRange) -> dict[str, str]:
    result = {"range": version_range.op, "version": version_range.version}
    if version_range.slot:
        result["slot"] = version_range.slot
    return result


def _timestamp(date: str) -> str:
    return f"{date}T00:00:00Z"
