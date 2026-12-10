from helpers import make_package

from gentoo_security_tool.findings import MatchType, Status
from gentoo_security_tool.glsa.advisory import AffectedPackage, Glsa, VersionRange
from gentoo_security_tool.glsa.match import match, to_osv

FUSE = Glsa(
    id="202604-03",
    title="FUSE: Multiple Vulnerabilities",
    synopsis="Multiple vulnerabilities have been found in FUSE.",
    announced="2026-04-17",
    revised="2026-04-18",
    bugs=("971552",),
    cves=("CVE-2026-33150",),
    packages=(
        AffectedPackage(
            "sys-fs/fuse",
            "amd64",
            (VersionRange("lt", "3.18.1", "3"),),
            (VersionRange("ge", "3.18.1", "3"),),
        ),
    ),
)


def installed(*packages: tuple[str, str]) -> dict:
    grouped: dict = {}
    for name, version in packages:
        grouped.setdefault(name, []).append(make_package(name, version))
    return grouped


def test_evaluates_every_installed_slot() -> None:
    matches = match(
        installed(("sys-fs/fuse", "3.18.0"), ("sys-fs/fuse", "3.18.1")), [FUSE], "amd64"
    )
    assert [(m.package.version, m.status) for m in matches] == [
        ("3.18.0", Status.AFFECTED),
        ("3.18.1", Status.FIXED),
    ]
    assert {(m.advisory_id, m.match_type) for m in matches} == {
        ("GLSA-202604-03", MatchType.EVALUATED)
    }


def test_ignores_other_packages_and_architectures() -> None:
    assert match(installed(("sys-fs/fuse", "3.18.0")), [FUSE], "arm64") == []
    assert match(installed(("sys-fs/other", "1.0")), [FUSE], "amd64") == []


def test_ca_certificates_use_nss_versions() -> None:
    glsa = Glsa(
        id="202610-01",
        packages=(
            AffectedPackage(
                "app-misc/ca-certificates",
                "*",
                (VersionRange("lt", "20260816.3.125"),),
                (VersionRange("ge", "20260816.3.125"),),
            ),
        ),
    )
    (result,) = match(installed(("app-misc/ca-certificates", "3.125")), [glsa], "amd64")
    assert result.status is Status.FIXED


def test_osv_keeps_glsa_ranges_verbatim() -> None:
    assert to_osv(FUSE) == {
        "schema_version": "1.9.3",
        "id": "GLSA-202604-03",
        "modified": "2026-04-18T00:00:00Z",
        "published": "2026-04-17T00:00:00Z",
        "aliases": ["CVE-2026-33150"],
        "summary": "FUSE: Multiple Vulnerabilities",
        "details": "Multiple vulnerabilities have been found in FUSE.",
        "affected": [
            {
                "package": {
                    "ecosystem": "Gentoo",
                    "name": "sys-fs/fuse",
                    "purl": "pkg:ebuild/sys-fs/fuse",
                },
                "ecosystem_specific": {
                    "arch": "amd64",
                    "vulnerable": [{"range": "lt", "version": "3.18.1", "slot": "3"}],
                    "unaffected": [{"range": "ge", "version": "3.18.1", "slot": "3"}],
                },
            }
        ],
        "references": [
            {"type": "ADVISORY", "url": "https://security.gentoo.org/glsa/202604-03"},
            {"type": "REPORT", "url": "https://bugs.gentoo.org/971552"},
        ],
    }
