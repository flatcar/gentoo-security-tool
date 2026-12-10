"""Ported from vex-automation's bugzilla_test.go matcher tests."""

from dataclasses import replace

import pytest
from helpers import make_bug, make_package, make_snapshot

from gentoo_security_tool.bugzilla.match import Matcher, package_from_summary
from gentoo_security_tool.bugzilla.snapshot import Bug
from gentoo_security_tool.findings import MatchType, Status

OPENSSL = {"dev-libs/openssl": [make_package("dev-libs/openssl")]}


@pytest.mark.parametrize(
    ("summary", "name"),
    [
        ("sys-libs/zlib: out-of-bounds read and write", "sys-libs/zlib"),
        ("custom/pkg: issue", "custom/pkg"),
        ("Custom/pkg: issue", "Custom/pkg"),
        ("_custom/pkg: issue", "_custom/pkg"),
        ("custom.tools/pkg: issue", "custom.tools/pkg"),
        ("media-fonts/font-bh-100dpi: vulnerability", "media-fonts/font-bh-100dpi"),
        ("<media-fonts/font-bh-100dpi-1.0-r2: issue", "media-fonts/font-bh-100dpi"),
        ("<dev-libs/openssl-{3.5.10,4.1.1}: vulnerabilities", "dev-libs/openssl"),
        ("<dev-libs/openssl-3.5.9:0/3: issue", "dev-libs/openssl"),
        ("dev-libs/libsigc++: issue", "dev-libs/libsigc++"),
        ("acct-user/_service: issue", "acct-user/_service"),
        ("dev-libs/openssl:0/3: issue", "dev-libs/openssl"),
        ("dev-libs/openssl: issue", "dev-libs/openssl"),
        ("dev-libs/openssl: CVE-2026-1234, CVE-2026-5678", "dev-libs/openssl"),
        ("dev-libs/openssl: (CVE-2026-1234, CVE-2026-5678)", "dev-libs/openssl"),
    ],
)
def test_title_names_one_package(summary: str, name: str) -> None:
    assert package_from_summary(summary) == (name, "")


@pytest.mark.parametrize(
    "summary",
    [
        "unknown report",
        "sys-libs/zlib: out-of-bounds read/write",
        "dev-libs/openssl and libressl: issue",
        "<media-libs/gst-plugins-{bad,base}-1.26.11: issue",
        "<dev-db/mysql-8.0.x: issue",
        "<dev-libs/openssl: issue",
        "<dev-libs/openssl- {3.4.8,3.5.9}: issue",
        "dev-libs/openssl: affects OpenSSL in stable branches and LibreSSL",
        "dev-libs/openssl: OpenSSL and TLS certificate validation issue",
        "dev-libs/openssl: affects OpenSSL (stable) and LibreSSL",
        "dev-libs/openssl: see dev-libs/libressl",
        "dev-libs/openssl: see acct-user/_service",
        "dev-libs/openssl: see custom/pkg",
        "dev-libs/openssl: see Custom/pkg",
        "dev-libs/openssl: see _custom/pkg",
        "dev-libs/openssl: see https://example.org/advisory",
        "dev-libs/openssl: OpenSSL versions before 3.0 and LibreSSL",
        "dev-libs/openssl: openssl/libressl security vulnerabilities",
        "dev-libs/openssl: CVE-2026-1234 in libressl and CVE-2026-5678 in curl",
        "dev-libs/openssl: CVE-2026-1234 (in libressl), CVE-2026-5678 (in curl)",
        "dev-libs/openssl: CVE-2026-1234(in libressl)",
        "dev-libs/openssl: CVE-2026-1234 [in libressl]",
        "dev-libs/openssl: CVE-2026-1234 only in LibreSSL",
        "dev-libs/openssl: CVE-2026-1234 (only in LibreSSL)",
        "dev-libs/openssl: CVE-2026-1234 [only in LibreSSL]",
        "dev-libs/openssl: CVE-2026-1234 for curl",
        "dev-libs/openssl: CVE-2026-1234 (for curl)",
        "dev-libs/openssl: CVE-2026-1234 [only for curl]",
        "dev-libs/openssl: CVE-2026-1234 is in libressl",
        "dev-libs/openssl: CVE-2026-1234 is only for LibreSSL",
        "dev-libs/openssl: CVE-2026-1234 (is only in libressl)",
    ],
)
def test_unclear_titles_stay_unresolved(summary: str) -> None:
    name, reason = package_from_summary(summary)
    assert name == "" and reason


def test_matches_every_installed_copy_as_a_candidate() -> None:
    matcher = Matcher(
        make_snapshot(
            make_bug(
                123,
                "<dev-libs/openssl-{3.5.10,4.1.1}: issue",
                "CVE-2026-1234",
                "CVE-2026-5678",
            ),
            make_bug(124, "dev-libs/openssl: another issue"),
            make_bug(125, "dev-libs/openssl and libressl: issue"),
        )
    )
    installed = {
        "dev-libs/openssl": [
            make_package("dev-libs/openssl", "1"),
            make_package("dev-libs/openssl", "99"),
        ]
    }
    matches = matcher.match(installed)
    assert [(m.advisory_id, m.package.version) for m in matches] == [
        ("GENTOO-BUG-123", "1"),
        ("GENTOO-BUG-123", "99"),
        ("GENTOO-BUG-124", "1"),
        ("GENTOO-BUG-124", "99"),
    ]
    assert all(
        m.status is Status.UNDER_INVESTIGATION and m.match_type is MatchType.CANDIDATE
        for m in matches
    )
    assert matches[0].note == (
        "https://bugs.gentoo.org/123: Gentoo security report for dev-libs/openssl; version applicability is unverified"
    )
    assert [(u.bug_id, u.reason) for u in matcher.unresolved] == [
        (125, "multiple or unsupported package tokens in the prefix")
    ]
    assert matcher.match({}) == []

    advisories = matcher.advisories()
    assert advisories["GENTOO-BUG-123"] == {
        "schema_version": "1.9.3",
        "id": "GENTOO-BUG-123",
        "modified": "2026-12-01T00:00:00Z",
        "aliases": ["CVE-2026-1234", "CVE-2026-5678"],
        "summary": "<dev-libs/openssl-{3.5.10,4.1.1}: issue",
        "affected": [
            {
                "package": {
                    "ecosystem": "Gentoo",
                    "name": "dev-libs/openssl",
                    "purl": "pkg:ebuild/dev-libs/openssl",
                }
            }
        ],
        "references": [{"type": "REPORT", "url": "https://bugs.gentoo.org/123"}],
    }
    assert advisories["GENTOO-BUG-124"]["aliases"] == []


@pytest.mark.parametrize(
    ("base_url", "reference"),
    [
        ("https://bugs.gentoo.org", "https://bugs.gentoo.org/123"),
        (
            "https://mirror.example.org",
            "https://mirror.example.org/show_bug.cgi?id=123",
        ),
        (
            "https://mirror.example.org/bugzilla/",
            "https://mirror.example.org/bugzilla/show_bug.cgi?id=123",
        ),
    ],
)
def test_links_reports_on_their_source(base_url: str, reference: str) -> None:
    snapshot = replace(
        make_snapshot(make_bug(123, "dev-libs/openssl: issue")), base_url=base_url
    )
    (match,) = Matcher(snapshot).match(OPENSSL)
    assert match.note.startswith(f"{reference}: ")


def aliases(*bugs: Bug) -> dict[int, list[str]]:
    """Map each report to the CVE aliases its advisory carries."""
    advisories = Matcher(make_snapshot(*bugs)).advisories()
    return {
        int(id.removeprefix("GENTOO-BUG-")): advisory["aliases"]
        for id, advisory in advisories.items()
    }


@pytest.mark.parametrize("length", [32, 33, 8000])
def test_duplicate_chains_are_bounded(length: int) -> None:
    bugs = [
        make_bug(index + 1, "dev-libs/openssl: issue", dupe_of=index + 2)
        for index in range(length)
    ]
    bugs[-1] = replace(bugs[-1], dupe_of=None, alias=("CVE-2026-1234",))
    # An early alias can't replace validating the rest of the chain.
    bugs[1] = replace(bugs[1], alias=("CVE-2026-1234",))
    result = aliases(*bugs)
    assert result[1] == (["CVE-2026-1234"] if length <= 32 else [])
    for bug_id in (2, length - 31, length):
        assert result[bug_id] == ["CVE-2026-1234"]


def test_duplicates_inherit_cves_within_the_same_package() -> None:
    canonical = make_bug(123, "dev-libs/openssl: issue", "CVE-2026-1234")
    duplicate = make_bug(124, "dev-libs/openssl: duplicate", dupe_of=123)
    chained = make_bug(125, "dev-libs/openssl: duplicate", dupe_of=124)
    unique = make_bug(126, "dev-libs/openssl: issue", "CVE-2026-5678", dupe_of=123)
    assert aliases(canonical, duplicate, chained, unique) == {
        123: ["CVE-2026-1234"],
        124: ["CVE-2026-1234"],
        125: ["CVE-2026-1234"],
        126: ["CVE-2026-5678"],
    }
    for summary in ("sys-libs/zlib: issue", "unknown report"):
        assert aliases(make_bug(123, summary, "CVE-2026-1234"), duplicate)[124] == []
    for target in (124, 999):
        assert aliases(replace(duplicate, dupe_of=target)) == {124: []}


@pytest.mark.parametrize("reverse", [False, True])
def test_duplicate_cycles_keep_direct_cves_only(reverse: bool) -> None:
    bugs = [
        make_bug(123, "dev-libs/openssl: issue", "CVE-2026-1234", dupe_of=124),
        make_bug(124, "dev-libs/openssl: duplicate", dupe_of=123),
    ]
    assert aliases(*(reversed(bugs) if reverse else bugs)) == {
        123: ["CVE-2026-1234"],
        124: [],
    }


@pytest.mark.parametrize(
    ("canonical_aliases", "inherited"),
    [
        (("CVE-2026-9999",), []),
        (
            ("CVE-2026-5678", "CVE-2026-1234", "CVE-2026-1234"),
            ["CVE-2026-1234", "CVE-2026-5678"],
        ),
    ],
)
def test_duplicate_chains_need_consistent_cves(
    canonical_aliases: tuple[str, ...], inherited: list[str]
) -> None:
    result = aliases(
        make_bug(123, "dev-libs/openssl: issue", *canonical_aliases),
        make_bug(
            124,
            "dev-libs/openssl: duplicate",
            "CVE-2026-1234",
            "CVE-2026-5678",
            dupe_of=123,
        ),
        make_bug(125, "dev-libs/openssl: duplicate", dupe_of=124),
    )
    assert result[124] == ["CVE-2026-1234", "CVE-2026-5678"]
    assert result[125] == inherited


def test_ignores_aliases_that_are_not_cves() -> None:
    assert (
        aliases(make_bug(123, "dev-libs/openssl: issue", "openssl-bug", "CVE-2026-1"))[
            123
        ]
        == []
    )
