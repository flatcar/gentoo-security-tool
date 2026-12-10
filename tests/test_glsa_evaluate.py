"""Ported from vex-automation's match_test.go and versionscheme_test.go."""

import pytest

from gentoo_security_tool.findings import Status
from gentoo_security_tool.glsa.advisory import AffectedPackage, VersionRange
from gentoo_security_tool.glsa.evaluate import evaluate
from gentoo_security_tool.glsa.match import evaluate_package


def ranges(*specs: str) -> tuple[VersionRange, ...]:
    """Build ranges from "op version[:slot]" strings."""
    result = []
    for spec in specs:
        op, version = spec.split()
        version, _, slot = version.partition(":")
        result.append(VersionRange(op, version, slot))
    return tuple(result)


AFFECTED = Status.AFFECTED
FIXED = Status.FIXED
NOT_AFFECTED = Status.NOT_AFFECTED
UNKNOWN = Status.UNDER_INVESTIGATION


@pytest.mark.parametrize(
    ("version", "vulnerable", "unaffected", "expected"),
    [
        pytest.param(
            "1.5",
            ["lt 2.0"],
            ["ge 2.0", "rge 1.0-r1"],
            AFFECTED,
            id="revision op only covers its own base",
        ),
        pytest.param(
            "1.0-r2",
            ["lt 2.0"],
            ["ge 2.0", "rge 1.0-r1"],
            FIXED,
            id="revision op matches a fixed revision",
        ),
        pytest.param(
            "1.3", ["eq 1.2*"], ["ge 1.4"], NOT_AFFECTED, id="outside every range"
        ),
        pytest.param(
            "3.12.1",
            ["lt 3.11.9:3.11", "lt 3.12.4:3.12"],
            ["ge 3.11.9:3.11", "ge 3.12.4:3.12"],
            AFFECTED,
            id="numeric slots select the branch",
        ),
        pytest.param(
            "17.0.1",
            ["lt 17.0.2:17"],
            ["ge 17.0.0:1"],
            AFFECTED,
            id="slot prefix ends at a component boundary",
        ),
        pytest.param(
            "2.44.0",
            ["lt 2.44.2:4"],
            ["ge 2.44.2:4"],
            UNKNOWN,
            id="numeric slot not following the version",
        ),
        pytest.param(
            "2.45.0",
            ["lt 2.44.2:4"],
            ["ge 2.44.2:4"],
            UNKNOWN,
            id="newer than a fix in an unknown slot",
        ),
        pytest.param(
            "2.45.0",
            ["lt 2.44.2:4"],
            ["rge 2.44.2:4"],
            UNKNOWN,
            id="newer than a revision fix in an unknown slot",
        ),
        pytest.param(
            "2.45.0",
            ["lt 2.44.2"],
            ["ge 2.44.2:4", "rge 2.44.2"],
            FIXED,
            id="applicable fix outweighs unknown slot",
        ),
        pytest.param(
            "3.12.5",
            ["lt 3.13:3.11", "lt 3.12.4:3.12"],
            [],
            NOT_AFFECTED,
            id="other branch ruled out",
        ),
        pytest.param(
            "115.0",
            ["lt 115.9:esr"],
            ["ge 115.9:esr"],
            UNKNOWN,
            id="named slot could change the answer",
        ),
        pytest.param(
            "120.0",
            ["lt 125.0:esr"],
            ["ge 130.0"],
            UNKNOWN,
            id="named slot next to an unslotted range",
        ),
        pytest.param(
            "120.0",
            ["lt 110.0", "lt 115.9:esr"],
            ["ge 130.0"],
            NOT_AFFECTED,
            id="non-matching named slot is irrelevant",
        ),
        pytest.param(
            "4.22.5-r1",
            ["lt 4.11.6"],
            ["rge 4.9.18", "rge 4.11.6"],
            FIXED,
            id="newer than a revision-restricted fix",
        ),
        pytest.param(
            "1.0",
            ["rlt 2.0-r3"],
            ["rge 2.0-r3"],
            NOT_AFFECTED,
            id="older than every vulnerable range",
        ),
        pytest.param("2.4.7-r1", ["eq 2.4*"], [], AFFECTED, id="glob range"),
        pytest.param("1.0", ["bogus 2.0"], [], UNKNOWN, id="unknown operator"),
        pytest.param(
            "not-a-version", ["lt 2.0"], [], UNKNOWN, id="invalid installed version"
        ),
    ],
)
def test_evaluate(
    version: str, vulnerable: list[str], unaffected: list[str], expected: Status
) -> None:
    verdict = evaluate(
        version,
        AffectedPackage("dev-libs/foo", "*", ranges(*vulnerable), ranges(*unaffected)),
    )
    assert verdict.status is expected, verdict.note
    assert bool(verdict.note) == (expected is UNKNOWN)


CA = "app-misc/ca-certificates"
NSS_FIX = (["lt 20260816.3.125"], ["ge 20260816.3.125"])
DATE_FIX = (["lt 20110502-r1"], ["ge 20110502-r1"])
REVISION_BUMP_FIX = (["lt 20260816.3.125-r1"], ["ge 20260816.3.125-r1"])


@pytest.mark.parametrize(
    ("version", "affected_ranges", "expected"),
    [
        pytest.param("3.125", NSS_FIX, FIXED, id="NSS version with the fix"),
        pytest.param("3.125-r1", NSS_FIX, FIXED, id="Flatcar revision is ignored"),
        pytest.param("3.124", NSS_FIX, AFFECTED, id="older NSS version"),
        pytest.param(
            "3.125", DATE_FIX, FIXED, id="newer than a pre-2014 date-only bundle"
        ),
        pytest.param(
            "3.16", DATE_FIX, UNKNOWN, id="NSS too old to order against a date"
        ),
        pytest.param(
            "20250101.3.110", NSS_FIX, AFFECTED, id="Gentoo scheme compares as usual"
        ),
        pytest.param("not-nss", NSS_FIX, UNKNOWN, id="unknown installed scheme"),
        pytest.param(
            "3.125", (["lt 20270101"], []), UNKNOWN, id="recent date-only version"
        ),
        pytest.param(
            "3.125", REVISION_BUMP_FIX, UNKNOWN, id="fix is only a revision bump"
        ),
        pytest.param(
            "3.125",
            (["lt 20260901.3.125"], ["ge 20260901.3.125"]),
            FIXED,
            id="lt/ge pair at the installed NSS version",
        ),
        pytest.param(
            "3.125",
            (["eq 20260816.3.125"], ["ge 20260901.3.125"]),
            UNKNOWN,
            id="vulnerable bundle shares the NSS version",
        ),
        pytest.param(
            "3.125",
            (["lt 20260901.3.125"], []),
            UNKNOWN,
            id="boundary without a matching pair",
        ),
        pytest.param(
            "3.126", REVISION_BUMP_FIX, FIXED, id="newer than a revision-bump fix"
        ),
        pytest.param(
            "3.125", (["eq 20260816.3.12*"], []), UNKNOWN, id="glob can't be translated"
        ),
        pytest.param(
            "3.125",
            (["rlt 20260816.3.125-r2"], []),
            UNKNOWN,
            id="revision-only range can't be translated",
        ),
    ],
)
def test_ca_certificates_version_scheme(
    version: str, affected_ranges: tuple[list[str], list[str]], expected: Status
) -> None:
    vulnerable, unaffected = affected_ranges
    affected = AffectedPackage(CA, "*", ranges(*vulnerable), ranges(*unaffected))
    verdict = evaluate_package(version, affected)
    assert verdict.status is expected, verdict.note
    assert bool(verdict.note) == (expected is UNKNOWN)


def test_other_packages_use_gentoo_versions() -> None:
    affected = AffectedPackage("dev-libs/foo", "*", ranges("lt 20260816.3.125"))
    assert evaluate_package("3.125", affected).status is AFFECTED
