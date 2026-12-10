import pytest

from gentoo_security_tool.versions import VersionError, satisfies


@pytest.mark.parametrize(
    ("version", "op", "constraint", "expected"),
    [
        ("1.0", "lt", "1.0.1", True),
        ("1.0_rc1", "lt", "1.0", True),
        ("1.0-r1", "ge", "1.0", True),
        ("1.0", "eq", "1.0-r0", True),
        ("1.2.3", "eq", "1.2*", True),
        ("1.20", "eq", "1.2*", False),
        ("1.0-r2", "rge", "1.0-r1", True),
        ("1.0-r1", "rgt", "1.0-r1", False),
        ("1.5", "rge", "1.0-r1", False),
        ("1.0-r01", "rle", "1.0-r1", True),
        ("1.0", "rlt", "1.0-r1", True),
        ("1.010-r2", "rge", "1.01-r1", False),
        ("1.010", "rlt", "1.01-r1", False),
        ("1.01-r0", "rlt", "1.01-r1", True),
        ("2.0_p01-r1", "rge", "2.0_p1", False),
    ],
)
def test_satisfies(version: str, op: str, constraint: str, expected: bool) -> None:
    assert satisfies(version, op, constraint) is expected


@pytest.mark.parametrize(
    ("version", "op", "constraint"),
    [
        ("not-a-version", "lt", "1.0"),
        ("1.0", "bogus", "1.0"),
        ("1.0", "lt", "1.0 or so"),
        ("1.0", "rge", "1.0*"),
        ("1.0", "lt", "openssl-1.1"),
        ("1.5", "ge", "1.0:2"),
        ("1.5", "ge", "1.0[foo]"),
        ("1.5", "ge", "1.0::gentoo"),
        ("1.5", "ge", "1.0*"),
        ("\u0661", "lt", "1.0"),
        ("\u0661", "rge", "1.0"),
        ("1.0\n", "lt", "2.0"),
        ("1.0", "lt", "\u0662"),
    ],
)
def test_satisfies_rejects_what_it_cannot_compare(
    version: str, op: str, constraint: str
) -> None:
    with pytest.raises(VersionError):
        satisfies(version, op, constraint)
