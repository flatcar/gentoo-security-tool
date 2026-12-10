"""GLSA version ranges evaluated with Portage's own version and atom code."""

from portage.dep import Atom, match_from_list
from portage.exception import InvalidAtom
from portage.versions import catpkgsplit, ververify

# match_from_list compares whole package atoms; GLSA ranges only carry a
# version, so every comparison uses this stand-in package name.
_PLACEHOLDER_PACKAGE = "glsa/package"

PLAIN_OPERATORS = {"lt": "<", "le": "<=", "eq": "=", "ge": ">=", "gt": ">"}
REVISION_OPERATORS = {"rlt": "lt", "rle": "le", "rge": "ge", "rgt": "gt"}


class VersionError(ValueError):
    pass


def is_valid(version: str) -> bool:
    # ververify's regex matches Unicode digits and a trailing newline, which
    # the rest of Portage (and Go's ASCII grammar) rejects.
    return version.isascii() and version.isprintable() and bool(ververify(version))


def satisfies(version: str, op: str, constraint: str) -> bool:
    """Report whether an installed version is inside a GLSA range.

    The "r" operators only compare revisions of the same version, as in
    glsa-check: "rge 1.0-r1" covers 1.0-r1 and later revisions of 1.0.
    """
    if not is_valid(version):
        raise VersionError(f"{version!r} is not a valid Portage version")
    if op in REVISION_OPERATORS:
        return _revision_satisfies(version, REVISION_OPERATORS[op], constraint)
    if op not in PLAIN_OPERATORS:
        raise VersionError(f"unsupported GLSA range operator {op!r}")
    # Atom syntax also accepts slots, USE flags and repositories after the
    # version, so check the constraint is a version (with "eq" allowing a glob).
    if not is_valid(constraint.removesuffix("*") if op == "eq" else constraint):
        raise VersionError(f"invalid GLSA range {op} {constraint!r}")
    try:
        atom = Atom(f"{PLAIN_OPERATORS[op]}{_PLACEHOLDER_PACKAGE}-{constraint}")
    except InvalidAtom as error:
        raise VersionError(
            f"invalid GLSA range {op} {constraint!r}: {error}"
        ) from error
    return bool(match_from_list(atom, [f"{_PLACEHOLDER_PACKAGE}-{version}"]))


def _revision_satisfies(version: str, op: str, constraint: str) -> bool:
    if not is_valid(constraint):
        raise VersionError(f"invalid GLSA revision range {op} {constraint!r}")
    installed_base, installed_revision = _split_revision(version)
    constraint_base, constraint_revision = _split_revision(constraint)
    # As Portage's "~" atom: the base must be spelled the same, so 1.010 is not
    # a revision of 1.01 even though vercmp orders them as equal.
    if installed_base != constraint_base:
        return False
    order = (installed_revision > constraint_revision) - (
        installed_revision < constraint_revision
    )
    return {
        "lt": order < 0,
        "le": order <= 0,
        "ge": order >= 0,
        "gt": order > 0,
    }[op]


def _split_revision(version: str) -> tuple[str, int]:
    _, _, base, revision = catpkgsplit(f"{_PLACEHOLDER_PACKAGE}-{version}")
    return base, int(revision.removeprefix("r"))
