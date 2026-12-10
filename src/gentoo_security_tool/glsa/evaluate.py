"""Classify an installed version against one GLSA package entry."""

import re
from dataclasses import dataclass, replace
from enum import Enum

from gentoo_security_tool.findings import Status
from gentoo_security_tool.glsa.advisory import AffectedPackage, VersionRange
from gentoo_security_tool.versions import VersionError, satisfies

SLOT_NOTE = "GLSA range is restricted to a slot that can't be determined from the SBOM"

_NUMERIC_SLOT = re.compile(r"^\d+(?:\.\d+)*\Z", re.ASCII)
_LOWER_BOUNDS = {"ge": "ge", "rge": "ge", "gt": "gt", "rgt": "gt"}


@dataclass(frozen=True)
class Verdict:
    status: Status
    note: str = ""


def evaluate(version: str, affected: AffectedPackage) -> Verdict:
    """Classify version the way glsa-check does.

    1. in an <unaffected> range: fixed
    2. otherwise in a <vulnerable> range: affected
    3. otherwise newer than some fix: fixed (glsa-check only says "not
       vulnerable", e.g. samba 4.22 against "rge 4.11.6")
    4. otherwise: not affected

    A range limited to a slot we can't resolve only "possibly" matches. If
    that could change the answer, the result is under investigation.
    """
    matcher = _VersionMatcher(version, affected)
    try:
        fixed = matcher.match(affected.unaffected)
        if fixed.certain:
            return Verdict(Status.FIXED)
        vulnerable = matcher.match(affected.vulnerable)
        if vulnerable.certain and not fixed.possible:
            return Verdict(Status.AFFECTED)
        if vulnerable.certain or vulnerable.possible:
            return Verdict(Status.UNDER_INVESTIGATION, SLOT_NOTE)
        newer_than_fix = matcher.match(_lower_bounds(affected.unaffected))
    except VersionError as error:
        return Verdict(Status.UNDER_INVESTIGATION, str(error))
    if newer_than_fix.certain:
        return Verdict(Status.FIXED)
    if fixed.possible or newer_than_fix.possible:
        return Verdict(Status.UNDER_INVESTIGATION, SLOT_NOTE)
    return Verdict(Status.NOT_AFFECTED)


def _lower_bounds(ranges: tuple[VersionRange, ...]) -> tuple[VersionRange, ...]:
    """Turn ranges that start at a fix into plain ge/gt ranges; drop the rest."""
    return tuple(
        replace(r, op=_LOWER_BOUNDS[r.op]) for r in ranges if r.op in _LOWER_BOUNDS
    )


@dataclass(frozen=True)
class _RangeMatch:
    certain: bool = False  # a range matches and its slot applies
    possible: bool = False  # a range matches, but its slot may not apply


class _SlotApplies(Enum):
    YES = 1
    NO = 2
    UNKNOWN = 3


class _VersionMatcher:
    """Checks one installed version against GLSA ranges.

    The SBOM doesn't record SLOTs, so a slot is only resolved when that is
    safe: Gentoo often names slots after version branches (python "3.11",
    llvm "17"). If some range of the entry names the installed version's
    branch, numeric slots are read as branches. Every other slot ("0",
    "esr", or webkit-gtk's "4" for version 2.44) is unknown.
    """

    def __init__(self, version: str, affected: AffectedPackage) -> None:
        self.version = version
        self.branch_slots = any(
            is_branch_of(r.slot, version)
            for r in affected.vulnerable + affected.unaffected
        )

    def match(self, ranges: tuple[VersionRange, ...]) -> _RangeMatch:
        certain = possible = False
        for r in ranges:
            applies = self._slot_applies(r.slot)
            if applies is _SlotApplies.NO:
                continue
            if satisfies(self.version, r.op, r.version):
                certain |= applies is _SlotApplies.YES
                possible |= applies is _SlotApplies.UNKNOWN
        return _RangeMatch(certain, possible)

    def _slot_applies(self, slot: str) -> _SlotApplies:
        if slot in ("", "*"):
            return _SlotApplies.YES
        if not self.branch_slots or slot == "0" or not _NUMERIC_SLOT.match(slot):
            return _SlotApplies.UNKNOWN
        if is_branch_of(slot, self.version):
            return _SlotApplies.YES
        return _SlotApplies.NO


def is_branch_of(slot: str, version: str) -> bool:
    """Report whether a numeric slot is a version branch of version.

    "3.12" is a branch of "3.12.1", but not of "3.121".
    """
    if slot == "0" or not _NUMERIC_SLOT.match(slot) or not version.startswith(slot):
        return False
    rest = version[len(slot) :]
    return rest == "" or rest[0] not in "0123456789"
