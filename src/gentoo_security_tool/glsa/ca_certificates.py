"""app-misc/ca-certificates version translation.

Gentoo versions ca-certificates as "<bundle date>.<NSS version>" (or only
the date before 2014), while Flatcar versions it by NSS version alone. GLSA
ranges are translated to NSS versions where that is unambiguous.
"""

import re
from dataclasses import replace

from gentoo_security_tool.glsa.advisory import AffectedPackage, VersionRange
from gentoo_security_tool.versions import VersionError, is_valid, satisfies

PACKAGE = "app-misc/ca-certificates"

_REVISION_SUFFIX = re.compile(r"-r\d+\Z", re.ASCII)
_GENTOO_NSS = re.compile(r"^(\d{8})\.(\d+(?:\.\d+)*)\Z", re.ASCII)
_GENTOO_DATE = re.compile(r"^\d{8}\Z", re.ASCII)
_DATE_ONLY_CUTOFF = "20140101"
_MIN_NSS = "3.17"
_TRANSLATABLE_OPS = ("lt", "le", "eq", "ge", "gt")


def translate(installed: str, affected: AffectedPackage) -> tuple[str, AffectedPackage]:
    """Return the installed version and ranges in one comparable scheme.

    Raises VersionError when the two schemes can't be ordered reliably.
    """
    nss = _REVISION_SUFFIX.sub("", installed)
    if _GENTOO_NSS.match(nss) or _GENTOO_DATE.match(nss):
        return installed, affected
    if not is_valid(nss):
        raise VersionError(f"installed version {installed!r} is not an NSS version")
    translated = replace(
        affected,
        vulnerable=_to_nss_ranges(installed, nss, affected.vulnerable),
        unaffected=_to_nss_ranges(installed, nss, affected.unaffected),
    )
    _check_boundary(installed, nss, affected)
    return nss, translated


def _to_nss_ranges(
    installed: str, nss: str, ranges: tuple[VersionRange, ...]
) -> tuple[VersionRange, ...]:
    translated = []
    for r in ranges:
        if r.op not in _TRANSLATABLE_OPS:
            raise VersionError(
                f"can't compare NSS version {installed} with GLSA range {r.op} {r.version}"
            )
        translated.append(
            replace(r, version=_to_nss_version(installed, nss, r.version))
        )
    return tuple(translated)


def _to_nss_version(installed: str, nss: str, gentoo_version: str) -> str:
    bundled = _bundled_nss(gentoo_version)
    if bundled is not None:
        return bundled
    version = _REVISION_SUFFIX.sub("", gentoo_version)
    if not _GENTOO_DATE.match(version) or version >= _DATE_ONLY_CUTOFF:
        raise VersionError(
            f"GLSA version {gentoo_version!r} has no NSS version to compare with {installed}"
        )
    if not satisfies(nss, "ge", _MIN_NSS):
        raise VersionError(
            f"can't order NSS version {installed} against bundle date {gentoo_version}"
        )
    # Every NSS release from 3.17 on postdates the pre-2014 date-only bundles.
    return "0"


def _check_boundary(installed: str, nss: str, affected: AffectedPackage) -> None:
    """Reject ranges that only differ in bundle date or revision at nss.

    Only a "vulnerable lt X" / "unaffected ge X" pair at the same bundle
    without a revision can be decided from the NSS version alone.
    """
    boundaries = [
        (kind, r)
        for kind, ranges in (
            ("vulnerable", affected.vulnerable),
            ("unaffected", affected.unaffected),
        )
        for r in ranges
        if _has_nss_version(r.version, nss)
    ]
    if not boundaries:
        return
    conditions = [(kind, r.op) for kind, r in boundaries]
    versions = [r.version for _, r in boundaries]
    decidable = (
        conditions == [("vulnerable", "lt"), ("unaffected", "ge")]
        and versions[0] == versions[1]
        and not _REVISION_SUFFIX.search(versions[0])
    )
    if not decidable:
        raise VersionError(
            f"GLSA ranges {versions} at NSS version {nss} differ only in bundle date "
            f"or revision, can't tell which side {installed} is on"
        )


def _has_nss_version(gentoo_version: str, nss: str) -> bool:
    bundled = _bundled_nss(gentoo_version)
    return bundled is not None and satisfies(bundled, "eq", nss)


def _bundled_nss(gentoo_version: str) -> str | None:
    match = _GENTOO_NSS.match(_REVISION_SUFFIX.sub("", gentoo_version))
    return match.group(2) if match else None
