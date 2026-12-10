"""Ebuild packages of a Flatcar release, read from its SPDX JSON SBOM."""

from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import quote, unquote

from gentoo_security_tool import _json
from gentoo_security_tool.errors import GentooSecurityError

EBUILD_PURL_PREFIX = "pkg:ebuild/"


class SbomError(GentooSecurityError):
    pass


@dataclass(frozen=True)
class Package:
    name: str  # "category/package"
    version: str
    purl: str
    spdx_id: str


@dataclass(frozen=True)
class Sbom:
    name: str
    packages: list[Package]

    def by_name(self) -> dict[str, list[Package]]:
        """Group packages by name; an image may ship several slots of one."""
        grouped: dict[str, list[Package]] = {}
        for package in self.packages:
            grouped.setdefault(package.name, []).append(package)
        return grouped


def ebuild_purl(name: str) -> str:
    category, package = name.split("/", 1)
    return f"{EBUILD_PURL_PREFIX}{quote(category, safe='')}/{quote(package, safe='')}"


def load_sbom(path: str | Path) -> Sbom:
    try:
        document = _json.loads(Path(path).read_text(encoding="utf-8"))
    except (ValueError, RecursionError) as error:
        raise SbomError(f"reading SPDX SBOM {path}: {error}") from error
    if not isinstance(document, dict) or not str(
        document.get("spdxVersion", "")
    ).startswith("SPDX-"):
        raise SbomError(f"{path} is not an SPDX JSON document")

    entries = document.get("packages") or []
    if not isinstance(entries, list) or not all(isinstance(e, dict) for e in entries):
        raise SbomError(f"{path}: packages must be a list of objects")
    packages = []
    for entry in entries:
        package = _ebuild_package(entry)
        if package is not None:
            packages.append(package)
    if not packages:
        raise SbomError(f"{path} contains no ebuild packages")
    return Sbom(name=str(document.get("name") or ""), packages=packages)


def _ebuild_package(entry: dict[str, Any]) -> Package | None:
    refs = entry.get("externalRefs") or []
    if not isinstance(refs, list):
        return None
    purls = [
        str(ref.get("referenceLocator", ""))
        for ref in refs
        if isinstance(ref, dict) and ref.get("referenceType") == "purl"
    ]
    purl = next((p for p in purls if p.startswith(EBUILD_PURL_PREFIX)), None)
    if purl is None:
        return None
    name = _name_from_ebuild_purl(purl)
    if name is None:
        return None
    return Package(
        name=name,
        version=str(entry.get("versionInfo") or ""),
        purl=purl,
        spdx_id=str(entry.get("SPDXID") or ""),
    )


def _name_from_ebuild_purl(purl: str) -> str | None:
    path = purl.removeprefix(EBUILD_PURL_PREFIX)
    path = path.split("@", 1)[0].split("?", 1)[0].split("#", 1)[0]
    category, slash, package = path.partition("/")
    if not slash or not category or not package or "/" in package:
        return None
    return f"{unquote(category)}/{unquote(package)}"
