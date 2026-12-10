"""GLSA advisories, parsed and validated by Portage's glsa-check code."""

import re
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from xml.dom.minidom import Element
from xml.parsers.expat import ExpatError

import portage.glsa
from portage.exception import PortageException

CVE_PATTERN = re.compile(r"CVE-\d{4}-\d{4,}", re.ASCII)

# Portage's parser assumes well-formed GLSAs, so malformed ones also surface
# as AttributeError (elements where it expects text), LookupError (missing
# elements, unknown encodings) or RecursionError.
_PARSE_ERRORS = (
    OSError,
    ValueError,
    LookupError,
    AttributeError,
    RecursionError,
    ExpatError,
    PortageException,
    portage.glsa.GlsaTypeException,
    portage.glsa.GlsaFormatException,
)


@dataclass(frozen=True)
class VersionRange:
    op: str  # GLSA range attribute, e.g. "lt" or "rge"
    version: str
    slot: str = ""


@dataclass(frozen=True)
class AffectedPackage:
    name: str  # "category/package"
    arch: str = "*"  # e.g. "*", "amd64" or "amd64 ~arm64"
    vulnerable: tuple[VersionRange, ...] = ()
    unaffected: tuple[VersionRange, ...] = ()

    def matches_arch(self, arch: str) -> bool:
        if self.arch in ("", "*"):
            return True
        return arch in (entry.removeprefix("~") for entry in self.arch.split())


@dataclass(frozen=True)
class Glsa:
    id: str  # e.g. "202604-03"
    title: str = ""
    synopsis: str = ""
    announced: str = ""  # YYYY-MM-DD
    revised: str = ""  # YYYY-MM-DD
    bugs: tuple[str, ...] = ()
    cves: tuple[str, ...] = ()
    packages: tuple[AffectedPackage, ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class GlsaLoadError:
    path: Path
    message: str


class _GlsaFile(portage.glsa.Glsa):  # type: ignore[misc]
    """Portage's parser, reading a local file directly.

    Glsa.read() opens "file://" + path, which breaks on paths containing
    "#" or "%", so the file is opened here and handed to Glsa.parse().
    """

    def __init__(self, path: Path) -> None:
        self.nr = str(path)
        self.type = "file"
        self.config: dict[str, str] = {}
        self.vardbapi = None
        self.portdbapi = None
        with path.open("rb") as file:
            self.parse(file)


def find_files(directory: str | Path) -> list[Path]:
    return sorted(
        path
        for path in Path(directory).rglob("glsa-*.xml")
        if ".git" not in path.relative_to(directory).parts and path.is_file()
    )


def load_dir(directory: str | Path) -> tuple[list[Glsa], list[GlsaLoadError]]:
    """Load every glsa-*.xml under directory, returning advisories and errors."""
    paths = find_files(directory)
    if not paths:
        raise FileNotFoundError(f"no glsa-*.xml files found under {directory}")
    advisories, errors = [], []
    for path in paths:
        try:
            advisories.append(load_file(path))
        except _PARSE_ERRORS as error:
            relative = path.relative_to(directory)
            errors.append(GlsaLoadError(relative, f"{type(error).__name__}: {error}"))
    advisories.sort(key=lambda advisory: advisory.id)
    return advisories, errors


def load_file(path: Path) -> Glsa:
    parsed = _GlsaFile(path)
    root = parsed.DOM.documentElement
    advisory_id = root.getAttribute("id")
    if not advisory_id:
        raise ValueError("GLSA has no id attribute")
    return Glsa(
        id=advisory_id,
        title=parsed.title,
        synopsis=parsed.synopsis,
        announced=_date(root, "announced"),
        revised=_date(root, "revised"),
        bugs=tuple(parsed.bugs),
        cves=_cves(root),
        packages=tuple(_affected_packages(parsed.affected, advisory_id)),
    )


def _affected_packages(affected: Element, advisory_id: str) -> list[AffectedPackage]:
    packages = []
    for node in affected.getElementsByTagName("package"):
        package = AffectedPackage(
            name=node.getAttribute("name"),
            arch=node.getAttribute("arch").strip(),
            vulnerable=_ranges(node, "vulnerable"),
            unaffected=_ranges(node, "unaffected"),
        )
        if not package.vulnerable and not package.unaffected:
            raise ValueError(
                f"GLSA {advisory_id}: affected package {package.name} has no version ranges"
            )
        packages.append(package)
    return packages


def _ranges(package: Element, tag: str) -> tuple[VersionRange, ...]:
    return tuple(
        VersionRange(
            op=node.getAttribute("range"),
            version=portage.glsa.getText(node, format="strip"),
            slot=node.getAttribute("slot").strip(),
        )
        for node in package.getElementsByTagName(tag)
    )


def _cves(root: Element) -> tuple[str, ...]:
    found: set[str] = set()
    for references in root.getElementsByTagName("references"):
        for uri in references.getElementsByTagName("uri"):
            text = uri.getAttribute("link") + " " + portage.glsa.getText(uri, "strip")
            found.update(CVE_PATTERN.findall(text))
    return tuple(sorted(found))


def _date(root: Element, tag: str) -> str:
    text = str(portage.glsa.getText(root.getElementsByTagName(tag)[0], format="strip"))
    return date.fromisoformat(text).isoformat()
