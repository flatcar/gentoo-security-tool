"""Gentoo Bugzilla security-report snapshot, compatible with flatcar-vex's."""

import hashlib
import json
import os
import re
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, TypeGuard
from urllib.parse import urlsplit

from gentoo_security_tool import _json
from gentoo_security_tool.errors import GentooSecurityError

DEFAULT_BASE_URL = "https://bugs.gentoo.org"
PRODUCT = "Gentoo Security"
COMPONENT = "Vulnerabilities"
SCHEMA_VERSION = 2
MAX_SNAPSHOT_BYTES = 16 << 20

QUALIFIED_PACKAGE_PATTERN = r"[A-Za-z0-9_][A-Za-z0-9+_.-]*/[A-Za-z0-9_][A-Za-z0-9+_-]*"
_PACKAGE_NAME = re.compile(rf"{QUALIFIED_PACKAGE_PATTERN}\Z")


class BugzillaError(GentooSecurityError):
    pass


@dataclass(frozen=True)
class Bug:
    id: int
    alias: tuple[str, ...]
    summary: str
    product: str
    component: str
    last_change_time: datetime
    dupe_of: int | None

    @classmethod
    def from_json(cls, data: Any) -> "Bug":
        if not isinstance(data, dict):
            raise BugzillaError("bugzilla: report is not a JSON object")
        bug_id = data.get("id")
        if not _is_int(bug_id) or bug_id <= 0:
            raise BugzillaError(f"bugzilla: invalid report ID {bug_id!r}")
        if "dupe_of" not in data:
            raise BugzillaError(f"bugzilla: report {bug_id} is missing dupe_of")
        dupe_of = data["dupe_of"]
        alias = data.get("alias")
        summary = data.get("summary")
        product, component = data.get("product"), data.get("component")
        if dupe_of is not None and not _is_int(dupe_of):
            raise BugzillaError(f"bugzilla: report {bug_id} has invalid dupe_of")
        if not isinstance(alias, list) or not all(isinstance(a, str) for a in alias):
            raise BugzillaError(f"bugzilla: report {bug_id} is missing aliases")
        if not isinstance(summary, str) or not summary.strip():
            raise BugzillaError(f"bugzilla: report {bug_id} is missing summary")
        if product != PRODUCT or component != COMPONENT:
            raise BugzillaError(
                f"bugzilla: report {bug_id} has unexpected product {product!r} "
                f"or component {component!r}"
            )
        return cls(
            id=bug_id,
            alias=tuple(alias),
            summary=summary,
            product=product,
            component=component,
            last_change_time=_parse_time(
                data.get("last_change_time"), f"report {bug_id} modification time"
            ),
            dupe_of=dupe_of,
        )

    def to_json(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "alias": list(self.alias),
            "summary": self.summary,
            "product": self.product,
            "component": self.component,
            "last_change_time": format_time(self.last_change_time),
            "dupe_of": self.dupe_of,
        }


@dataclass(frozen=True)
class Snapshot:
    base_url: str
    packages: tuple[str, ...]
    fetched_at: datetime
    bugs: tuple[Bug, ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        parse_base_url(self.base_url)
        check_package_scope(self.packages)
        seen: set[int] = set()
        for bug in self.bugs:
            if bug.id in seen:
                raise BugzillaError(f"bugzilla: duplicate report {bug.id}")
            seen.add(bug.id)

    @classmethod
    def from_json(cls, data: Any) -> "Snapshot":
        if not isinstance(data, dict):
            raise BugzillaError("bugzilla: snapshot is not a JSON object")
        if data.get("schema_version") != SCHEMA_VERSION:
            raise BugzillaError(
                f"bugzilla: snapshot schema must be {SCHEMA_VERSION}, "
                f"got {data.get('schema_version')!r}"
            )
        packages, bugs = data.get("packages"), data.get("bugs")
        if not isinstance(packages, list) or not all(
            isinstance(p, str) for p in packages
        ):
            raise BugzillaError("bugzilla: missing package scope")
        if not isinstance(bugs, list):
            raise BugzillaError("bugzilla: missing reports")
        base_url = data.get("base_url")
        if not isinstance(base_url, str):
            raise BugzillaError(f"bugzilla: invalid base URL {base_url!r}")
        return cls(
            base_url=base_url,
            packages=tuple(packages),
            fetched_at=_parse_time(data.get("fetched_at"), "fetch time"),
            bugs=tuple(Bug.from_json(bug) for bug in bugs),
        )

    def to_json(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "base_url": self.base_url,
            "packages": list(self.packages),
            "fetched_at": format_time(self.fetched_at),
            "bugs": [bug.to_json() for bug in self.bugs],
        }

    def missing_packages(self, names: list[str]) -> list[str]:
        covered = set(self.packages)
        return [name for name in names if name not in covered]

    def extend(self, previous: "Snapshot") -> "Snapshot":
        """Add a previous snapshot's scope and reports, keeping its older age."""
        return replace(
            self,
            packages=tuple(sorted(set(self.packages) | set(previous.packages))),
            bugs=merge_reports(self.bugs, previous.bugs),
            fetched_at=previous.fetched_at,
        )


def check_package_scope(names: Sequence[str]) -> None:
    if not names:
        raise BugzillaError("bugzilla: missing package scope")
    for name in names:
        if not _PACKAGE_NAME.match(name):
            raise BugzillaError(f"bugzilla: invalid package scope {name!r}")


def merge_reports(*groups: tuple[Bug, ...] | list[Bug]) -> tuple[Bug, ...]:
    """Merge reports by ID, keeping the most recently changed copy of each."""
    newest: dict[int, Bug] = {}
    for bugs in groups:
        for bug in bugs:
            known = newest.get(bug.id)
            if known is None or bug.last_change_time > known.last_change_time:
                newest[bug.id] = bug
    return tuple(newest[bug_id] for bug_id in sorted(newest))


def parse_base_url(raw: str) -> str:
    """Validate a Bugzilla base URL and return its normalized form."""
    invalid = BugzillaError(f"bugzilla: invalid base URL {raw!r}")
    if "?" in raw or "#" in raw:
        raise invalid
    try:
        address = urlsplit(raw.rstrip("/"))
        address.port  # noqa: B018 - raises ValueError for an invalid port
    except ValueError as error:
        raise invalid from error
    scheme = address.scheme.lower()
    if scheme not in ("http", "https") or "@" in address.netloc or not address.hostname:
        raise invalid
    host = address.netloc
    if host.isascii() and not host.startswith("["):
        host = host.lower()
    return f"{scheme}://{host}{address.path}"


def hostname(base_url: str) -> str:
    return urlsplit(base_url).hostname or ""


def load(path: str | Path) -> tuple[Snapshot, str]:
    """Load a snapshot, returning it and the sha256 of its bytes."""
    with Path(path).open("rb") as file:
        data = file.read(MAX_SNAPSHOT_BYTES + 1)
    if len(data) > MAX_SNAPSHOT_BYTES:
        raise BugzillaError(f"bugzilla: snapshot exceeds {MAX_SNAPSHOT_BYTES} bytes")
    try:
        parsed = _json.loads(data)
    except (ValueError, RecursionError) as error:
        raise BugzillaError(f"parsing Bugzilla snapshot: {error}") from error
    return Snapshot.from_json(parsed), hashlib.sha256(data).hexdigest()


def save(snapshot: Snapshot, path: str | Path) -> None:
    """Replace path atomically, keeping an existing file's permissions."""
    path = Path(path)
    data = (json.dumps(snapshot.to_json(), ensure_ascii=False) + "\n").encode()
    if len(data) > MAX_SNAPSHOT_BYTES:
        raise BugzillaError(f"bugzilla: snapshot exceeds {MAX_SNAPSHOT_BYTES} bytes")
    try:
        mode = path.stat().st_mode & 0o777
    except FileNotFoundError:
        mode = 0o644
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(
        prefix=".bugzilla-", suffix=".json", dir=path.parent
    )
    try:
        with os.fdopen(fd, "wb") as file:
            file.write(data)
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    except BaseException:
        os.unlink(temporary)
        raise


def format_time(value: datetime) -> str:
    """Format like Go's time.RFC3339Nano, which flatcar-vex snapshots use."""
    utc = value.astimezone(UTC).replace(tzinfo=None)
    text = utc.isoformat(timespec="microseconds").rstrip("0")
    return text.rstrip(".") + "Z"


def _parse_time(value: Any, what: str) -> datetime:
    if not isinstance(value, str) or not value:
        raise BugzillaError(f"bugzilla: missing {what}")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as error:
        raise BugzillaError(f"bugzilla: invalid {what} {value!r}") from error
    if parsed.year == 1:  # Go's zero time, which flatcar-vex treats as unset
        raise BugzillaError(f"bugzilla: missing {what}")
    if parsed.tzinfo is None:
        raise BugzillaError(f"bugzilla: {what} {value!r} has no time zone")
    try:
        return parsed.astimezone(UTC)
    except OverflowError as error:
        raise BugzillaError(f"bugzilla: {what} {value!r} is out of range") from error


def _is_int(value: Any) -> TypeGuard[int]:
    return isinstance(value, int) and not isinstance(value, bool)
