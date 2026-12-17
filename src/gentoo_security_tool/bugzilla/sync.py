"""Keep a Bugzilla snapshot covering a set of packages, reusing a fresh one."""

import logging
import math
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from gentoo_security_tool.bugzilla import client
from gentoo_security_tool.bugzilla import snapshot as snapshots
from gentoo_security_tool.bugzilla.snapshot import (
    DEFAULT_BASE_URL,
    BugzillaError,
    Snapshot,
)

log = logging.getLogger(__name__)

DEFAULT_MAX_AGE_SECONDS = 24 * 3600
DEFAULT_TIMEOUT_SECONDS = 900


class UnreadableSnapshot(BugzillaError):
    """The saved snapshot can't be reused, so only a full sync can replace it."""

    def __init__(self, path: Path, error: BugzillaError) -> None:
        self.path = path
        super().__init__(f"{path}: {error}")


@dataclass(frozen=True)
class SyncResult:
    path: Path
    snapshot: Snapshot
    searched: tuple[str, ...]
    """Packages searched by this sync; empty when the saved snapshot was reused."""


def sync(
    package_names: Iterable[str],
    path: str | Path,
    base_url: str = DEFAULT_BASE_URL,
    *,
    max_age: float = DEFAULT_MAX_AGE_SECONDS,
    timeout: float | None = DEFAULT_TIMEOUT_SECONDS,
    pause: float | None = None,
) -> SyncResult:
    """Make the snapshot at path cover package_names.

    A snapshot of the same source younger than max_age seconds is reused, and
    only the packages it lacks are searched; max_age 0 forces a full search.
    A failed search leaves the saved snapshot untouched. Raises
    UnreadableSnapshot if the saved snapshot is invalid and max_age isn't 0.
    """
    if not str(path).strip():
        raise BugzillaError("bugzilla sync: snapshot path must not be empty")
    if not math.isfinite(max_age) or max_age < 0:
        raise BugzillaError("bugzilla sync: max_age must be finite and nonnegative")
    path = Path(path)
    base_url = snapshots.parse_base_url(base_url.rstrip("/") or DEFAULT_BASE_URL)
    names = sorted(set(package_names))
    snapshots.check_package_scope(names)
    previous = _reusable_snapshot(path, base_url, max_age)
    if previous is not None:
        names = previous.missing_packages(names)
        if not names:
            log.info("reusing %s without requests", path)
            return SyncResult(path, previous, ())
    log.info(
        "searching Bugzilla for %d packages (metadata only; sequential, "
        "paced, no retries)",
        len(names),
    )
    snapshot = client.fetch(
        names,
        base_url,
        timeout=timeout,
        pause=client.PAUSE_SECONDS if pause is None else pause,
    )
    if previous is not None:
        snapshot = snapshot.extend(previous)
    snapshots.save(snapshot, path)
    return SyncResult(path, snapshot, tuple(names))


def _reusable_snapshot(path: Path, base_url: str, max_age: float) -> Snapshot | None:
    if max_age <= 0:
        return None
    try:
        cached, _ = snapshots.load(path)
    except FileNotFoundError:
        return None
    except BugzillaError as error:
        raise UnreadableSnapshot(path, error) from error
    age = (datetime.now(UTC) - cached.fetched_at).total_seconds()
    if not 0 <= age < max_age:
        return None
    if snapshots.parse_base_url(cached.base_url) != base_url:
        return None
    return cached
