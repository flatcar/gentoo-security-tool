"""Search Gentoo Bugzilla security-report titles for a set of packages.

Searches run sequentially with pauses, never retry and never follow
redirects, and are bounded in requests and bytes, so a sync can't hammer
the server or grow without limit.
"""

import http.client
import ipaddress
import logging
import time
import urllib.error
import urllib.request
from datetime import UTC, datetime
from email.message import Message
from itertools import batched
from typing import Any
from urllib.parse import urlencode, urlsplit

from gentoo_security_tool import _json
from gentoo_security_tool.bugzilla.snapshot import (
    COMPONENT,
    DEFAULT_BASE_URL,
    MAX_SNAPSHOT_BYTES,
    PRODUCT,
    Bug,
    BugzillaError,
    Snapshot,
    check_package_scope,
    hostname,
    merge_reports,
    parse_base_url,
)

log = logging.getLogger(__name__)

PAGE_SIZE = 100
PACKAGE_BATCH_SIZE = 25
MAX_REQUESTS = 100
REQUEST_TIMEOUT_SECONDS = 45
PAUSE_SECONDS = 5.0
_EMPTY_PAGE = b'{"bugs":[]}'
_READ_CHUNK_BYTES = 64 * 1024


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


class _DirectLoopback(urllib.request.ProxyHandler):
    """Use proxies from the environment, except for loopback hosts, as Go does."""

    def proxy_open(
        self, req: urllib.request.Request, proxy: str, type: str
    ) -> http.client.HTTPResponse | None:
        if _is_loopback(urlsplit(req.full_url).hostname or ""):
            return None
        response: http.client.HTTPResponse | None = super().proxy_open(req, proxy, type)
        return response


def _is_loopback(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def fetch(
    package_names: list[str],
    base_url: str = DEFAULT_BASE_URL,
    timeout: float | None = None,
    pause: float = PAUSE_SECONDS,
) -> Snapshot:
    """Fetch report metadata (never comments) whose titles name the packages."""
    base_url = parse_base_url(base_url.rstrip("/") or DEFAULT_BASE_URL)
    names = sorted(set(package_names))
    check_package_scope(names)
    host = hostname(base_url)
    if not host.isascii():
        raise BugzillaError(
            "bugzilla: automated searches require an ASCII hostname; "
            "search a server that permits them"
        )
    if host.rstrip(".") == "bugs.gentoo.org":
        raise BugzillaError(
            "bugzilla: Gentoo's bot policy does not permit automated REST searches "
            "without an exception (https://bugs.gentoo.org/bots.html); use "
            "a base URL of a server that permits them"
        )
    deadline = None if timeout is None else time.monotonic() + timeout
    bugs = _Search(base_url, pause, deadline).run(names)
    return Snapshot(
        base_url=base_url,
        packages=tuple(names),
        fetched_at=datetime.now(UTC),
        bugs=merge_reports(bugs),
    )


class _Search:
    def __init__(self, base_url: str, pause: float, deadline: float | None) -> None:
        self.base_url = base_url
        self.pause = pause
        self.deadline = deadline
        self.opener = urllib.request.build_opener(_NoRedirects, _DirectLoopback)
        self.requests = 0
        self.remaining_bytes = MAX_SNAPSHOT_BYTES
        self.next_request_at = 0.0

    def run(self, names: list[str]) -> list[Bug]:
        batches = list(batched(names, PACKAGE_BATCH_SIZE))
        bugs: list[Bug] = []
        for index, batch in enumerate(batches):
            pending_batches = len(batches) - index
            last_id = 0
            while True:
                self._check_budget(pending_batches, len(names))
                page = self._page(batch, last_id)
                if not page:
                    break
                for bug in page:
                    if bug.id <= last_id:
                        raise BugzillaError(
                            f"bugzilla: search did not advance beyond report {last_id}"
                        )
                    last_id = bug.id
                bugs.extend(page)
        return bugs

    def _check_budget(self, pending_batches: int, package_count: int) -> None:
        # Every pending batch still needs at least one (empty) page.
        if self.requests + pending_batches > MAX_REQUESTS:
            raise BugzillaError(
                f"bugzilla: search cannot complete within {MAX_REQUESTS} requests "
                f"(requests made: {self.requests}; batches pending: {pending_batches}; "
                f"packages: {package_count})"
            )
        if self.remaining_bytes < pending_batches * len(_EMPTY_PAGE):
            raise BugzillaError(
                f"bugzilla: search exceeds the {MAX_SNAPSHOT_BYTES}-byte download budget"
            )

    def _page(self, batch: tuple[str, ...], last_id: int) -> list[Bug]:
        self._wait()
        query = urlencode(
            [
                ("product", PRODUCT),
                ("component", COMPONENT),
                *[("summary", name) for name in batch],
                ("short_desc_type", "anywordssubstr"),
                ("limit", str(PAGE_SIZE)),
                ("order", "bug_id"),
                ("f1", "bug_id"),
                ("o1", "greaterthan"),
                ("v1", str(last_id)),
                (
                    "include_fields",
                    "id,alias,summary,product,component,last_change_time,dupe_of",
                ),
            ]
        )
        try:
            data = self._get(f"{self.base_url}/rest/bug?{query}")
            page = _parse_page(data)
        except BugzillaError as error:
            raise BugzillaError(
                f"bugzilla: searching {', '.join(batch)} after report {last_id}: {error}"
            ) from error
        finally:
            self.next_request_at = time.monotonic() + self.pause
            self.requests += 1
        log.info("Bugzilla search: request %d, %d reports", self.requests, len(page))
        return page

    def _wait(self) -> None:
        delay = max(0.0, self.next_request_at - time.monotonic())
        if self.deadline is not None and time.monotonic() + delay >= self.deadline:
            raise BugzillaError("bugzilla: search timed out")
        time.sleep(delay)

    def _get(self, url: str) -> bytes:
        deadline = time.monotonic() + REQUEST_TIMEOUT_SECONDS
        if self.deadline is not None:
            deadline = min(deadline, self.deadline)
        request = urllib.request.Request(
            url,
            headers={
                "Accept": "application/json",
                "User-Agent": "gentoo-security-tool",
                "Connection": "close",
            },
        )
        try:
            timeout = max(0.001, deadline - time.monotonic())
            with self.opener.open(request, timeout=timeout) as response:
                if response.status != 200:
                    raise _http_error(response.status, response.headers)
                data = _read_limited(response, self.remaining_bytes, deadline)
        except urllib.error.HTTPError as error:
            raise _http_error(error.code, error.headers) from error
        except (
            urllib.error.URLError,
            OSError,
            http.client.HTTPException,
            UnicodeError,  # hosts the idna codec can't encode, e.g. with empty labels
        ) as error:
            raise BugzillaError(str(error) or type(error).__name__) from error
        self.remaining_bytes -= len(data)
        return data


def _read_limited(
    response: http.client.HTTPResponse, limit: int, deadline: float
) -> bytes:
    # The socket timeout restarts with every chunk, so a server trickling the
    # body would otherwise outlast the deadline.
    data = bytearray()
    while chunk := response.read1(min(_READ_CHUNK_BYTES, limit + 1 - len(data))):
        data += chunk
        if len(data) > limit:
            raise BugzillaError(
                f"search exceeds the {MAX_SNAPSHOT_BYTES}-byte download budget"
            )
        if time.monotonic() >= deadline:
            raise BugzillaError("timed out")
    return bytes(data)


def _http_error(status: int, headers: Message) -> BugzillaError:
    retry_after = headers.get("Retry-After", "") if headers else ""
    return BugzillaError(
        f"HTTP {status} (no automatic retry; Retry-After: {retry_after!r})"
    )


def _parse_page(data: bytes) -> list[Bug]:
    try:
        result = _json.loads(data)
    except (ValueError, RecursionError) as error:
        raise BugzillaError(f"invalid JSON response: {error}") from error
    if not isinstance(result, dict):
        raise BugzillaError("response is not a JSON object")
    if result.get("error") or result.get("faults"):
        raise BugzillaError(f"API error {result.get('message')!r}")
    if not isinstance(result.get("bugs"), list):
        raise BugzillaError("response has no reports array")
    page = [Bug.from_json(bug) for bug in result["bugs"]]
    if len({bug.id for bug in page}) != len(page):
        raise BugzillaError("response repeats a report")
    return page
