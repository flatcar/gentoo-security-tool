"""Ported from vex-automation's bugzilla_test.go fetch tests."""

import json
import time
from collections.abc import Callable, Iterator
from dataclasses import replace
from datetime import timedelta

import pytest
from helpers import EMPTY, Handler, Response, Server, make_bug, page

from gentoo_security_tool.bugzilla import client
from gentoo_security_tool.bugzilla.snapshot import (
    MAX_SNAPSHOT_BYTES,
    PRODUCT,
    BugzillaError,
)


def names(count: int) -> list[str]:
    return [f"dev-libs/package{index}" for index in range(count)]


@pytest.mark.parametrize(
    "base_url",
    [
        "",
        "https://bugs.gentoo.org",
        "http://bugs.gentoo.org",
        "https://BUGS.GENTOO.ORG:443",
        "https://bugs.gentoo.org./bugzilla",
    ],
)
def test_refuses_public_gentoo_searches(base_url: str) -> None:
    with pytest.raises(BugzillaError, match="bot policy"):
        client.fetch(["sys-fs/fuse"], base_url)


@pytest.mark.parametrize(
    "base_url",
    ["https://bugs\u3002gentoo.org", "https://\uff42\uff55\uff47\uff53.gentoo.org"],
)
def test_refuses_non_ascii_hosts(base_url: str) -> None:
    with pytest.raises(BugzillaError, match="ASCII hostname"):
        client.fetch(["sys-fs/fuse"], base_url)


def test_rejects_invalid_package_names_before_searching(
    serve: Callable[[Handler], Server],
) -> None:
    server = serve(lambda _n, _q: EMPTY)
    with pytest.raises(BugzillaError, match="invalid package scope 'dev-libs/foo bar'"):
        server.fetch(["dev-libs/foo bar", "dev-libs/ok"])
    assert server.requests == []


def test_wraps_http_protocol_errors() -> None:
    with pytest.raises(BugzillaError, match="can't contain control characters"):
        client.fetch(["dev-libs/foo"], "http://127.0.0.1:9/my bugzilla", pause=0)


def test_wraps_unencodable_hosts(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("no_proxy", "*")
    with pytest.raises(BugzillaError, match="label empty"):
        client.fetch(["dev-libs/foo"], "http://bugzilla..example.org", pause=0)


def trickle() -> Iterator[bytes]:
    for _ in range(100):
        time.sleep(0.1)
        yield b" "


@pytest.mark.parametrize("limit", ["search", "request"])
def test_bounds_slow_response_bodies(
    serve: Callable[[Handler], Server], monkeypatch: pytest.MonkeyPatch, limit: str
) -> None:
    server = serve(lambda _n, _q: (200, {"Content-Length": "100"}, trickle()))
    timeout = None
    if limit == "search":
        timeout = 0.5
    else:
        monkeypatch.setattr(client, "REQUEST_TIMEOUT_SECONDS", 0.5)
    started = time.monotonic()
    with pytest.raises(BugzillaError, match="timed out"):
        server.fetch(["dev-libs/foo"], timeout=timeout)
    assert time.monotonic() - started < 2


def test_loopback_servers_bypass_proxies(
    serve: Callable[[Handler], Server], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:1")
    monkeypatch.delenv("no_proxy", raising=False)
    monkeypatch.delenv("NO_PROXY", raising=False)
    server = serve(lambda _n, _q: EMPTY)
    assert server.fetch(["dev-libs/foo"]).bugs == ()


def test_refuses_unscoped_searches() -> None:
    with pytest.raises(BugzillaError, match="package scope"):
        client.fetch([], "http://127.0.0.1:1")


def test_scopes_batches_and_pages_searches(serve: Callable[[Handler], Server]) -> None:
    packages = ["acct-user/_service", "custom/pkg", "Custom/pkg", *names(23)]

    def handler(_: int, query: dict[str, list[str]]) -> Response:
        assert query["product"] == [PRODUCT] and query["short_desc_type"] == [
            "anywordssubstr"
        ]
        assert 0 < len(query["summary"]) <= client.PACKAGE_BATCH_SIZE
        assert set(query["summary"]) <= set(packages)
        assert "comment" not in query["include_fields"][0]
        if query["v1"] == ["0"]:
            return page(make_bug(123, f"{query['summary'][0]}: issue"))
        assert query["v1"] == ["123"]
        return EMPTY

    server = serve(handler)
    snapshot = server.fetch([*packages, packages[0]])
    assert len(server.requests) == 4
    assert len(snapshot.bugs) == 1 and len(snapshot.packages) == 26


@pytest.mark.parametrize(
    "body",
    [
        b"{}",
        b'{"bugs":null}',
        b'{"error":true,"message":"denied"}',
        b'{"bugs":[],"faults":[{"id":123}]}',
        b'{"error":true,"faults":5}',
        b"[" * 200_000,
        b'{"bugs":[]} trailing',
    ],
)
def test_rejects_incomplete_responses(
    serve: Callable[[Handler], Server], body: bytes
) -> None:
    with pytest.raises(BugzillaError):
        serve(lambda _n, _q: (200, {}, body)).fetch(["sys-fs/fuse"])


def test_rejects_reports_without_duplicate_field(
    serve: Callable[[Handler], Server],
) -> None:
    bug = make_bug(123, "sys-fs/fuse: issue").to_json()
    del bug["dupe_of"]
    with pytest.raises(BugzillaError, match="dupe_of"):
        serve(lambda _n, _q: (200, {}, json.dumps({"bugs": [bug]}).encode())).fetch(
            ["sys-fs/fuse"]
        )


@pytest.mark.parametrize("newer_first", [False, True])
def test_keeps_newest_overlapping_report(
    serve: Callable[[Handler], Server], newer_first: bool
) -> None:
    older = make_bug(123, "dev-libs/libz: issue", "CVE-2026-1234")
    newer = replace(
        make_bug(123, "dev-libs/libz: corrected", "CVE-2026-5678"),
        last_change_time=older.last_change_time + timedelta(minutes=1),
    )
    reports = [newer, older] if newer_first else [older, newer]

    def handler(_: int, query: dict[str, list[str]]) -> Response:
        return page(reports.pop(0)) if query["v1"] == ["0"] else EMPTY

    snapshot = serve(handler).fetch(["dev-libs/lib", "dev-libs/libz", *names(24)])
    assert snapshot.bugs == (newer,)


@pytest.mark.parametrize(
    ("packages", "first_has_hit", "requests", "error"),
    [
        pytest.param(
            names(2501),
            False,
            0,
            "(requests made: 0; batches pending: 101; packages: 2501)",
            id="over budget",
        ),
        pytest.param(names(2500), False, 100, None, id="empty results at the limit"),
        pytest.param(names(1) * 2501, False, 1, None, id="duplicates use no batches"),
        pytest.param(
            names(2500),
            True,
            1,
            "(requests made: 1; batches pending: 100; packages: 2500)",
            id="first hit exhausts budget",
        ),
        pytest.param(names(99 * 25), True, 100, None, id="one extra page fits"),
    ],
)
def test_reserves_requests_for_pending_batches(
    serve: Callable[[Handler], Server],
    packages: list[str],
    first_has_hit: bool,
    requests: int,
    error: str | None,
) -> None:
    def handler(number: int, _: dict[str, list[str]]) -> Response:
        return (
            page(make_bug(123, "dev-libs/package0: issue"))
            if number == 1 and first_has_hit
            else EMPTY
        )

    server = serve(handler)
    if error:
        with pytest.raises(BugzillaError) as raised:
            server.fetch(packages)
        assert error in str(raised.value)
    else:
        server.fetch(packages)
    assert len(server.requests) == requests


def test_rejects_pages_that_do_not_advance(serve: Callable[[Handler], Server]) -> None:
    with pytest.raises(BugzillaError, match="did not advance"):
        serve(lambda _n, _q: page(make_bug(123, "sys-fs/fuse: issue"))).fetch(
            ["sys-fs/fuse"]
        )


def test_bounds_the_request_count(serve: Callable[[Handler], Server]) -> None:
    server = serve(lambda number, _q: page(make_bug(number, "sys-fs/fuse: issue")))
    with pytest.raises(BugzillaError, match="requests"):
        server.fetch(["sys-fs/fuse"])
    assert len(server.requests) == client.MAX_REQUESTS


@pytest.mark.parametrize(
    ("packages", "first_page", "remaining", "error", "requests"),
    [
        pytest.param(names(51), (), 0, True, 1, id="next batch"),
        pytest.param(
            names(1),
            (make_bug(123, "dev-libs/package0: issue"),),
            0,
            True,
            1,
            id="next page",
        ),
        pytest.param(names(1), (), 0, False, 1, id="completed search"),
        pytest.param(
            names(1),
            (make_bug(123, "dev-libs/package0: issue"),),
            10,
            True,
            1,
            id="insufficient next page",
        ),
        pytest.param(names(51), (), 20, True, 1, id="insufficient pending batches"),
        pytest.param(names(51), (), 22, False, 3, id="exact pending batches"),
    ],
)
def test_enforces_the_download_budget(
    serve: Callable[[Handler], Server],
    packages: list[str],
    first_page: tuple,
    remaining: int,
    error: bool,
    requests: int,
) -> None:
    data = json.dumps({"bugs": [bug.to_json() for bug in first_page]}).encode()
    body = data + b" " * (MAX_SNAPSHOT_BYTES - len(data) - remaining)
    server = serve(lambda number, _q: (200, {}, body) if number == 1 else EMPTY)
    if error:
        with pytest.raises(BugzillaError, match="download budget"):
            server.fetch(packages)
    else:
        server.fetch(packages)
    assert len(server.requests) == requests


def test_rejects_an_oversized_response(serve: Callable[[Handler], Server]) -> None:
    body = b'{"bugs":[]}' + b" " * MAX_SNAPSHOT_BYTES
    with pytest.raises(BugzillaError, match="download budget"):
        serve(lambda _n, _q: (200, {}, body)).fetch(["sys-fs/fuse"])


@pytest.mark.parametrize("status", [429, 503, 500, 302])
def test_stops_on_upstream_failures_and_redirects(
    serve: Callable[[Handler], Server], status: int
) -> None:
    server = serve(
        lambda _n, _q: (status, {"Retry-After": "3600", "Location": "/elsewhere"}, b"")
    )
    with pytest.raises(BugzillaError, match=f"HTTP {status}.*3600"):
        server.fetch(["sys-fs/fuse"])
    assert len(server.requests) == 1


def test_does_not_replay_failed_requests(serve: Callable[[Handler], Server]) -> None:
    def handler(number: int, _: dict[str, list[str]]) -> Response:
        return page(make_bug(123, "sys-fs/fuse: issue")) if number == 1 else None

    server = serve(handler)
    with pytest.raises(BugzillaError):
        server.fetch(["sys-fs/fuse"])
    assert len(server.requests) == 2


def test_paces_requests_within_the_timeout(serve: Callable[[Handler], Server]) -> None:
    server = serve(lambda _n, _q: page(make_bug(123, "sys-fs/fuse: issue")))
    with pytest.raises(BugzillaError, match="timed out"):
        server.fetch(["sys-fs/fuse"], pause=5, timeout=0.2)
    assert len(server.requests) == 1
