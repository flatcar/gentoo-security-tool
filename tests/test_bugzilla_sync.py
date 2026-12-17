from collections.abc import Callable
from dataclasses import replace
from datetime import timedelta
from pathlib import Path

import pytest
from helpers import EMPTY, Handler, Server, make_snapshot

from gentoo_security_tool.bugzilla.snapshot import BugzillaError, load, save
from gentoo_security_tool.bugzilla.sync import UnreadableSnapshot, sync


def test_covering_snapshot_never_searches(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "snapshot.json"
    snapshot = make_snapshot()
    save(snapshot, path)

    def forbidden(*args: object, **kwargs: object) -> None:
        pytest.fail("fresh covering snapshot made a network request")

    monkeypatch.setattr("urllib.request.OpenerDirector.open", forbidden)
    assert sync(snapshot.packages, path).searched == ()


@pytest.mark.parametrize(
    "refresh", ["expired", "future", "forced", "server", "coverage"]
)
def test_cache_misses_search_the_required_scope(
    tmp_path: Path, serve: Callable[[Handler], Server], refresh: str
) -> None:
    server = serve(lambda _n, _q: EMPTY)
    path = tmp_path / "snapshot.json"
    original = make_snapshot(base_url=server.url)
    cached = original
    if refresh == "expired":
        cached = replace(cached, fetched_at=cached.fetched_at - timedelta(days=1))
    elif refresh == "future":
        cached = replace(cached, fetched_at=cached.fetched_at + timedelta(days=1))
    elif refresh == "server":
        cached = replace(cached, base_url="https://other.example.org")
    save(cached, path)
    names = list(cached.packages)
    if refresh == "coverage":
        names.append("sys-libs/zlib")
    result = sync(
        names, path, server.url, max_age=0 if refresh == "forced" else 86400, pause=0
    )
    assert len(server.requests) == 1
    assert result.searched == (
        ("sys-libs/zlib",) if refresh == "coverage" else cached.packages
    )
    assert set(result.snapshot.packages) == set(names)
    assert result.snapshot.base_url == server.url
    if refresh == "coverage":
        assert (
            result.snapshot.fetched_at
            == load(path)[0].fetched_at
            == original.fetched_at
        )


@pytest.mark.parametrize("refresh", ["expired", "forced", "coverage"])
def test_failed_search_never_replaces_cache(
    tmp_path: Path, serve: Callable[[Handler], Server], refresh: str
) -> None:
    server = serve(lambda _n, _q: (503, {}, b"unavailable"))
    path = tmp_path / "snapshot.json"
    cached = make_snapshot(base_url=server.url)
    if refresh == "expired":
        cached = replace(cached, fetched_at=cached.fetched_at - timedelta(days=1))
    save(cached, path)
    original = path.read_bytes()
    names = list(cached.packages)
    if refresh == "coverage":
        names.append("sys-libs/zlib")
    with pytest.raises(BugzillaError):
        sync(
            names,
            path,
            server.url,
            max_age=0 if refresh == "forced" else 86400,
            pause=0,
        )
    assert path.read_bytes() == original and len(server.requests) == 1


def test_malformed_snapshot_requires_explicit_refresh(
    tmp_path: Path, serve: Callable[[Handler], Server]
) -> None:
    server = serve(lambda _n, _q: EMPTY)
    path = tmp_path / "snapshot.json"
    path.write_text("{")
    with pytest.raises(UnreadableSnapshot):
        sync(["dev-libs/openssl"], path, server.url)
    assert server.requests == []
    assert sync(["dev-libs/openssl"], path, server.url, max_age=0, pause=0).searched


@pytest.mark.parametrize("names", [[], ["bad"]])
def test_validates_scope_even_on_cache_hits(tmp_path: Path, names: list[str]) -> None:
    path = tmp_path / "snapshot.json"
    save(make_snapshot(), path)
    with pytest.raises(BugzillaError, match="package scope"):
        sync(names, path)


@pytest.mark.parametrize("max_age", [-1, float("nan"), float("inf")])
def test_rejects_invalid_freshness(tmp_path: Path, max_age: float) -> None:
    with pytest.raises(BugzillaError, match="max_age"):
        sync(["dev-libs/openssl"], tmp_path / "snapshot.json", max_age=max_age)
