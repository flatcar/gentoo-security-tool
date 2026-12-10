import json
import os
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from helpers import make_bug, make_snapshot

from gentoo_security_tool.bugzilla import snapshot
from gentoo_security_tool.bugzilla.snapshot import BugzillaError, Snapshot


def snapshot_json(**changes: Any) -> dict[str, Any]:
    data = make_snapshot(make_bug(123, "dev-libs/openssl: issue")).to_json()
    data.update(changes)
    return data


def bug_json(**changes: Any) -> dict[str, Any]:
    data = make_bug(123, "dev-libs/openssl: issue").to_json()
    data.update(changes)
    return data


@pytest.mark.parametrize(
    "data",
    [
        pytest.param(snapshot_json(schema_version=1), id="legacy schema"),
        *(
            pytest.param(snapshot_json(base_url=url), id=f"base URL {url!r}")
            for url in [
                "http://[",
                "",
                "https:///gentoo",
                "https://:443",
                "ftp://example.org",
                "https://reader@example.org",
                "https://example.org?format=json",
                "https://example.org#fragment",
                "https://example.org?",
                "https://example.org#",
            ]
        ),
        pytest.param(snapshot_json(packages=None), id="missing package scope"),
        pytest.param(snapshot_json(packages=[]), id="empty package scope"),
        pytest.param(
            snapshot_json(packages=["not a package"]), id="invalid package scope"
        ),
        pytest.param(snapshot_json(fetched_at=None), id="missing fetch time"),
        pytest.param(
            snapshot_json(fetched_at="0001-01-01T00:00:00Z"), id="zero fetch time"
        ),
        pytest.param(
            snapshot_json(fetched_at="9999-12-31T23:00:00-05:00"),
            id="fetch time out of range",
        ),
        pytest.param(snapshot_json(bugs=None), id="missing reports"),
        pytest.param(
            snapshot_json(bugs=[bug_json(), bug_json()]), id="duplicate reports"
        ),
        pytest.param(snapshot_json(bugs=[bug_json(product="Other")]), id="wrong scope"),
        pytest.param(snapshot_json(bugs=[bug_json(alias=None)]), id="missing aliases"),
        pytest.param(
            snapshot_json(bugs=[bug_json(last_change_time=None)]),
            id="missing modified time",
        ),
        pytest.param(snapshot_json(bugs=[bug_json(id=True)]), id="boolean ID"),
    ],
)
def test_rejects_unusable_snapshots(data: dict[str, Any]) -> None:
    with pytest.raises(BugzillaError):
        Snapshot.from_json(data)


@pytest.mark.parametrize(
    "content",
    [
        "[" * 200_000,
        json.dumps(snapshot_json(bugs=[bug_json(summary="dev-libs/openssl: \udc00")])),
    ],
)
def test_rejects_unparseable_files(tmp_path: Path, content: str) -> None:
    path = tmp_path / "snapshot.json"
    path.write_text(content)
    with pytest.raises(BugzillaError):
        snapshot.load(path)


def test_legacy_schema_asks_for_a_refresh() -> None:
    with pytest.raises(BugzillaError, match="schema must be 2"):
        Snapshot.from_json(snapshot_json(schema_version=1))


@pytest.mark.parametrize(
    ("changes", "detail"),
    [
        ({"summary": ""}, "missing summary"),
        ({"alias": None}, "missing aliases"),
        ({"product": "Other"}, "product 'Other'"),
    ],
)
def test_report_errors_identify_the_report(
    changes: dict[str, Any], detail: str
) -> None:
    with pytest.raises(BugzillaError, match=f"123.*{detail}"):
        Snapshot.from_json(snapshot_json(bugs=[bug_json(**changes)]))


def test_requires_the_duplicate_field(tmp_path: Path) -> None:
    data = snapshot_json()
    del data["bugs"][0]["dupe_of"]
    path = tmp_path / "snapshot.json"
    path.write_text(json.dumps(data))
    with pytest.raises(BugzillaError, match="dupe_of"):
        snapshot.load(path)


@pytest.mark.parametrize(
    "url",
    [
        "https://bugs\u3002gentoo.org",
        "https://\uff42\uff55\uff47\uff53.gentoo.org",
        "https://\u0130.mirror.invalid",
    ],
)
def test_offline_snapshots_accept_non_ascii_hosts(url: str) -> None:
    assert Snapshot.from_json(snapshot_json(base_url=url)).base_url == url


def test_round_trips_in_go_compatible_json(tmp_path: Path) -> None:
    path = tmp_path / "new" / "snapshot.json"
    original = make_snapshot(
        make_bug(123, "dev-libs/openssl: issue", "CVE-2026-1234", dupe_of=7)
    )
    snapshot.save(original, path)
    assert path.stat().st_mode & 0o777 == 0o644
    loaded, digest = snapshot.load(path)
    assert loaded == original and len(digest) == 64
    bug = json.loads(path.read_text())["bugs"][0]
    assert bug["last_change_time"] == "2026-12-01T00:00:00Z" and bug["dupe_of"] == 7
    assert loaded.missing_packages(["dev-libs/openssl", "sys-libs/zlib"]) == [
        "sys-libs/zlib"
    ]


@pytest.mark.parametrize(
    "text", ["0999-05-01T00:00:00Z", "2026-12-10T19:28:12.5Z", "2026-01-01T00:00:00Z"]
)
def test_formats_times_it_can_parse(text: str) -> None:
    assert snapshot.format_time(snapshot._parse_time(text, "time")) == text


def test_loads_go_timestamps_with_nanoseconds(tmp_path: Path) -> None:
    path = tmp_path / "snapshot.json"
    path.write_text(
        json.dumps(snapshot_json(fetched_at="2026-12-10T19:28:12.995792909Z"))
    )
    loaded, _ = snapshot.load(path)
    assert snapshot.format_time(loaded.fetched_at) == "2026-12-10T19:28:12.995792Z"


def test_failed_save_keeps_the_previous_file(tmp_path: Path) -> None:
    path = tmp_path / "snapshot.json"
    snapshot.save(make_snapshot(make_bug(123, "dev-libs/openssl: issue")), path)
    os.chmod(path, 0o640)
    before = path.read_bytes()
    oversized = make_snapshot(make_bug(123, "x" * snapshot.MAX_SNAPSHOT_BYTES))
    with pytest.raises(BugzillaError, match="exceeds"):
        snapshot.save(oversized, path)
    assert path.read_bytes() == before
    assert os.listdir(tmp_path) == ["snapshot.json"]

    snapshot.save(make_snapshot(make_bug(124, "dev-libs/openssl: issue")), path)
    assert path.stat().st_mode & 0o777 == 0o640


def test_extension_keeps_newer_reports_scope_and_age() -> None:
    previous = make_snapshot(
        make_bug(123, "dev-libs/openssl: old"), make_bug(124, "dev-libs/openssl: other")
    )
    previous = replace(previous, fetched_at=previous.fetched_at - timedelta(hours=1))
    updated = make_bug(123, "sys-libs/zlib: updated")
    updated = replace(
        updated, last_change_time=updated.last_change_time + timedelta(minutes=1)
    )
    current = replace(make_snapshot(updated), packages=("sys-libs/zlib",))

    extended = current.extend(previous)
    assert [bug.summary for bug in extended.bugs] == [
        "sys-libs/zlib: updated",
        "dev-libs/openssl: other",
    ]
    assert extended.packages == ("dev-libs/openssl", "sys-libs/zlib")
    assert extended.fetched_at == previous.fetched_at

    stale = replace(
        make_snapshot(make_bug(123, "dev-libs/openssl: stale")),
        packages=("sys-libs/zlib",),
    )
    assert stale.extend(make_snapshot(updated)).bugs == (updated,)
