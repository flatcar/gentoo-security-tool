import json
import shutil
from collections.abc import Callable
from pathlib import Path

import pytest
from click import unstyle
from click.testing import CliRunner
from helpers import DATA, EMPTY, Handler, Response, Server, make_bug, page

from gentoo_security_tool.bugzilla import client
from gentoo_security_tool.cli import main


@pytest.fixture(autouse=True)
def no_pauses(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(client, "PAUSE_SECONDS", 0)


@pytest.fixture(autouse=True)
def wide_terminal(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep rich from wrapping the messages the tests look for."""
    monkeypatch.setenv("COLUMNS", "1000")


def run(*args: str | Path) -> tuple[int, str, str]:
    result = CliRunner().invoke(main, [str(arg) for arg in args])
    if result.exception and not isinstance(result.exception, SystemExit):
        raise result.exception
    return result.exit_code, unstyle(result.stdout), unstyle(result.stderr)


def test_version() -> None:
    code, out, _ = run("--version")
    assert code == 0 and out.startswith("gentoo-security-tool, version ")


def test_glsa_match(write_sbom: Callable[..., Path]) -> None:
    sbom = write_sbom(("sys-fs/fuse", "3.18.0"), ("sys-libs/zlib", "1.3"))
    code, out, _ = run("glsa", "match", "--glsa-dir", DATA / "glsa", "--sbom", sbom)
    assert code == 0
    findings = json.loads(out)
    assert (
        findings["source"]["name"] == "glsa"
        and findings["source"]["glsa_commit"] is None
    )
    assert [advisory["id"] for advisory in findings["advisories"]] == ["GLSA-202604-03"]
    (match,) = findings["matches"]
    assert match["release"] == "flatcar-test"
    assert (match["advisory_id"], match["status"], match["installed_version"]) == (
        "GLSA-202604-03",
        "affected",
        "3.18.0",
    )


def test_glsa_match_fails_on_invalid_advisories_unless_allowed(
    write_sbom: Callable[..., Path], tmp_path: Path
) -> None:
    glsa_dir = tmp_path / "glsa"
    shutil.copytree(DATA / "glsa", glsa_dir)
    (glsa_dir / "glsa-999999-99.xml").write_text("<glsa")
    sbom = write_sbom(("sys-fs/fuse", "3.18.0"))
    code, out, err = run("glsa", "match", "--glsa-dir", glsa_dir, "--sbom", sbom)
    assert code == 1 and out == "" and "--allow-glsa-errors" in err

    output = tmp_path / "findings.json"
    arguments: list[str | Path] = [
        "glsa",
        "match",
        "--glsa-dir",
        glsa_dir,
        "--sbom",
        sbom,
        "-o",
        output,
    ]
    code, _, err = run(*arguments, "--allow-glsa-errors", "--release", "4593.2.4")
    findings = json.loads(output.read_text())
    assert code == 0 and findings["matches"][0]["release"] == "4593.2.4"
    assert "skipping glsa-999999-99.xml" in err
    assert [s["file"] for s in findings["source"]["skipped_advisories"]] == [
        "glsa-999999-99.xml"
    ]

    for path in glsa_dir.glob("glsa-*.xml"):
        path.write_text("<glsa")
    code, _, err = run(*arguments, "--allow-glsa-errors")
    assert code == 1 and "could be parsed" in err


def test_glsa_sync_rejects_an_empty_dest() -> None:
    code, _, err = run("glsa", "sync", "--dest", "")
    assert code == 1 and "dest must not be empty" in err


@pytest.mark.skipif(shutil.which("git") is None, reason="needs git")
def test_glsa_sync_reuses_and_forces_refresh(tmp_path: Path) -> None:
    from test_glsa_sync import git

    upstream = tmp_path / "upstream"
    upstream.mkdir()
    git(upstream, "init", "--quiet")
    shutil.copy(DATA / "glsa" / "glsa-200409-14.xml", upstream)
    git(upstream, "add", ".")
    git(upstream, "commit", "--quiet", "-m", "advisory")
    args = ("glsa", "sync", "--repo", upstream, "--dest", tmp_path / "mirror")
    assert run(*args)[0] == 0
    shutil.rmtree(upstream)
    code, _, err = run(*args)
    assert code == 0 and "without requests" in err
    code, _, err = run(*args, "--max-age", "0")
    assert code == 1 and "git fetch failed" in err


def test_bugzilla_sync_reuses_and_extends_snapshots(
    write_sbom: Callable[..., Path],
    tmp_path: Path,
    serve: Callable[[Handler], Server],
) -> None:
    def handler(_: int, query: dict[str, list[str]]) -> Response:
        if query["v1"] == ["0"] and "sys-fs/fuse" in query["summary"]:
            return page(make_bug(123, "sys-fs/fuse: issue", "CVE-2026-1234"))
        return EMPTY

    server = serve(handler)
    snapshot = tmp_path / "bugzilla.json"
    first = write_sbom(("sys-fs/fuse", "3.18.0"), name="first")
    second = write_sbom(
        ("sys-fs/fuse", "3.18.1"), ("sys-libs/zlib", "1.3"), name="second"
    )
    sync: list[str | Path] = [
        "bugzilla",
        "sync",
        "--base-url",
        server.url,
        "-o",
        snapshot,
    ]

    assert run(*sync, "--sbom", first)[0] == 0
    assert len(server.requests) == 2
    code, _, err = run(*sync, "--sbom", first)
    assert code == 0 and "reused without requests" in err and len(server.requests) == 2

    assert run(*sync, "--sbom", first, "--sbom", second)[0] == 0
    assert (
        len(server.requests) == 3 and "summary=sys-libs%2Fzlib&" in server.requests[-1]
    )
    assert json.loads(snapshot.read_text())["packages"] == [
        "sys-fs/fuse",
        "sys-libs/zlib",
    ]

    assert run(*sync, "--sbom", second, "--max-age", "0")[0] == 0
    assert len(server.requests) == 5

    code, out, _ = run("bugzilla", "match", "--snapshot", snapshot, "--sbom", second)
    findings = json.loads(out)
    assert code == 0 and findings["source"]["base_url"] == server.url
    assert findings["advisories"][0]["aliases"] == ["CVE-2026-1234"]
    assert [
        (m["advisory_id"], m["status"], m["match_type"]) for m in findings["matches"]
    ] == [("GENTOO-BUG-123", "under_investigation", "candidate")]


def test_bugzilla_sync_refuses_gentoo_and_keeps_the_snapshot(
    write_sbom: Callable[..., Path], tmp_path: Path
) -> None:
    snapshot = tmp_path / "bugzilla.json"
    code, _, err = run(
        "bugzilla",
        "sync",
        "--sbom",
        write_sbom(("sys-fs/fuse", "1")),
        "-o",
        snapshot,
    )
    assert code == 1 and "bot policy" in err and not snapshot.exists()


def test_bugzilla_sync_rejects_an_empty_output_before_searching(
    write_sbom: Callable[..., Path], serve: Callable[[Handler], Server]
) -> None:
    server = serve(lambda _n, _q: EMPTY)
    code, _, err = run(
        "bugzilla",
        "sync",
        "--sbom",
        write_sbom(("sys-fs/fuse", "1")),
        "--base-url",
        server.url,
        "--max-age",
        "0",
        "-o",
        "",
    )
    assert code == 1 and "must not be empty" in err and server.requests == []


def test_bugzilla_match_requires_a_covering_snapshot(
    write_sbom: Callable[..., Path],
    tmp_path: Path,
    serve: Callable[[Handler], Server],
) -> None:
    server = serve(lambda _n, _q: EMPTY)
    snapshot = tmp_path / "bugzilla.json"
    sync: list[str | Path] = [
        "bugzilla",
        "sync",
        "--base-url",
        server.url,
        "-o",
        snapshot,
    ]
    assert run(*sync, "--sbom", write_sbom(("sys-fs/fuse", "1"), name="old"))[0] == 0
    newer = write_sbom(("sys-fs/fuse", "1"), ("sys-libs/zlib", "1"), name="new")
    code, _, err = run("bugzilla", "match", "--snapshot", snapshot, "--sbom", newer)
    assert code == 1 and "does not cover SBOM 'new'" in err and "sys-libs/zlib" in err


@pytest.mark.parametrize(
    ("value", "valid"),
    [
        ("90", True),
        ("1h30m", True),
        ("0", True),
        ("1d", False),
        ("-5", False),
        ("5m3", False),
        ("nan", False),
        ("inf", False),
        ("1e20", False),
    ],
)
def test_durations(tmp_path: Path, value: str, valid: bool) -> None:
    if valid:
        # A valid duration gets as far as the missing GLSA mirror.
        code, _, err = run(
            "glsa",
            "sync",
            "--dest",
            tmp_path / "mirror",
            "--repo",
            "/nonexistent/repo",
            "--timeout",
            value,
        )
        assert code == 1 and "git clone failed" in err
    else:
        code, _, err = run("glsa", "sync", "--timeout", value)
        assert code == 2 and "--timeout" in err


@pytest.mark.parametrize("force_color", ["0", "1"])
def test_bugzilla_sync_explains_how_to_replace_an_unreadable_snapshot(
    write_sbom: Callable[..., Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    force_color: str,
) -> None:
    monkeypatch.setenv("FORCE_COLOR", force_color)
    snapshot = tmp_path / "bugzilla.json"
    snapshot.write_text("{}")
    sync: list[str | Path] = [
        "bugzilla",
        "sync",
        "--sbom",
        write_sbom(("sys-fs/fuse", "1")),
        "-o",
    ]
    code, _, err = run(*sync, snapshot, "--base-url", "http://127.0.0.1:9")
    assert code == 1 and "schema must be 2" in err and "--max-age=0" in err
    assert snapshot.read_text() == "{}"
