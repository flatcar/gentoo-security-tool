import json
import os
import shutil
import signal
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from helpers import DATA

from gentoo_security_tool.glsa import sync as glsa_sync
from gentoo_security_tool.glsa.sync import SyncError, head_commit, sync

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="needs git")


def git(directory: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.org", *args],
        cwd=directory,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


@pytest.fixture
def upstream(tmp_path: Path) -> Path:
    repo = tmp_path / "upstream"
    repo.mkdir()
    git(repo, "init", "--quiet")
    shutil.copy(DATA / "glsa" / "glsa-200409-14.xml", repo)
    git(repo, "add", ".")
    git(repo, "commit", "--quiet", "-m", "first")
    return repo


def test_clones_then_updates_to_match_upstream(tmp_path: Path, upstream: Path) -> None:
    dest = tmp_path / "mirror"
    first = sync(dest, str(upstream))
    assert first.cloned and first.file_count == 1
    assert head_commit(dest) == git(upstream, "rev-parse", "HEAD")
    unchanged = sync(dest, str(upstream), timeout=None)
    assert unchanged.old_commit == unchanged.new_commit == first.new_commit

    shutil.copy(DATA / "glsa" / "glsa-202604-03.xml", upstream)
    git(upstream, "add", ".")
    git(upstream, "commit", "--quiet", "-m", "second")
    (dest / "glsa-200409-14.xml").write_text("local edit")
    (dest / "glsa-untracked.xml").write_text("stray")

    second = sync(dest, str(upstream))
    assert not second.cloned and second.file_count == 2
    assert second.old_commit == first.new_commit != second.new_commit
    assert git(dest, "status", "--porcelain", "--ignored") == ""


def test_refuses_a_directory_that_is_not_a_clone(
    tmp_path: Path, upstream: Path
) -> None:
    (tmp_path / "data").mkdir()
    (tmp_path / "data" / "keep.txt").write_text("mine")
    with pytest.raises(SyncError, match="not a git clone"):
        sync(tmp_path / "data", str(upstream))
    assert (tmp_path / "data" / "keep.txt").read_text() == "mine"


def test_never_touches_an_enclosing_repository(
    tmp_path: Path, upstream: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = tmp_path / "project"
    project.mkdir()
    git(project, "init", "--quiet")
    (project / "main.py").write_text("committed")
    git(project, "add", ".")
    git(project, "commit", "--quiet", "-m", "project")
    (project / "main.py").write_text("uncommitted")
    project_head = git(project, "rev-parse", "HEAD")
    (project / "glsa" / ".git").mkdir(parents=True)
    monkeypatch.setenv("GIT_DIR", str(project / ".git"))

    with pytest.raises(SyncError, match="git .* failed"):
        sync(project / "glsa", str(upstream))
    assert head_commit(project / "glsa") is None

    monkeypatch.delenv("GIT_DIR")
    assert git(project, "rev-parse", "HEAD") == project_head
    assert (project / "main.py").read_text() == "uncommitted"


def test_empty_repository_means_the_default(
    tmp_path: Path, upstream: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(glsa_sync, "DEFAULT_REPO_URL", str(upstream))
    monkeypatch.chdir(tmp_path)
    assert sync("mirror", "").file_count == 1


def test_resolves_relative_repository_paths_from_the_caller(
    tmp_path: Path, upstream: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    assert sync("mirror", upstream.name).file_count == 1
    assert sync("mirror", upstream.name).old_commit == head_commit("mirror")


@pytest.mark.parametrize("config_scope", ["local", "global"])
def test_new_mirror_source_resolution_matches_clone_configuration(
    tmp_path: Path,
    upstream: Path,
    monkeypatch: pytest.MonkeyPatch,
    config_scope: str,
) -> None:
    other = tmp_path / "other"
    git(tmp_path, "clone", "--quiet", str(upstream), str(other))
    shutil.copy(DATA / "glsa" / "glsa-202604-03.xml", other)
    git(other, "add", ".")
    git(other, "commit", "--quiet", "-m", "different source")
    project = tmp_path / "project"
    project.mkdir()
    git(project, "init", "--quiet")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(tmp_path / "global-config"))
    git(
        project,
        "config",
        f"--{config_scope}",
        f"url.{other}.insteadOf",
        str(upstream),
    )
    dest = project / "mirror"

    first = sync(dest, str(upstream))
    expected_source = other if config_scope == "global" else upstream
    assert first.new_commit == git(expected_source, "rev-parse", "HEAD")
    second = sync(dest, str(other))
    assert second.reused is (config_scope == "global")
    assert second.new_commit == git(other, "rev-parse", "HEAD")
    shutil.rmtree(other)
    assert sync(dest, str(other)).reused


@pytest.mark.parametrize("condition", ["gitdir", "onbranch"])
def test_clone_cache_uses_initialized_repository_source(
    tmp_path: Path,
    upstream: Path,
    monkeypatch: pytest.MonkeyPatch,
    condition: str,
) -> None:
    other = tmp_path / "other"
    git(tmp_path, "clone", "--quiet", str(upstream), str(other))
    shutil.copy(DATA / "glsa" / "glsa-202604-03.xml", other)
    git(other, "add", ".")
    git(other, "commit", "--quiet", "-m", "different source")
    dest = tmp_path / "mirror"
    conditional = tmp_path / "conditional-config"
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(tmp_path / "global-config"))
    selector = (
        f"gitdir:{dest}/.git"
        if condition == "gitdir"
        else f"onbranch:{git(upstream, 'branch', '--show-current')}"
    )
    git(tmp_path, "config", "--global", f"includeIf.{selector}.path", str(conditional))
    git(
        tmp_path,
        "config",
        "--file",
        str(conditional),
        f"url.{other}.insteadOf",
        str(upstream),
    )

    first = sync(dest, str(upstream))
    assert first.cloned
    assert first.new_commit == git(other, "rev-parse", "HEAD")
    conditional.unlink()
    refreshed = sync(dest, str(upstream))
    assert not refreshed.reused
    assert refreshed.new_commit == git(upstream, "rev-parse", "HEAD")
    shutil.rmtree(upstream)
    assert sync(dest, str(upstream)).reused


@pytest.mark.parametrize("max_age", [0, glsa_sync.DEFAULT_MAX_AGE_SECONDS])
def test_replacement_refs_cannot_change_cached_or_fetched_advisories(
    tmp_path: Path, upstream: Path, max_age: float
) -> None:
    dest = tmp_path / "mirror"
    first = sync(dest, str(upstream))
    other = tmp_path / "other"
    git(tmp_path, "clone", "--quiet", str(upstream), str(other))
    shutil.copy(DATA / "glsa" / "glsa-202604-03.xml", other)
    git(other, "add", ".")
    git(other, "commit", "--quiet", "-m", "replacement tree")
    git(dest, "fetch", "--quiet", str(other), "HEAD")
    replacement = git(other, "rev-parse", "HEAD")
    git(dest, "replace", first.new_commit, replacement)
    git(dest, "reset", "--hard", "--quiet", "HEAD")
    assert git(dest, "rev-parse", "HEAD") == first.new_commit
    assert git(dest, "status", "--porcelain") == ""
    assert (dest / "glsa-202604-03.xml").exists()

    refreshed = sync(dest, str(upstream), max_age=max_age)
    assert not refreshed.reused
    assert refreshed.new_commit == first.new_commit
    assert not (dest / "glsa-202604-03.xml").exists()
    shutil.rmtree(upstream)
    assert sync(dest, str(upstream)).reused


@pytest.fixture
def stoppable_git(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Put a git on PATH that hangs, and return the file it creates when stopped."""
    stopped = tmp_path / "stopped"
    fake_git = tmp_path / "bin" / "git"
    fake_git.parent.mkdir()
    fake_git.write_text(
        f"#!/bin/sh\ntrap 'touch {stopped}; exit 1' TERM\nsleep 30 & wait\n"
    )
    fake_git.chmod(0o755)
    monkeypatch.setenv("PATH", f"{fake_git.parent}:{os.environ['PATH']}")
    return stopped


def test_timeouts_let_git_clean_up(tmp_path: Path, stoppable_git: Path) -> None:
    with pytest.raises(SyncError, match="timed out"):
        sync(tmp_path / "mirror", "https://example.org/glsa.git", timeout=0.5)
    assert stoppable_git.exists()


def test_interrupts_stop_git(tmp_path: Path, stoppable_git: Path) -> None:
    def interrupt(*_: object) -> None:
        raise KeyboardInterrupt

    previous = signal.signal(signal.SIGALRM, interrupt)
    signal.setitimer(signal.ITIMER_REAL, 0.5)
    try:
        with pytest.raises(KeyboardInterrupt):
            sync(tmp_path / "mirror", "https://example.org/glsa.git", timeout=None)
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)
    assert stoppable_git.exists()


def test_reports_git_failures(tmp_path: Path) -> None:
    with pytest.raises(SyncError, match="git clone failed"):
        sync(tmp_path / "mirror", str(tmp_path / "missing"))


def test_head_commit_of_a_plain_directory(tmp_path: Path) -> None:
    assert head_commit(tmp_path) is None


@pytest.mark.parametrize("relative", [False, True])
def test_fresh_mirror_never_contacts_upstream(
    tmp_path: Path, upstream: Path, monkeypatch: pytest.MonkeyPatch, relative: bool
) -> None:
    monkeypatch.chdir(tmp_path)
    source = upstream.name if relative else str(upstream)
    dest = tmp_path / "mirror"
    first = sync(dest, source)
    shutil.rmtree(upstream)
    reused = sync(dest, source)
    assert reused.reused and reused.new_commit == first.new_commit
    with pytest.raises(SyncError, match="git fetch failed"):
        sync(dest, source, max_age=0)
    with pytest.raises(SyncError, match="git fetch failed"):
        sync(dest, source)


@pytest.mark.parametrize(
    "damage",
    [
        "expired",
        "future",
        "malformed",
        "malformed-key",
        "missing",
        "edited",
        "deleted",
        "head",
    ],
)
def test_unusable_mirrors_are_refreshed(
    tmp_path: Path, upstream: Path, damage: str
) -> None:
    dest = tmp_path / "mirror"
    sync(dest, str(upstream))
    marker = dest / ".git" / glsa_sync._CACHE_FILE
    if damage in ("expired", "future"):
        cached = json.loads(marker.read_text())
        cached["fetched_at"] += -86400 if damage == "expired" else 86400
        marker.write_text(json.dumps(cached))
    elif damage == "malformed":
        marker.write_text("{")
    elif damage == "malformed-key":
        cached = json.loads(marker.read_text())
        cached["source_key"] = []
        marker.write_text(json.dumps(cached))
    elif damage == "missing":
        marker.unlink()
    elif damage == "edited":
        (dest / "glsa-200409-14.xml").write_text("<invalid")
    elif damage == "deleted":
        (dest / "glsa-200409-14.xml").unlink()
    else:
        (dest / "new").write_text("different head")
        git(dest, "add", ".")
        git(dest, "commit", "--quiet", "-m", "local")
    assert not sync(dest, str(upstream)).reused
    assert sync(dest, str(upstream)).reused


def test_different_repository_and_forced_refresh(
    tmp_path: Path, upstream: Path
) -> None:
    dest = tmp_path / "mirror"
    sync(dest, str(upstream))
    other = tmp_path / "other"
    shutil.copytree(upstream, other)
    shutil.copy(DATA / "glsa" / "glsa-202604-03.xml", other)
    git(other, "add", ".")
    git(other, "commit", "--quiet", "-m", "second source")
    changed = sync(dest, str(other))
    assert not changed.reused and changed.file_count == 2
    assert not sync(dest, str(other), max_age=0).reused


@pytest.mark.parametrize("max_age", [glsa_sync.DEFAULT_MAX_AGE_SECONDS, 0])
@pytest.mark.parametrize("metadata_name", ["metadata", "metadata "])
def test_separate_git_directory_reuses_and_refreshes(
    tmp_path: Path, upstream: Path, max_age: float, metadata_name: str
) -> None:
    dest = tmp_path / "mirror"
    metadata = tmp_path / metadata_name
    git(
        tmp_path,
        "clone",
        "--quiet",
        "--separate-git-dir",
        str(metadata),
        str(upstream),
        str(dest),
    )
    assert (dest / ".git").is_file()
    initial = sync(dest, str(upstream), max_age=max_age)
    marker = metadata / glsa_sync._CACHE_FILE
    assert not initial.reused and marker.is_file()

    shutil.copy(DATA / "glsa" / "glsa-202604-03.xml", upstream)
    git(upstream, "add", ".")
    git(upstream, "commit", "--quiet", "-m", "second")
    refreshed = sync(dest, str(upstream), max_age=0)
    assert not refreshed.reused and refreshed.file_count == 2
    assert refreshed.new_commit != initial.new_commit
    assert marker.is_file()

    shutil.rmtree(upstream)
    assert sync(dest, str(upstream)).reused
    with pytest.raises(SyncError, match="git fetch failed"):
        sync(dest, str(upstream), max_age=0)
    assert not marker.exists()


@pytest.mark.parametrize("max_age", [-1, float("nan"), float("inf")])
def test_rejects_invalid_freshness(tmp_path: Path, max_age: float) -> None:
    with pytest.raises(SyncError, match="max_age"):
        sync(tmp_path / "mirror", max_age=max_age)


def test_concurrent_sources_cannot_share_fetch_head(
    tmp_path: Path, upstream: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    other = tmp_path / "other"
    shutil.copytree(upstream, other)
    shutil.copy(DATA / "glsa" / "glsa-202604-03.xml", other)
    git(other, "add", ".")
    git(other, "commit", "--quiet", "-m", "other source")
    dest = tmp_path / "mirror"
    sync(dest, str(upstream))
    first_fetched = threading.Event()
    second_started = threading.Event()
    second_finished = threading.Event()
    original = glsa_sync._Git.run

    def interleave(self: glsa_sync._Git, *args: str) -> None:
        original(self, *args)
        if args[0] == "fetch" and str(upstream) in args:
            first_fetched.set()
            assert second_started.wait(5)
            second_finished.wait(1)

    def second_sync() -> glsa_sync.SyncResult:
        second_started.set()
        try:
            return sync(dest, str(other), max_age=0)
        finally:
            second_finished.set()

    monkeypatch.setattr(glsa_sync._Git, "run", interleave)
    with ThreadPoolExecutor(max_workers=2) as executor:
        first = executor.submit(sync, dest, str(upstream), max_age=0)
        assert first_fetched.wait(5)
        second = executor.submit(second_sync)
        assert first.result(timeout=10).new_commit == head_commit(upstream)
        assert second.result(timeout=10).new_commit == head_commit(other)
    assert sync(dest, str(other)).reused


@pytest.mark.parametrize("flag", ["--assume-unchanged", "--skip-worktree"])
def test_index_flags_cannot_hide_modified_advisories(
    tmp_path: Path, upstream: Path, flag: str
) -> None:
    dest = tmp_path / "mirror"
    sync(dest, str(upstream))
    advisory = dest / "glsa-200409-14.xml"
    original = advisory.read_bytes()
    git(dest, "update-index", flag, advisory.name)
    advisory.write_text("<local edit")
    assert git(dest, "status", "--porcelain") == ""
    with pytest.raises(SyncError, match="index flags"):
        sync(dest, str(upstream))
    git(dest, "update-index", flag.replace("--", "--no-", 1), advisory.name)
    assert not sync(dest, str(upstream)).reused
    assert advisory.read_bytes() == original


def test_marker_does_not_expose_authenticated_source(
    tmp_path: Path, upstream: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    dest = tmp_path / "mirror"
    sync(dest, str(upstream))
    authenticated = "https://user:secret-token@example.invalid/glsa"
    monkeypatch.setattr(
        glsa_sync._Git, "source_url", lambda self, repo_url: authenticated
    )
    previous_umask = os.umask(0)
    try:
        sync(dest, str(upstream), max_age=0)
    finally:
        os.umask(previous_umask)
    marker = dest / ".git" / glsa_sync._CACHE_FILE
    assert b"secret-token" not in marker.read_bytes()
    assert marker.stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize("source", ["./upstream:glsa", "sources/upstream:glsa"])
def test_relative_colon_source_stays_reusable_when_missing(
    tmp_path: Path, upstream: Path, monkeypatch: pytest.MonkeyPatch, source: str
) -> None:
    (tmp_path / source).parent.mkdir(parents=True, exist_ok=True)
    colon_source = upstream.rename(tmp_path / source)
    monkeypatch.chdir(tmp_path)
    sync("mirror", source)
    shutil.rmtree(colon_source)
    assert sync("mirror", source).reused


def test_configured_remote_names_follow_their_current_source(
    tmp_path: Path, upstream: Path
) -> None:
    dest = tmp_path / "mirror"
    sync(dest, str(upstream))
    assert not sync(dest, "origin", max_age=0).reused
    other = tmp_path / "other"
    shutil.copytree(upstream, other)
    shutil.copy(DATA / "glsa" / "glsa-202604-03.xml", other)
    git(other, "add", ".")
    git(other, "commit", "--quiet", "-m", "new remote")
    git(dest, "remote", "set-url", "origin", str(other))
    assert sync(dest, "origin").file_count == 2
    shutil.rmtree(other)
    assert sync(dest, "origin").reused


@pytest.mark.parametrize(
    "alias", ["glsa-alias", "git@example.invalid:glsa", "gentoo/glsa"]
)
def test_git_url_aliases_remain_valid_fetch_sources(
    tmp_path: Path, upstream: Path, alias: str
) -> None:
    dest = tmp_path / "mirror"
    sync(dest, str(upstream))
    git(dest, "config", f"url.{upstream}.insteadOf", alias)
    assert not sync(dest, alias, max_age=0).reused
    shutil.rmtree(upstream)
    assert sync(dest, alias).reused


def test_mirror_lock_wait_obeys_timeout(tmp_path: Path, upstream: Path) -> None:
    dest = tmp_path / "mirror"
    sync(dest, str(upstream))
    with glsa_sync._Git(dest, deadline=None).locked():
        with pytest.raises(SyncError, match="timed out waiting for the mirror lock"):
            sync(dest, str(upstream), timeout=0.1)
    assert sync(dest, str(upstream)).reused


@pytest.mark.parametrize("stable_symlink", [False, True])
@pytest.mark.parametrize("remote_url", ["../upstream", "support/../../upstream:glsa"])
def test_moved_mirror_rechecks_its_relative_remote(
    tmp_path: Path, upstream: Path, stable_symlink: bool, remote_url: str
) -> None:
    if ":" in remote_url:
        (upstream / "support").mkdir()
        (upstream / "support" / "keep").touch()
        git(upstream, "add", ".")
        git(upstream, "commit", "--quiet", "-m", "tracked support directory")
        upstream = upstream.rename(tmp_path / "upstream:glsa")
    dest = tmp_path / "mirror"
    sync(dest, str(upstream))
    requested_dest = dest
    if stable_symlink:
        requested_dest = tmp_path / "mirror-link"
        requested_dest.symlink_to(dest, target_is_directory=True)
    git(dest, "remote", "set-url", "origin", remote_url)
    sync(requested_dest, "origin", max_age=0)
    other_parent = tmp_path / "moved"
    other_parent.mkdir()
    other_source = other_parent / upstream.name
    shutil.copytree(upstream, other_source)
    shutil.copy(DATA / "glsa" / "glsa-202604-03.xml", other_source)
    git(other_source, "add", ".")
    git(other_source, "commit", "--quiet", "-m", "different relative source")
    moved = Path(shutil.move(dest, other_parent / "mirror"))
    if stable_symlink:
        requested_dest.unlink()
        requested_dest.symlink_to(moved, target_is_directory=True)
    else:
        requested_dest = moved
    result = sync(requested_dest, "origin")
    assert not result.reused and result.file_count == 2
    assert result.new_commit == head_commit(other_source)
    shutil.rmtree(other_source)
    assert sync(requested_dest, "origin").reused


@pytest.mark.parametrize("suffix", [" ", "\t", "\r", "\n"])
def test_whitespace_suffixed_sources_keep_distinct_cache_keys(
    tmp_path: Path, upstream: Path, suffix: str
) -> None:
    dest = tmp_path / "mirror"
    sync(dest, str(upstream))
    other = tmp_path / f"upstream{suffix}"
    shutil.copytree(upstream, other)
    shutil.copy(DATA / "glsa" / "glsa-202604-03.xml", other)
    git(other, "add", ".")
    git(other, "commit", "--quiet", "-m", "whitespace source")
    result = sync(dest, str(other))
    assert not result.reused and result.file_count == 2


@pytest.mark.parametrize("max_age", [glsa_sync.DEFAULT_MAX_AGE_SECONDS, 0])
def test_non_utf8_tracked_names_do_not_break_sync(
    tmp_path: Path, upstream: Path, max_age: float
) -> None:
    (upstream / os.fsdecode(b"notes-\xff")).write_text("non-UTF-8 filename")
    git(upstream, "add", ".")
    git(upstream, "commit", "--quiet", "-m", "non-UTF-8 tracked name")
    dest = tmp_path / "mirror"
    initial = sync(dest, str(upstream))
    result = sync(dest, str(upstream), max_age=max_age)
    assert result.new_commit == initial.new_commit
    assert result.reused == bool(max_age)


@pytest.mark.parametrize("broken_target", [False, True])
def test_does_not_cache_symlinked_advisories(
    tmp_path: Path, upstream: Path, broken_target: bool
) -> None:
    target = tmp_path / "external.xml"
    shutil.copy(DATA / "glsa" / "glsa-200409-14.xml", target)
    advisory = upstream / "glsa-200409-14.xml"
    advisory.unlink()
    advisory.symlink_to(target)
    git(upstream, "add", ".")
    git(upstream, "commit", "--quiet", "-m", "symlinked advisory")
    if broken_target:
        target.unlink()
    dest = tmp_path / "mirror"
    with pytest.raises(SyncError, match="symlinked advisory"):
        sync(dest, str(upstream))
    assert not (dest / ".git" / glsa_sync._CACHE_FILE).exists()


def test_legacy_cache_cannot_reuse_external_advisory_targets(
    tmp_path: Path, upstream: Path
) -> None:
    dest = tmp_path / "mirror"
    sync(dest, str(upstream))
    target = tmp_path / "external.xml"
    advisory = dest / "glsa-200409-14.xml"
    shutil.copy(advisory, target)
    advisory.unlink()
    advisory.symlink_to(target)
    git(dest, "add", ".")
    git(dest, "commit", "--quiet", "-m", "legacy cached symlink")
    marker = dest / ".git" / glsa_sync._CACHE_FILE
    cached = json.loads(marker.read_text())
    cached["commit"] = head_commit(dest)
    marker.write_text(json.dumps(cached))
    target.write_text("<changed external target")
    assert git(dest, "status", "--porcelain") == ""
    shutil.rmtree(upstream)
    with pytest.raises(SyncError, match="symlinked advisory"):
        sync(dest, str(upstream))


def test_destination_relative_fetch_retains_its_offline_identity(
    tmp_path: Path, upstream: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    dest = tmp_path / "mirror"
    sync(dest, str(upstream))
    caller = tmp_path / "caller" / "nested"
    caller.mkdir(parents=True)
    monkeypatch.chdir(caller)
    assert not Path("../upstream").exists()
    result = sync(dest, "../upstream", max_age=0)
    assert not result.reused and result.new_commit == head_commit(upstream)
    shutil.rmtree(upstream)
    assert sync(dest, "../upstream").reused


def test_existing_mirror_relative_source_overrides_absent_caller_cache(
    tmp_path: Path, upstream: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    caller = tmp_path / "caller" / "nested"
    caller.mkdir(parents=True)
    caller_source = upstream.rename(caller.parent / "upstream")
    monkeypatch.chdir(caller)
    dest = tmp_path / "cache" / "mirror"
    sync(dest, "../upstream")
    saved = caller_source.rename(tmp_path / "saved")
    mirror_source = dest.parent / "upstream"
    shutil.copytree(saved, mirror_source)
    shutil.copy(DATA / "glsa" / "glsa-202604-03.xml", mirror_source)
    git(mirror_source, "add", ".")
    git(mirror_source, "commit", "--quiet", "-m", "mirror-relative source")
    result = sync(dest, "../upstream")
    assert not result.reused and result.file_count == 2
    assert result.new_commit == head_commit(mirror_source)


@pytest.mark.parametrize("max_age", [glsa_sync.DEFAULT_MAX_AGE_SECONDS, 0])
def test_submodule_advisories_are_not_cacheable(
    tmp_path: Path, upstream: Path, max_age: float
) -> None:
    module = tmp_path / "module"
    shutil.copytree(upstream, module)
    git(
        upstream,
        "-c",
        "protocol.file.allow=always",
        "submodule",
        "add",
        "--quiet",
        str(module),
        "nested",
    )
    git(upstream, "config", "--file", ".gitmodules", "submodule.nested.ignore", "all")
    git(upstream, "add", ".")
    git(upstream, "commit", "--quiet", "-m", "ignored advisory submodule")
    dest = tmp_path / "mirror"
    sync(dest, str(upstream))
    git(
        dest,
        "-c",
        "protocol.file.allow=always",
        "submodule",
        "update",
        "--init",
        "--quiet",
    )
    (dest / "nested" / "glsa-200409-14.xml").write_text("<hidden edit")
    assert git(dest, "status", "--porcelain") == ""
    if max_age:
        shutil.rmtree(upstream)
    with pytest.raises(SyncError, match="advisories inside submodule"):
        sync(dest, str(upstream), max_age=max_age)
    if not max_age:
        assert not (dest / ".git" / glsa_sync._CACHE_FILE).exists()


@pytest.mark.parametrize("check_stat", ["default", "minimal"])
def test_cache_checks_ctime_when_git_configuration_ignores_it(
    tmp_path: Path, upstream: Path, check_stat: str
) -> None:
    dest = tmp_path / "mirror"
    sync(dest, str(upstream))
    git(dest, "config", "core.trustctime", "false")
    git(dest, "config", "core.checkStat", check_stat)
    advisory = dest / "glsa-200409-14.xml"
    original = advisory.read_bytes()
    initial = advisory.stat()
    os.utime(advisory, ns=(initial.st_atime_ns, initial.st_mtime_ns - 10_000_000_000))
    git(dest, "update-index", "--refresh")
    assert git(dest, "status", "--porcelain") == ""
    cached = advisory.stat()
    # Git builds without nanosecond stat support need a distinct ctime second.
    time.sleep(1.05)
    with advisory.open("r+b") as file:
        file.write(b"!")
    os.utime(advisory, ns=(cached.st_atime_ns, cached.st_mtime_ns))
    assert git(dest, "status", "--porcelain") == ""

    result = sync(dest, str(upstream))
    assert not result.reused
    assert advisory.read_bytes() == original
    assert git(dest, "config", "core.trustctime") == "false"
    assert git(dest, "config", "core.checkStat") == check_stat
    shutil.rmtree(upstream)
    assert sync(dest, str(upstream)).reused


@pytest.mark.parametrize("configure_before_clone", [True, False])
@pytest.mark.parametrize("max_age", [0, glsa_sync.DEFAULT_MAX_AGE_SECONDS])
def test_inherited_ignore_stat_does_not_create_hidden_index_entries(
    tmp_path: Path,
    upstream: Path,
    monkeypatch: pytest.MonkeyPatch,
    configure_before_clone: bool,
    max_age: float,
) -> None:
    dest = tmp_path / "mirror"
    if not configure_before_clone:
        sync(dest, str(upstream))
        (dest / "glsa-200409-14.xml").write_text("local edit")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(tmp_path / "global-config"))
    git(tmp_path, "config", "--global", "core.ignoreStat", "true")

    refreshed = sync(dest, str(upstream), max_age=max_age)
    assert not refreshed.reused
    assert refreshed.cloned is configure_before_clone
    assert (dest / "glsa-200409-14.xml").read_bytes() == (
        upstream / "glsa-200409-14.xml"
    ).read_bytes()
    assert git(dest, "config", "core.ignoreStat") == "true"
    shutil.rmtree(upstream)
    assert sync(dest, str(upstream)).reused
