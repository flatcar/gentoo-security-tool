"""Keep a local shallow clone of Gentoo's GLSA repository up to date."""

import contextlib
import fcntl
import hashlib
import json
import math
import os
import signal
import subprocess
import time
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from gentoo_security_tool.errors import GentooSecurityError
from gentoo_security_tool.glsa.advisory import find_files

DEFAULT_REPO_URL = "https://anongit.gentoo.org/git/data/glsa.git"
DEFAULT_TIMEOUT_SECONDS = 300
DEFAULT_MAX_AGE_SECONDS = 24 * 3600
_CACHE_FILE = "gentoo-security-tool-sync.json"
_STOP_GRACE_SECONDS = 10
# Variables that would make git operate on some other repository than dest.
_REPOSITORY_ENV_VARS = frozenset(
    {
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_CEILING_DIRECTORIES",
        "GIT_COMMON_DIR",
        "GIT_DIR",
        "GIT_DISCOVERY_ACROSS_FILESYSTEM",
        "GIT_GRAFT_FILE",
        "GIT_IMPLICIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_NAMESPACE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_PREFIX",
        "GIT_REPLACE_REF_BASE",
        "GIT_SHALLOW_FILE",
        "GIT_WORK_TREE",
    }
)


class SyncError(GentooSecurityError):
    pass


@dataclass(frozen=True)
class SyncResult:
    dest: Path
    cloned: bool
    file_count: int
    old_commit: str
    new_commit: str
    reused: bool = False


def sync(
    dest: str | Path,
    repo_url: str = DEFAULT_REPO_URL,
    timeout: float | None = DEFAULT_TIMEOUT_SECONDS,
    *,
    max_age: float = DEFAULT_MAX_AGE_SECONDS,
) -> SyncResult:
    """Clone repo_url into dest, or make an existing clone match it exactly.

    An update discards local changes and removes untracked files. An empty
    repo_url means DEFAULT_REPO_URL, and a timeout of None means no limit.
    A clean mirror from the same source younger than max_age seconds is reused
    without contacting upstream. Set max_age to 0 to force an update.
    """
    if not str(dest).strip():
        raise SyncError("glsa sync: dest must not be empty")
    if not math.isfinite(max_age) or max_age < 0:
        raise SyncError("glsa sync: max_age must be finite and nonnegative")
    dest = Path(dest)
    if not repo_url.strip():
        repo_url = DEFAULT_REPO_URL
    if _is_local_source(repo_url) and Path(repo_url).exists():
        # git runs inside dest, where a relative path would mean something else.
        repo_url = str(Path(repo_url).absolute())
    git = _Git(dest, deadline=None if timeout is None else time.monotonic() + timeout)
    dest.mkdir(parents=True, exist_ok=True)
    with git.locked():
        return _sync(git, repo_url, max_age)


def _sync(git: "_Git", repo_url: str, max_age: float) -> SyncResult:
    dest = git.dest
    cloned = not (dest / ".git").exists()
    if cloned:
        if any(dest.iterdir()):
            raise SyncError(
                f"glsa sync: {dest} is not empty and not a git clone; "
                "choose an empty or new directory"
            )
        git.run_unpinned("clone", "--depth=1", "--single-branch", "--", repo_url, ".")
    # Conditional config can change source resolution after clone initializes Git.
    # Resolve and fetch in the same repository context before recording freshness.
    source_url = git.source_url(repo_url)
    caller_source = None
    if (
        source_url == repo_url
        and _is_local_source(repo_url)
        and not Path(repo_url).is_absolute()
    ):
        caller_path = Path(repo_url).absolute()
        mirror_path = git.dest.resolve() / source_url
        # When both locations are absent, the saved fingerprint can identify
        # whether an earlier call used a caller-relative source.
        if not caller_path.exists() and not mirror_path.exists():
            caller_source = str(caller_path)
    if _is_local_source(source_url):
        source_url = str((git.dest.resolve() / source_url).absolute())
    source_key = hashlib.sha256(source_url.encode(errors="surrogateescape")).hexdigest()
    source_keys = {source_key}
    if caller_source is not None:
        source_keys.add(
            hashlib.sha256(caller_source.encode(errors="surrogateescape")).hexdigest()
        )
    old_commit = "" if cloned else git.head()
    flags = git._run("ls-files", "-v", "-z")
    git._check(("ls-files",), flags)
    if any(
        entry and (entry[0].islower() or entry[0] == "S")
        for entry in flags.stdout.split("\0")
    ):
        raise SyncError(
            "glsa sync: clear assume-unchanged and skip-worktree index flags before syncing"
        )
    if max_age and _reusable(git, source_keys, old_commit, max_age):
        return SyncResult(
            dest, False, len(find_files(dest)), old_commit, old_commit, reused=True
        )
    # A failed or interrupted update must not leave a reusable success marker.
    git.cache_path().unlink(missing_ok=True)
    git.run("fetch", "--depth=1", "--no-tags", "--", repo_url, "HEAD")
    git.run("reset", "--hard", "--quiet", "FETCH_HEAD")
    git.run("clean", "-ffdx", "--quiet")
    result = SyncResult(dest, cloned, len(find_files(dest)), old_commit, git.head())
    _save_cache(git, source_key, result)
    return result


def _is_local_source(source: str) -> bool:
    """Distinguish Git's POSIX local paths from URL and scp transports."""
    colon = source.find(":")
    slash = source.find("/")
    return colon < 0 or 0 <= slash < colon


def _reject_symlinked_advisories(dest: Path) -> None:
    for path in sorted(dest.rglob("glsa-*.xml")):
        relative = path.relative_to(dest)
        if ".git" not in relative.parts and path.is_symlink():
            raise SyncError(
                f"glsa sync: symlinked advisory {relative} cannot be cached"
            )


def _reject_submodule_advisories(git: "_Git") -> None:
    entries = git._run("ls-files", "--stage", "-z")
    git._check(("ls-files",), entries)
    for entry in entries.stdout.split("\0"):
        if entry.startswith("160000 "):
            submodule = entry.partition("\t")[2]
            if find_files(git.dest / submodule):
                raise SyncError(
                    f"glsa sync: advisories inside submodule {submodule} cannot be cached"
                )


def _reusable(git: "_Git", source_keys: set[str], commit: str, max_age: float) -> bool:
    try:
        cached = json.loads(git.cache_path().read_text())
    except (FileNotFoundError, ValueError, RecursionError):
        return False
    if not isinstance(cached, dict):
        return False
    fetched_at = cached.get("fetched_at")
    cached_source_key = cached.get("source_key")
    if (
        cached.get("schema_version") != 2
        or not isinstance(cached_source_key, str)
        or cached_source_key not in source_keys
        or not commit
        or cached.get("commit") != commit
        or not isinstance(fetched_at, int | float)
        or isinstance(fetched_at, bool)
        or not 0 < fetched_at <= time.time()
        or not 0 <= time.time() - fetched_at < max_age
        or not find_files(git.dest)
    ):
        return False
    status = git._run("status", "--porcelain", "--untracked-files=all", "--ignored")
    git._check(("status",), status)
    if status.stdout:
        return False
    _reject_symlinked_advisories(git.dest)
    _reject_submodule_advisories(git)
    return True


def _save_cache(git: "_Git", source_key: str, result: SyncResult) -> None:
    _reject_symlinked_advisories(git.dest)
    _reject_submodule_advisories(git)
    if not result.file_count or not result.new_commit:
        raise SyncError("glsa sync: mirror contains no advisories or commit")
    descriptor = os.open(git.cache_path(), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w") as marker:
        os.fchmod(marker.fileno(), 0o600)
        json.dump(
            {
                "schema_version": 2,
                "source_key": source_key,
                "commit": result.new_commit,
                "fetched_at": time.time(),
            },
            marker,
        )
        marker.write("\n")


class _Git:
    def __init__(self, dest: Path, deadline: float | None) -> None:
        self.dest = dest
        self.deadline = deadline

    @contextlib.contextmanager
    def locked(self) -> Iterator[None]:
        # A directory lock also covers initial clones, without adding worktree files.
        descriptor = os.open(self.dest, os.O_RDONLY)
        try:
            while True:
                try:
                    fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if self.deadline is not None and time.monotonic() >= self.deadline:
                        raise SyncError(
                            "glsa sync: timed out waiting for the mirror lock"
                        ) from None
                    time.sleep(0.05)
            yield
        finally:
            os.close(descriptor)

    def source_url(self, repo_url: str) -> str:
        """Resolve remote names and insteadOf aliases without contacting upstream."""
        args = ("ls-remote", "--get-url", "--", repo_url)
        result = self._run(*args, pinned=(self.dest / ".git").exists())
        self._check(args, result)
        return result.stdout.removesuffix("\n")

    def head(self) -> str:
        result = self._run("rev-parse", "--verify", "--quiet", "HEAD")
        return result.stdout.strip() if result.returncode == 0 else ""

    def cache_path(self) -> Path:
        args = ("rev-parse", "--absolute-git-dir")
        result = self._run(*args)
        self._check(args, result)
        return Path(result.stdout.removesuffix("\n")) / _CACHE_FILE

    def run(self, *args: str) -> None:
        self._check(args, self._run(*args))

    def run_unpinned(self, *args: str) -> None:
        """Run a git command that creates the repository, so can't be pinned to it."""
        self._check(args, self._run(*args, pinned=False))

    def _check(
        self, args: tuple[str, ...], result: subprocess.CompletedProcess[str]
    ) -> None:
        if result.returncode != 0:
            raise SyncError(
                f"glsa sync: git {args[0]} failed in {self.dest}: {result.stderr.strip()}"
            )

    def _run(self, *args: str, pinned: bool = True) -> subprocess.CompletedProcess[str]:
        remaining = None
        if self.deadline is not None:
            remaining = self.deadline - time.monotonic()
            if remaining <= 0:
                raise SyncError("glsa sync: timed out")
        try:
            # Reduced stat checks can hide edits from both status and reset --hard.
            # Text-mode newline translation would change valid Git paths.
            process = subprocess.Popen(
                [
                    "git",
                    "-c",
                    "core.trustctime=true",
                    "-c",
                    "core.checkStat=default",
                    "-c",
                    "core.ignoreStat=false",
                    *args,
                ],
                cwd=self.dest,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=self._environment(pinned),
                start_new_session=True,
            )
        except FileNotFoundError as error:
            raise SyncError("glsa sync: git is not installed") from error
        with process:
            try:
                stdout, stderr = process.communicate(timeout=remaining)
            except subprocess.TimeoutExpired as error:
                _stop(process)
                raise SyncError(f"glsa sync: git {args[0]} timed out") from error
            except BaseException:
                # git runs in its own session, so Ctrl-C doesn't reach it.
                _stop(process)
                raise
        return subprocess.CompletedProcess(
            process.args,
            process.returncode,
            stdout.decode(errors="surrogateescape"),
            stderr.decode(errors="surrogateescape"),
        )

    def _environment(self, pinned: bool) -> dict[str, str]:
        environment = {
            name: value
            for name, value in os.environ.items()
            if name not in _REPOSITORY_ENV_VARS
        }
        environment["GIT_TERMINAL_PROMPT"] = "0"
        environment["GIT_NO_REPLACE_OBJECTS"] = "1"
        if pinned:
            # Without these, git searches parent directories when dest/.git is
            # broken and would reset and clean an enclosing repository.
            work_tree = self.dest.absolute()
            environment["GIT_DIR"] = str(work_tree / ".git")
            environment["GIT_WORK_TREE"] = str(work_tree)
        else:
            # Match clone's global configuration without discovering a parent repo.
            environment["GIT_CEILING_DIRECTORIES"] = str(self.dest.resolve().parent)
        return environment


def _stop(process: subprocess.Popen[bytes]) -> None:
    # A killed git leaves its lock files behind, which breaks every later sync,
    # so give git and its helpers a chance to exit cleanly first.
    with contextlib.suppress(ProcessLookupError):
        os.killpg(process.pid, signal.SIGTERM)
    try:
        process.communicate(timeout=_STOP_GRACE_SECONDS)
    except subprocess.TimeoutExpired:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(process.pid, signal.SIGKILL)
        process.communicate()


def head_commit(directory: str | Path) -> str | None:
    """Return the commit a GLSA clone is at, or None if it isn't a clone."""
    directory = Path(directory)
    if not (directory / ".git").exists():
        return None
    try:
        return _Git(directory, deadline=time.monotonic() + 30).head() or None
    except SyncError:
        return None
