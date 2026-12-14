"""Keep a local shallow clone of Gentoo's GLSA repository up to date."""

import contextlib
import json
import math
import os
import signal
import subprocess
import time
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
    if "://" not in repo_url and (":" not in repo_url or Path(repo_url).exists()):
        # git runs inside dest, where a relative path would mean something else.
        repo_url = str(Path(repo_url).absolute())
    git = _Git(dest, deadline=None if timeout is None else time.monotonic() + timeout)

    if not (dest / ".git").exists():
        if dest.exists() and any(dest.iterdir()):
            raise SyncError(
                f"glsa sync: {dest} is not empty and not a git clone; "
                "choose an empty or new directory"
            )
        dest.mkdir(parents=True, exist_ok=True)
        git.run_unpinned("clone", "--depth=1", "--single-branch", "--", repo_url, ".")
        result = SyncResult(dest, True, len(find_files(dest)), "", git.head())
        _save_cache(git, repo_url, result)
        return result

    old_commit = git.head()
    if max_age and _reusable(git, repo_url, old_commit, max_age):
        return SyncResult(
            dest, False, len(find_files(dest)), old_commit, old_commit, reused=True
        )
    # A failed or interrupted update must not leave a reusable success marker.
    git.cache_path().unlink(missing_ok=True)
    git.run("fetch", "--depth=1", "--no-tags", "--", repo_url, "HEAD")
    git.run("reset", "--hard", "--quiet", "FETCH_HEAD")
    git.run("clean", "-ffdx", "--quiet")
    result = SyncResult(dest, False, len(find_files(dest)), old_commit, git.head())
    _save_cache(git, repo_url, result)
    return result


def _reusable(git: "_Git", repo_url: str, commit: str, max_age: float) -> bool:
    try:
        cached = json.loads(git.cache_path().read_text())
    except (FileNotFoundError, ValueError, RecursionError):
        return False
    if not isinstance(cached, dict):
        return False
    fetched_at = cached.get("fetched_at")
    if (
        cached.get("schema_version") != 1
        or cached.get("repo_url") != repo_url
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
    return not status.stdout


def _save_cache(git: "_Git", repo_url: str, result: SyncResult) -> None:
    if not result.file_count or not result.new_commit:
        raise SyncError("glsa sync: mirror contains no advisories or commit")
    git.cache_path().write_text(
        json.dumps(
            {
                "schema_version": 1,
                "repo_url": repo_url,
                "commit": result.new_commit,
                "fetched_at": time.time(),
            }
        )
        + "\n"
    )


class _Git:
    def __init__(self, dest: Path, deadline: float | None) -> None:
        self.dest = dest
        self.deadline = deadline

    def head(self) -> str:
        result = self._run("rev-parse", "--verify", "--quiet", "HEAD")
        return result.stdout.strip() if result.returncode == 0 else ""

    def cache_path(self) -> Path:
        args = ("rev-parse", "--absolute-git-dir")
        result = self._run(*args)
        self._check(args, result)
        return Path(result.stdout.strip()) / _CACHE_FILE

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
            process = subprocess.Popen(
                ["git", *args],
                cwd=self.dest,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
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
            process.args, process.returncode, stdout, stderr
        )

    def _environment(self, pinned: bool) -> dict[str, str]:
        environment = {
            name: value
            for name, value in os.environ.items()
            if name not in _REPOSITORY_ENV_VARS
        }
        environment["GIT_TERMINAL_PROMPT"] = "0"
        if pinned:
            # Without these, git searches parent directories when dest/.git is
            # broken and would reset and clean an enclosing repository.
            work_tree = self.dest.absolute()
            environment["GIT_DIR"] = str(work_tree / ".git")
            environment["GIT_WORK_TREE"] = str(work_tree)
        return environment


def _stop(process: subprocess.Popen[str]) -> None:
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
