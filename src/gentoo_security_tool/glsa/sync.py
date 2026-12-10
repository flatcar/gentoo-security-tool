"""Keep a local shallow clone of Gentoo's GLSA repository up to date."""

import contextlib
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


def sync(
    dest: str | Path,
    repo_url: str = DEFAULT_REPO_URL,
    timeout: float | None = DEFAULT_TIMEOUT_SECONDS,
) -> SyncResult:
    """Clone repo_url into dest, or make an existing clone match it exactly.

    An update discards local changes and removes untracked files. An empty
    repo_url means DEFAULT_REPO_URL, and a timeout of None means no limit.
    """
    if not str(dest).strip():
        raise SyncError("glsa sync: dest must not be empty")
    dest = Path(dest)
    if not repo_url.strip():
        repo_url = DEFAULT_REPO_URL
    if "://" not in repo_url and Path(repo_url).exists():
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
        return SyncResult(dest, True, len(find_files(dest)), "", git.head())

    old_commit = git.head()
    git.run("fetch", "--depth=1", "--no-tags", "--", repo_url, "HEAD")
    git.run("reset", "--hard", "--quiet", "FETCH_HEAD")
    git.run("clean", "-ffdx", "--quiet")
    return SyncResult(dest, False, len(find_files(dest)), old_commit, git.head())


class _Git:
    def __init__(self, dest: Path, deadline: float | None) -> None:
        self.dest = dest
        self.deadline = deadline

    def head(self) -> str:
        result = self._run("rev-parse", "--verify", "--quiet", "HEAD")
        return result.stdout.strip() if result.returncode == 0 else ""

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
