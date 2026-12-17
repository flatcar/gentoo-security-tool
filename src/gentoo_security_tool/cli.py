"""Command line front end; all behavior lives in the library modules it calls."""

import functools
import json
import logging
import re
from collections import Counter
from collections.abc import Callable
from pathlib import Path
from typing import Any

import rich_click as click
from rich import box
from rich.console import Console, Group
from rich.logging import RichHandler
from rich.table import Table
from rich.text import Text

from gentoo_security_tool import __version__
from gentoo_security_tool.bugzilla import client as bugzilla_client
from gentoo_security_tool.bugzilla import match as bugzilla_match
from gentoo_security_tool.bugzilla import snapshot as bugzilla_snapshot
from gentoo_security_tool.bugzilla import sync as bugzilla_sync
from gentoo_security_tool.errors import GentooSecurityError
from gentoo_security_tool.findings import Findings
from gentoo_security_tool.glsa import match as glsa_match
from gentoo_security_tool.glsa import sync as glsa_sync
from gentoo_security_tool.sbom import Sbom, load_sbom

console = Console(stderr=True)
log = logging.getLogger("gentoo_security_tool")


class Duration(click.ParamType):
    """Seconds ("90") or a Go-style duration ("1h30m", "15m")."""

    name = "duration"
    MAX_SECONDS = 365 * 24 * 3600
    _part = re.compile(r"(\d+(?:\.\d+)?)(h|m|s)", re.ASCII)
    _units = {"h": 3600, "m": 60, "s": 1}

    def convert(
        self, value: Any, param: click.Parameter | None, ctx: click.Context | None
    ) -> float:
        if isinstance(value, int | float):
            return float(value)
        try:
            seconds = float(value)
        except ValueError:
            parts = self._part.findall(value)
            if not parts or "".join(n + u for n, u in parts) != value:
                self.fail(f"invalid duration {value!r}", param, ctx)
            seconds = sum(float(n) * self._units[u] for n, u in parts)
        if not 0 <= seconds <= self.MAX_SECONDS:
            self.fail(
                f"duration must be between 0 and 1 year, got {value!r}", param, ctx
            )
        return seconds


def _reports_errors[**P, R](command: Callable[P, R]) -> Callable[P, R]:
    """Show input, data and network errors as messages, not tracebacks."""

    @functools.wraps(command)
    def wrapper(*args: P.args, **kwargs: P.kwargs) -> R:
        try:
            return command(*args, **kwargs)
        except glsa_match.InvalidGlsaFiles as error:
            raise click.ClickException(
                f"{error}; pass --allow-glsa-errors to skip them"
            ) from error
        except bugzilla_sync.UnreadableSnapshot as error:
            raise click.ClickException(
                f"{error}; pass --max-age=0 to replace it"
            ) from error
        except (GentooSecurityError, OSError) as error:
            raise click.ClickException(str(error)) from error

    return wrapper


@click.group()
@click.version_option(__version__, prog_name="gentoo-security-tool")
@click.option("-v", "--verbose", is_flag=True, help="Log debug details.")
def main(verbose: bool) -> None:
    """Match Flatcar SBOMs against Gentoo GLSAs and Bugzilla security reports.

    Each source has a sync command that fetches its data to local files, and a
    match command that reads only those files.
    """
    if not any(isinstance(handler, RichHandler) for handler in log.handlers):
        log.addHandler(RichHandler(console=console, show_time=False, show_path=False))
    log.setLevel(logging.DEBUG if verbose else logging.INFO)


@main.group()
def glsa() -> None:
    """Gentoo Linux Security Advisories."""


@glsa.command("sync")
@click.option(
    "--dest",
    type=click.Path(),
    default="glsa-data",
    show_default=True,
    help="Mirror directory.",
)
@click.option(
    "--repo",
    default=glsa_sync.DEFAULT_REPO_URL,
    show_default=True,
    help="GLSA repository.",
)
@click.option(
    "--timeout",
    type=Duration(),
    default=glsa_sync.DEFAULT_TIMEOUT_SECONDS,
    show_default=True,
    help="Maximum time, e.g. 300 or 5m; 0 means no limit.",
)
@click.option(
    "--max-age",
    type=Duration(),
    default=glsa_sync.DEFAULT_MAX_AGE_SECONDS,
    show_default=True,
    help="Reuse a clean mirror younger than this; 0 forces an upstream update.",
)
@_reports_errors
def glsa_sync_command(dest: str, repo: str, timeout: float, max_age: float) -> None:
    """Clone or update a shallow GLSA mirror.

    Fresh, clean mirrors of the same repository are reused without requests.
    Updates discard local changes.
    """
    with console.status("Syncing the GLSA mirror..."):
        result = glsa_sync.sync(dest, repo, timeout or None, max_age=max_age)
    new = result.new_commit[:12]
    if result.reused:
        message = f"Reused the GLSA mirror at {dest} without requests ({new})"
    elif result.cloned:
        message = f"Cloned the GLSA mirror at {dest} ({new})"
    elif result.old_commit == result.new_commit:
        message = f"The GLSA mirror at {dest} is already up to date"
    else:
        message = (
            f"Updated the GLSA mirror at {dest} ({result.old_commit[:12]} -> {new})"
        )
    console.print(f"{message}, {result.file_count} advisories", markup=False)


def _match_options[**P, R](command: Callable[P, R]) -> Callable[P, R]:
    command = click.option(
        "-o",
        "--output",
        default="-",
        show_default=True,
        help="Findings file; - writes to stdout.",
    )(command)
    command = click.option(
        "--release", help="Release name in the findings. [default: the SBOM name]"
    )(command)
    return click.option(
        "--sbom",
        type=click.Path(exists=True, dir_okay=False, path_type=Path),
        required=True,
        help="Release SPDX JSON SBOM.",
    )(command)


@glsa.command("match")
@click.option(
    "--glsa-dir",
    type=click.Path(path_type=Path),
    default=Path("glsa-data"),
    show_default=True,
    help="GLSA mirror directory.",
)
@_match_options
@click.option(
    "--arch",
    default=glsa_match.DEFAULT_ARCH,
    show_default=True,
    help="Release architecture.",
)
@click.option(
    "--allow-glsa-errors",
    is_flag=True,
    help="Skip GLSA files that fail to parse instead of failing.",
)
@_reports_errors
def glsa_match_command(
    glsa_dir: Path,
    sbom: Path,
    release: str | None,
    output: str,
    arch: str,
    allow_glsa_errors: bool,
) -> None:
    """Match an SBOM against a GLSA mirror."""
    inventory = load_sbom(sbom)
    findings = glsa_match.scan(
        inventory, glsa_dir, arch, skip_invalid=allow_glsa_errors
    )
    _write_findings(findings, inventory, release, output)


@main.group()
def bugzilla() -> None:
    """Gentoo Bugzilla security reports."""


@bugzilla.command("sync")
@click.option(
    "--sbom",
    "sboms",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    multiple=True,
    required=True,
    help="Release SPDX JSON SBOM; repeat for every release that will be matched.",
)
@click.option(
    "-o",
    "--output",
    type=click.Path(dir_okay=False),
    default="bugzilla-data.json",
    show_default=True,
    help="Snapshot file.",
)
@click.option(
    "--base-url",
    default=bugzilla_snapshot.DEFAULT_BASE_URL,
    show_default=True,
    help="Bugzilla server; it must permit automated searches.",
)
@click.option(
    "--timeout",
    type=Duration(),
    default=bugzilla_sync.DEFAULT_TIMEOUT_SECONDS,
    show_default=True,
    help="Maximum search time; 0 means no limit.",
)
@click.option(
    "--max-age",
    type=Duration(),
    default=bugzilla_sync.DEFAULT_MAX_AGE_SECONDS,
    show_default=True,
    help="Reuse a covering snapshot younger than this; 0 forces a full search.",
)
@_reports_errors
def bugzilla_sync_command(
    sboms: tuple[Path, ...],
    output: str,
    base_url: str,
    timeout: float,
    max_age: float,
) -> None:
    """Save security-report metadata (never comments) for the SBOM packages.

    Gentoo's bot policy forbids automated searches of bugs.gentoo.org, so
    --base-url must name a server that permits them. Searches are sequential,
    paced and never retried. A failed search leaves the snapshot untouched.
    """
    names = {name for path in sboms for name in load_sbom(path).by_name()}
    with console.status("Searching Bugzilla..."):
        result = bugzilla_sync.sync(
            names,
            output,
            base_url,
            max_age=max_age,
            timeout=timeout or None,
            pause=bugzilla_client.PAUSE_SECONDS,
        )
    reused = "" if result.searched else "; reused without requests"
    console.print(
        f"Bugzilla snapshot {output}: {len(result.snapshot.bugs)} reports for "
        f"{len(result.snapshot.packages)} packages{reused}",
        markup=False,
    )


@bugzilla.command("match")
@click.option(
    "--snapshot",
    type=click.Path(dir_okay=False, path_type=Path),
    default=Path("bugzilla-data.json"),
    show_default=True,
    help="Snapshot from bugzilla sync.",
)
@_match_options
@_reports_errors
def bugzilla_match_command(
    snapshot: Path, sbom: Path, release: str | None, output: str
) -> None:
    """Match an SBOM against a Bugzilla snapshot."""
    inventory = load_sbom(sbom)
    findings = bugzilla_match.scan(inventory, snapshot)
    _write_findings(findings, inventory, release, output)


def _write_findings(
    findings: Findings, sbom: Sbom, release: str | None, output: str
) -> None:
    release = release or sbom.name
    if not release:
        raise click.UsageError("the SBOM has no name; pass --release")
    document = findings.document(release)
    text = json.dumps(document, indent=2, ensure_ascii=False) + "\n"
    if output == "-":
        click.echo(text, nl=False)
    else:
        Path(output).write_text(text, encoding="utf-8")
    console.print(_summary(findings, document, release))


def _summary(findings: Findings, document: dict[str, Any], release: str) -> Group:
    statuses = Counter(match.status.value for match in findings.matches)
    table = Table(box=box.SIMPLE)
    table.add_column("Status")
    table.add_column("Matches", justify="right")
    for status, count in sorted(statuses.items()):
        table.add_row(status, str(count))
    heading = Text(
        f"{findings.source['name']}: {len(document['advisories'])} advisories "
        f"matched in {release}"
    )
    return Group(heading, table)
