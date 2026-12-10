# Gentoo Security Tool

Matches the ebuild packages in a Flatcar release SBOM against Gentoo security
data: Gentoo Linux Security Advisories (GLSAs) and Gentoo Bugzilla security
reports. It is the Gentoo source of the Flatcar security pipeline proposed in
[flatcar/vex-automation#30](https://github.com/flatcar/vex-automation/pull/30),
and replaces the GLSA and Bugzilla parts of `flatcar-vex`.

Version comparison and GLSA parsing come from [Portage](https://pypi.org/project/portage/)
itself, the same code `glsa-check` runs, rather than a reimplementation of the
Package Manager Specification. Portage only supports POSIX systems.

## Install

Requires Python 3.12 or later, [uv](https://docs.astral.sh/uv/), and `git` for
`glsa sync`.

```bash
make dev-install          # or: uv sync --group dev
uv run gentoo-security-tool --help
```

## Usage

Each source has a `sync` command that fetches its data to a local file or
directory, and a `match` command that reads only local files, so matching is
repeatable and works offline. `--release` names the release in the output; it
defaults to the SBOM's name, which in Flatcar SBOMs is a build path.

```bash
gentoo-security-tool glsa sync --dest glsa-data
gentoo-security-tool glsa match --glsa-dir glsa-data \
    --sbom flatcar_production_image_sbom.json --release 4593.2.4 -o glsa.json

gentoo-security-tool bugzilla sync --base-url https://bugzilla.example.org \
    --sbom flatcar_production_image_sbom.json -o bugzilla-data.json
gentoo-security-tool bugzilla match --snapshot bugzilla-data.json \
    --sbom flatcar_production_image_sbom.json --release 4593.2.4 -o bugzilla.json
```

`glsa sync` keeps a shallow clone of Gentoo's GLSA repository, and an update
discards local changes in it. `glsa match` fails if any GLSA file is invalid;
`--allow-glsa-errors` skips such files and lists them in the output, but still fails if none parse.

`bugzilla sync` searches security-report titles for every package of the given
SBOMs (repeat `--sbom` for every release you will match) and saves report
metadata, never comments. Requests are sequential, paced, never retried and
bounded in number and size. Gentoo's [bot policy](https://bugs.gentoo.org/bots.html)
does not allow automated searches of bugs.gentoo.org, so `--base-url` must name
a source that does; the tool refuses to search Gentoo's server. A snapshot
younger than `--max-age` that covers every package is reused without requests.
Snapshots are compatible with those of `flatcar-vex sync-bugzilla`.

## Library

The command line is a thin front end; everything it does is available as a
library. Each source has a `sync` module that fetches its data and a `match`
module whose `scan` matches an SBOM against that data:

```python
from gentoo_security_tool.glsa import match, sync
from gentoo_security_tool.sbom import load_sbom

sync.sync("glsa-data")
findings = match.scan(load_sbom("flatcar_production_image_sbom.json"), "glsa-data")
affected = [m for m in findings.matches if m.status == "affected"]
document = findings.document("4593.2.4")
```

`gentoo_security_tool.bugzilla` has the same shape: `sync.sync(package_names,
path, base_url)` keeps a snapshot file current, and `match.scan(sbom, path)`
matches against it. Errors caused by inputs, data or remote servers derive from
`gentoo_security_tool.errors.GentooSecurityError`, except that files and
directories that can't be read raise `OSError`. The library logs progress to
the `gentoo_security_tool` logger and never prints.

## Output

`match` writes one JSON document per source, to stdout by default, and a summary
to stderr. The document holds the matched advisories in
[OSV schema](https://ossf.github.io/osv-schema/), and one match per installed
package and advisory.

```json
{
  "schema_version": "0.1.0",
  "source": {"name": "glsa", "tool": "gentoo-security-tool 0.1.0", "arch": "amd64", "glsa_commit": "bffa9cc5..."},
  "advisories": [{"id": "GLSA-202604-03", "aliases": ["CVE-2026-33150"], "...": "..."}],
  "matches": [
    {
      "release": "4593.2.4",
      "package": {"name": "sys-fs/fuse", "purl": "pkg:ebuild/sys-fs/fuse@3.18.0", "spdx_id": "SPDXRef-..."},
      "installed_version": "3.18.0",
      "advisory_id": "GLSA-202604-03",
      "match_type": "evaluated",
      "status": "affected"
    }
  ]
}
```

GLSA matches are `evaluated`: the installed version is compared with the GLSA
ranges, giving `affected`, `fixed`, `not_affected`, or `under_investigation`
with a `note` when the ranges can't decide (for example a slot the SBOM doesn't
record). GLSA ranges are kept verbatim in each advisory's `ecosystem_specific`,
since OSV ranges can't express Gentoo slots, globs or revision operators.

Bugzilla matches are `candidate` and always `under_investigation`: a report
names a package, not the versions it affects. Each report becomes a
`GENTOO-BUG-<id>` advisory whose aliases are its CVEs, including CVEs inherited
from the report it duplicates. Reports whose title doesn't clearly name one
package are listed under `source.unresolved` instead of being matched.

The format is provisional until the shared findings schema exists. "Gentoo" is
not yet a registered OSV ecosystem, nor are the `GLSA-` and `GENTOO-BUG-`
prefixes.

## Development

```bash
make check    # format check, lint, type check and tests
make fix      # format and apply lint fixes
```

## License

[Apache-2.0](LICENSE). The GLSA files under `tests/data/glsa` are Gentoo's,
licensed under CC-BY-SA-4.0.
