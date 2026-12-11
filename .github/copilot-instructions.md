# Instructions for AI coding agents

gentoo-security-tool matches the ebuild packages of a Flatcar SBOM against
Gentoo GLSAs and Bugzilla. Read README.md and CONTRIBUTING.md first; this file
only adds what they don't say.

## Rules

- Library first. All behaviour lives in `src/gentoo_security_tool`
  (`sbom`, `findings`, `glsa/`, `bugzilla/`). `cli.py` only parses options,
  calls the library and prints with rich. The library logs to the
  `gentoo_security_tool` logger and never prints.
- Use Portage for Gentoo semantics (versions, atoms, GLSA parsing). Do not
  reimplement PMS rules.
- The findings document is a contract shared with
  [osv-security-tool](https://github.com/flatcar/osv-security-tool). Change
  both together. Output must be deterministic: the same inputs give
  byte-identical output, so sort everything and never write the run time.
- Errors caused by input, data or remote servers derive from
  `errors.GentooSecurityError`.
- Python via `uv` only. The version lives only in `pyproject.toml` and is set by
  the release; never bump it by hand.

## Checks

Run `make check` (format, lint, mypy, tests) before every commit; `make fix`
applies formatting and lint fixes. Tests never touch the network: use the
`serve` fixture and `tests/helpers.py` fakes.

After CLI or behaviour changes, check the root and affected commands' `--help`
against their implemented options, defaults, inputs and examples. Execute
documented examples with test inputs. Full CLI usage belongs in `--help`;
keep README CLI examples minimal and point readers there.

## Style

- Comments say why, not what. Docs are short paragraphs, no em-dashes.
- Commit messages and PR titles follow Conventional Commits; PRs are
  squash-merged and released by semantic-release.
