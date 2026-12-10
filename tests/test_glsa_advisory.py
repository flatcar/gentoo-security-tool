import shutil
from pathlib import Path

import pytest
from helpers import DATA

from gentoo_security_tool.glsa.advisory import AffectedPackage, load_dir

FUSE = (DATA / "glsa" / "glsa-202604-03.xml").read_text()
NOTICE = (DATA / "glsa" / "glsa-200409-14.xml").read_text()


def write(directory: Path, name: str, content: str) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    (directory / name).write_text(content)


def test_loads_corpus_files() -> None:
    advisories, errors = load_dir(DATA / "glsa")
    assert errors == []
    notice, fuse = advisories
    assert (
        notice.id == "200409-14"
        and notice.packages == ()
        and notice.cves == ("CVE-2004-0829",)
    )
    assert fuse.id == "202604-03"
    assert fuse.title == "FUSE: Multiple Vulnerabilities"
    assert (fuse.announced, fuse.revised, fuse.bugs) == (
        "2026-04-17",
        "2026-04-17",
        ("971552",),
    )
    assert fuse.cves == ("CVE-2026-33150", "CVE-2026-33179")
    (package,) = fuse.packages
    assert package.name == "sys-fs/fuse" and package.arch == "*"
    assert [(r.op, r.version, r.slot) for r in package.vulnerable] == [
        ("lt", "3.18.1", "3")
    ]
    assert [(r.op, r.version, r.slot) for r in package.unaffected] == [
        ("ge", "3.18.1", "3")
    ]


def test_finds_files_recursively_and_skips_other_names(tmp_path: Path) -> None:
    write(tmp_path / "2026", "glsa-202604-03.xml", FUSE)
    for name in ("not-glsa.xml", "myglsa-202604-02.xml", "glsa-202604-04.xml.bak"):
        write(tmp_path, name, "not xml")
    write(tmp_path / ".git", "glsa-202604-05.xml", "not xml")
    advisories, errors = load_dir(tmp_path)
    assert [a.id for a in advisories] == ["202604-03"] and errors == []


def test_reads_paths_that_are_special_in_urls(tmp_path: Path) -> None:
    directory = tmp_path / "glsa #1 100%"
    write(directory, "glsa-202604-03.xml", FUSE)
    advisories, errors = load_dir(directory)
    assert len(advisories) == 1 and errors == []


def test_reports_every_invalid_file_and_keeps_the_rest(tmp_path: Path) -> None:
    shutil.copy(DATA / "glsa" / "glsa-202604-03.xml", tmp_path)
    invalid = {
        "glsa-1-truncated.xml": FUSE[: len(FUSE) // 2],
        "glsa-2-html.xml": '<?xml version="1.0"?><html></html>',
        "glsa-3-no-ranges.xml": FUSE.replace(
            '<unaffected range="ge" slot="3">3.18.1</unaffected>', ""
        ).replace('<vulnerable range="lt" slot="3">3.18.1</vulnerable>', ""),
        "glsa-4-unknown-op.xml": FUSE.replace('range="lt"', 'range="bogus"'),
        "glsa-5-bad-name.xml": FUSE.replace('name="sys-fs/fuse"', 'name="fuse"'),
        "glsa-6-bad-date.xml": FUSE.replace(
            "<announced>2026-04-17", "<announced>April"
        ),
        "glsa-7-nested-uri.xml": FUSE.replace(
            "<references>",
            '<references><uri link="https://example.org"><b>CVE-2026-1</b></uri>',
        ),
        "glsa-9-unknown-encoding.xml": FUSE.replace(
            '<?xml version="1.0" encoding="UTF-8"?>',
            '<?xml version="1.0" encoding="x-foo"?>',
        ),
        "glsa-8-deep.xml": FUSE.replace(
            "<background>", "<background>" + "<x>" * 3000 + "</x>" * 3000
        ),
    }
    for name, content in invalid.items():
        write(tmp_path, name, content)
    advisories, errors = load_dir(tmp_path)
    assert [a.id for a in advisories] == ["202604-03"]
    assert sorted(str(error.path) for error in errors) == sorted(invalid)


@pytest.mark.parametrize("directory", ["empty", "missing"])
def test_requires_advisories(tmp_path: Path, directory: str) -> None:
    (tmp_path / "empty").mkdir()
    with pytest.raises(FileNotFoundError):
        load_dir(tmp_path / directory)


@pytest.mark.parametrize(
    ("arch", "expected"),
    [("", True), ("*", True), ("amd64 x86", True), ("~amd64", True), ("x86", False)],
)
def test_matches_arch(arch: str, expected: bool) -> None:
    assert AffectedPackage("a/b", arch).matches_arch("amd64") is expected
