import json
from pathlib import Path

import pytest

from gentoo_security_tool.sbom import SbomError, load_sbom


def test_reads_ebuild_packages_and_decodes_names(tmp_path: Path) -> None:
    path = tmp_path / "sbom.json"
    path.write_text(
        json.dumps(
            {
                "spdxVersion": "SPDX-2.3",
                "name": "release",
                "packages": [
                    {
                        "SPDXID": "SPDXRef-a",
                        "versionInfo": "3.0",
                        "externalRefs": [
                            {
                                "referenceType": "cpe23Type",
                                "referenceLocator": "cpe:2.3:a",
                            },
                            {
                                "referenceType": "purl",
                                "referenceLocator": "pkg:golang/x@1",
                            },
                            {
                                "referenceType": "purl",
                                "referenceLocator": "pkg:ebuild/dev-libs/libsigc%2B%2B@3.0",
                            },
                        ],
                    },
                    {
                        "SPDXID": "SPDXRef-b",
                        "externalRefs": [
                            {
                                "referenceType": "purl",
                                "referenceLocator": "pkg:golang/y@1",
                            }
                        ],
                    },
                ],
            }
        )
    )
    sbom = load_sbom(path)
    assert sbom.name == "release"
    (package,) = sbom.packages
    assert (package.name, package.version, package.purl) == (
        "dev-libs/libsigc++",
        "3.0",
        "pkg:ebuild/dev-libs/libsigc%2B%2B@3.0",
    )


def test_unreadable_files_raise_os_errors(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        load_sbom(tmp_path / "missing.json")


@pytest.mark.parametrize(
    "content",
    [
        "not json",
        "[" * 200_000,
        json.dumps(
            {
                "spdxVersion": "SPDX-2.3",
                "packages": [
                    {
                        "versionInfo": "\ud800",
                        "externalRefs": [
                            {
                                "referenceType": "purl",
                                "referenceLocator": "pkg:ebuild/a/b@1",
                            }
                        ],
                    }
                ],
            }
        ),
        '{"name": "x"}',
        '{"spdxVersion": "SPDX-2.3", "packages": []}',
        '{"spdxVersion": "SPDX-2.3", "packages": ["x"]}',
        '{"spdxVersion": "SPDX-2.3", "packages": {"a": 1}}',
        '{"spdxVersion": "SPDX-2.3", "packages": [{"externalRefs": ["x"]}]}',
        '{"spdxVersion": "SPDX-2.3", "packages": [{"externalRefs": {"a": 1}}]}',
    ],
)
def test_rejects_unusable_documents(tmp_path: Path, content: str) -> None:
    path = tmp_path / "sbom.json"
    path.write_text(content)
    with pytest.raises(SbomError):
        load_sbom(path)
