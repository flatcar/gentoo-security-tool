import json
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest
from helpers import Handler, Server, make_package


@pytest.fixture
def write_sbom(tmp_path: Path) -> Callable[..., Path]:
    """Write an SPDX SBOM holding the given (name, version) ebuild packages."""

    def write(*packages: tuple[str, str], name: str = "flatcar-test") -> Path:
        path = tmp_path / f"{name}.spdx.json"
        document = {
            "spdxVersion": "SPDX-2.3",
            "name": name,
            "packages": [
                {
                    "SPDXID": make_package(n, v).spdx_id,
                    "name": n.split("/")[1],
                    "versionInfo": v,
                    "externalRefs": [
                        {
                            "referenceType": "purl",
                            "referenceLocator": make_package(n, v).purl,
                        }
                    ],
                }
                for n, v in packages
            ],
        }
        path.write_text(json.dumps(document))
        return path

    return write


@pytest.fixture
def serve() -> Iterator[Callable[[Handler], Server]]:
    servers: list[Server] = []

    def start(handler: Handler) -> Server:
        servers.append(Server(handler))
        return servers[-1]

    yield start
    for server in servers:
        server.httpd.shutdown()
        server.httpd.server_close()
