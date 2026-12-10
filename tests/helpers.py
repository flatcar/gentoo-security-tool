import json
import threading
from collections.abc import Callable, Iterable
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from gentoo_security_tool.bugzilla import client
from gentoo_security_tool.bugzilla.snapshot import (
    COMPONENT,
    DEFAULT_BASE_URL,
    PRODUCT,
    Bug,
    Snapshot,
)
from gentoo_security_tool.sbom import Package, ebuild_purl

DATA = Path(__file__).parent / "data"


def make_package(name: str, version: str = "1.0") -> Package:
    return Package(
        name=name,
        version=version,
        purl=f"{ebuild_purl(name)}@{version}",
        spdx_id=f"SPDXRef-{name.replace('/', '-')}",
    )


def make_bug(
    bug_id: int, summary: str, *aliases: str, dupe_of: int | None = None
) -> Bug:
    return Bug(
        id=bug_id,
        alias=aliases,
        summary=summary,
        product=PRODUCT,
        component=COMPONENT,
        last_change_time=datetime(2026, 12, 1, tzinfo=UTC),
        dupe_of=dupe_of,
    )


def make_snapshot(*bugs: Bug, base_url: str = DEFAULT_BASE_URL) -> Snapshot:
    return Snapshot(
        base_url=base_url,
        packages=("dev-libs/openssl",),
        fetched_at=datetime.now(UTC),
        bugs=bugs,
    )


# None drops the connection; an iterable body is streamed chunk by chunk.
Response = tuple[int, dict[str, str], bytes | Iterable[bytes]] | None
Handler = Callable[[int, dict[str, list[str]]], Response]

EMPTY: Response = (200, {}, b'{"bugs":[]}')


def page(*bugs: Any) -> Response:
    return 200, {}, json.dumps({"bugs": [bug.to_json() for bug in bugs]}).encode()


class Server:
    def __init__(self, handler: Handler) -> None:
        self.requests: list[str] = []
        server = self

        class RequestHandler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                server.requests.append(self.path)
                response = handler(
                    len(server.requests), parse_qs(urlsplit(self.path).query)
                )
                if response is None:
                    self.close_connection = True
                    self.connection.close()
                    return
                status, headers, body = response
                self.send_response(status)
                for name, value in headers.items():
                    self.send_header(name, value)
                if isinstance(body, bytes):
                    self.send_header("Content-Length", str(len(body)))
                    body = [body]
                self.end_headers()
                try:
                    for chunk in body:
                        self.wfile.write(chunk)
                        self.wfile.flush()
                except OSError:
                    pass

            def log_message(self, *args: Any) -> None:
                pass

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), RequestHandler)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def fetch(self, names: list[str], **kwargs: Any) -> Any:
        return client.fetch(names, self.url, pause=kwargs.pop("pause", 0), **kwargs)
