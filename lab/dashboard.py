"""Local dashboard for the lab: phase 1 at /, phase 2 at /phase2.html.

    python lab/dashboard.py            # then open http://127.0.0.1:8080
    python lab/dashboard.py --port 9000

Serves the pages in lab/dashboard/ and a small JSON API that drives
lab/checks.py (phase 1) and lab/checks_phase2.py (phase 2). Standard library only. It listens on 127.0.0.1 and refuses
requests from other pages, because its endpoints start and stop containers.

    GET  /api/status            container states
    POST /api/up | /api/down    start or stop the lab
    POST /api/check/<name>      run one test: tunnel, ip, encryption, tamper
    GET  /api/logs?service=...  live log of vpn-server or vpn-client (Server-Sent Events)

The same routes under /api/p2/ drive phase 2 (its log services: vps,
wireguard-client). Phase 2 never creates or deletes cloud resources.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import threading
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import checks
import checks_phase2

PHASES = {"/api/p2/": checks_phase2, "/api/": checks}  # longest prefix first

STATIC = Path(__file__).resolve().parent / "dashboard"
CONTENT_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
}

# Tests share the containers (and tcpdump files), so only one action runs at a time.
busy = threading.Lock()


class Handler(BaseHTTPRequestHandler):
    server_version = "vpn-lab-dashboard"

    # -- routing ---------------------------------------------------------------------

    def do_GET(self) -> None:
        if not self._trusted():
            return
        url = urlparse(self.path)
        phase, route = self._route(url.path)
        if phase is None:
            self._static(url.path)
        elif route == "status":
            self._json(phase.status())
        elif route == "logs":
            service = parse_qs(url.query).get("service", [phase.LOG_SERVICES[0]])[0]
            if service not in phase.LOG_SERVICES:
                self._json({"error": f"unknown service {service!r}"}, HTTPStatus.BAD_REQUEST)
            else:
                self._stream_logs(phase.log_command(service))
        else:
            self._json({"error": "not found"}, HTTPStatus.NOT_FOUND)

    def do_POST(self) -> None:
        if not self._trusted():
            return
        # A custom header cannot be sent cross-site without a CORS preflight,
        # which this server never approves: other web pages cannot drive the lab.
        if self.headers.get("X-Lab") != "1":
            self._json({"error": "missing X-Lab header"}, HTTPStatus.FORBIDDEN)
            return
        phase, route = self._route(urlparse(self.path).path)
        name = route.removeprefix("check/")
        if phase is None:
            self._json({"error": "not found"}, HTTPStatus.NOT_FOUND)
        elif route == "up":
            self._exclusive(phase.up)
        elif route == "down":
            self._exclusive(phase.down)
        elif route.startswith("check/") and name in phase.CHECKS:
            self._exclusive(lambda: phase.run_check(name))
        else:
            self._json({"error": "not found"}, HTTPStatus.NOT_FOUND)

    # -- helpers ---------------------------------------------------------------------

    @staticmethod
    def _route(path: str):
        """Split /api/p2/check/ip into (checks_phase2, "check/ip"); (None, path) if not an API call."""
        for prefix, phase in PHASES.items():
            if path.startswith(prefix):
                return phase, path.removeprefix(prefix)
        return None, path

    def _trusted(self) -> bool:
        """Only answer requests addressed to this machine (blocks DNS rebinding)."""
        host = (self.headers.get("Host") or "").rsplit(":", 1)[0]
        if host in ("127.0.0.1", "localhost", "[::1]"):
            return True
        self._json({"error": "unexpected Host header"}, HTTPStatus.FORBIDDEN)
        return False

    def _exclusive(self, action) -> None:
        if not busy.acquire(blocking=False):
            self._json({"error": "another action is still running"}, HTTPStatus.CONFLICT)
            return
        try:
            self._json(action())
        except checks.LabError as exc:
            self._json({"error": str(exc)}, HTTPStatus.BAD_GATEWAY)
        finally:
            busy.release()

    def _json(self, payload: dict, status: HTTPStatus = HTTPStatus.OK) -> None:
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _static(self, path: str) -> None:
        file = (STATIC / ("index.html" if path in ("", "/") else path.lstrip("/"))).resolve()
        if not file.is_relative_to(STATIC) or not file.is_file():
            self._json({"error": "not found"}, HTTPStatus.NOT_FOUND)
            return
        body = file.read_bytes()
        self.send_response(HTTPStatus.OK)
        # Fixed types: on Windows, mimetypes reads the registry and may say text/plain for .js.
        content_type = CONTENT_TYPES.get(file.suffix, "application/octet-stream")
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _stream_logs(self, command: list[str]) -> None:
        """Run a log command and forward each line as a Server-Sent Event.

        When the container is not running the command ends at once; the
        browser's EventSource reconnects by itself a few seconds later.
        """
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        proc = subprocess.Popen(
            command, cwd=checks.ROOT, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            text=True, encoding="utf-8", errors="replace",
        )
        try:
            self.wfile.write(b"retry: 3000\n\n")
            for line in proc.stdout:
                self.wfile.write(f"data: {line.rstrip()}\n\n".encode())
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            pass  # the browser closed the page or switched tabs
        finally:
            proc.kill()
            proc.wait()

    def log_message(self, format: str, *args: object) -> None:
        if "/api/logs" not in self.path:  # the log stream would flood the console
            sys.stderr.write(f"{self.address_string()} {format % args}\n")


def main() -> int:
    parser = argparse.ArgumentParser(description="Dashboard for the VPN lab.")
    parser.add_argument("--port", type=int, default=8080, help="default: 8080")
    args = parser.parse_args()

    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    server.daemon_threads = True
    print(f"VPN lab dashboard on http://127.0.0.1:{args.port} (Ctrl+C to stop)", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
