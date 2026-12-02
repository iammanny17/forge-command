"""Serve the Forge fixture demo on IPv4 loopback."""
import argparse
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import subprocess

REPO = Path(__file__).resolve().parents[3]
CLI = REPO / "forge-cli"
FIXTURES = {
    "/api/scan/vulnerable": "tests/fixtures/vulnerable_app",
    "/api/scan/secure": "tests/fixtures/secure_app",
}


class DemoHandler(BaseHTTPRequestHandler):
    def respond(self, status, content_type, body):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        port = self.server.server_port
        if self.headers.get("Host") not in {f"127.0.0.1:{port}", f"localhost:{port}"}:
            self.send_error(403)
            return
        if self.path == "/":
            page = Path(__file__).with_name("index.html").read_bytes()
            self.respond(200, "text/html; charset=utf-8", page)
            return
        fixture = FIXTURES.get(self.path)
        if fixture is None:
            self.send_error(404)
            return
        try:
            scan = subprocess.run(
                [self.server.forge, "--config", ".forgec.yaml", "run", "scan", fixture, "--json"],
                cwd=CLI, capture_output=True, check=True, timeout=10,
            )
            body = json.dumps(json.loads(scan.stdout)).encode()
        except (OSError, ValueError, subprocess.SubprocessError):
            self.respond(500, "application/json", b'{"error":"Forge could not complete the scan."}')
            return
        self.respond(200, "application/json", body)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--forge", type=Path, default=REPO / "target/debug/forge")
    args = parser.parse_args()
    forge = args.forge.resolve()
    if not forge.is_file() or not os.access(forge, os.X_OK):
        parser.error("Build Forge with cargo build --locked, or pass its executable with --forge.")
    with HTTPServer(("127.0.0.1", args.port), DemoHandler) as server:
        server.forge = forge
        print(f"http://127.0.0.1:{server.server_port}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
