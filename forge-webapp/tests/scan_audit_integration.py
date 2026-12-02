"""Exercise the CLI report and the web sync API against a local Auth fixture."""
import base64
import json
import os
from pathlib import Path
import signal
import subprocess
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.error import HTTPError
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[2]
PORT = os.environ.get("FORGE_TEST_PORT", "38765")
BASE = f"http://127.0.0.1:{PORT}"
ORIGIN = BASE
USER = {
    "id": "11111111-1111-4111-8111-111111111111",
    "email": "forge-ci@example.test",
    "email_confirmed_at": "2026-12-02T00:00:00Z",
    "aud": "authenticated",
}


def encode_json(value):
    return base64.urlsafe_b64encode(json.dumps(value).encode()).rstrip(b"=").decode()


class SupabaseFixture(BaseHTTPRequestHandler):
    rows = {}
    unavailable = False

    def reply(self, result, status=200):
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(result).encode())

    def do_GET(self):
        if self.path == "/auth/v1/user" and self.headers.get("Authorization") == "Bearer " + self.server.token:
            self.reply(USER)
        elif self.path.startswith("/rest/v1/forge_scan_audit") and self.headers.get("Authorization") == "Bearer " + self.server.token:
            self.reply(list(self.rows.values()))
        else:
            self.reply({"message": "unauthorized"}, 401)

    def do_POST(self):
        if not self.path.startswith("/rest/v1/forge_scan_audit?") or (
            self.headers.get("Authorization") != "Bearer " + self.server.token
        ):
            self.reply({}, 401)
            return
        if self.unavailable:
            self.reply({"message": "offline"}, 503)
            return
        if "resolution=ignore-duplicates" not in self.headers.get("Prefer", ""):
            self.reply({"message": "missing duplicate protection"}, 400)
            return
        for row in json.loads(self.rfile.read(int(self.headers["Content-Length"]))):
            self.rows.setdefault(row["scan_id"], row)
        self.reply([], 201)

    def log_message(self, *_args):
        pass


class AuditIntegration(unittest.TestCase):
    def test_authenticated_sync_is_private_and_retry_safe(self):
        with HTTPServer(("127.0.0.1", 0), SupabaseFixture) as auth, tempfile.TemporaryDirectory() as work:
            SupabaseFixture.rows = {}
            SupabaseFixture.unavailable = False
            auth_url = f"http://127.0.0.1:{auth.server_port}"
            token_header = encode_json({"alg": "HS256", "typ": "JWT"})
            token_claims = encode_json({"sub": USER["id"], "exp": int(time.time()) + 3600})
            auth.token = f"{token_header}.{token_claims}.Zml4dHVyZQ"
            thread = threading.Thread(target=auth.serve_forever, daemon=True)
            thread.start()
            try:
                self.verify_sync(Path(work), auth_url, auth.token)
            finally:
                auth.shutdown()
                thread.join()

    def verify_sync(self, work, auth_url, token):
        forge = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")).resolve() / "debug/forge"
        fixtures = ROOT / "forge-cli/tests/fixtures"
        for fixture in ["vulnerable_app", "secure_app"]:
            subprocess.run([forge, "scan", fixtures / fixture, "--json"],
                           cwd=work, check=True, stdout=subprocess.DEVNULL)
        report_dir = work / ".forge"
        (report_dir / "account.json").write_text(json.dumps({"user_id": USER["id"], "provider": auth_url}))
        queue = report_dir / "scan-audit"
        original = {entry.name: entry.read_bytes() for entry in queue.iterdir()}
        self.assertEqual(len(original), 2)
        settings = dict(os.environ, NEXT_PUBLIC_SUPABASE_URL=auth_url,
                        NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY="fixture-key",
                        SUPABASE_URL=auth_url,
                        SUPABASE_PUBLISHABLE_KEY="fixture-key",
                        FORGE_WEB_ORIGIN=BASE, FORGE_REPORT_DIR=str(report_dir),
                        NEXT_TELEMETRY_DISABLED="1")
        webapp = Path(os.environ.get("FORGE_TEST_WEBAPP", ROOT / "forge-webapp"))
        with tempfile.TemporaryFile() as log:
            server = subprocess.Popen(
                ["node", "node_modules/next/dist/bin/next", "start", "--hostname", "127.0.0.1", "--port", PORT],
                cwd=webapp, env=settings, stdout=log, stderr=log, start_new_session=True,
            )
            try:
                self.wait_for_server(server)
                self.check_requests(token, original, queue)
            except Exception:
                log.seek(0)
                print(log.read().decode())
                raise
            finally:
                if server.poll() is None:
                    os.killpg(server.pid, signal.SIGTERM)
                    server.wait(timeout=10)

    def wait_for_server(self, server):
        for _ in range(40):
            if server.poll() is not None:
                self.fail("Next.js exited before becoming ready")
            try:
                with urlopen(BASE + "/ready", timeout=1):
                    return
            except OSError:
                time.sleep(.25)
        self.fail("Next.js did not become ready")

    def check_requests(self, token, original, queue):
        session = encode_json({
            "access_token": token, "refresh_token": "fixture-refresh",
            "token_type": "bearer", "expires_at": int(time.time()) + 3600,
            "user": USER,
        })
        cookie = "sb-127-auth-token=base64-" + session

        def sync(origin=ORIGIN, authenticated=True):
            headers = {"Origin": origin}
            if authenticated:
                headers["Cookie"] = cookie
            with urlopen(Request(BASE + "/api/scan-audit", data=b"", headers=headers), timeout=10) as response:
                return json.load(response)

        for options, status in [({"authenticated": False}, 401), ({"origin": "https://example.test"}, 403)]:
            with self.assertRaises(HTTPError) as error:
                sync(**options)
            self.assertEqual(error.exception.code, status)
            error.exception.close()
        SupabaseFixture.unavailable = True
        with self.assertRaises(HTTPError) as error:
            sync()
        self.assertEqual(error.exception.code, 503)
        error.exception.close()
        self.assertEqual(len(list(queue.iterdir())), 2)
        SupabaseFixture.unavailable = False
        self.assertEqual(sync(), {"count": 2, "more": False})
        self.assertFalse(list(queue.iterdir()))
        for name, data in original.items():
            (queue / name).write_bytes(data)
        self.assertEqual(sync(), {"count": 2, "more": False})
        rows = list(SupabaseFixture.rows.values())
        self.assertEqual(sorted(row["high"] for row in rows), [0, 2])
        self.assertEqual(len({row["project_id"] for row in rows}), 1)
        allowed = {"owner_id", "scan_id", "project_id", "completed_at_ms", "files_scanned",
                   "files_skipped", "parse_errors", "critical", "high", "medium", "low", "info",
                   "project_name", "tests_run", "health_status", "risk_score", "risk_grade"}
        self.assertTrue(all(set(row) == allowed and row["owner_id"] == USER["id"] for row in rows))
        self.assertEqual(sorted(row["project_name"] for row in rows), ["secure_app", "vulnerable_app"])
        self.assertEqual(sorted(row["health_status"] for row in rows), ["Improvement Needed", "Launch Ready"])

        project_id = rows[0]["project_id"]
        with urlopen(Request(f"{BASE}/api/projects/{project_id}/download", headers={"Cookie": cookie}), timeout=10) as dl:
            self.assertIn("attachment; filename=", dl.headers.get("Content-Disposition", ""))
            bundle = json.load(dl)
            self.assertEqual(bundle["project_id"], project_id)
            self.assertIn("local_latest_scan", bundle)
            self.assertIn("local_recent_test_runs", bundle)


if __name__ == "__main__":
    unittest.main()
