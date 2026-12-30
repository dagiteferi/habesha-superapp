"""Lightweight mock SMS server for local docker compose, matching docs/mocks/sms.md."""

from collections import defaultdict
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading
import time
from urllib.parse import unquote

_lock = threading.Lock()
_inbox = defaultdict(list)
_counter = 0


class Handler(BaseHTTPRequestHandler):
    def _send_json(self, status: int, body: dict) -> None:
        raw = json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        if self.path == "/health":
            self._send_json(200, {"status": "UP"})
            return
        if self.path.startswith("/mock/inbox/"):
            phone = unquote(self.path[len("/mock/inbox/"):])
            with _lock:
                items = list(_inbox.get(phone, []))
            self._send_json(200, {"items": items})
            return
        self._send_json(404, {"error": "not_found"})

    def do_POST(self) -> None:
        global _counter
        if self.path != "/mock/sms/messages":
            self._send_json(404, {"error": "not_found"})
            return
        length = int(self.headers.get("Content-Length", "0"))
        payload = json.loads(self.rfile.read(length) or b"{}")
        to = str(payload.get("to", ""))
        text = str(payload.get("text", ""))

        if to.endswith("0002"):
            self._send_json(200, {"providerRef": "mock-sms-rejected", "status": "rejected"})
            return
        if to.endswith("0003"):
            time.sleep(60)

        with _lock:
            _counter += 1
            ref = f"mock-sms-{_counter:04d}"
            _inbox[to].append({
                "text": text,
                "receivedAt": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            })
        self._send_json(200, {"providerRef": ref, "status": "accepted"})

    def log_message(self, format: str, *args) -> None:
        # Never log phone numbers or OTP message bodies.
        return


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8099), Handler).serve_forever()
