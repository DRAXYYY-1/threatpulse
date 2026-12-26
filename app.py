#!/usr/bin/env python3
"""ThreatPulse — Local Cyber Threat & Vulnerability Intelligence Dashboard.

Run:
    python3 app.py              # Opens at http://127.0.0.1:8090
    python3 app.py --port 8095  # Custom port
"""

from __future__ import annotations

import argparse
import json
import mimetypes
import threading
import urllib.parse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import db
import feeds

STATIC_DIR = Path(__file__).resolve().parent / "static"
REFRESH_INTERVAL_SECONDS = 15 * 60  # Auto-refresh every 15 minutes
_refresh_lock = threading.Lock()


def _safe_static_path(rel_path: str) -> Path | None:
    cleaned = rel_path.lstrip("/") or "index.html"
    candidate = (STATIC_DIR / cleaned).resolve()
    try:
        candidate.relative_to(STATIC_DIR.resolve())
    except ValueError:
        return None
    if not candidate.is_file():
        return None
    return candidate


def _do_refresh() -> dict[str, Any]:
    with _refresh_lock:
        return feeds.refresh_all_feeds()


def _auto_refresh_loop(stop_event: threading.Event, initial_fetch: bool) -> None:
    if initial_fetch:
        try:
            _do_refresh()
        except Exception as exc:
            print(f"[ThreatPulse] Initial refresh note: {exc}")
    while not stop_event.wait(REFRESH_INTERVAL_SECONDS):
        try:
            _do_refresh()
        except Exception as exc:
            print(f"[ThreatPulse] Background refresh note: {exc}")


class ThreatPulseHandler(BaseHTTPRequestHandler):
    server_version = "ThreatPulse/1.0"

    def log_message(self, format: str, *args: Any) -> None:
        print(f"[ThreatPulse] {self.address_string()} - {format % args}")

    def _send_json(self, payload: Any, status: int = HTTPStatus.OK) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_text(
        self, text: str, *, content_type: str, filename: str | None = None
    ) -> None:
        body = text.encode("utf-8")
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        if filename:
            self.send_header(
                "Content-Disposition", f'attachment; filename="{filename}"'
            )
        self.end_headers()
        self.wfile.write(body)

    def _serve_static(self, path: str) -> None:
        file_path = _safe_static_path(path)
        if not file_path:
            return self._send_json({"error": "Not found"}, status=404)
        mime, _ = mimetypes.guess_type(str(file_path))
        data = file_path.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", mime or "application/octet-stream")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)

        if path == "/api/health":
            return self._send_json({"ok": True, "tool": "ThreatPulse"})

        if path == "/api/overview":
            return self._send_json({"overview": db.build_overview()})

        if path == "/api/watchlist":
            return self._send_json({"watchlist": db.list_watchlist()})

        if path == "/api/events":
            category = qs.get("category", ["all"])[0]
            severity = qs.get("severity", ["all"])[0]
            country = qs.get("country", ["all"])[0]
            query = qs.get("q", [""])[0]
            raw_limit = qs.get("limit", ["150"])[0]
            limit = int(raw_limit) if raw_limit.isdigit() else 150
            events = db.list_events(
                category=category,
                severity=severity,
                country=country,
                query=query,
                limit=limit,
            )
            return self._send_json({"events": events})

        if path == "/api/export":
            fmt = qs.get("format", ["md"])[0].lower()
            if fmt == "json":
                payload = {
                    "overview": db.build_overview(),
                    "events": db.list_events(limit=250),
                }
                return self._send_text(
                    json.dumps(payload, indent=2),
                    content_type="application/json; charset=utf-8",
                    filename="threatpulse-brief.json",
                )
            return self._send_text(
                db.export_markdown(),
                content_type="text/markdown; charset=utf-8",
                filename="threatpulse-brief.md",
            )

        return self._serve_static(path)

    def do_POST(self) -> None:
        path = urllib.parse.urlparse(self.path).path

        if path == "/api/refresh":
            result = _do_refresh()
            return self._send_json(result)

        if path == "/api/demo":
            count = db.seed_demo_data()
            return self._send_json(
                {
                    "ok": True,
                    "inserted": count,
                    "message": "Loaded clearly labeled offline demo events.",
                }
            )

        if path == "/api/watchlist":
            try:
                length = int(self.headers.get("Content-Length", "0") or 0)
                if length <= 0 or length > 4096:
                    raise ValueError("Invalid request body.")
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                item = db.add_watch_keyword(str(body.get("keyword", "")))
                return self._send_json({"ok": True, "item": item}, status=201)
            except ValueError as exc:
                return self._send_json({"error": str(exc)}, status=400)

        return self._send_json({"error": "Not found"}, status=404)

    def do_DELETE(self) -> None:
        path = urllib.parse.urlparse(self.path).path
        if path.startswith("/api/watchlist/"):
            raw_id = path.split("/")[-1]
            if not raw_id.isdigit():
                return self._send_json({"error": "Invalid watchlist ID"}, status=400)
            if not db.delete_watch_keyword(int(raw_id)):
                return self._send_json({"error": "Keyword not found"}, status=404)
            return self._send_json({"ok": True})
        return self._send_json({"error": "Not found"}, status=404)


def main() -> None:
    parser = argparse.ArgumentParser(description="ThreatPulse local SOC dashboard")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8090, help="Bind port (default: 8090)")
    parser.add_argument(
        "--no-initial-fetch",
        action="store_true",
        help="Skip fetching live feeds on startup",
    )
    args = parser.parse_args()

    db.init_db()
    stop_event = threading.Event()
    worker = threading.Thread(
        target=_auto_refresh_loop,
        args=(stop_event, not args.no_initial_fetch),
        daemon=True,
    )
    worker.start()

    server = ThreadingHTTPServer((args.host, args.port), ThreatPulseHandler)
    print(f"ThreatPulse SOC dashboard running at http://{args.host}:{args.port}/")
    print("Local-only bind · Auto-refresh every 15m · Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down ThreatPulse.")
    finally:
        stop_event.set()
        server.server_close()


if __name__ == "__main__":
    main()
