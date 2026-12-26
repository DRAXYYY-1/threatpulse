"""Unit tests for ThreatPulse (DB dedup, analytics, parser, static export, safety)."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import app
import db
import export_static
import feeds


class TestThreatPulse(unittest.TestCase):
    def test_static_path_traversal_blocked(self) -> None:
        self.assertIsNotNone(app._safe_static_path("/index.html"))
        self.assertIsNone(app._safe_static_path("/../app.py"))
        self.assertIsNone(app._safe_static_path("/../../etc/passwd"))

    def test_demo_seed_dedup_and_overview(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "tp.db"
            first = db.seed_demo_data(db_path=db_path)
            second = db.seed_demo_data(db_path=db_path)
            self.assertGreater(first, 5)
            self.assertEqual(second, 0)  # dedup works

            ov = db.build_overview(db_path=db_path)
            self.assertTrue(ov["demo_mode"])
            self.assertEqual(ov["kpis"]["total"], first)
            self.assertGreater(ov["kpis"]["countries"], 3)
            self.assertTrue(len(ov["map_points"]) >= 4)
            self.assertEqual(ov["top_groups"][0]["count"], 2)

            md = db.export_markdown(db_path=db_path)
            self.assertIn("# ThreatPulse", md)
            self.assertIn("LockGroup", md)

            removed = db.clear_demo_events(db_path=db_path)
            self.assertEqual(removed, first)

    def test_severity_inference(self) -> None:
        self.assertEqual(feeds._infer_severity("anything", cvss=9.8), "CRITICAL")
        self.assertEqual(feeds._infer_severity("anything", cvss=7.5), "HIGH")
        self.assertEqual(feeds._infer_severity("anything", cvss=5.0), "MEDIUM")
        self.assertEqual(feeds._infer_severity("New zero-day actively exploited"), "CRITICAL")
        self.assertEqual(feeds._infer_severity("Major data breach reported"), "HIGH")
        self.assertEqual(feeds._infer_severity("Weekly security podcast recap"), "INFO")

    def test_rss_parsing(self) -> None:
        sample_xml = b"""<?xml version="1.0" encoding="UTF-8"?>
        <rss version="2.0"><channel>
          <item>
            <title>Critical RCE CVE-2026-9999 Actively Exploited</title>
            <link>https://example.com/advisory</link>
            <description><![CDATA[<p>Patch immediately.</p>]]></description>
            <pubDate>Fri, 26 Dec 2026 08:00:00 GMT</pubDate>
          </item>
        </channel></rss>"""
        with patch.object(feeds, "_http_get", return_value=sample_xml):
            events, err = feeds.fetch_rss_feed("TestFeed", "https://example.com/rss")
        self.assertEqual(err, "")
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["cve_id"], "CVE-2026-9999")
        self.assertEqual(events[0]["severity"], "CRITICAL")
        self.assertEqual(events[0]["summary"], "Patch immediately.")

    def test_static_export_bundle(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "docs"
            stats = export_static.export_static(out_dir=out_dir, demo_only=True)
            self.assertGreater(stats["events"], 5)
            snap_file = out_dir / "data" / "snapshot.json"
            self.assertTrue(snap_file.is_file())
            self.assertTrue((out_dir / "index.html").is_file())
            data = json.loads(snap_file.read_text(encoding="utf-8"))
            self.assertIn("overview", data)
            self.assertIn("events", data)

    def test_epss_and_watchlist(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "v12.db"
            db.seed_demo_data(db_path=db_path)

            # EPSS enrichment
            updated = db.update_epss_scores({"CVE-2026-0001": (0.942, 0.99)}, db_path=db_path)
            self.assertEqual(updated, 1)
            ov = db.build_overview(db_path=db_path)
            self.assertEqual(ov["kpis"]["epss_high"], 1)

            # Watchlist CRUD & matching
            item = db.add_watch_keyword("LockGroup", db_path=db_path)
            self.assertEqual(item["keyword"], "LockGroup")
            ov2 = db.build_overview(db_path=db_path)
            self.assertEqual(ov2["kpis"]["watch_matches"], 2)
            self.assertTrue(db.delete_watch_keyword(item["id"], db_path=db_path))
            self.assertEqual(len(db.list_watchlist(db_path=db_path)), 0)

        # EPSS parser
        sample_epss = b'{"data":[{"cve":"CVE-2026-0001","epss":"0.8123","percentile":"0.97"}]}'
        with patch.object(feeds, "_http_get", return_value=sample_epss):
            scores, err = feeds.fetch_epss_scores(["CVE-2026-0001"])
        self.assertEqual(err, "")
        self.assertAlmostEqual(scores["CVE-2026-0001"][0], 0.8123)


if __name__ == "__main__":
    unittest.main()
