#!/usr/bin/env python3
"""Generate a free static GitHub Pages bundle in docs/ with live snapshot JSON."""

from __future__ import annotations

import argparse
import json
import shutil
import tempfile
from pathlib import Path

import db
import feeds

ROOT = Path(__file__).resolve().parent
STATIC_DIR = ROOT / "static"
DOCS_DIR = ROOT / "docs"


def export_static(out_dir: Path = DOCS_DIR, *, demo_only: bool = False) -> dict[str, int]:
    out_dir.mkdir(parents=True, exist_ok=True)
    for name in ("index.html", "styles.css", "app.js"):
        shutil.copy2(STATIC_DIR / name, out_dir / name)

    data_dir = out_dir / "data"
    data_dir.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory() as tmp:
        tmp_db = Path(tmp) / "export.db"
        db.init_db(tmp_db)
        if demo_only:
            db.seed_demo_data(db_path=tmp_db)
        else:
            res = feeds.refresh_all_feeds(db_path=tmp_db)
            if not res["ok"]:
                db.seed_demo_data(db_path=tmp_db)

        overview = db.build_overview(db_path=tmp_db)
        events = db.list_events(limit=250, db_path=tmp_db)
        snapshot = {"overview": overview, "events": events}
        (data_dir / "snapshot.json").write_text(json.dumps(snapshot, indent=2), encoding="utf-8")
        return {"events": len(events), "sources": len(overview["sources"])}


def main() -> None:
    parser = argparse.ArgumentParser(description="Export static ThreatPulse site for GitHub Pages")
    parser.add_argument("--demo", action="store_true", help="Export offline demo snapshot")
    args = parser.parse_args()
    stats = export_static(demo_only=args.demo)
    print(f"Exported static bundle to {DOCS_DIR} ({stats['events']} events).")


if __name__ == "__main__":
    main()
