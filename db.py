"""SQLite storage, deduplication, analytics, and export engine for ThreatPulse."""

from __future__ import annotations

import json
import sqlite3
from collections import Counter
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

DEFAULT_DB_PATH = Path(__file__).resolve().parent / "data" / "threatpulse.db"

# Approximate lat/lon centroids for interactive SVG world map pins (ISO-2 codes)
COUNTRY_COORDS: dict[str, tuple[str, float, float]] = {
    "US": ("United States", 39.8, -98.5),
    "CA": ("Canada", 56.1, -106.3),
    "MX": ("Mexico", 23.6, -102.5),
    "BR": ("Brazil", -14.2, -51.9),
    "AR": ("Argentina", -38.4, -63.6),
    "CO": ("Colombia", 4.6, -74.1),
    "CL": ("Chile", -35.7, -71.5),
    "PE": ("Peru", -9.2, -75.0),
    "GB": ("United Kingdom", 54.0, -2.5),
    "UK": ("United Kingdom", 54.0, -2.5),
    "DE": ("Germany", 51.2, 10.4),
    "FR": ("France", 46.2, 2.2),
    "IT": ("Italy", 41.9, 12.6),
    "ES": ("Spain", 40.5, -3.7),
    "NL": ("Netherlands", 52.1, 5.3),
    "BE": ("Belgium", 50.5, 4.5),
    "CH": ("Switzerland", 46.8, 8.2),
    "SE": ("Sweden", 60.1, 18.6),
    "NO": ("Norway", 60.5, 8.5),
    "FI": ("Finland", 61.9, 25.7),
    "PL": ("Poland", 51.9, 19.1),
    "PT": ("Portugal", 39.4, -8.2),
    "IE": ("Ireland", 53.1, -7.7),
    "AT": ("Austria", 47.5, 14.6),
    "RO": ("Romania", 45.9, 25.0),
    "CZ": ("Czechia", 49.8, 15.5),
    "UA": ("Ukraine", 48.4, 31.2),
    "RU": ("Russia", 61.5, 105.3),
    "TR": ("Turkey", 38.9, 35.2),
    "IL": ("Israel", 31.0, 34.8),
    "AE": ("United Arab Emirates", 23.4, 53.8),
    "SA": ("Saudi Arabia", 23.9, 45.1),
    "ZA": ("South Africa", -30.6, 22.9),
    "EG": ("Egypt", 26.8, 30.8),
    "NG": ("Nigeria", 9.1, 8.7),
    "IN": ("India", 20.6, 78.9),
    "CN": ("China", 35.9, 104.2),
    "JP": ("Japan", 36.2, 138.3),
    "KR": ("South Korea", 35.9, 127.8),
    "TW": ("Taiwan", 23.7, 121.0),
    "SG": ("Singapore", 1.35, 103.8),
    "TH": ("Thailand", 15.9, 100.9),
    "VN": ("Vietnam", 14.1, 108.3),
    "ID": ("Indonesia", -0.8, 113.9),
    "PH": ("Philippines", 12.9, 121.8),
    "MY": ("Malaysia", 4.2, 101.9),
    "PK": ("Pakistan", 30.4, 69.3),
    "AU": ("Australia", -25.3, 133.8),
    "NZ": ("New Zealand", -40.9, 174.9),
    "MN": ("Mongolia", 46.9, 103.8),
    "LU": ("Luxembourg", 49.8, 6.1),
    "DK": ("Denmark", 56.3, 9.5),
    "HU": ("Hungary", 47.2, 19.5),
    "GR": ("Greece", 39.1, 21.8),
    "BG": ("Bulgaria", 42.7, 25.5),
    "SK": ("Slovakia", 48.7, 19.7),
    "HR": ("Croatia", 45.1, 15.2),
    "RS": ("Serbia", 44.0, 21.0),
    "EE": ("Estonia", 58.6, 25.0),
    "LV": ("Latvia", 56.9, 24.6),
    "LT": ("Lithuania", 55.2, 23.9),
    "HK": ("Hong Kong", 22.3, 114.2),
    "QA": ("Qatar", 25.4, 51.2),
    "KW": ("Kuwait", 29.3, 47.5),
    "KE": ("Kenya", -0.02, 37.9),
    "MA": ("Morocco", 31.8, -7.1),
    "BD": ("Bangladesh", 23.7, 90.4),
    "LK": ("Sri Lanka", 7.9, 80.8),
    "EC": ("Ecuador", -1.8, -78.2),
    "CR": ("Costa Rica", 9.7, -83.8),
    "PA": ("Panama", 8.5, -80.8),
    "UY": ("Uruguay", -32.5, -55.8),
    "VE": ("Venezuela", 6.4, -66.6),
}


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@contextmanager
def get_conn(db_path: Path | str = DEFAULT_DB_PATH) -> Iterator[sqlite3.Connection]:
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db(db_path: Path | str = DEFAULT_DB_PATH) -> None:
    with get_conn(db_path) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS events (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                uid           TEXT    NOT NULL UNIQUE,
                category      TEXT    NOT NULL,   -- kev | cve | ransomware | news
                title         TEXT    NOT NULL,
                summary       TEXT    NOT NULL DEFAULT '',
                severity      TEXT    NOT NULL DEFAULT 'INFO', -- CRITICAL | HIGH | MEDIUM | LOW | INFO
                source        TEXT    NOT NULL,
                url           TEXT    NOT NULL DEFAULT '',
                country       TEXT    NOT NULL DEFAULT '',
                actor_group   TEXT    NOT NULL DEFAULT '',
                cve_id        TEXT    NOT NULL DEFAULT '',
                vendor        TEXT    NOT NULL DEFAULT '',
                cvss          REAL,
                is_demo       INTEGER NOT NULL DEFAULT 0,
                published_at  TEXT    NOT NULL,
                meta_json     TEXT    NOT NULL DEFAULT '{}',
                ingested_at   TEXT    NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_events_cat_time
                ON events (category, published_at DESC);
            CREATE INDEX IF NOT EXISTS idx_events_time
                ON events (published_at DESC);

            CREATE TABLE IF NOT EXISTS source_status (
                source        TEXT PRIMARY KEY,
                category      TEXT NOT NULL,
                ok            INTEGER NOT NULL DEFAULT 0,
                item_count    INTEGER NOT NULL DEFAULT 0,
                last_checked  TEXT NOT NULL,
                error         TEXT NOT NULL DEFAULT ''
            );

            CREATE TABLE IF NOT EXISTS watchlist (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                keyword     TEXT    NOT NULL UNIQUE,
                created_at  TEXT    NOT NULL
            );
            """
        )
        # Safe additive migration for existing ThreatPulse DBs
        cols = {
            row["name"]
            for row in conn.execute("PRAGMA table_info(events)").fetchall()
        }
        if "epss" not in cols:
            conn.execute("ALTER TABLE events ADD COLUMN epss REAL")
        if "epss_percentile" not in cols:
            conn.execute("ALTER TABLE events ADD COLUMN epss_percentile REAL")


def upsert_events(
    events: list[dict[str, Any]], db_path: Path | str = DEFAULT_DB_PATH
) -> int:
    init_db(db_path)
    now = utc_now()
    inserted = 0
    with get_conn(db_path) as conn:
        for e in events:
            cur = conn.execute(
                """
                INSERT OR IGNORE INTO events (
                    uid, category, title, summary, severity, source, url,
                    country, actor_group, cve_id, vendor, cvss, is_demo,
                    published_at, meta_json, ingested_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(e["uid"]),
                    str(e["category"]),
                    str(e["title"])[:260],
                    str(e.get("summary", ""))[:1200],
                    str(e.get("severity", "INFO")).upper(),
                    str(e["source"]),
                    str(e.get("url", "")),
                    str(e.get("country", "")).upper()[:4],
                    str(e.get("actor_group", ""))[:80],
                    str(e.get("cve_id", ""))[:40],
                    str(e.get("vendor", ""))[:100],
                    e.get("cvss"),
                    1 if e.get("is_demo") else 0,
                    str(e.get("published_at") or now),
                    json.dumps(e.get("meta", {})),
                    now,
                ),
            )
            inserted += cur.rowcount
    return inserted


def record_source_status(
    source: str,
    category: str,
    *,
    ok: bool,
    item_count: int,
    error: str = "",
    db_path: Path | str = DEFAULT_DB_PATH,
) -> None:
    init_db(db_path)
    with get_conn(db_path) as conn:
        conn.execute(
            """
            INSERT INTO source_status (source, category, ok, item_count, last_checked, error)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(source) DO UPDATE SET
                category = excluded.category,
                ok = excluded.ok,
                item_count = excluded.item_count,
                last_checked = excluded.last_checked,
                error = excluded.error
            """,
            (source, category, 1 if ok else 0, int(item_count), utc_now(), error[:300]),
        )


def clear_demo_events(db_path: Path | str = DEFAULT_DB_PATH) -> int:
    init_db(db_path)
    with get_conn(db_path) as conn:
        cur = conn.execute("DELETE FROM events WHERE is_demo = 1")
        return cur.rowcount


def list_all_cves(db_path: Path | str = DEFAULT_DB_PATH) -> list[str]:
    init_db(db_path)
    with get_conn(db_path) as conn:
        rows = conn.execute(
            "SELECT DISTINCT cve_id FROM events WHERE cve_id LIKE 'CVE-%' ORDER BY published_at DESC LIMIT 100"
        ).fetchall()
    return [str(r["cve_id"]) for r in rows]


def update_epss_scores(
    scores: dict[str, tuple[float, float]], db_path: Path | str = DEFAULT_DB_PATH
) -> int:
    """Update EPSS probability & percentile for CVEs in SQLite."""
    if not scores:
        return 0
    init_db(db_path)
    updated = 0
    with get_conn(db_path) as conn:
        for cve_id, (epss_val, pct_val) in scores.items():
            cur = conn.execute(
                "UPDATE events SET epss = ?, epss_percentile = ? WHERE UPPER(cve_id) = UPPER(?)",
                (float(epss_val), float(pct_val), cve_id),
            )
            updated += cur.rowcount
    return updated


def add_watch_keyword(keyword: str, db_path: Path | str = DEFAULT_DB_PATH) -> dict[str, Any]:
    cleaned = keyword.strip()[:60]
    if not cleaned:
        raise ValueError("Keyword cannot be empty.")
    init_db(db_path)
    with get_conn(db_path) as conn:
        conn.execute(
            "INSERT OR IGNORE INTO watchlist (keyword, created_at) VALUES (?, ?)",
            (cleaned, utc_now()),
        )
        row = conn.execute(
            "SELECT id, keyword, created_at FROM watchlist WHERE keyword = ?",
            (cleaned,),
        ).fetchone()
    return dict(row)


def list_watchlist(db_path: Path | str = DEFAULT_DB_PATH) -> list[dict[str, Any]]:
    init_db(db_path)
    with get_conn(db_path) as conn:
        rows = conn.execute(
            "SELECT id, keyword, created_at FROM watchlist ORDER BY id DESC"
        ).fetchall()
    return [dict(r) for r in rows]


def delete_watch_keyword(item_id: int, db_path: Path | str = DEFAULT_DB_PATH) -> bool:
    init_db(db_path)
    with get_conn(db_path) as conn:
        cur = conn.execute("DELETE FROM watchlist WHERE id = ?", (int(item_id),))
        return cur.rowcount > 0


def list_events(
    *,
    category: str | None = None,
    severity: str | None = None,
    country: str | None = None,
    query: str | None = None,
    limit: int = 120,
    db_path: Path | str = DEFAULT_DB_PATH,
) -> list[dict[str, Any]]:
    init_db(db_path)
    clauses: list[str] = []
    params: list[Any] = []

    if category and category != "all":
        clauses.append("category = ?")
        params.append(category.lower())
    if severity and severity != "all":
        clauses.append("severity = ?")
        params.append(severity.upper())
    if country and country != "all":
        clauses.append("country = ?")
        params.append(country.upper())
    if query and query.strip():
        like = f"%{query.strip()}%"
        clauses.append(
            "(title LIKE ? OR summary LIKE ? OR cve_id LIKE ? OR actor_group LIKE ? OR vendor LIKE ? OR source LIKE ?)"
        )
        params.extend([like, like, like, like, like, like])

    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    safe_limit = max(1, min(int(limit), 500))
    params.append(safe_limit)

    with get_conn(db_path) as conn:
        rows = conn.execute(
            f"SELECT * FROM events {where} ORDER BY published_at DESC, id DESC LIMIT ?",
            params,
        ).fetchall()

    results = []
    for r in rows:
        item = dict(r)
        item["is_demo"] = bool(item["is_demo"])
        item["meta"] = json.loads(item.pop("meta_json", "{}"))
        results.append(item)
    return results


def list_sources(db_path: Path | str = DEFAULT_DB_PATH) -> list[dict[str, Any]]:
    init_db(db_path)
    with get_conn(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM source_status ORDER BY category, source"
        ).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["ok"] = bool(d["ok"])
        out.append(d)
    return out


def build_overview(db_path: Path | str = DEFAULT_DB_PATH) -> dict[str, Any]:
    events = list_events(limit=500, db_path=db_path)
    sources = list_sources(db_path=db_path)
    watchlist = list_watchlist(db_path=db_path)
    watch_terms = [w["keyword"].lower() for w in watchlist]

    cat_counts = Counter(e["category"] for e in events)
    sev_counts = Counter(e["severity"] for e in events)
    country_counts = Counter(e["country"] for e in events if e["country"])
    group_counts = Counter(e["actor_group"] for e in events if e["actor_group"])
    vendor_counts = Counter(e["vendor"] for e in events if e["vendor"])
    sector_counts: Counter[str] = Counter()
    for e in events:
        sector = str(e.get("meta", {}).get("sector", "")).strip()
        if sector and sector.lower() not in ("not found", "unknown", "n/a"):
            sector_counts[sector] += 1

    # Count watchlist matches across events
    watch_matches = 0
    if watch_terms:
        for e in events:
            hay = f"{e['title']} {e['summary']} {e['cve_id']} {e['vendor']} {e['actor_group']} {e['country']}".lower()
            if any(t in hay for t in watch_terms):
                watch_matches += 1

    def _points_from(subset: list[dict[str, Any]]) -> list[dict[str, Any]]:
        cc = Counter(e["country"] for e in subset if e["country"])
        pts = []
        for code, count in cc.most_common(45):
            info = COUNTRY_COORDS.get(code)
            if not info:
                continue
            name, lat, lon = info
            pts.append({"code": code, "name": name, "lat": lat, "lon": lon, "count": count})
        return pts

    map_points = _points_from(events)
    map_points_rw = _points_from([e for e in events if e["category"] == "ransomware"])
    map_points_crit = _points_from([e for e in events if e["severity"] in ("CRITICAL", "HIGH")])

    # Daily trend (last 14 buckets)
    day_counts = Counter(e["published_at"][:10] for e in events if len(e["published_at"]) >= 10)
    timeline = [
        {"date": d, "count": day_counts[d]} for d in sorted(day_counts.keys())[-14:]
    ]

    demo_mode = bool(events) and all(e["is_demo"] for e in events)
    has_demo = any(e["is_demo"] for e in events)

    return {
        "generated_at": utc_now(),
        "demo_mode": demo_mode,
        "has_demo": has_demo,
        "kpis": {
            "total": len(events),
            "kev": cat_counts.get("kev", 0),
            "cve": cat_counts.get("cve", 0),
            "ransomware": cat_counts.get("ransomware", 0),
            "news": cat_counts.get("news", 0),
            "critical_high": sev_counts.get("CRITICAL", 0) + sev_counts.get("HIGH", 0),
            "countries": len(country_counts),
            "watch_matches": watch_matches,
            "epss_high": sum(1 for e in events if (e.get("epss") or 0) >= 0.5),
        },
        "severity_breakdown": {
            "CRITICAL": sev_counts.get("CRITICAL", 0),
            "HIGH": sev_counts.get("HIGH", 0),
            "MEDIUM": sev_counts.get("MEDIUM", 0),
            "LOW": sev_counts.get("LOW", 0),
            "INFO": sev_counts.get("INFO", 0),
        },
        "top_groups": [
            {"name": name, "count": cnt} for name, cnt in group_counts.most_common(8)
        ],
        "top_sectors": [
            {"name": name, "count": cnt} for name, cnt in sector_counts.most_common(6)
        ],
        "top_vendors": [
            {"name": name, "count": cnt} for name, cnt in vendor_counts.most_common(6)
        ],
        "watchlist": watchlist,
        "map_points": map_points,
        "map_points_ransomware": map_points_rw,
        "map_points_critical": map_points_crit,
        "timeline": timeline,
        "sources": sources,
    }


def export_markdown(db_path: Path | str = DEFAULT_DB_PATH) -> str:
    ov = build_overview(db_path=db_path)
    events = list_events(limit=60, db_path=db_path)
    lines = [
        "# ThreatPulse — Cyber Threat Intelligence Brief",
        "",
        f"- **Generated:** {ov['generated_at']}",
        f"- **Total Tracked Events:** {ov['kpis']['total']}",
        f"- **CISA KEV:** {ov['kpis']['kev']} | **CVEs:** {ov['kpis']['cve']} | **Ransomware:** {ov['kpis']['ransomware']} | **News:** {ov['kpis']['news']}",
        f"- **Mode:** {'Offline Demo Snapshot' if ov['demo_mode'] else 'Live Public Feeds'}",
        "",
    ]
    if ov["top_groups"]:
        lines.append("## Top Active Ransomware Groups")
        for g in ov["top_groups"][:5]:
            lines.append(f"- **{g['name']}**: {g['count']} claim(s)")
        lines.append("")

    lines.append("## Latest High-Priority Events")
    for e in events[:30]:
        tag = f"[{e['severity']}] [{e['category'].upper()}]"
        extra = f" ({e['country']})" if e["country"] else ""
        lines.append(f"- {tag} **{e['title']}**{extra} — {e['source']} ({e['published_at'][:10]})")
    return "\n".join(lines).rstrip() + "\n"


def seed_demo_data(db_path: Path | str = DEFAULT_DB_PATH) -> int:
    """Insert clearly marked offline sample threat events for instant preview."""
    demo_events = [
        {
            "uid": "demo-kev-1",
            "category": "kev",
            "title": "[DEMO] CVE-2026-0001 — Edge VPN Appliance Auth Bypass",
            "summary": "Sample CISA KEV entry demonstrating how actively exploited vulnerabilities appear in ThreatPulse.",
            "severity": "CRITICAL",
            "source": "CISA KEV (Demo)",
            "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
            "cve_id": "CVE-2026-0001",
            "vendor": "ExampleNet",
            "cvss": 9.8,
            "country": "US",
            "is_demo": True,
            "published_at": "2026-12-26T06:00:00Z",
            "meta": {"knownRansomwareCampaignUse": "Known", "dueDate": "2027-01-09"},
        },
        {
            "uid": "demo-kev-2",
            "category": "kev",
            "title": "[DEMO] CVE-2026-0042 — Enterprise Web Mail XSS-to-RCE Chain",
            "summary": "Sample actively exploited bug with remediation guidance and vendor tracking.",
            "severity": "HIGH",
            "source": "CISA KEV (Demo)",
            "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
            "cve_id": "CVE-2026-0042",
            "vendor": "MailCorp",
            "cvss": 8.6,
            "country": "DE",
            "is_demo": True,
            "published_at": "2026-12-25T15:20:00Z",
            "meta": {"knownRansomwareCampaignUse": "Unknown"},
        },
        {
            "uid": "demo-rw-1",
            "category": "ransomware",
            "title": "[DEMO] LockGroup claims regional logistics provider",
            "summary": "Simulated ransomware claim record showing country mapping and actor counts.",
            "severity": "HIGH",
            "source": "Ransomware.live (Demo)",
            "url": "https://www.ransomware.live/",
            "country": "US",
            "actor_group": "LockGroup",
            "is_demo": True,
            "published_at": "2026-12-26T07:10:00Z",
        },
        {
            "uid": "demo-rw-2",
            "category": "ransomware",
            "title": "[DEMO] AkiraSample claims manufacturing firm in Germany",
            "summary": "Simulated extortion listing for offline dashboard testing.",
            "severity": "HIGH",
            "source": "Ransomware.live (Demo)",
            "url": "https://www.ransomware.live/",
            "country": "DE",
            "actor_group": "AkiraSample",
            "is_demo": True,
            "published_at": "2026-12-26T04:40:00Z",
        },
        {
            "uid": "demo-rw-3",
            "category": "ransomware",
            "title": "[DEMO] NovaLeak claims healthcare clinic in India",
            "summary": "Simulated victim country pin on the threat map.",
            "severity": "CRITICAL",
            "source": "Ransomware.live (Demo)",
            "url": "https://www.ransomware.live/",
            "country": "IN",
            "actor_group": "NovaLeak",
            "is_demo": True,
            "published_at": "2026-12-25T21:15:00Z",
        },
        {
            "uid": "demo-rw-4",
            "category": "ransomware",
            "title": "[DEMO] LockGroup claims retail supplier in United Kingdom",
            "summary": "Simulated multi-region campaign correlation sample.",
            "severity": "HIGH",
            "source": "Ransomware.live (Demo)",
            "url": "https://www.ransomware.live/",
            "country": "GB",
            "actor_group": "LockGroup",
            "is_demo": True,
            "published_at": "2026-12-25T18:05:00Z",
        },
        {
            "uid": "demo-rw-5",
            "category": "ransomware",
            "title": "[DEMO] BlackMesaSim claims telecom vendor in Brazil",
            "summary": "Simulated South America threat activity point.",
            "severity": "HIGH",
            "source": "Ransomware.live (Demo)",
            "url": "https://www.ransomware.live/",
            "country": "BR",
            "actor_group": "BlackMesaSim",
            "is_demo": True,
            "published_at": "2026-12-24T22:30:00Z",
        },
        {
            "uid": "demo-rw-6",
            "category": "ransomware",
            "title": "[DEMO] NovaLeak claims fintech platform in Singapore",
            "summary": "Simulated APAC threat pin for map filtering.",
            "severity": "HIGH",
            "source": "Ransomware.live (Demo)",
            "url": "https://www.ransomware.live/",
            "country": "SG",
            "actor_group": "NovaLeak",
            "is_demo": True,
            "published_at": "2026-12-24T12:15:00Z",
        },
        {
            "uid": "demo-cve-1",
            "category": "cve",
            "title": "[DEMO] CVE-2026-1208 — Cloud Gateway SSRF Vulnerability",
            "summary": "Unauthenticated server-side request forgery allowing internal metadata probing in default configs.",
            "severity": "CRITICAL",
            "source": "CIRCL CVE (Demo)",
            "url": "https://cve.circl.lu/",
            "cve_id": "CVE-2026-1208",
            "vendor": "CloudProxy",
            "cvss": 9.1,
            "country": "AU",
            "is_demo": True,
            "published_at": "2026-12-26T05:10:00Z",
        },
        {
            "uid": "demo-cve-2",
            "category": "cve",
            "title": "[DEMO] CVE-2026-1199 — API Dashboard Broken Object Auth",
            "summary": "Missing tenant scoping on export endpoint permits cross-account reads.",
            "severity": "MEDIUM",
            "source": "CIRCL CVE (Demo)",
            "url": "https://cve.circl.lu/",
            "cve_id": "CVE-2026-1199",
            "vendor": "MetricLab",
            "cvss": 6.5,
            "country": "JP",
            "is_demo": True,
            "published_at": "2026-12-23T11:00:00Z",
        },
        {
            "uid": "demo-news-1",
            "category": "news",
            "title": "[DEMO] Global Cybercrime Roundup: Phishing Kits Targeting SSO Portals",
            "summary": "Sample news feed entry. Click 'Refresh Live Feeds' on your Mac to pull real BleepingComputer, THN, Krebs, CISA KEV, CIRCL CVE, and Ransomware.live data.",
            "severity": "INFO",
            "source": "BleepingComputer (Demo)",
            "url": "https://www.bleepingcomputer.com/",
            "country": "US",
            "is_demo": True,
            "published_at": "2026-12-26T08:00:00Z",
        },
        {
            "uid": "demo-news-2",
            "category": "news",
            "title": "[DEMO] Supply-Chain Campaign Abusing Malicious CI Actions Disclosed",
            "summary": "Sample security advisory headline demonstrating search and category filtering.",
            "severity": "HIGH",
            "source": "The Hacker News (Demo)",
            "url": "https://thehackernews.com/",
            "country": "CA",
            "is_demo": True,
            "published_at": "2026-12-25T10:30:00Z",
        },
    ]
    count = upsert_events(demo_events, db_path=db_path)
    return count
