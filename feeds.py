"""Free, zero-API-key public threat-intelligence feed collectors (stdlib only).

Sources:
1. CISA Known Exploited Vulnerabilities (KEV) JSON
2. Latest CVEs via CIRCL CVE Search public API
3. Recent Ransomware Claims via Ransomware.live public API
4. Cybercrime & Breach News RSS/Atom feeds (BleepingComputer, The Hacker News,
   Krebs on Security, CISA Cybersecurity Advisories)
"""

from __future__ import annotations

import email.utils
import hashlib
import html
import json
import re
import ssl
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import db

USER_AGENT = "ThreatPulse/1.0 (Local Threat Intelligence Dashboard)"
TIMEOUT = 12
MAX_BYTES = 8 * 1024 * 1024  # CISA KEV JSON is ~1-2 MB

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
CIRCL_CVE_URL = "https://cve.circl.lu/api/last/30"
RANSOMWARE_LIVE_URL = "https://api.ransomware.live/v1/recentvictims"
EPSS_API_URL = "https://api.first.org/data/v1/epss?cve="

RSS_FEEDS: list[tuple[str, str]] = [
    ("BleepingComputer", "https://www.bleepingcomputer.com/feed/"),
    ("The Hacker News", "https://feeds.feedburner.com/TheHackersNews"),
    ("Krebs on Security", "https://krebsonsecurity.com/feed/"),
    ("CISA Advisories", "https://www.cisa.gov/cybersecurity-advisories/all.xml"),
]

TAG_RE = re.compile(r"<[^>]+>")
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
CRIT_WORDS = ("zero-day", "0-day", "actively exploited", "rce", "critical", "unauthenticated", "ransomware")
HIGH_WORDS = ("breach", "leaked", "vulnerability", "exploit", "malware", "hacked", "data theft", "botnet")


def _clean_text(raw: str, limit: int = 500) -> str:
    txt = html.unescape(TAG_RE.sub(" ", raw or ""))
    txt = re.sub(r"\s+", " ", txt).strip()
    return txt[:limit]


def _parse_date(raw: str | None) -> str:
    if not raw:
        return db.utc_now()
    s = raw.strip()
    # ISO 8601
    for fmt in (
        "%Y-%m-%dT%H:%M:%SZ",
        "%Y-%m-%dT%H:%M:%S.%fZ",
        "%Y-%m-%d %H:%M:%S.%f",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d",
    ):
        try:
            dt = datetime.strptime(s[:26], fmt).replace(tzinfo=timezone.utc)
            return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        except ValueError:
            pass
    try:
        dt = email.utils.parsedate_to_datetime(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except Exception:
        return db.utc_now()


def _infer_severity(text: str, cvss: float | None = None) -> str:
    if cvss is not None:
        if cvss >= 9.0:
            return "CRITICAL"
        if cvss >= 7.0:
            return "HIGH"
        if cvss >= 4.0:
            return "MEDIUM"
        return "LOW"
    low = text.lower()
    if any(w in low for w in CRIT_WORDS):
        return "CRITICAL" if ("zero-day" in low or "0-day" in low or "actively exploited" in low or "critical" in low) else "HIGH"
    if any(w in low for w in HIGH_WORDS):
        return "HIGH"
    return "INFO"


def _make_ssl_context() -> ssl.SSLContext:
    """Create a strict TLS context, falling back to certifi or system CA bundle on macOS."""
    paths = ssl.get_default_verify_paths()
    if paths.cafile and Path(paths.cafile).is_file():
        return ssl.create_default_context()
    if paths.openssl_cafile and Path(paths.openssl_cafile).is_file():
        return ssl.create_default_context()
    try:
        import certifi  # optional; keeps zero mandatory deps

        return ssl.create_default_context(cafile=certifi.where())
    except ImportError:
        pass
    for ca in (
        "/etc/ssl/cert.pem",
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
    ):
        if Path(ca).is_file():
            return ssl.create_default_context(cafile=ca)
    return ssl.create_default_context()


def _http_get(url: str) -> bytes:
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "application/json,application/xml,text/xml,*/*",
        },
    )
    ctx = _make_ssl_context()
    with urllib.request.urlopen(req, timeout=TIMEOUT, context=ctx) as resp:
        return resp.read(MAX_BYTES)


def _uid(prefix: str, key: str) -> str:
    digest = hashlib.sha256(key.encode("utf-8", errors="ignore")).hexdigest()[:20]
    return f"{prefix}-{digest}"


# ---------------------------------------------------------------------------
# Feed Collectors
# ---------------------------------------------------------------------------

def fetch_cisa_kev(limit: int = 35) -> tuple[list[dict[str, Any]], str]:
    raw = _http_get(CISA_KEV_URL)
    data = json.loads(raw.decode("utf-8", errors="replace"))
    vulns = data.get("vulnerabilities", [])
    vulns.sort(key=lambda v: str(v.get("dateAdded", "")), reverse=True)

    events: list[dict[str, Any]] = []
    for v in vulns[:limit]:
        cve = str(v.get("cveID", "")).strip()
        if not cve:
            continue
        rw_use = str(v.get("knownRansomwareCampaignUse", "Unknown"))
        vendor = str(v.get("vendorProject", "")).strip()
        product = str(v.get("product", "")).strip()
        title = f"{cve} — {v.get('vulnerabilityName', f'{vendor} {product}').strip()}"
        summary = _clean_text(str(v.get("shortDescription", "")))
        events.append(
            {
                "uid": f"kev-{cve}",
                "category": "kev",
                "title": title,
                "summary": summary,
                "severity": "CRITICAL" if rw_use.lower() == "known" else "HIGH",
                "source": "CISA KEV",
                "url": f"https://nvd.nist.gov/vuln/detail/{cve}",
                "cve_id": cve,
                "vendor": vendor,
                "published_at": _parse_date(str(v.get("dateAdded", ""))),
                "meta": {
                    "product": product,
                    "dueDate": v.get("dueDate", ""),
                    "knownRansomwareCampaignUse": rw_use,
                    "requiredAction": v.get("requiredAction", ""),
                },
            }
        )
    return events, ""


def _extract_cvss(item: dict[str, Any]) -> float | None:
    for key in ("cvss", "cvss3", "cvssScore"):
        val = item.get(key)
        if isinstance(val, (int, float)):
            return float(val)
    # CVE 5.x container shape
    metrics = (
        item.get("containers", {})
        .get("cna", {})
        .get("metrics", [])
    )
    if isinstance(metrics, list):
        for m in metrics:
            for k in ("cvssV4_0", "cvssV3_1", "cvssV3_0"):
                score = m.get(k, {}).get("baseScore")
                if isinstance(score, (int, float)):
                    return float(score)
    return None


def fetch_circl_cves(limit: int = 30) -> tuple[list[dict[str, Any]], str]:
    raw = _http_get(CIRCL_CVE_URL)
    items = json.loads(raw.decode("utf-8", errors="replace"))
    if not isinstance(items, list):
        return [], "Unexpected CVE feed format."

    events: list[dict[str, Any]] = []
    for item in items[:limit]:
        # Handle both legacy CIRCL format and CVE 5.0 JSON format
        meta_block = item.get("cveMetadata", {})
        cve_id = str(item.get("id") or meta_block.get("cveId") or "").strip()
        if not cve_id:
            continue

        cna = item.get("containers", {}).get("cna", {})
        summary = str(item.get("summary") or "").strip()
        if not summary:
            descs = cna.get("descriptions", [])
            if descs and isinstance(descs, list):
                summary = str(descs[0].get("value", ""))
        summary = _clean_text(summary)

        vendor = ""
        affected = cna.get("affected", [])
        if affected and isinstance(affected, list):
            vendor = str(affected[0].get("vendor", ""))

        cvss = _extract_cvss(item)
        pub = (
            item.get("Published")
            or item.get("published")
            or meta_block.get("datePublished")
            or meta_block.get("dateUpdated")
        )
        events.append(
            {
                "uid": f"cve-{cve_id}",
                "category": "cve",
                "title": f"{cve_id} — {summary[:90] or 'New Vulnerability Published'}",
                "summary": summary,
                "severity": _infer_severity(summary, cvss),
                "source": "CIRCL CVE",
                "url": f"https://cve.circl.lu/cve/{cve_id}",
                "cve_id": cve_id,
                "vendor": vendor if vendor.lower() != "n/a" else "",
                "cvss": cvss,
                "published_at": _parse_date(str(pub or "")),
                "meta": {"cvss": cvss},
            }
        )
    return events, ""


def fetch_ransomware_live(limit: int = 40) -> tuple[list[dict[str, Any]], str]:
    raw = _http_get(RANSOMWARE_LIVE_URL)
    items = json.loads(raw.decode("utf-8", errors="replace"))
    if not isinstance(items, list):
        return [], "Unexpected ransomware feed format."

    events: list[dict[str, Any]] = []
    for item in items[:limit]:
        victim = str(item.get("post_title") or item.get("victim") or "Unknown Victim").strip()
        group = str(item.get("group_name") or item.get("group") or "Unknown").strip()
        country = str(item.get("country") or "").strip().upper()
        sector = str(item.get("activity") or item.get("sector") or "").strip()
        discovered = str(item.get("discovered") or item.get("published") or "")
        desc = _clean_text(str(item.get("description") or ""))
        summary_parts = [p for p in [f"Group: {group}", f"Sector: {sector}" if sector else "", desc] if p]
        link = str(item.get("post_url") or "https://www.ransomware.live/")
        if not link.startswith(("http://", "https://")):
            link = "https://www.ransomware.live/"

        events.append(
            {
                "uid": _uid("rw", f"{group}:{victim}:{discovered}"),
                "category": "ransomware",
                "title": f"{group} claims {victim}",
                "summary": " · ".join(summary_parts),
                "severity": "HIGH",
                "source": "Ransomware.live",
                "url": link,
                "country": country if len(country) == 2 else "",
                "actor_group": group,
                "published_at": _parse_date(discovered),
                "meta": {"victim": victim, "sector": sector, "website": item.get("website", "")},
            }
        )
    return events, ""


def _local_tag(tag: str) -> str:
    return tag.split("}", 1)[-1].lower()


def fetch_rss_feed(source_name: str, url: str, limit: int = 18) -> tuple[list[dict[str, Any]], str]:
    raw = _http_get(url)
    root = ET.fromstring(raw)

    events: list[dict[str, Any]] = []
    entries = [el for el in root.iter() if _local_tag(el.tag) in ("item", "entry")]
    for el in entries[:limit]:
        title = ""
        link = ""
        summary = ""
        pub = ""
        for child in el:
            t = _local_tag(child.tag)
            if t == "title" and child.text:
                title = _clean_text(child.text, 220)
            elif t == "link":
                if child.text and child.text.strip():
                    link = child.text.strip()
                elif child.attrib.get("href"):
                    link = child.attrib["href"].strip()
            elif t in ("description", "summary", "content") and not summary and child.text:
                summary = _clean_text(child.text, 550)
            elif t in ("pubdate", "published", "updated") and not pub and child.text:
                pub = child.text.strip()

        if not title:
            continue
        cve_match = CVE_RE.search(f"{title} {summary}")
        events.append(
            {
                "uid": _uid("news", f"{source_name}:{title}:{link}"),
                "category": "news",
                "title": title,
                "summary": summary,
                "severity": _infer_severity(f"{title} {summary}"),
                "source": source_name,
                "url": link if link.startswith(("http://", "https://")) else url,
                "cve_id": cve_match.group(0).upper() if cve_match else "",
                "published_at": _parse_date(pub),
                "meta": {"feed": source_name},
            }
        )
    return events, ""


def fetch_epss_scores(cve_ids: list[str]) -> tuple[dict[str, tuple[float, float]], str]:
    """Fetch exploit-probability scores (EPSS) from FIRST.org (free, no API key)."""
    unique = sorted({c.strip().upper() for c in cve_ids if c.strip().upper().startswith("CVE-")})
    if not unique:
        return {}, ""
    scores: dict[str, tuple[float, float]] = {}
    # Batch in chunks of 40 so query URLs stay short
    for i in range(0, len(unique), 40):
        batch = unique[i : i + 40]
        raw = _http_get(EPSS_API_URL + ",".join(batch))
        data = json.loads(raw.decode("utf-8", errors="replace"))
        for row in data.get("data", []):
            cid = str(row.get("cve", "")).upper()
            try:
                epss_val = float(row.get("epss", 0.0))
                pct_val = float(row.get("percentile", 0.0))
            except (TypeError, ValueError):
                continue
            if cid:
                scores[cid] = (epss_val, pct_val)
    return scores, ""


def refresh_all_feeds(db_path=db.DEFAULT_DB_PATH) -> dict[str, Any]:
    """Fetch all configured free public threat feeds in parallel and store in SQLite."""
    tasks: list[tuple[str, str, Any]] = [
        ("CISA KEV", "kev", lambda: fetch_cisa_kev()),
        ("CIRCL CVE", "cve", lambda: fetch_circl_cves()),
        ("Ransomware.live", "ransomware", lambda: fetch_ransomware_live()),
    ]
    for name, url in RSS_FEEDS:
        tasks.append((name, "news", lambda n=name, u=url: fetch_rss_feed(n, u)))

    total_new = 0
    results: list[dict[str, Any]] = []

    with ThreadPoolExecutor(max_workers=6) as pool:
        future_map = {
            pool.submit(fn): (name, cat) for name, cat, fn in tasks
        }
        for fut in as_completed(future_map):
            name, cat = future_map[fut]
            try:
                events, err = fut.result()
                if events:
                    new_count = db.upsert_events(events, db_path=db_path)
                    total_new += new_count
                db.record_source_status(
                    name, cat, ok=not err, item_count=len(events), error=err, db_path=db_path
                )
                results.append(
                    {"source": name, "category": cat, "ok": not err, "items": len(events), "error": err}
                )
            except Exception as exc:
                msg = str(exc)
                db.record_source_status(
                    name, cat, ok=False, item_count=0, error=msg, db_path=db_path
                )
                results.append(
                    {"source": name, "category": cat, "ok": False, "items": 0, "error": msg}
                )

    any_live_ok = any(r["ok"] and r["items"] > 0 for r in results)
    if any_live_ok:
        # Remove offline demo items automatically once real feeds succeed
        db.clear_demo_events(db_path=db_path)

    # Enrich tracked CVEs/KEVs with FIRST.org EPSS exploit-probability scores
    cves = db.list_all_cves(db_path=db_path)
    if cves:
        try:
            epss_map, epss_err = fetch_epss_scores(cves)
            if epss_map:
                db.update_epss_scores(epss_map, db_path=db_path)
            db.record_source_status(
                "FIRST EPSS", "enrich", ok=not epss_err, item_count=len(epss_map), error=epss_err, db_path=db_path
            )
            results.append(
                {"source": "FIRST EPSS", "category": "enrich", "ok": not epss_err, "items": len(epss_map), "error": epss_err}
            )
        except Exception as exc:
            msg = str(exc)
            db.record_source_status(
                "FIRST EPSS", "enrich", ok=False, item_count=0, error=msg, db_path=db_path
            )
            results.append(
                {"source": "FIRST EPSS", "category": "enrich", "ok": False, "items": 0, "error": msg}
            )

    return {
        "ok": any_live_ok,
        "new_events": total_new,
        "sources": sorted(results, key=lambda x: (x["category"], x["source"])),
        "checked_at": db.utc_now(),
    }
