# ThreatPulse

A clean dark-SOC **global cyber threat & vulnerability intelligence dashboard** built with **zero external pip dependencies** (Python 3 stdlib + SQLite + HTML/CSS/JS).

Aggregates **4 free, no-API-key public sources** + **EPSS enrichment**:
1. **CISA KEV** — Known Exploited Vulnerabilities catalog
2. **CIRCL CVE** — Latest published CVEs with CVSS severity scoring
3. **Ransomware.live** — Recent public ransomware claim listings, sectors & victim countries
4. **Security News RSS** — BleepingComputer, The Hacker News, Krebs on Security, and CISA Advisories
5. **FIRST.org EPSS** — Exploit-probability percentage enrichment for tracked CVEs & KEVs

## Features

- Interactive **Esri World Dark Gray** Leaflet threat map with layer toggles (`All`, `Ransomware`, `Crit/High`)
- **Keyword Watchlist** — highlight & filter hits for specific vendors, CVEs, or regions
- **14-Day Activity Trend Chart** & **Top Targeted Sectors** breakdown
- **Clickable Actor Groups** to filter ransomware claims instantly
- **Automatic IOC Extractor** (CVEs, IPv4s, SHA-256/MD5 hashes) with one-click copy
- **Markdown Brief Export** & **free GitHub Pages + hourly GitHub Actions** hosting

## Run Locally (Recommended First)

```bash
python3 app.py
```

Open **`http://127.0.0.1:8090/`** in your browser.

- Auto-refreshes feeds every **15 minutes** while running (or click **Refresh Live Feeds** anytime).
- Click **Load Demo** if you want to explore the map and filters offline.
- Export briefings anytime with **Export MD**.

## Host for Free (GitHub Pages + GitHub Actions)

You don't need a paid server! This repo includes:
- `export_static.py` — generates a static bundle in `docs/` with `docs/data/snapshot.json`
- `.github/workflows/update-feed.yml` — runs **every hour**, refreshes public feeds, and commits the updated snapshot

To enable free hosting:
1. Push this repo to GitHub (e.g., `DRAXYYY-1/threatpulse`).
2. Go to **Settings → Pages → Source: Deploy from a branch (`main` / `/docs`)**.
3. Go to **Settings → Actions → General → Workflow permissions: Read and write permissions**.
4. Your live site runs free at **`https://DRAXYYY-1.github.io/threatpulse/`**!

## Tests

```bash
python3 -m unittest discover -s tests -v
```
