/* ThreatPulse SOC Dashboard — Works with BOTH local Python API and static GitHub Pages */

(function () {
  "use strict";

  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

  const esc = (s) =>
    String(s ?? "")
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;")
      .replaceAll("'", "&#39;");

  const safeUrl = (u) => {
    try {
      const parsed = new URL(String(u || ""));
      return parsed.protocol === "https:" || parsed.protocol === "http:" ? parsed.href : "#";
    } catch {
      return "#";
    }
  };

  let staticMode = false;
  let allEvents = [];
  let overview = null;
  let activeCategory = "all";
  let activeCountry = "all";
  let activeGroup = "all";
  let activeMapLayer = "all";

  let toastTimer = null;
  function toast(msg) {
    const el = $("#toast");
    el.textContent = msg;
    el.classList.add("show");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.remove("show"), 3000);
  }

  function formatTs(ts) {
    if (!ts) return "—";
    return String(ts).replace("T", " ").slice(0, 16);
  }

  let leafletMap = null;
  let markersLayer = null;

  function ensureMap() {
    if (leafletMap || typeof window.L === "undefined") return;
    const container = $("#leaflet-map");
    if (!container) return;
    leafletMap = window.L.map(container, {
      center: [22, 12],
      zoom: 2,
      minZoom: 1.5,
      maxZoom: 6,
      worldCopyJump: true,
      scrollWheelZoom: true,
    });
    window.L.tileLayer(
      "https://server.arcgisonline.com/ArcGIS/rest/services/Canvas/World_Dark_Gray_Base/MapServer/tile/{z}/{y}/{x}",
      {
        attribution: "Tiles &copy; Esri &mdash; Esri, DeLorme, NAVTEQ",
        maxZoom: 16,
      }
    ).addTo(leafletMap);
    window.L.tileLayer(
      "https://server.arcgisonline.com/ArcGIS/rest/services/Canvas/World_Dark_Gray_Reference/MapServer/tile/{z}/{y}/{x}",
      {
        maxZoom: 16,
        opacity: 0.75,
      }
    ).addTo(leafletMap);
    markersLayer = window.L.layerGroup().addTo(leafletMap);
  }

  function getMapPoints() {
    if (!overview) return [];
    if (activeMapLayer === "ransomware") return overview.map_points_ransomware || [];
    if (activeMapLayer === "critical") return overview.map_points_critical || [];
    return overview.map_points || [];
  }

  function renderWorldMap(points) {
    $("#map-count-pill").textContent = `${points.length} region${points.length === 1 ? "" : "s"}`;
    ensureMap();
    if (!leafletMap || !markersLayer) {
      $("#leaflet-map").innerHTML =
        `<div style="padding:28px;color:#9fb0c4;font-size:13px;">Interactive map tiles require internet access (Leaflet / CartoDB). Feed filtering still works below.</div>`;
      return;
    }

    markersLayer.clearLayers();
    if (!points.length) return;

    const maxCount = Math.max(...points.map((p) => p.count), 1);
    points.forEach((p) => {
      const selected = activeCountry === p.code;
      const color = selected ? "#38bdf8" : p.count >= 2 ? "#ef4444" : "#f59e0b";
      const coreSize = Math.round(14 + (p.count / maxCount) * 14);
      const wrapSize = coreSize + 10;

      const icon = window.L.divIcon({
        className: "",
        iconSize: [wrapSize, wrapSize],
        iconAnchor: [wrapSize / 2, wrapSize / 2],
        html: `<div class="tp-marker" style="width:${wrapSize}px;height:${wrapSize}px;--pin-color:${color};">
          <div class="tp-marker-ring"></div>
          <div class="tp-marker-core" style="width:${coreSize}px;height:${coreSize}px;">${p.count}</div>
        </div>`,
      });

      const marker = window.L.marker([p.lat, p.lon], { icon }).addTo(markersLayer);
      marker.bindTooltip(
        `<strong>${esc(p.name)}</strong> (${esc(p.code)})<br>${p.count} threat event${p.count === 1 ? "" : "s"}`,
        { direction: "top", offset: [0, -Math.round(coreSize / 2)], className: "tp-tooltip" }
      );
      marker.on("click", () => {
        activeCountry = activeCountry === p.code ? "all" : p.code;
        $("#clear-country-btn").hidden = activeCountry === "all";
        renderWorldMap(getMapPoints());
        renderFeed();
      });
    });
  }

  /* ----------------------------------------------------------
     Data Loading (auto-detects local API vs static snapshot)
     ---------------------------------------------------------- */
  async function loadData() {
    try {
      const [ovRes, evRes] = await Promise.all([
        fetch("/api/overview"),
        fetch("/api/events?limit=250"),
      ]);
      if (!ovRes.ok || !evRes.ok) throw new Error("API unavailable");
      staticMode = false;
      overview = (await ovRes.json()).overview;
      allEvents = (await evRes.json()).events || [];
    } catch {
      // Static GitHub Pages fallback
      const snapRes = await fetch("./data/snapshot.json");
      if (!snapRes.ok) throw new Error("Could not load API or snapshot.json");
      staticMode = true;
      const snap = await snapRes.json();
      overview = snap.overview;
      allEvents = snap.events || [];
      $("#demo-btn").hidden = true;
      $("#refresh-btn").textContent = "Static Snapshot";
      $("#refresh-btn").disabled = true;
    }

    renderAll();
  }

  /* ----------------------------------------------------------
     Render Everything
     ---------------------------------------------------------- */
  function renderAll() {
    if (!overview) return;
    const k = overview.kpis;

    // Sidebar counts
    $("#cnt-all").textContent = k.total;
    $("#cnt-kev").textContent = k.kev;
    $("#cnt-ransomware").textContent = k.ransomware;
    $("#cnt-cve").textContent = k.cve;
    $("#cnt-news").textContent = k.news;
    $("#cnt-watch").textContent = k.watch_matches || 0;

    // KPIs
    $("#kpi-total").textContent = k.total;
    $("#kpi-crit").textContent = k.critical_high;
    $("#kpi-kev").textContent = k.kev;
    $("#kpi-rw").textContent = k.ransomware;
    $("#kpi-countries").textContent = k.countries;

    // Mode & Demo Banner
    const demoMode = Boolean(overview.demo_mode);
    $("#demo-banner").hidden = !demoMode;
    $("#mode-dot").classList.toggle("demo", demoMode);
    $("#mode-label").textContent = demoMode
      ? "Offline Demo Mode"
      : staticMode
        ? "Static Live Snapshot"
        : "Live Local Feeds";
    $("#last-updated").textContent = `Updated: ${formatTs(overview.generated_at)} UTC`;

    // Ticker
    const topItem = allEvents.find((e) => e.severity === "CRITICAL") || allEvents[0];
    if (topItem) {
      $("#ticker-bar").hidden = false;
      $("#ticker-text").textContent = `${topItem.title} — ${topItem.source} (${formatTs(topItem.published_at)} UTC)`;
    } else {
      $("#ticker-bar").hidden = true;
    }

    renderSources(overview.sources || []);
    renderSeverityBars(overview.severity_breakdown || {}, k.total);
    renderTopGroups(overview.top_groups || []);
    renderTrend(overview.timeline || []);
    renderSectors(overview.top_sectors || []);
    renderWatchlist(overview.watchlist || [], k.watch_matches || 0);
    renderWorldMap(getMapPoints());
    renderFeed();
  }

  function renderSources(sources) {
    const el = $("#source-health");
    if (!sources.length) {
      el.innerHTML = `<div class="muted-sm">No live sync yet</div>`;
      return;
    }
    el.innerHTML = sources
      .map(
        (s) => `
        <div class="health-row" title="${esc(s.error || `${s.item_count} items`)}">
          <span class="health-left">
            <span class="dot ${s.ok ? "ok" : "fail"}"></span>
            <span class="health-name">${esc(s.source)}</span>
          </span>
          <span class="mono">${s.item_count}</span>
        </div>`
      )
      .join("");
  }

  function renderSeverityBars(sev, total) {
    const colors = {
      CRITICAL: "#ef4444",
      HIGH: "#f59e0b",
      MEDIUM: "#3b82f6",
      LOW: "#10b981",
      INFO: "#64748b",
    };
    const denom = Math.max(total, 1);
    $("#severity-bars").innerHTML = Object.entries(colors)
      .map(([level, color]) => {
        const count = sev[level] || 0;
        const pct = Math.round((count / denom) * 100);
        return `
          <div>
            <div class="bar-top">
              <span>${level}</span>
              <span class="mono">${count}</span>
            </div>
            <div class="bar-track">
              <div class="bar-fill" style="width:${pct}%;background:${color};"></div>
            </div>
          </div>`;
      })
      .join("");
  }

  function renderTopGroups(groups) {
    const el = $("#top-groups");
    $("#clear-group-btn").hidden = activeGroup === "all";
    if (!groups.length) {
      el.innerHTML = `<div class="muted-sm">No ransomware claims loaded yet.</div>`;
      return;
    }
    el.innerHTML = groups
      .slice(0, 6)
      .map(
        (g) => `
        <div class="rank-row clickable ${activeGroup === g.name ? "selected" : ""}" data-group="${esc(g.name)}">
          <span>${esc(g.name)}</span>
          <span>${g.count}</span>
        </div>`
      )
      .join("");
    $$("[data-group]", el).forEach((row) => {
      row.addEventListener("click", () => {
        activeGroup = activeGroup === row.dataset.group ? "all" : row.dataset.group;
        renderTopGroups(overview.top_groups || []);
        renderFeed();
      });
    });
  }

  function renderTrend(timeline) {
    const el = $("#trend-chart");
    const total = timeline.reduce((s, d) => s + d.count, 0);
    $("#trend-pill").textContent = `${total} events`;
    if (!timeline.length) {
      el.innerHTML = `<div class="muted-sm">No dated events loaded yet.</div>`;
      return;
    }
    const maxVal = Math.max(...timeline.map((d) => d.count), 1);
    el.innerHTML = `<div class="trend-bars">${timeline
      .map((d) => {
        const pct = Math.max(Math.round((d.count / maxVal) * 86), 5);
        const label = d.date.slice(5);
        return `<div class="trend-col" title="${esc(d.date)}: ${d.count} event(s)">
          <div class="trend-bar" style="height:${pct}%"></div>
          <span class="trend-lbl">${esc(label)}</span>
        </div>`;
      })
      .join("")}</div>`;
  }

  function renderSectors(sectors) {
    const el = $("#top-sectors");
    if (!sectors.length) {
      el.innerHTML = `<div class="muted-sm">No sector data available yet.</div>`;
      return;
    }
    const maxVal = Math.max(...sectors.map((s) => s.count), 1);
    el.innerHTML = sectors
      .map((s) => {
        const pct = Math.round((s.count / maxVal) * 100);
        return `<div>
          <div class="bar-top"><span>${esc(s.name)}</span><span class="mono">${s.count}</span></div>
          <div class="bar-track"><div class="bar-fill" style="width:${pct}%;background:#38bdf8;"></div></div>
        </div>`;
      })
      .join("");
  }

  function getWatchTerms() {
    return (overview?.watchlist || []).map((w) => String(w.keyword || "").toLowerCase()).filter(Boolean);
  }

  function matchesWatchlist(e, terms) {
    if (!terms.length) return false;
    const hay = `${e.title} ${e.summary} ${e.cve_id} ${e.vendor} ${e.actor_group} ${e.country}`.toLowerCase();
    return terms.some((t) => hay.includes(t));
  }

  function renderWatchlist(list, hitCount) {
    $("#watch-match-pill").textContent = `${hitCount} hit${hitCount === 1 ? "" : "s"}`;
    const chips = $("#watchlist-chips");
    if (!list.length) {
      chips.innerHTML = `<span class="muted-sm">Add vendors, CVEs, or regions to highlight matches.</span>`;
      return;
    }
    chips.innerHTML = list
      .map(
        (w) => `<span class="watch-chip">
          ${esc(w.keyword)}
          ${staticMode ? "" : `<button type="button" data-del-watch="${w.id}" aria-label="Remove ${esc(w.keyword)}">&times;</button>`}
        </span>`
      )
      .join("");
  }

  function formatEpss(val) {
    if (val === null || val === undefined || Number.isNaN(Number(val))) return `<span class="mono">—</span>`;
    const pct = (Number(val) * 100).toFixed(1);
    const cls = Number(val) >= 0.5 ? "epss-hi" : Number(val) >= 0.1 ? "epss-md" : "epss-lo";
    return `<span class="epss-pill ${cls}">${pct}%</span>`;
  }

  function extractIOCs(text) {
    const src = String(text || "");
    const cves = [...new Set(src.match(/\bCVE-\d{4}-\d{4,7}\b/gi) || [])].map((s) => s.toUpperCase());
    const ips = [...new Set(src.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || [])].filter((ip) =>
      ip.split(".").every((o) => Number(o) <= 255)
    );
    const sha256 = [...new Set(src.match(/\b[a-fA-F0-9]{64}\b/g) || [])];
    const md5 = [...new Set(src.match(/\b[a-fA-F0-9]{32}\b/g) || [])];
    return [...cves, ...ips, ...sha256, ...md5].slice(0, 20);
  }

  function renderFeed() {
    const q = $("#search-input").value.trim().toLowerCase();
    const sev = $("#severity-filter").value;
    const watchTerms = getWatchTerms();

    const filtered = allEvents.filter((e) => {
      if (activeCategory === "watchlist") {
        if (!matchesWatchlist(e, watchTerms)) return false;
      } else if (activeCategory !== "all" && e.category !== activeCategory) {
        return false;
      }
      if (activeCountry !== "all" && e.country !== activeCountry) return false;
      if (activeGroup !== "all" && e.actor_group !== activeGroup) return false;
      if (sev !== "all" && e.severity !== sev) return false;
      if (q) {
        const hay = `${e.title} ${e.summary} ${e.source} ${e.cve_id} ${e.vendor} ${e.actor_group} ${e.country}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    $("#feed-empty").hidden = filtered.length > 0;
    $("#feed-tbody").innerHTML = filtered
      .slice(0, 140)
      .map((e) => {
        const watched = matchesWatchlist(e, watchTerms);
        return `
        <tr data-uid="${esc(e.uid)}">
          <td><span class="badge sev-${esc(e.severity)}">${esc(e.severity)}</span></td>
          <td><span class="badge cat-badge">${esc(e.category.toUpperCase())}</span></td>
          <td class="title-cell">${esc(e.title)}${watched ? `<span class="watch-tag">WATCH</span>` : ""}</td>
          <td>${formatEpss(e.epss)}</td>
          <td class="mono">${esc(e.source)}</td>
          <td class="mono">${esc(e.country || "—")}</td>
          <td class="mono">${esc(formatTs(e.published_at))}</td>
        </tr>`;
      })
      .join("");
  }

  /* ----------------------------------------------------------
     Modal Detail View
     ---------------------------------------------------------- */
  function openModal(uid) {
    const e = allEvents.find((item) => item.uid === uid);
    if (!e) return;
    const iocs = extractIOCs(`${e.cve_id || ""} ${e.title} ${e.summary}`);
    $("#modal-cat").textContent = `${e.category.toUpperCase()} · ${e.source}`;
    $("#modal-body").innerHTML = `
      <div class="modal-meta">
        <span class="badge sev-${esc(e.severity)}">${esc(e.severity)}</span>
        ${e.cve_id ? `<span class="badge cat-badge">${esc(e.cve_id)}</span>` : ""}
        ${e.epss != null ? formatEpss(e.epss) : ""}
        ${e.actor_group ? `<span class="badge sev-HIGH">Group: ${esc(e.actor_group)}</span>` : ""}
        ${e.country ? `<span class="pill-subtle">Region: ${esc(e.country)}</span>` : ""}
        ${e.vendor ? `<span class="pill-subtle">Vendor: ${esc(e.vendor)}</span>` : ""}
        ${e.cvss != null ? `<span class="pill-subtle">CVSS: ${esc(e.cvss)}</span>` : ""}
      </div>
      <h3>${esc(e.title)}</h3>
      <p class="modal-summary">${esc(e.summary || "No extended description provided by source.")}</p>
      ${
        iocs.length
          ? `<div class="ioc-box">
              <div class="ioc-head">
                <span>Extracted IOCs (${iocs.length})</span>
                <button class="chip-clear" type="button" id="copy-iocs-btn">Copy all</button>
              </div>
              <div class="ioc-list">${iocs.map((x) => `<span class="ioc-pill">${esc(x)}</span>`).join("")}</div>
            </div>`
          : ""
      }
      <div class="muted-sm">Published: ${esc(formatTs(e.published_at))} UTC</div>
      ${
        e.url
          ? `<a class="modal-link" href="${esc(safeUrl(e.url))}" target="_blank" rel="noopener noreferrer">Open original source ↗</a>`
          : ""
      }
    `;
    const copyBtn = $("#copy-iocs-btn");
    if (copyBtn) {
      copyBtn.addEventListener("click", async () => {
        try {
          await navigator.clipboard.writeText(iocs.join("\n"));
          toast(`Copied ${iocs.length} IOC(s).`);
        } catch {
          toast("Clipboard unavailable.");
        }
      });
    }
    $("#detail-modal").hidden = false;
  }

  $("#modal-close").addEventListener("click", () => ($("#detail-modal").hidden = true));
  $("#detail-modal").addEventListener("click", (e) => {
    if (e.target === $("#detail-modal")) $("#detail-modal").hidden = true;
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") $("#detail-modal").hidden = true;
  });

  /* ----------------------------------------------------------
     Event Wiring
     ---------------------------------------------------------- */
  $$(".nav-item").forEach((btn) =>
    btn.addEventListener("click", () => {
      $$(".nav-item").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      activeCategory = btn.dataset.cat;
      renderFeed();
    })
  );

  $("#clear-country-btn").addEventListener("click", () => {
    activeCountry = "all";
    $("#clear-country-btn").hidden = true;
    renderWorldMap(getMapPoints());
    renderFeed();
  });

  $("#clear-group-btn").addEventListener("click", () => {
    activeGroup = "all";
    renderTopGroups(overview?.top_groups || []);
    renderFeed();
  });

  $$("#map-layer-group .seg-btn").forEach((btn) =>
    btn.addEventListener("click", () => {
      $$("#map-layer-group .seg-btn").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      activeMapLayer = btn.dataset.layer;
      renderWorldMap(getMapPoints());
    })
  );

  $("#watch-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (staticMode) return toast("Watchlist editing requires local Python mode.");
    const kw = $("#watch-input").value.trim();
    if (!kw) return;
    try {
      const res = await fetch("/api/watchlist", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ keyword: kw }),
      });
      if (!res.ok) throw new Error((await res.json()).error || "Failed to add keyword");
      $("#watch-input").value = "";
      toast(`Added "${kw}" to watchlist.`);
      await loadData();
    } catch (err) {
      toast(err.message);
    }
  });

  $("#watchlist-chips").addEventListener("click", async (e) => {
    const btn = e.target.closest("[data-del-watch]");
    if (!btn) return;
    try {
      await fetch(`/api/watchlist/${btn.dataset.delWatch}`, { method: "DELETE" });
      toast("Removed keyword.");
      await loadData();
    } catch (err) {
      toast(err.message);
    }
  });

  $("#reset-map-btn").addEventListener("click", () => {
    if (leafletMap) leafletMap.setView([22, 12], 2, { animate: true });
  });

  $("#search-input").addEventListener("input", renderFeed);
  $("#severity-filter").addEventListener("change", renderFeed);
  $("#feed-tbody").addEventListener("click", (e) => {
    const tr = e.target.closest("tr[data-uid]");
    if (tr) openModal(tr.dataset.uid);
  });

  $("#demo-btn").addEventListener("click", async () => {
    try {
      const res = await fetch("/api/demo", { method: "POST" });
      if (!res.ok) throw new Error("Demo load failed");
      toast("Loaded clearly labeled offline demo events.");
      await loadData();
    } catch (err) {
      toast(err.message);
    }
  });

  $("#refresh-btn").addEventListener("click", async () => {
    if (staticMode) return;
    const btn = $("#refresh-btn");
    btn.disabled = true;
    btn.textContent = "Fetching feeds...";
    try {
      const res = await fetch("/api/refresh", { method: "POST" });
      const data = await res.json();
      const okCount = (data.sources || []).filter((s) => s.ok).length;
      if (data.ok) {
        toast(`Synced ${okCount}/${data.sources.length} feeds (+${data.new_events} new).`);
      } else {
        toast("Live feeds unreachable (check internet or sandbox). Use Load Demo offline.");
      }
      await loadData();
    } catch (err) {
      toast(err.message);
    } finally {
      btn.disabled = false;
      btn.textContent = "Refresh Live Feeds";
    }
  });

  $("#export-md-btn").addEventListener("click", () => {
    if (!staticMode) {
      window.location.href = "/api/export?format=md";
      return;
    }
    const md = [
      `# ThreatPulse Brief (${formatTs(overview?.generated_at)} UTC)`,
      "",
      ...allEvents.slice(0, 30).map((e) => `- [${e.severity}] **${e.title}** (${e.source})`),
    ].join("\n");
    const blob = new Blob([md], { type: "text/markdown" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "threatpulse-brief.md";
    a.click();
  });

  loadData().catch((e) => toast(e.message));
})();
