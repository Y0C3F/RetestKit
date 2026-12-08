document.addEventListener("DOMContentLoaded", () => {
  const navBtns = document.querySelectorAll(".nav-item[data-view]");
  const views = document.querySelectorAll(".view-section");
  const pageTitle = document.getElementById("page-title");
  const loginModal = document.getElementById("login-modal");
  const loginForm = document.getElementById("login-form");
  const loginError = document.getElementById("login-error");
  const userBadge = document.getElementById("user-badge");
  const evModal = document.getElementById("evidence-modal");
  let currentView = "urlaudit";
  let emergencyStopActive = false;

  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

  function switchView(id) {
    currentView = id;
    navBtns.forEach((b) => b.classList.toggle("active", b.dataset.view === id));
    views.forEach((v) => v.classList.toggle("active", v.id === `view-${id}`));
    const titles = {
      urlaudit: "Link & IP Intelligence",
      findings: "Findings & Evidence",
      schedules: "Schedules & Audit",
      reports: "Reports",
    };
    if (pageTitle) pageTitle.textContent = titles[id] || id;
    loadCurrent();
  }

  function loadCurrent() {
    if (!RetestKitAPI.getToken()) return;
    if (currentView === "urlaudit") loadUrlAuditView();
    else if (currentView === "findings") loadFindings();
    else if (currentView === "schedules") loadSchedules();
    else if (currentView === "reports") loadReports();
  }

  navBtns.forEach((b) => b.addEventListener("click", () => switchView(b.dataset.view)));
  window.addEventListener("retestkit:auth-required", () => { loginModal.classList.remove("hidden"); loginModal.classList.add("flex"); });

  function updateEmergencyBtn(active) {
    emergencyStopActive = !!active;
    const btn = document.getElementById("btn-emergency-stop");
    if (!btn) return;
    btn.textContent = emergencyStopActive ? "Emergency Stop: ON" : "Emergency Stop: OFF";
    btn.className = emergencyStopActive
      ? "px-3 py-1 rounded-lg bg-rose-600 text-white border border-rose-400 text-xs font-semibold animate-pulse"
      : "px-3 py-1 rounded-lg bg-slate-800 hover:bg-rose-900/60 text-slate-300 border border-slate-700 text-xs font-medium";
  }

  async function refreshHealth() {
    try {
      const h = await RetestKitAPI.health();
      const pill = document.getElementById("health-pill");
      pill.textContent = `${h.status.toUpperCase()} • v${h.version}`;
      pill.className = "px-3 py-1 rounded-full text-xs font-medium bg-emerald-500/15 text-emerald-300 border border-emerald-500/30";
      updateEmergencyBtn(h.emergency_stop);
    } catch { /* ignore */ }
  }

  async function refreshHomelabBanner() {
    try {
      const hl = await RetestKitAPI.homelabStatus();
      const hlTxt = document.getElementById("homelab-status-text");
      if (hlTxt && hl.running) {
        hlTxt.innerHTML = `Local target running at <code class="text-sky-300">${esc(hl.url)}</code> • Security Headers: <strong class="${hl.secure_headers ? "text-emerald-400" : "text-rose-400"}">${hl.secure_headers ? "ENABLED (FIXED)" : "MISSING (VULNERABLE)"}</strong>`;
      }
    } catch { /* ignore */ }
  }

  function openSearchIntelModal(item) {
    document.getElementById("ev-modal-title").textContent = `Search Intelligence: ${item.normalized_url} (${item.grade} • ${item.score}/100)`;
    const ipi = item.ip_intel || {};
    const subs = item.subdomains?.items || [];
    const techs = item.technologies || [];
    const cert = item.tls?.certificate || {};
    const dns = item.dns || {};
    const subsHtml = subs.length
      ? subs.map((s) => `<span class="sub-chip">${esc(s.hostname)} <span class="text-slate-400">(${esc(s.source)})</span></span>`).join("")
      : '<span class="text-slate-400">No subdomains discovered.</span>';
    const techHtml = techs.length
      ? techs.map((t) => `<span class="tech-badge">${esc(t.name)} <span class="text-slate-400">${esc(t.category)}</span></span>`).join("")
      : '<span class="text-slate-400">None fingerprinted.</span>';

    const uc = item.url_components || {};
    const urlCompHtml = `
      <div class="p-3 rounded bg-slate-900/90 border border-indigo-950 space-y-1.5">
        <div class="text-sky-300 font-semibold">Composants de l'URL</div>
        <div class="grid grid-cols-2 sm:grid-cols-4 gap-2 text-[11px]">
          <div><span class="text-slate-400">Protocole:</span> <code class="text-sky-300">${esc(uc.scheme || "-")}://</code></div>
          <div><span class="text-slate-400">Sous-domaine:</span> <code class="text-slate-200">${esc(uc.subdomain || "(aucun)")}</code></div>
          <div><span class="text-slate-400">SLD:</span> <code class="text-slate-200">${esc(uc.sld || "-")}</code></div>
          <div><span class="text-slate-400">TLD:</span> <code class="text-slate-200">${esc(uc.tld || (uc.is_ip ? "(IP)" : "(aucun)"))}</code></div>
          <div><span class="text-slate-400">Port:</span> <code class="text-slate-200">:${esc(uc.port ?? "-")}</code></div>
          <div><span class="text-slate-400">Chemin / Slug:</span> <code class="text-slate-200">${esc(uc.path || "/")}</code> ${uc.slug ? `(${esc(uc.slug)})` : ""}</div>
          <div><span class="text-slate-400">Requête:</span> <code class="text-slate-200">${esc(uc.query_string ? "?" + uc.query_string : "(aucune)")}</code></div>
          <div><span class="text-slate-400">Fragment:</span> <code class="text-slate-200">${esc(uc.fragment ? "#" + uc.fragment : "(aucun)")}</code></div>
        </div>
      </div>`;

    document.getElementById("ev-modal-body").innerHTML = `
      ${urlCompHtml}
      <div class="grid grid-cols-1 md:grid-cols-2 gap-3">
        <div class="p-3 rounded bg-slate-900/90 border border-indigo-950 space-y-1">
          <div class="text-sky-300 font-semibold mb-1">Network, IP &amp; ASN</div>
          <div>IPs: <code class="text-slate-200">${esc((item.resolved_ips || []).join(", ") || "-")}</code></div>
          <div>rDNS: <code class="text-slate-200">${esc(item.reverse_dns || "None")}</code></div>
          <div>Location: ${esc([ipi.city, ipi.region, ipi.country].filter(Boolean).join(", ") || ipi.scope || "-")}</div>
          <div>ISP / Org: ${esc(ipi.isp || ipi.org || "-")}</div>
          <div>ASN: <code class="text-slate-200">${esc(ipi.asn || "-")}</code></div>
        </div>
        <div class="p-3 rounded bg-slate-900/90 border border-indigo-950 space-y-1">
          <div class="text-emerald-300 font-semibold mb-1">TLS &amp; DNS Summary</div>
          <div>TLS: ${esc((item.tls?.supported_versions || []).join(", ") || "Plaintext HTTP")}</div>
          <div>Cert Subject / Issuer: ${esc(cert.subject_cn || "-")} / ${esc(cert.issuer_cn || "-")}</div>
          <div>Cert Expires: ${esc(cert.not_after || "N/A")} (${cert.days_until_expiry ?? "-"}d)</div>
          <div>MX: ${esc((dns.mx || []).join(", ") || "-")}</div>
          <div>NS: ${esc((dns.ns || []).join(", ") || "-")}</div>
        </div>
      </div>
      <div class="p-3 rounded bg-slate-900/90 border border-indigo-950 space-y-2">
        <div class="text-cyan-300 font-semibold">Discovered Subdomains (${subs.length})</div>
        <div class="flex flex-wrap gap-1.5 max-h-44 overflow-y-auto">${subsHtml}</div>
      </div>
      <div class="p-3 rounded bg-slate-900/90 border border-indigo-950 space-y-2">
        <div class="text-fuchsia-300 font-semibold">Detected Technology Stack (${techs.length})</div>
        <div class="flex flex-wrap gap-1.5">${techHtml}</div>
      </div>
      <div class="p-3 rounded bg-slate-900/90 border border-indigo-950 space-y-2">
        <div class="text-rose-300 font-semibold">Weaknesses (${(item.weaknesses || []).length})</div>
        ${(item.weaknesses || []).map((w) => `<div class="border-b border-slate-800 pb-1"><strong class="text-amber-300">[${esc(w.severity)}]</strong> ${esc(w.title)} — <span class="text-slate-400">${esc(w.evidence)}</span></div>`).join("") || '<div class="text-emerald-400">No weaknesses detected.</div>'}
      </div>
      <details class="p-3 rounded bg-slate-900/90 border border-indigo-950">
        <summary class="cursor-pointer font-semibold text-slate-300">Raw Redacted HTTP Headers</summary>
        <pre class="mt-2 p-2 rounded bg-slate-950 text-emerald-300 overflow-x-auto">${esc(JSON.stringify(item.http?.headers || {}, null, 2))}</pre>
      </details>
    `;
    evModal.classList.remove("hidden"); evModal.classList.add("flex");
  }

  async function loadFindings() {
    refreshHomelabBanner();
    const [rows, hist] = await Promise.all([
      RetestKitAPI.listFindings(
        document.getElementById("find-search").value,
        document.getElementById("find-status").value,
        document.getElementById("find-severity").value
      ),
      RetestKitAPI.auditHistory().catch(() => []),
    ]);

    const intelBody = document.getElementById("findings-intel-body");
    if (intelBody) {
      intelBody.innerHTML = hist.map((h, idx) => {
        const ipi = h.ip_intel || {};
        const ipStr = (h.resolved_ips || [])[0] || "-";
        const loc = ipi.country ? `${ipi.country} • ${ipi.asn || ipi.isp || ""}` : (ipi.scope || "");
        return `
          <tr>
            <td class="p-3 font-mono text-sky-300">${esc(h.normalized_url)}</td>
            <td class="p-3 font-bold">${esc(h.grade)} <span class="text-slate-400 font-normal">(${h.score}/100)</span></td>
            <td class="p-3 font-mono text-slate-300">${esc(ipStr)} <span class="text-slate-400">${esc(loc)}</span></td>
            <td class="p-3 font-mono text-cyan-300">${h.subdomains?.count ?? 0}</td>
            <td class="p-3 font-mono text-fuchsia-300">${(h.technologies || []).length}</td>
            <td class="p-3 text-rose-400 font-semibold">${h.weaknesses_count}</td>
            <td class="p-3"><button class="btn-inspect-intel px-2.5 py-1 rounded bg-sky-500/20 text-sky-300 border border-sky-500/40" data-idx="${idx}">Inspect Intelligence</button></td>
          </tr>`;
      }).join("") || '<tr><td colspan="7" class="p-4 text-center text-slate-500">No searches performed in this session yet. Analyze a link or IP first.</td></tr>';

      intelBody.querySelectorAll(".btn-inspect-intel").forEach((b) => b.addEventListener("click", () => {
        const item = hist[Number(b.dataset.idx)];
        if (item) openSearchIntelModal(item);
      }));
    }

    const body = document.getElementById("findings-table-body");
    body.innerHTML = rows.map((r) => `
      <tr>
        <td class="p-3 font-mono text-sky-300">${esc(r.finding_id)}</td>
        <td class="p-3">${esc(r.title)}</td>
        <td class="p-3">${esc(r.severity)}</td>
        <td class="p-3 font-mono">${esc(r.asset)}</td>
        <td class="p-3">${esc(r.owner)}</td>
        <td class="p-3"><span class="px-2 py-0.5 rounded-full text-[11px] font-semibold badge-${esc(r.remediation_status)}">${esc(r.remediation_status)}</span></td>
        <td class="p-3 flex flex-wrap gap-1.5">
          <button class="btn-verify-one px-2 py-1 rounded bg-sky-500/20 text-sky-300 border border-sky-500/40" data-id="${esc(r.finding_id)}">Verify</button>
          <button class="btn-ev-one px-2 py-1 rounded bg-slate-800 text-slate-200" data-id="${esc(r.finding_id)}">Evidence</button>
          <button class="btn-rep-one px-2 py-1 rounded bg-indigo-500/20 text-indigo-300" data-id="${esc(r.finding_id)}">Report</button>
          <button class="btn-del-one px-2 py-1 rounded bg-rose-500/20 text-rose-300" data-id="${esc(r.finding_id)}">Del</button>
        </td>
      </tr>`).join("") || '<tr><td colspan="7" class="p-4 text-center text-slate-500">No findings yet.</td></tr>';

    body.querySelectorAll(".btn-verify-one").forEach((b) => b.addEventListener("click", async () => {
      try { await RetestKitAPI.verifyFinding(b.dataset.id); loadFindings(); } catch (e) { alert(e.message); }
    }));
    body.querySelectorAll(".btn-rep-one").forEach((b) => b.addEventListener("click", async () => {
      const res = await RetestKitAPI.generateReport({ finding_id: b.dataset.id, format: "html" });
      window.open(res.download_url, "_blank");
    }));
    body.querySelectorAll(".btn-del-one").forEach((b) => b.addEventListener("click", async () => {
      await RetestKitAPI.deleteFinding(b.dataset.id); loadFindings();
    }));
    body.querySelectorAll(".btn-ev-one").forEach((b) => b.addEventListener("click", async () => {
      const det = await RetestKitAPI.findingDetail(b.dataset.id);
      document.getElementById("ev-modal-title").textContent = `${det.finding_id}: ${det.title} (${det.remediation_status})`;
      document.getElementById("ev-modal-body").innerHTML = (det.executions || []).map((ex) => `
        <div class="p-3 rounded bg-slate-900/90 border border-indigo-950 space-y-2">
          <div class="flex flex-wrap justify-between gap-2 font-mono items-center">
            <span class="text-sky-300">${esc(ex.execution_id)} • ${ex.duration_ms} ms</span>
            <div class="flex items-center gap-2">
              <span>${esc(ex.previous_status)} → ${esc(ex.current_status)}</span>
              <button class="btn-check-hash px-2 py-0.5 rounded bg-emerald-500/20 text-emerald-300 border border-emerald-500/40" data-exec="${esc(ex.execution_id)}">Verify SHA-256</button>
            </div>
          </div>
          <div class="text-slate-300">${esc(ex.summary)}</div>
          <div class="text-[11px] text-slate-400 font-mono">SHA-256: ${esc(ex.evidence_hash)} <span id="hash-res-${esc(ex.execution_id)}"></span></div>
          <div class="grid grid-cols-1 md:grid-cols-2 gap-2">
            <div><div class="text-slate-400 mb-1">Observed Evidence</div><pre class="p-2 rounded bg-slate-950 text-[11px] text-emerald-300 overflow-x-auto">${esc(JSON.stringify(ex.observed_data, null, 2))}</pre></div>
            <div><div class="text-slate-400 mb-1">Expected Policy</div><pre class="p-2 rounded bg-slate-950 text-[11px] text-sky-300 overflow-x-auto">${esc(JSON.stringify(ex.expected_data, null, 2))}</pre></div>
          </div>
        </div>`).join("") || '<div class="text-slate-400">No executions recorded yet.</div>';

      document.querySelectorAll(".btn-check-hash").forEach((hb) => hb.addEventListener("click", async () => {
        const res = await RetestKitAPI.verifyEvidenceIntegrity(hb.dataset.exec);
        const span = document.getElementById(`hash-res-${hb.dataset.exec}`);
        span.innerHTML = res.intact ? '<strong class="text-emerald-400">[INTACT ✓]</strong>' : '<strong class="text-rose-400">[TAMPERED ✕]</strong>';
      }));
      evModal.classList.remove("hidden"); evModal.classList.add("flex");
    }));
  }



  async function loadSchedules() {
    const [sch, logs] = await Promise.all([RetestKitAPI.listSchedules(), RetestKitAPI.listAuditLogs()]);
    const sb = document.getElementById("schedules-table-body");
    sb.innerHTML = sch.map((s) => `
      <tr><td class="p-3 font-mono">${esc(s.schedule_id)}</td><td class="p-3">${esc(s.name)}</td><td class="p-3 uppercase">${esc(s.frequency)}</td><td class="p-3">${s.enabled}</td><td class="p-3 font-mono">${esc(s.last_run_at || "-")}</td><td class="p-3"><button class="btn-run-sch px-2.5 py-1 rounded bg-sky-500/20 text-sky-300" data-id="${esc(s.schedule_id)}">Run Now</button></td></tr>`
    ).join("") || '<tr><td colspan="6" class="p-4 text-center text-slate-500">No schedules created.</td></tr>';
    sb.querySelectorAll(".btn-run-sch").forEach((b) => b.addEventListener("click", async () => { await RetestKitAPI.runSchedule(b.dataset.id); loadSchedules(); }));

    document.getElementById("audit-table-body").innerHTML = logs.map((l) =>
      `<tr><td class="p-3 font-mono">${esc(l.timestamp_utc)}</td><td class="p-3">${esc(l.actor)}</td><td class="p-3 font-semibold ${l.decision === "ALLOW" ? "text-emerald-400" : "text-rose-400"}">${esc(l.decision)}</td><td class="p-3 font-mono">${esc(l.target)}</td><td class="p-3">${esc(l.reason)}</td></tr>`
    ).join("");
  }

  async function loadReports() {
    const files = await RetestKitAPI.listReportFiles();
    document.getElementById("reports-table-body").innerHTML = files.map((f) =>
      `<tr><td class="p-3 font-mono">${esc(f.filename)}</td><td class="p-3">${f.size} B</td><td class="p-3"><a href="/api/reports/download/${encodeURIComponent(f.filename)}" class="text-sky-400 hover:underline">Open / Download</a></td></tr>`
    ).join("") || '<tr><td colspan="3" class="p-4 text-center text-slate-500">No reports generated yet.</td></tr>';
  }

  document.getElementById("btn-emergency-stop")?.addEventListener("click", async () => {
    const res = await RetestKitAPI.setEmergencyStop(!emergencyStopActive);
    updateEmergencyBtn(res.emergency_stop);
  });
  document.getElementById("btn-hl-start")?.addEventListener("click", async () => { await RetestKitAPI.homelabStart(); loadFindings(); });
  document.getElementById("btn-hl-verify")?.addEventListener("click", async () => {
    try { await RetestKitAPI.verifyFinding("FIND-HOMELAB-001"); loadFindings(); } catch (e) { alert(e.message); }
  });
  document.getElementById("btn-hl-toggle")?.addEventListener("click", async () => { await RetestKitAPI.homelabToggleFix(); loadFindings(); });
  document.getElementById("btn-verify-all-hdr")?.addEventListener("click", async () => { await RetestKitAPI.verifyAll(); loadCurrent(); });
  document.getElementById("btn-filter-findings")?.addEventListener("click", loadFindings);
  document.getElementById("ev-modal-close")?.addEventListener("click", () => { evModal.classList.add("hidden"); evModal.classList.remove("flex"); });

  const kvRow = (k, v) => `<div class="intel-kv"><span class="intel-k">${esc(k)}</span><span class="intel-v font-mono">${v}</span></div>`;
  let currentSubdomains = [];

  function renderSubdomainChips(filterText = "") {
    const listEl = document.getElementById("ua-subdomains-list");
    const q = filterText.trim().toLowerCase();
    const filtered = q ? currentSubdomains.filter((s) => s.hostname.toLowerCase().includes(q) || s.source.toLowerCase().includes(q)) : currentSubdomains;
    listEl.innerHTML = filtered.map((s) =>
      `<button type="button" class="sub-chip" data-host="${esc(s.hostname)}" title="Click to load https://${esc(s.hostname)} into auditor"><span>${esc(s.hostname)}</span><span class="text-[9px] text-sky-400 opacity-75">${esc(s.source)}</span></button>`
    ).join("") || '<span class="text-xs text-slate-500">No subdomains found for this target.</span>';

    listEl.querySelectorAll(".sub-chip").forEach((chip) => chip.addEventListener("click", () => {
      document.getElementById("ua-url").value = `https://${chip.dataset.host}`;
      document.getElementById("ua-url").focus();
      window.scrollTo({ top: 0, behavior: "smooth" });
    }));
  }

  document.getElementById("ua-sub-filter")?.addEventListener("input", (e) => renderSubdomainChips(e.target.value));

  async function renderScreenshotPreview(res) {
    const shotBody = document.getElementById("ua-screenshot-body");
    const shotMeta = document.getElementById("ua-screenshot-meta");
    const browserUrl = document.getElementById("ua-browser-url");
    if (browserUrl) browserUrl.textContent = res.http?.final_url || res.normalized_url || "-";
    const shot = res.screenshot || {};
    if (shot.captured && shot.url) {
      shotMeta.textContent = `Live • ${shot.engine || "headless"}`;
      shotBody.innerHTML = '<span class="text-sky-300 animate-pulse">Loading screenshot...</span>';
      try {
        const blobUrl = await RetestKitAPI.fetchBlobUrl(shot.url);
        shotBody.innerHTML = `<img id="ua-screenshot-img" src="${blobUrl}" alt="Live target screenshot" class="w-full rounded cursor-zoom-in border border-slate-800 hover:border-sky-400 transition" />`;
        document.getElementById("ua-screenshot-img")?.addEventListener("click", () => {
          document.getElementById("ev-modal-title").textContent = `Live Screenshot: ${res.normalized_url}`;
          document.getElementById("ev-modal-body").innerHTML = `<img src="${blobUrl}" class="w-full rounded border border-slate-800" />`;
          evModal.classList.remove("hidden"); evModal.classList.add("flex");
        });
      } catch {
        shotBody.innerHTML = `<span class="text-rose-400">Failed to load captured screenshot.</span>`;
      }
    } else {
      shotMeta.textContent = "Metadata Fallback";
      const ogImg = res.page_meta?.og_image;
      const fav = res.page_meta?.favicon_url;
      shotBody.innerHTML = `
        <div class="text-center space-y-2 p-3">
          ${fav ? `<img src="${esc(fav)}" class="w-8 h-8 mx-auto rounded" onerror="this.style.display='none'" />` : ""}
          <div class="font-semibold text-slate-200">${esc(res.page_title || res.host || "Target")}</div>
          <div class="text-[11px] text-slate-400">${esc(shot.reason || "Headless screenshot not captured.")}</div>
          ${ogImg ? `<div class="text-[10px] font-mono text-sky-400 truncate max-w-xs mx-auto">OG Image: ${esc(ogImg)}</div>` : ""}
        </div>`;
    }
  }

  function renderUrlAuditResult(res) {
    const panel = document.getElementById("ua-results-panel");
    panel.classList.remove("hidden");
    panel.querySelectorAll(".stagger-card").forEach((el) => {
      el.style.animation = "none";
      void el.offsetWidth;
      el.style.animation = "";
    });

    const targetScore = Number(res.score ?? 0);
    const circ = 263.89;
    const offset = circ - (Math.max(0, Math.min(100, targetScore)) / 100) * circ;
    const ring = document.getElementById("ua-score-ring");
    const color = targetScore >= 85 ? "#10b981" : targetScore >= 65 ? "#38bdf8" : targetScore >= 45 ? "#f59e0b" : "#f43f5e";
    if (ring) {
      ring.style.stroke = color;
      requestAnimationFrame(() => { ring.style.strokeDashoffset = String(offset); });
    }
    const gradeEl = document.getElementById("ua-res-grade");
    gradeEl.textContent = res.grade || "-";
    gradeEl.style.color = color;

    // Animated score count-up
    const scoreNumEl = document.getElementById("ua-res-score-num");
    let cur = 0;
    const step = Math.max(1, Math.ceil(targetScore / 20));
    const countTimer = setInterval(() => {
      cur = Math.min(targetScore, cur + step);
      scoreNumEl.textContent = `${cur}/100`;
      if (cur >= targetScore) clearInterval(countTimer);
    }, 24);

    const http = res.http || {};
    const statusBadge = http.reachable
      ? `<span class="px-2 py-0.5 rounded bg-emerald-500/20 text-emerald-300 font-mono">HTTP ${esc(http.status_code)}</span>`
      : `<span class="px-2 py-0.5 rounded bg-rose-500/20 text-rose-300 font-mono">UNREACHABLE</span>`;
    const rttTxt = res.response_time_ms != null ? `${res.response_time_ms} ms` : "N/A";
    const hops = (res.redirect_chain || []).length;

    document.getElementById("ua-res-overview").innerHTML = `
      <div class="flex flex-wrap items-center justify-between gap-2">
        <div class="font-mono text-sm text-sky-300 font-semibold break-all">${esc(res.normalized_url)}</div>
        <div class="flex items-center gap-2">${statusBadge}<span class="px-2 py-0.5 rounded bg-slate-800 text-slate-300 font-mono">${esc(res.http_version || "HTTP")}</span><span class="px-2 py-0.5 rounded bg-slate-800 text-sky-300 font-mono">${esc(rttTxt)}</span></div>
      </div>
      <div class="text-slate-300">Page Title: <span class="text-slate-100 font-medium">${esc(res.page_title || "(none)")}</span> • Redirect Hops: <span class="font-mono">${hops}</span> • Weaknesses: <span class="font-bold text-rose-400">${res.weaknesses_count}</span>${res.saved_finding_id ? ` • Saved Finding: <code class="text-indigo-300">${esc(res.saved_finding_id)}</code>` : ""}</div>
      <div class="text-[11px] text-slate-400 font-mono">Final Destination: ${esc(http.final_url || res.normalized_url)}</div>
    `;

    // URL Anatomy (8 Components)
    const uc = res.url_components || {};
    const compTile = (label, valHtml, subText = "") => `
      <div class="p-2.5 rounded-lg bg-slate-950/70 border border-indigo-950/80 space-y-1">
        <div class="text-[10px] uppercase tracking-wider text-slate-400">${esc(label)}</div>
        <div class="font-mono text-slate-100 font-semibold break-all">${valHtml}</div>
        ${subText ? `<div class="text-[10px] text-slate-400">${subText}</div>` : ""}
      </div>`;
    const schemeBadge = uc.is_secure
      ? `<span class="text-emerald-400">${esc(uc.scheme || "https")}://</span>`
      : `<span class="text-rose-400">${esc(uc.scheme || "http")}://</span>`;
    const qParams = uc.query_params || [];
    document.getElementById("ua-url-components-grid").innerHTML =
      compTile("1. Protocole / Schéma", schemeBadge, uc.is_secure ? "Sécurisé (TLS)" : "Non chiffré") +
      compTile("2. Sous-domaine", esc(uc.subdomain || "(aucun)"), uc.subdomain ? "Préfixe de section" : "Domaine racine / IP") +
      compTile("3. Domaine 2e niveau (SLD)", esc(uc.sld || "-"), "Nom propre / marque") +
      compTile("4. Domaine 1er niveau (TLD)", esc(uc.tld || (uc.is_ip ? "(Adresse IP)" : "(aucun)")), uc.tld ? "Extension finale" : "Pas d'extension TLD") +
      compTile("5. Port", `:${esc(uc.port ?? "-")}`, uc.port_explicit ? "Explicite dans l'URL" : "Port par défaut") +
      compTile("6. Chemin &amp; Slug", esc(uc.path || "/"), `Slug: <span class="text-sky-300 font-mono">${esc(uc.slug || "(racine)")}</span>`) +
      compTile("7. Chaîne de requête", esc(uc.query_string ? `?${uc.query_string}` : "(aucune)"), `${qParams.length} paramètre(s)`) +
      compTile("8. Fragment (Ancre)", esc(uc.fragment ? `#${uc.fragment}` : "(aucun)"), uc.fragment ? "Cible locale de page" : "Aucun");

    const qpEl = document.getElementById("ua-url-query-params");
    if (qParams.length > 0) {
      qpEl.classList.remove("hidden");
      qpEl.innerHTML = `<span class="text-slate-400 mr-1">Paramètres:</span>` + qParams.map((p) =>
        `<span class="px-2 py-0.5 rounded bg-slate-900 border border-indigo-900/70 font-mono text-[11px]"><span class="text-sky-300">${esc(p.key)}</span>=<span class="text-slate-200">${esc(p.value)}</span></span>`
      ).join("");
    } else {
      qpEl.classList.add("hidden");
      qpEl.innerHTML = "";
    }

    // Visual Preview & Subdomains
    renderScreenshotPreview(res);
    const subsObj = res.subdomains || {};
    currentSubdomains = subsObj.items || [];
    document.getElementById("ua-sub-count").textContent = String(subsObj.count ?? currentSubdomains.length);
    const srcEntries = Object.entries(subsObj.sources || {}).filter(([, v]) => v > 0).map(([k, v]) => `${k}: ${v}`).join(" • ");
    document.getElementById("ua-sub-sources").textContent = subsObj.apex_domain ? `Apex: ${subsObj.apex_domain}${srcEntries ? " • " + srcEntries : ""}` : "N/A (IP/Local)";
    document.getElementById("ua-sub-filter").value = "";
    renderSubdomainChips("");

    // Update 3D Globe
    window.RetestKit3D?.setAuditState(targetScore, currentSubdomains);
    const lbl3d = document.getElementById("ua-3d-label");
    if (lbl3d) lbl3d.textContent = `${res.grade} • ${currentSubdomains.length} ORBITING SUBDOMAINS`;

    // Card 1: Network, IP/ASN & DNS
    const ips = (res.resolved_ips || []).join(", ") || "Unresolved";
    const ipi = res.ip_intel || {};
    const geoTxt = ipi.country ? `${ipi.city || "-"}, ${ipi.region || "-"}, ${ipi.country}` : (ipi.scope || "N/A");
    const spfTxt = res.dns?.checked ? (res.dns.spf?.length ? esc(res.dns.spf[0]) : '<span class="text-rose-400">Missing</span>') : "Skipped";
    const dmarcTxt = res.dns?.checked ? (res.dns.dmarc?.length ? esc(res.dns.dmarc[0]) : '<span class="text-rose-400">Missing</span>') : "Skipped";
    document.getElementById("ua-card-network").innerHTML =
      kvRow("Target Host", esc(res.host || "-")) +
      kvRow("Resolved IPs", esc(ips)) +
      kvRow("Reverse DNS (PTR)", esc(res.reverse_dns || "None")) +
      kvRow("Geo / Scope", esc(geoTxt)) +
      kvRow("ISP / Org / ASN", esc([ipi.isp, ipi.asn].filter(Boolean).join(" • ") || "-")) +
      kvRow("MX Records", esc((res.dns?.mx || []).join(", ") || "None")) +
      kvRow("NS Records", esc((res.dns?.ns || []).join(", ") || "None")) +
      kvRow("CAA Records", esc((res.dns?.caa || []).join(", ") || "None")) +
      kvRow("DNS SPF", spfTxt) +
      kvRow("DNS DMARC", dmarcTxt);

    // Card 2: TLS & X.509
    const cert = res.tls?.certificate || {};
    if (res.tls?.checked) {
      const certBadge = cert.cert_valid === true
        ? '<span class="text-emerald-400 font-semibold">VALID ✓</span>'
        : cert.cert_valid === false
          ? '<span class="text-rose-400 font-semibold">INVALID / UNTRUSTED ✕</span>'
          : '<span class="text-slate-400">Unknown</span>';
      document.getElementById("ua-card-tls").innerHTML =
        kvRow("Supported TLS", esc((res.tls.supported_versions || []).join(", ") || "None")) +
        kvRow("Negotiated / Cipher", esc(`${cert.negotiated_version || "-"} • ${cert.cipher_name || "-"} (${cert.cipher_bits || "-"} bit)`)) +
        kvRow("Certificate Trust", certBadge) +
        kvRow("Subject CN", esc(cert.subject_cn || "-")) +
        kvRow("Issuer", esc(cert.issuer_cn || cert.issuer_org || "-")) +
        kvRow("Expires", esc(cert.not_after ? `${cert.not_after} (${cert.days_until_expiry}d left)` : "N/A")) +
        kvRow("SANs", esc((cert.san_dns || []).slice(0, 5).join(", ") || "-")) +
        kvRow("Serial", esc(cert.serial_number || "-"));
    } else {
      document.getElementById("ua-card-tls").innerHTML =
        kvRow("TLS Status", '<span class="text-rose-400">Plaintext HTTP (No TLS Encryption)</span>') +
        kvRow("Recommendation", "Enable HTTPS on port 443 with TLS 1.2 / 1.3.");
    }

    // Card 3: HTTP, Redirects & Posture Files
    const pf = res.posture_files || {};
    const disc = Object.entries(res.disclosure_headers || {}).map(([k, v]) => `${k}: ${v}`).join(" | ") || "None";
    const chainTxt = (res.redirect_chain || []).map((h) => `${h.status_code}`).join(" → ") || "-";
    document.getElementById("ua-card-http").innerHTML =
      kvRow("HTTPS Enforced", http.https_enforced ? '<span class="text-emerald-400">Yes</span>' : '<span class="text-rose-400">No</span>') +
      kvRow("Redirect Chain", esc(chainTxt)) +
      kvRow("/.well-known/security.txt", pf.security_txt_present ? '<span class="text-emerald-400">Present</span>' : '<span class="text-slate-400">Absent</span>') +
      kvRow("/robots.txt", pf.robots_txt_present ? '<span class="text-sky-300">Present</span>' : '<span class="text-slate-400">Absent</span>') +
      kvRow("/sitemap.xml", pf.sitemap_xml_present ? '<span class="text-sky-300">Present</span>' : '<span class="text-slate-400">Absent</span>') +
      kvRow("Tech Disclosure", esc(disc));

    // Card 4: Cookies & CORS
    const cks = res.cookies || [];
    const ckHtml = cks.length
      ? cks.map((c) => kvRow(`Cookie: ${c.name}`, `Secure:${c.secure ? "✓" : "✕"} HttpOnly:${c.httponly ? "✓" : "✕"} SameSite:${esc(c.samesite || "✕")}`)).join("")
      : kvRow("Set-Cookie", "No cookies set");
    const cors = res.cors || {};
    document.getElementById("ua-card-cookies").innerHTML =
      ckHtml +
      kvRow("CORS Allow-Origin", esc(cors.acao || "Not set")) +
      kvRow("CORS Allow-Creds", esc(cors.acac || "Not set"));

    // Card 5: Tech Stack & Page Metadata
    const techs = res.technologies || [];
    document.getElementById("ua-tech-badges").innerHTML = techs.length
      ? techs.map((t) => `<span class="tech-badge">${esc(t.name)} <span class="text-[10px] text-slate-400 font-normal">${esc(t.category)}</span></span>`).join("")
      : '<span class="text-xs text-slate-400">No known frameworks/CDNs passively fingerprinted.</span>';
    const pm = res.page_meta || {};
    document.getElementById("ua-card-tech").innerHTML =
      kvRow("Meta Description", esc(pm.description || "-")) +
      kvRow("Language / Generator", esc(`${pm.language || "-"} / ${pm.generator || "-"}`)) +
      kvRow("Canonical URL", esc(pm.canonical || "-")) +
      kvRow("Body Size / Type", esc(`${pm.body_size_bytes ?? 0} B • ${pm.content_type || "-"}`)) +
      kvRow("Forms / Scripts", esc(`${pm.forms_count ?? 0} forms • ${pm.scripts_count ?? 0} scripts (${pm.external_scripts_count ?? 0} ext)`)) +
      kvRow("Missing SRI / Mixed HTTP", esc(`${pm.scripts_missing_sri ?? 0} missing SRI • ${pm.mixed_content_count ?? 0} mixed`));

    // Security Headers Matrix
    document.getElementById("ua-headers-matrix-body").innerHTML = (res.header_checks || []).map((hc) => `
      <tr>
        <td class="p-3 font-mono text-sky-300">${esc(hc.header)}</td>
        <td class="p-3">${hc.present ? '<span class="px-2 py-0.5 rounded bg-emerald-500/20 text-emerald-300 font-semibold">PRESENT</span>' : '<span class="px-2 py-0.5 rounded bg-rose-500/20 text-rose-300 font-semibold">MISSING</span>'}</td>
        <td class="p-3">${esc(hc.severity)}</td>
        <td class="p-3 font-mono text-slate-300 break-all">${hc.present ? esc(hc.value || "(set)") : `<span class="text-slate-400 font-sans">${esc(hc.recommendation)}</span>`}</td>
      </tr>
    `).join("") || '<tr><td colspan="4" class="p-3 text-center text-slate-500">Endpoint unreachable.</td></tr>';

    // Weaknesses
    document.getElementById("ua-weaknesses-body").innerHTML = (res.weaknesses || []).map((w) =>
      `<tr><td class="p-3 font-semibold ${w.severity === "Critical" || w.severity === "High" ? "text-rose-400" : "text-amber-300"}">${esc(w.severity)}</td><td class="p-3">${esc(w.category)}</td><td class="p-3 font-semibold">${esc(w.title)}</td><td class="p-3 font-mono text-slate-300">${esc(w.evidence)}</td><td class="p-3 text-slate-300">${esc(w.remediation)}</td></tr>`
    ).join("") || '<tr><td colspan="5" class="p-4 text-center text-emerald-400">No weaknesses detected!</td></tr>';

    // Raw Redacted Headers
    document.getElementById("ua-raw-headers").textContent = JSON.stringify(http.headers || {}, null, 2);
  }

  async function loadUrlAuditView() {
    const hist = await RetestKitAPI.auditHistory();
    const body = document.getElementById("ua-history-body");
    body.innerHTML = hist.map((h) =>
      `<tr><td class="p-3 font-mono text-sky-300">${esc(h.normalized_url)}</td><td class="p-3 font-bold">${esc(h.grade)}</td><td class="p-3">${h.score}/100</td><td class="p-3 text-rose-400">${h.weaknesses_count}</td><td class="p-3 font-mono text-cyan-300">${h.subdomains?.count ?? 0}</td><td class="p-3 font-mono text-slate-400">${esc(h.audited_at)}</td><td class="p-3"><button class="btn-reaudit px-2.5 py-1 rounded bg-sky-500/20 text-sky-300 border border-sky-500/40" data-url="${esc(h.normalized_url)}">Re-Audit</button></td></tr>`
    ).join("") || '<tr><td colspan="7" class="p-4 text-center text-slate-500">No URLs or IPs audited yet.</td></tr>';

    body.querySelectorAll(".btn-reaudit").forEach((b) => b.addEventListener("click", () => {
      document.getElementById("ua-url").value = b.dataset.url;
      document.getElementById("ua-url").focus();
      window.scrollTo({ top: 0, behavior: "smooth" });
    }));
  }

  document.getElementById("url-audit-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const btn = document.getElementById("btn-run-url-audit");
    const scanPanel = document.getElementById("ua-scanning-panel");
    const stepEl = document.getElementById("ua-scan-step");
    const lbl3d = document.getElementById("ua-3d-label");
    const steps = [
      "Resolving DNS, IP & ASN/Geo...",
      "Inspecting HTTP, Tech Stack & Security Headers...",
      "Probing TLS 1.0-1.3 & X.509 Certificate...",
      "Discovering Subdomains & Capturing Screenshot...",
    ];
    let stepIdx = 0;
    btn.disabled = true; btn.textContent = "Analyzing...";
    scanPanel.classList.remove("hidden");
    window.RetestKit3D?.setScanning(true);
    if (lbl3d) lbl3d.textContent = "SCANNING...";
    stepEl.textContent = steps[0];
    const timer = setInterval(() => {
      stepIdx = (stepIdx + 1) % steps.length;
      stepEl.textContent = steps[stepIdx];
    }, 550);

    try {
      const res = await RetestKitAPI.auditUrl({
        url: document.getElementById("ua-url").value.trim(),
        authorized_confirmed: document.getElementById("ua-auth-confirm").checked,
        check_dns: document.getElementById("ua-check-dns").checked,
        discover_subdomains: document.getElementById("ua-discover-subs").checked,
        capture_screenshot: document.getElementById("ua-capture-shot").checked,
        save_as_findings: document.getElementById("ua-save-findings").checked,
      });
      renderUrlAuditResult(res);
      loadUrlAuditView();
    } catch (err) {
      alert(err.message);
      if (lbl3d) lbl3d.textContent = "ERROR";
    } finally {
      clearInterval(timer);
      window.RetestKit3D?.setScanning(false);
      scanPanel.classList.add("hidden");
      btn.disabled = false; btn.textContent = "Analyze Target";
    }
  });

  document.getElementById("import-findings-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const f = document.getElementById("import-findings-file").files[0];
    if (f) { await RetestKitAPI.importFindings(f); loadFindings(); }
  });
  document.getElementById("create-schedule-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    await RetestKitAPI.createSchedule({ name: document.getElementById("sch-name").value.trim(), frequency: document.getElementById("sch-freq").value });
    e.target.reset();
    loadSchedules();
  });
  document.getElementById("btn-gen-report")?.addEventListener("click", async () => {
    const res = await RetestKitAPI.generateReport({ report_type: document.getElementById("rep-type").value, format: document.getElementById("rep-fmt").value });
    document.getElementById("rep-msg").textContent = `Generated ${res.filename}`;
    loadReports();
  });

  loginForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    loginError.textContent = "";
    try {
      const res = await RetestKitAPI.login(document.getElementById("login-username").value.trim(), document.getElementById("login-password").value);
      RetestKitAPI.setSession(res.access_token, res.user);
      userBadge.textContent = `${res.user.username} (${res.user.role})`;
      loginModal.classList.add("hidden"); loginModal.classList.remove("flex");
      loadCurrent();
    } catch (err) { loginError.textContent = err.message; }
  });
  document.getElementById("logout-btn")?.addEventListener("click", () => {
    RetestKitAPI.clearSession();
    loginModal.classList.remove("hidden"); loginModal.classList.add("flex");
  });

  if (typeof lucide !== "undefined") lucide.createIcons();
  window.RetestKit3D?.init("ua-3d-canvas");

  document.querySelectorAll(".tilt-card").forEach((card) => {
    card.addEventListener("mousemove", (e) => {
      const r = card.getBoundingClientRect();
      const x = (e.clientX - r.left) / r.width - 0.5;
      const y = (e.clientY - r.top) / r.height - 0.5;
      card.style.transform = `perspective(900px) rotateX(${(-y * 3.5).toFixed(2)}deg) rotateY(${(x * 3.5).toFixed(2)}deg)`;
    });
    card.addEventListener("mouseleave", () => { card.style.transform = ""; });
  });

  refreshHealth();
  const u = RetestKitAPI.getStoredUser();
  if (RetestKitAPI.getToken() && u) { userBadge.textContent = `${u.username} (${u.role})`; loadUrlAuditView(); }
  else { loginModal.classList.remove("hidden"); loginModal.classList.add("flex"); }
});
