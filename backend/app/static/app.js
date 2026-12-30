/* ETHIGUARD Frontend Application – Live FastAPI REST Integration */
(() => {
  const STAGES = [
    { num: 1, label: "Initializing scan" },
    { num: 2, label: "Collecting information" },
    { num: 3, label: "Extracting & preprocessing" },
    { num: 4, label: "Detecting vulnerabilities" },
    { num: 5, label: "Validating findings" },
    { num: 6, label: "Calculating severity" },
    { num: 7, label: "Generating report" },
  ];

  const state = {
    token: localStorage.getItem("ethiguard_token") || "",
    user: null,
    activePage: "dashboard",
    activeScanId: null,
    activeBundle: null,
    pollTimer: null,
    selectedZipFile: null,
    compareIds: new Set(),
  };

  const $ = (sel) => document.querySelector(sel);
  const $$ = (sel) => Array.from(document.querySelectorAll(sel));
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

  function toast(msg, isError = false) {
    const el = $("#toast");
    el.textContent = msg;
    el.style.borderColor = isError ? "#ef4444" : "#22d3ee";
    el.classList.remove("hidden");
    clearTimeout(toast._t);
    toast._t = setTimeout(() => el.classList.add("hidden"), 3500);
  }

  async function api(path, opts = {}) {
    const headers = Object.assign({}, opts.headers || {});
    if (state.token) headers["Authorization"] = `Bearer ${state.token}`;
    if (opts.body && !(opts.body instanceof FormData) && !headers["Content-Type"]) {
      headers["Content-Type"] = "application/json";
    }
    const resp = await fetch(`/api${path}`, Object.assign({}, opts, { headers }));
    if (resp.status === 401 && !path.startsWith("/auth/")) {
      logout();
      throw new Error("Session expired. Please sign in again.");
    }
    const contentType = resp.headers.get("content-type") || "";
    const data = contentType.includes("application/json") ? await resp.json() : await resp.text();
    if (!resp.ok) {
      throw new Error((data && data.detail) || `Request failed (${resp.status})`);
    }
    return data;
  }

  function showView(viewId) {
    $$(".view").forEach((v) => v.classList.remove("active"));
    if (viewId === "shell") {
      $("#app-shell").classList.remove("hidden");
    } else {
      $("#app-shell").classList.add("hidden");
      $(`#view-${viewId}`).classList.add("active");
    }
  }

  function stopPolling() {
    if (state.pollTimer) {
      clearInterval(state.pollTimer);
      state.pollTimer = null;
    }
  }

  function navigatePage(page) {
    stopPolling();
    state.activePage = page;
    $$(".page").forEach((p) => p.classList.remove("active"));
    $(`#page-${page}`).classList.add("active");
    $$(".nav-item").forEach((btn) => btn.classList.toggle("active", btn.dataset.page === page));
    const titles = {
      dashboard: "Security Dashboard",
      "new-scan": "New Security Assessment",
      progress: "Live Scan Progress",
      results: "Assessment Results Dashboard",
      history: "Scan History & Comparison",
      ai: "AI Vulnerability Detection Engine",
    };
    $("#page-title").textContent = titles[page] || "ETHIGUARD";

    if (page === "dashboard") loadDashboard();
    if (page === "history") loadHistory();
    if (page === "ai") loadAiStatus();
  }

  function setAuthTab(tab) {
    $("#tab-login").classList.toggle("active", tab === "login");
    $("#tab-register").classList.toggle("active", tab === "register");
    $("#form-login").classList.toggle("hidden", tab !== "login");
    $("#form-register").classList.toggle("hidden", tab !== "register");
    $("#auth-error").classList.add("hidden");
  }

  function logout() {
    stopPolling();
    state.token = "";
    state.user = null;
    localStorage.removeItem("ethiguard_token");
    showView("landing");
  }

  async function loadHealth() {
    try {
      const h = await fetch("/api/health").then((r) => r.json());
      const nmap = h.integrations?.nmap_installed ? "Nmap: ready" : "Nmap: not installed";
      const ai = h.ai_model_ready ? `AI: ${h.ai_model_version}` : "AI: untrained";
      $("#sys-status").innerHTML = `${esc(ai)}<br>${esc(nmap)}`;
      $("#nmap-hint").textContent = h.integrations?.nmap_installed
        ? "Nmap detected; runs safe top-ports scan on authorized target."
        : "Nmap binary not detected in this environment; port scan will be skipped honestly.";
    } catch {
      $("#sys-status").textContent = "Backend status unavailable";
    }
  }

  // --- Dashboard ---
  async function loadDashboard() {
    try {
      const data = await api("/dashboard/summary");
      const s = data.stats;
      $("#dashboard-kpis").innerHTML = [
        { label: "Total Scans", value: s.total_scans, cls: "" },
        { label: "Completed", value: s.completed_scans, cls: "ok" },
        { label: "Running", value: s.running_scans, cls: "cyan" },
        { label: "Total Vulnerabilities", value: s.total_vulnerabilities, cls: "" },
        { label: "Critical", value: s.critical_findings, cls: "crit" },
        { label: "High", value: s.high_findings, cls: "high" },
        { label: "Medium", value: s.medium_findings, cls: "med" },
        { label: "Low", value: s.low_findings, cls: "low" },
      ].map((k) => `<div class="kpi ${k.cls}"><div class="label">${esc(k.label)}</div><div class="value">${k.value}</div></div>`).join("");

      const sevColors = { Critical: "#ef4444", High: "#f97316", Medium: "#f59e0b", Low: "#38bdf8", Informational: "#64748b" };
      const sevEntries = Object.entries(data.severity_distribution);
      const sevMax = Math.max(1, ...sevEntries.map(([, v]) => v));
      $("#chart-severity").innerHTML = s.total_vulnerabilities === 0
        ? '<div class="empty-state">No vulnerabilities recorded yet. Run a URL or ZIP assessment to populate live charts.</div>'
        : sevEntries.map(([name, val]) => `
            <div class="bar-row">
              <span>${esc(name)}</span>
              <div class="bar-track"><div class="bar-fill" style="width:${(val / sevMax) * 100}%;background:${sevColors[name]}"></div></div>
              <strong style="text-align:right">${val}</strong>
            </div>`).join("");

      const cats = data.category_distribution || [];
      const catMax = Math.max(1, ...cats.map((c) => c.count));
      $("#chart-categories").innerHTML = cats.length === 0
        ? '<div class="empty-state">No category data yet.</div>'
        : cats.map((c) => `
            <div class="bar-row">
              <span class="truncate" title="${esc(c.category)}">${esc(c.category)}</span>
              <div class="bar-track"><div class="bar-fill" style="width:${(c.count / catMax) * 100}%;background:linear-gradient(90deg,#22d3ee,#3b82f6)"></div></div>
              <strong style="text-align:right">${c.count}</strong>
            </div>`).join("");

      const recent = data.recent_scans || [];
      $("#dashboard-recent").innerHTML = recent.length === 0
        ? '<div class="empty-state">No scans yet. Click <strong>+ New Assessment</strong> to start your first authorized security scan.</div>'
        : `<div class="table-wrap"><table><thead><tr><th>Target</th><th>Type</th><th>Status</th><th>Findings</th><th>Risk</th><th>Created</th><th></th></tr></thead><tbody>
            ${recent.map((r) => `
              <tr>
                <td><strong>${esc(r.display_name)}</strong></td>
                <td>${esc(r.target_type.toUpperCase())}</td>
                <td><span class="status-pill status-${esc(r.status)}">${esc(r.status)}</span></td>
                <td>${r.total_findings} (${r.critical_count}C / ${r.high_count}H)</td>
                <td>${r.overall_risk_score}</td>
                <td class="muted">${new Date(r.created_at).toLocaleString()}</td>
                <td><button class="btn btn-outline btn-sm" data-open-scan="${esc(r.id)}" data-scan-status="${esc(r.status)}">${r.status === "completed" ? "Results" : "Progress"}</button></td>
              </tr>`).join("")}
          </tbody></table></div>`;
      bindOpenScanButtons($("#dashboard-recent"));
    } catch (err) {
      toast(err.message, true);
    }
  }

  function bindOpenScanButtons(container) {
    container.querySelectorAll("[data-open-scan]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const id = btn.dataset.openScan;
        const st = btn.dataset.scanStatus;
        if (st === "completed") openResults(id);
        else openProgress(id);
      });
    });
  }

  // --- Progress ---
  async function openProgress(scanId) {
    state.activeScanId = scanId;
    navigatePage("progress");
    $("#btn-open-results").classList.add("hidden");
    $("#prog-error").classList.add("hidden");
    await refreshProgress();
    state.pollTimer = setInterval(refreshProgress, 1200);
  }

  async function refreshProgress() {
    if (!state.activeScanId || state.activePage !== "progress") return;
    try {
      const data = await api(`/scans/${state.activeScanId}/logs`);
      $("#prog-title").textContent = `Scan #${data.scan_id}`;
      $("#prog-subtitle").textContent = `${data.stage_label} (${data.progress_pct}%)`;
      $("#prog-bar").style.width = `${data.progress_pct}%`;
      const pill = $("#prog-status-badge");
      pill.textContent = data.status.toUpperCase();
      pill.className = `status-pill status-${data.status}`;

      $("#prog-stages").innerHTML = STAGES.map((st) => {
        let cls = "";
        if (data.status === "completed" || data.current_stage > st.num) cls = "done";
        else if (data.current_stage === st.num && data.status !== "failed") cls = "active";
        return `<div class="stage-chip ${cls}">${st.num}. ${esc(st.label)}</div>`;
      }).join("");

      $("#prog-logs").innerHTML = (data.logs || []).map((l) => `
        <div class="log-line log-${esc(l.level)}">[${new Date(l.created_at).toLocaleTimeString()}] [${esc(l.level)}] ${esc(l.message)}</div>
      `).join("") || '<span class="muted">Waiting for log entries...</span>';
      const consoleEl = $("#prog-logs");
      consoleEl.scrollTop = consoleEl.scrollHeight;

      if (data.status === "failed") {
        stopPolling();
        $("#prog-error").textContent = data.error_message || "Scan failed.";
        $("#prog-error").classList.remove("hidden");
      } else if (data.status === "completed") {
        stopPolling();
        $("#btn-open-results").classList.remove("hidden");
        toast("Scan completed! Ready to inspect results.");
      }
    } catch (err) {
      stopPolling();
      toast(err.message, true);
    }
  }

  // --- Results ---
  async function openResults(scanId) {
    state.activeScanId = scanId;
    navigatePage("results");
    $("#res-findings-list").innerHTML = '<div class="empty-state">Loading results from database...</div>';
    try {
      const bundle = await api(`/scans/${scanId}`);
      state.activeBundle = bundle;
      const s = bundle.scan;
      $("#res-title").textContent = s.display_name;
      $("#res-meta").textContent = `${s.target_type.toUpperCase()} Assessment • Scan ID: ${s.id} • Risk Score: ${s.overall_risk_score}/100 • Completed: ${s.completed_at ? new Date(s.completed_at).toLocaleString() : "N/A"}`;

      $("#res-kpis").innerHTML = [
        { label: "Total Findings", value: s.total_findings, cls: "" },
        { label: "Risk Score", value: `${s.overall_risk_score}`, cls: s.overall_risk_score >= 60 ? "crit" : s.overall_risk_score >= 30 ? "med" : "ok" },
        { label: "Critical", value: s.critical_count, cls: "crit" },
        { label: "High", value: s.high_count, cls: "high" },
        { label: "Medium", value: s.medium_count, cls: "med" },
        { label: "Low", value: s.low_count, cls: "low" },
        { label: "Confirmed", value: s.confirmed_count, cls: "cyan" },
        { label: "Suspected", value: s.suspected_count, cls: "med" },
      ].map((k) => `<div class="kpi ${k.cls}"><div class="label">${esc(k.label)}</div><div class="value">${k.value}</div></div>`).join("");

      renderFindingsList();
      renderReconPane(bundle);
      renderValidationPane(bundle);
      renderLimitationsPane(bundle);
    } catch (err) {
      toast(err.message, true);
    }
  }

  function renderFindingsList() {
    if (!state.activeBundle) return;
    const sev = $("#filter-res-sev").value;
    const val = $("#filter-res-val").value;
    const q = $("#filter-res-q").value.trim().toLowerCase();
    const list = (state.activeBundle.findings || []).filter((f) => {
      if (sev !== "ALL" && f.severity !== sev) return false;
      if (val !== "ALL" && f.validation_status !== val) return false;
      if (!q) return true;
      return [f.title, f.category, f.cwe_id, f.cve_id, f.affected_location, f.description].join(" ").toLowerCase().includes(q);
    });
    if (!list.length) {
      $("#res-findings-list").innerHTML = '<div class="empty-state">No findings match the current filter.</div>';
      return;
    }
    $("#res-findings-list").innerHTML = list.map((f) => `
      <details class="finding">
        <summary>
          <span class="badge sev-${esc(f.severity)}">${esc(f.severity)}</span>
          <strong style="flex:1;min-width:200px">${esc(f.title)}</strong>
          <span class="chip">${esc(f.validation_status)}</span>
          ${f.cvss_score != null ? `<span class="muted">CVSS ${f.cvss_score}</span>` : ""}
          ${f.ai_confidence != null ? `<span class="muted">AI ${Math.round(f.ai_confidence * 100)}%</span>` : ""}
        </summary>
        <div class="finding-body">
          <p class="muted">
            <strong>ID:</strong> ${esc(f.id)} &bull;
            <strong>Category:</strong> ${esc(f.category)} &bull;
            <strong>CWE:</strong> ${esc(f.cwe_id || "N/A")} &bull;
            ${f.cve_id ? `<strong>CVE:</strong> ${esc(f.cve_id)} &bull; ` : ""}
            <strong>OWASP:</strong> ${esc(f.owasp_category || "N/A")}
          </p>
          <p class="muted">
            <strong>Affected Location:</strong> ${esc(f.affected_location)}${f.line_number ? `:${f.line_number}` : ""} &bull;
            <strong>Detection Method:</strong> ${esc(f.detection_method)}${f.model_version ? ` (${esc(f.model_version)})` : ""}
          </p>
          <h5>Technical Description</h5><p>${esc(f.description)}</p>
          <h5>Evidence</h5><pre>${esc(f.evidence)}</pre>
          <h5>Potential Impact</h5><p>${esc(f.impact)}</p>
          <h5>Remediation Recommendation</h5><p>${esc(f.remediation)}</p>
        </div>
      </details>`).join("");
  }

  function renderReconPane(bundle) {
    const r = bundle.reconnaissance || {};
    if (bundle.scan.target_type === "zip") {
      const ps = r.project_structure || {};
      const langs = Object.entries(ps.languages || {}).map(([k, v]) => `<span class="chip">${esc(k)}: ${v}</span>`).join("") || "None";
      const fws = (ps.frameworks || []).map((fw) => `<span class="chip">${esc(fw)}</span>`).join("") || "None detected";
      const deps = ps.dependencies || [];
      $("#res-pane-recon").innerHTML = `
        <p><strong>Files Scanned:</strong> ${ps.total_files || 0} &bull; <strong>Total Lines:</strong> ${ps.total_lines || 0} &bull; <strong>Manifests:</strong> ${esc((ps.manifests || []).join(", ") || "None")}</p>
        <p><strong>Languages:</strong> ${langs}</p>
        <p><strong>Frameworks:</strong> ${fws}</p>
        ${deps.length ? `<h4 style="margin-top:14px">Inventoried Dependencies (${deps.length})</h4><div class="table-wrap"><table><thead><tr><th>Ecosystem</th><th>Package</th><th>Version</th><th>Manifest</th><th>Advisories</th></tr></thead><tbody>${deps.slice(0, 40).map((d) => `<tr><td>${esc(d.ecosystem)}</td><td>${esc(d.name)}</td><td>${esc(d.version)}</td><td>${esc(d.manifest)}</td><td>${d.vulnerability_count ?? "N/A"}</td></tr>`).join("")}</tbody></table></div>` : ""}`;
      return;
    }
    const dns = r.dns || {};
    const http = r.http_security || {};
    const tls = http.tls || {};
    const techs = (r.technologies || []).map((t) => `<span class="chip">${esc(t.name)} (${esc(t.category)})</span>`).join("") || "None fingerprinted";
    const subs = r.subdomains || [];
    const crawl = r.crawl || {};
    $("#res-pane-recon").innerHTML = `
      <p><strong>Domain:</strong> ${esc(r.domain || "N/A")} &bull; <strong>Resolved IPs:</strong> ${esc((dns.resolved_ips || []).join(", ") || "N/A")}</p>
      <p><strong>DNS A:</strong> ${esc((dns.A || []).join(", ") || "None")} &bull; <strong>MX:</strong> ${esc((dns.MX || []).join(", ") || "None")} &bull; <strong>NS:</strong> ${esc((dns.NS || []).join(", ") || "None")}</p>
      <p><strong>TLS:</strong> ${tls.verified ? `Verified (${esc(tls.protocol)}, expires in ${tls.days_remaining}d, issuer: ${esc(tls.issuer || "N/A")})` : esc(tls.error || "Not available")}</p>
      <p><strong>HTTP Status:</strong> ${esc(http.status_code ?? "N/A")} &bull; <strong>robots.txt:</strong> ${http.robots_txt?.exists ? "Present" : "Absent"} &bull; <strong>sitemap.xml:</strong> ${http.sitemap_xml?.exists ? "Present" : "Absent"}</p>
      <p><strong>Technologies:</strong> ${techs}</p>
      <p><strong>Crawl Summary:</strong> ${(crawl.pages || []).length} page(s), ${(crawl.forms || []).length} form(s), ${(crawl.parameters || []).length} parameter(s), ${(crawl.endpoints || []).length} endpoint ref(s)</p>
      <h4 style="margin-top:14px">WHOIS Summary</h4>
      <pre style="background:#070f1d;border:1px solid var(--border);border-radius:8px;padding:10px;font-size:12px;overflow-x:auto">${esc(JSON.stringify(r.whois || {}, null, 2))}</pre>
      ${subs.length ? `<h4 style="margin-top:14px">Discovered Subdomains via crt.sh (${subs.length})</h4><div class="table-wrap"><table><thead><tr><th>Subdomain</th><th>Reachability</th><th>Resolved IPs</th></tr></thead><tbody>${subs.map((sb) => `<tr><td>${esc(sb.subdomain)}</td><td>${esc(sb.reachability)}</td><td>${esc((sb.resolved_ips || []).join(", ") || "-")}</td></tr>`).join("")}</tbody></table></div>` : ""}`;
  }

  function renderValidationPane(bundle) {
    const vals = bundle.validation_results || [];
    $("#res-pane-validation").innerHTML = !vals.length
      ? '<div class="empty-state">No validation records stored.</div>'
      : `<div class="table-wrap"><table><thead><tr><th>Check</th><th>Category</th><th>Method</th><th>Target</th><th>Outcome</th><th>Evidence</th></tr></thead><tbody>
          ${vals.map((v) => `<tr><td>${esc(v.check_name)}</td><td>${esc(v.category)}</td><td>${esc(v.method)}</td><td class="muted">${esc(v.target)}</td><td><span class="chip">${esc(v.outcome)}</span></td><td class="muted">${esc(v.evidence)}</td></tr>`).join("")}
        </tbody></table></div>`;
  }

  function renderLimitationsPane(bundle) {
    const lims = bundle.scan.limitations || [];
    $("#res-pane-limitations").innerHTML = lims.length
      ? `<ul>${lims.map((l) => `<li style="margin-bottom:8px">${esc(l)}</li>`).join("")}</ul>`
      : '<div class="empty-state">No additional scan limitations recorded.</div>';
  }

  async function downloadReport(scanId, fmt) {
    try {
      const resp = await fetch(`/api/reports/${scanId}/${fmt}`, {
        headers: { Authorization: `Bearer ${state.token}` },
      });
      if (!resp.ok) throw new Error(`Download failed (${resp.status})`);
      const blob = await resp.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `ethiguard_${scanId}.${fmt}`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      toast(`${fmt.toUpperCase()} report downloaded.`);
    } catch (err) {
      toast(err.message, true);
    }
  }

  // --- History ---
  async function loadHistory() {
    const params = new URLSearchParams();
    const s = $("#hist-search").value.trim();
    const t = $("#hist-type").value;
    const st = $("#hist-status").value;
    if (s) params.set("search", s);
    if (t) params.set("target_type", t);
    if (st) params.set("status", st);

    try {
      const data = await api(`/scans?${params.toString()}`);
      const scans = data.scans || [];
      if (!scans.length) {
        $("#history-table").innerHTML = '<div class="empty-state">No matching scans found.</div>';
        return;
      }
      $("#history-table").innerHTML = `<div class="table-wrap"><table>
        <thead><tr><th></th><th>Target</th><th>Type</th><th>Status</th><th>Findings</th><th>Risk</th><th>Date</th><th>Actions</th></tr></thead>
        <tbody>${scans.map((r) => `
          <tr>
            <td><input type="checkbox" class="cmp-chk" data-id="${esc(r.id)}" ${state.compareIds.has(r.id) ? "checked" : ""} /></td>
            <td><strong>${esc(r.display_name)}</strong><div class="muted" style="font-size:11px">${esc(r.id)}</div></td>
            <td>${esc(r.target_type.toUpperCase())}</td>
            <td><span class="status-pill status-${esc(r.status)}">${esc(r.status)}</span></td>
            <td>${r.total_findings} (${r.critical_count}C / ${r.high_count}H)</td>
            <td>${r.overall_risk_score}</td>
            <td class="muted">${new Date(r.created_at).toLocaleString()}</td>
            <td class="btn-group">
              <button class="btn btn-outline btn-sm" data-open-scan="${esc(r.id)}" data-scan-status="${esc(r.status)}">${r.status === "completed" ? "Open" : "Track"}</button>
              <button class="btn btn-ghost btn-sm" data-dl-pdf="${esc(r.id)}">PDF</button>
              <button class="btn btn-danger btn-sm" data-del-scan="${esc(r.id)}">Delete</button>
            </td>
          </tr>`).join("")}
        </tbody></table></div>`;

      bindOpenScanButtons($("#history-table"));
      $$(".cmp-chk").forEach((chk) => {
        chk.addEventListener("change", () => {
          if (chk.checked) {
            if (state.compareIds.size >= 2) {
              chk.checked = false;
              toast("Select exactly two scans to compare.", true);
              return;
            }
            state.compareIds.add(chk.dataset.id);
          } else {
            state.compareIds.delete(chk.dataset.id);
          }
          const btn = $("#btn-compare");
          btn.textContent = `Compare Selected (${state.compareIds.size}/2)`;
          btn.disabled = state.compareIds.size !== 2;
        });
      });
      $("#history-table").querySelectorAll("[data-dl-pdf]").forEach((b) => b.addEventListener("click", () => downloadReport(b.dataset.dlPdf, "pdf")));
      $("#history-table").querySelectorAll("[data-del-scan]").forEach((b) => b.addEventListener("click", async () => {
        if (!confirm("Permanently delete this scan and its generated reports?")) return;
        try {
          await api(`/scans/${b.dataset.delScan}`, { method: "DELETE" });
          state.compareIds.delete(b.dataset.delScan);
          toast("Scan deleted.");
          loadHistory();
        } catch (err) {
          toast(err.message, true);
        }
      }));
    } catch (err) {
      toast(err.message, true);
    }
  }

  async function runCompare() {
    const ids = Array.from(state.compareIds);
    if (ids.length !== 2) return;
    try {
      const cmp = await api("/scans/compare", { method: "POST", body: JSON.stringify({ scan_ids: ids }) });
      const d = cmp.delta;
      const panel = $("#compare-panel");
      panel.classList.remove("hidden");
      panel.innerHTML = `
        <h3>Assessment Comparison: ${esc(cmp.scan_a.display_name)} vs ${esc(cmp.scan_b.display_name)}</h3>
        <div class="kpi-grid compact" style="margin-bottom:14px">
          <div class="kpi"><div class="label">Findings Delta</div><div class="value">${d.total_findings >= 0 ? "+" : ""}${d.total_findings}</div></div>
          <div class="kpi"><div class="label">Risk Score Delta</div><div class="value">${d.risk_score >= 0 ? "+" : ""}${d.risk_score}</div></div>
          <div class="kpi crit"><div class="label">Critical Delta</div><div class="value">${d.critical >= 0 ? "+" : ""}${d.critical}</div></div>
          <div class="kpi high"><div class="label">High Delta</div><div class="value">${d.high >= 0 ? "+" : ""}${d.high}</div></div>
        </div>
        <p><strong>New Categories in B:</strong> ${(d.new_categories || []).map((c) => `<span class="chip">${esc(c)}</span>`).join("") || "None"}</p>
        <p><strong>Resolved vs A:</strong> ${(d.resolved_categories || []).map((c) => `<span class="chip">${esc(c)}</span>`).join("") || "None"}</p>
        <p><strong>Shared Categories:</strong> ${(d.shared_categories || []).map((c) => `<span class="chip">${esc(c)}</span>`).join("") || "None"}</p>`;
    } catch (err) {
      toast(err.message, true);
    }
  }

  // --- AI Engine ---
  async function loadAiStatus() {
    try {
      const ai = await api("/ai/status");
      if (!ai.trained) {
        $("#ai-meta-panel").innerHTML = '<div class="alert error">AI models are not trained yet. Run <code>python -m app.ai_engine.training.train_sklearn</code> in <code>backend/</code>.</div>';
        return;
      }
      $("#ai-meta-panel").innerHTML = `
        <p><strong>Model Version:</strong> ${esc(ai.version)} &bull; <strong>Dataset:</strong> ${esc(ai.dataset_name)}</p>
        <p class="muted"><strong>Samples:</strong> ${ai.total_unique_samples} unique (${ai.train_samples} train / ${ai.test_samples} held-out test) &bull; <strong>TensorFlow:</strong> ${esc(ai.tensorflow_status)}</p>
        <p class="hint">${esc(ai.dataset_notes)}</p>
        ${(ai.models || []).map((m) => `
          <div style="background:var(--bg-elev);border:1px solid var(--border);border-radius:12px;padding:14px;margin-top:14px">
            <h4 style="margin:0 0 8px;color:var(--cyan)">${esc(m.name)}</h4>
            <p class="muted" style="margin:0 0 10px">${esc(m.framework)} &bull; Task: ${esc(m.task)}</p>
            <div class="kpi-grid compact">
              <div class="kpi cyan"><div class="label">Accuracy</div><div class="value">${(m.accuracy * 100).toFixed(1)}%</div></div>
              <div class="kpi"><div class="label">Precision</div><div class="value">${(m.precision_score * 100).toFixed(1)}%</div></div>
              <div class="kpi"><div class="label">Recall</div><div class="value">${(m.recall_score * 100).toFixed(1)}%</div></div>
              <div class="kpi ok"><div class="label">F1 Score</div><div class="value">${(m.f1_score * 100).toFixed(1)}%</div></div>
            </div>
            <details style="margin-top:10px">
              <summary class="muted" style="cursor:pointer;font-size:12.5px">View Held-Out Confusion Matrix</summary>
              <div class="table-wrap" style="margin-top:8px">
                <table class="cm-table">
                  <thead><tr><th>Actual \\ Pred</th>${(m.classes || []).map((c) => `<th>${esc(c.slice(0, 10))}</th>`).join("")}</tr></thead>
                  <tbody>${(m.confusion_matrix || []).map((row, idx) => `<tr><th>${esc((m.classes[idx] || "").slice(0, 14))}</th>${row.map((v) => `<td style="${v > 0 ? "color:#22d3ee;font-weight:700" : "color:#475569"}">${v}</td>`).join("")}</tr>`).join("")}</tbody>
                </table>
              </div>
            </details>
          </div>`).join("")}`;
    } catch (err) {
      toast(err.message, true);
    }
  }

  // --- Wire Events ---
  function bindEvents() {
    $$("[data-nav]").forEach((el) => {
      el.addEventListener("click", () => {
        showView(el.dataset.nav);
        if (el.dataset.authTab) setAuthTab(el.dataset.authTab);
      });
    });
    $("#tab-login").addEventListener("click", () => setAuthTab("login"));
    $("#tab-register").addEventListener("click", () => setAuthTab("register"));

    $("#form-login").addEventListener("submit", async (e) => {
      e.preventDefault();
      $("#auth-error").classList.add("hidden");
      try {
        const res = await api("/auth/login", {
          method: "POST",
          body: JSON.stringify({
            identifier: $("#login-identifier").value.trim(),
            password: $("#login-password").value,
          }),
        });
        state.token = res.access_token;
        state.user = res.user;
        localStorage.setItem("ethiguard_token", state.token);
        $("#current-username").textContent = res.user.username;
        showView("shell");
        loadHealth();
        navigatePage("dashboard");
      } catch (err) {
        $("#auth-error").textContent = err.message;
        $("#auth-error").classList.remove("hidden");
      }
    });

    $("#form-register").addEventListener("submit", async (e) => {
      e.preventDefault();
      $("#auth-error").classList.add("hidden");
      try {
        const res = await api("/auth/register", {
          method: "POST",
          body: JSON.stringify({
            username: $("#reg-username").value.trim(),
            email: $("#reg-email").value.trim(),
            password: $("#reg-password").value,
          }),
        });
        state.token = res.access_token;
        state.user = res.user;
        localStorage.setItem("ethiguard_token", state.token);
        $("#current-username").textContent = res.user.username;
        showView("shell");
        loadHealth();
        navigatePage("dashboard");
        toast("Account created successfully!");
      } catch (err) {
        $("#auth-error").textContent = err.message;
        $("#auth-error").classList.remove("hidden");
      }
    });

    $("#btn-logout").addEventListener("click", logout);
    $$("[data-page]").forEach((el) => el.addEventListener("click", () => navigatePage(el.dataset.page)));
    $("#btn-refresh").addEventListener("click", () => navigatePage(state.activePage));

    // New Scan tabs
    $("#scan-tab-url").addEventListener("click", () => {
      $("#scan-tab-url").classList.add("active");
      $("#scan-tab-zip").classList.remove("active");
      $("#form-url-scan").classList.remove("hidden");
      $("#form-zip-scan").classList.add("hidden");
      $("#new-scan-error").classList.add("hidden");
    });
    $("#scan-tab-zip").addEventListener("click", () => {
      $("#scan-tab-zip").classList.add("active");
      $("#scan-tab-url").classList.remove("active");
      $("#form-zip-scan").classList.remove("hidden");
      $("#form-url-scan").classList.add("hidden");
      $("#new-scan-error").classList.add("hidden");
    });

    // URL Scan submit
    $("#form-url-scan").addEventListener("submit", async (e) => {
      e.preventDefault();
      $("#new-scan-error").classList.add("hidden");
      const btn = $("#btn-start-url");
      btn.disabled = true;
      try {
        const res = await api("/scans/url", {
          method: "POST",
          body: JSON.stringify({
            url: $("#scan-url-input").value.trim(),
            authorization_confirmed: $("#scan-auth-confirm").checked,
            config: {
              reconnaissance: $("#url-cfg-recon").checked,
              technology_detection: $("#url-cfg-tech").checked,
              header_analysis: $("#url-cfg-headers").checked,
              source_code_analysis: false,
              dependency_analysis: false,
              ai_detection: $("#url-cfg-ai").checked,
              safe_validation: $("#url-cfg-val").checked,
              nmap_enabled: $("#url-cfg-nmap").checked,
              max_crawl_pages: Number($("#url-cfg-maxpages").value) || 12,
            },
          }),
        });
        openProgress(res.scan_id);
      } catch (err) {
        $("#new-scan-error").textContent = err.message;
        $("#new-scan-error").classList.remove("hidden");
      } finally {
        btn.disabled = false;
      }
    });

    // ZIP Drag & Drop
    const dz = $("#zip-dropzone");
    const zipInput = $("#scan-zip-input");
    const setZip = (file) => {
      if (!file) return;
      if (!file.name.toLowerCase().endsWith(".zip")) {
        toast("Please select a .zip file.", true);
        return;
      }
      state.selectedZipFile = file;
      $("#zip-selected-info").innerHTML = `Selected: <strong>${esc(file.name)}</strong> (${(file.size / 1024).toFixed(1)} KB)`;
    };
    dz.addEventListener("click", () => zipInput.click());
    zipInput.addEventListener("change", () => setZip(zipInput.files[0]));
    dz.addEventListener("dragover", (e) => { e.preventDefault(); dz.classList.add("dragover"); });
    dz.addEventListener("dragleave", () => dz.classList.remove("dragover"));
    dz.addEventListener("drop", (e) => { e.preventDefault(); dz.classList.remove("dragover"); setZip(e.dataTransfer.files[0]); });

    $("#form-zip-scan").addEventListener("submit", async (e) => {
      e.preventDefault();
      $("#new-scan-error").classList.add("hidden");
      if (!state.selectedZipFile) {
        $("#new-scan-error").textContent = "Please choose a .zip source code archive first.";
        $("#new-scan-error").classList.remove("hidden");
        return;
      }
      const btn = $("#btn-start-zip");
      btn.disabled = true;
      try {
        const fd = new FormData();
        fd.append("file", state.selectedZipFile);
        fd.append("config_json", JSON.stringify({
          reconnaissance: false,
          technology_detection: true,
          header_analysis: false,
          source_code_analysis: $("#zip-cfg-source").checked,
          dependency_analysis: $("#zip-cfg-deps").checked,
          ai_detection: $("#zip-cfg-ai").checked,
          safe_validation: $("#zip-cfg-val").checked,
          nmap_enabled: false,
        }));
        const res = await api("/scans/zip", { method: "POST", body: fd });
        state.selectedZipFile = null;
        zipInput.value = "";
        $("#zip-selected-info").textContent = "Max 25 MB • Max 1,000 files • Zip-slip & decompression bomb protection enabled";
        openProgress(res.scan_id);
      } catch (err) {
        $("#new-scan-error").textContent = err.message;
        $("#new-scan-error").classList.remove("hidden");
      } finally {
        btn.disabled = false;
      }
    });

    $("#btn-open-results").addEventListener("click", () => {
      if (state.activeScanId) openResults(state.activeScanId);
    });

    // Results tabs & filters
    $$("[data-res-tab]").forEach((btn) => {
      btn.addEventListener("click", () => {
        $$("[data-res-tab]").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        ["findings", "recon", "validation", "limitations"].forEach((t) => {
          $(`#res-pane-${t}`).classList.toggle("hidden", t !== btn.dataset.resTab);
        });
      });
    });
    ["#filter-res-sev", "#filter-res-val", "#filter-res-q"].forEach((sel) => {
      $(sel).addEventListener("input", renderFindingsList);
      $(sel).addEventListener("change", renderFindingsList);
    });
    $("#dl-pdf").addEventListener("click", () => state.activeScanId && downloadReport(state.activeScanId, "pdf"));
    $("#dl-html").addEventListener("click", () => state.activeScanId && downloadReport(state.activeScanId, "html"));
    $("#dl-json").addEventListener("click", () => state.activeScanId && downloadReport(state.activeScanId, "json"));

    // History filters
    $("#hist-search").addEventListener("input", () => loadHistory());
    $("#hist-type").addEventListener("change", () => loadHistory());
    $("#hist-status").addEventListener("change", () => loadHistory());
    $("#btn-compare").addEventListener("click", runCompare);

    // AI live predict
    $("#form-ai-predict").addEventListener("submit", async (e) => {
      e.preventDefault();
      const code = $("#ai-code-input").value.trim();
      if (!code) return;
      try {
        const res = await api("/ai/predict", { method: "POST", body: JSON.stringify({ code_snippet: code }) });
        $("#ai-predict-result").innerHTML = `
          <div style="background:var(--bg-elev);border:1px solid var(--border);border-radius:10px;padding:14px">
            <p style="margin:0 0 8px"><strong>Prediction:</strong> <span class="chip">${esc(res.predicted_category)}</span> &bull;
              <strong>Vulnerable Prob:</strong> ${(res.binary_vulnerable_probability * 100).toFixed(1)}% &bull;
              <strong>Confidence:</strong> ${(res.confidence * 100).toFixed(1)}% &bull;
              <strong>Model:</strong> ${esc(res.model_version)}</p>
            <p class="muted" style="margin:0 0 6px"><strong>Top Candidates:</strong> ${(res.top_candidates || []).map((c) => `${esc(c.category)} (${(c.probability * 100).toFixed(1)}%)`).join(", ")}</p>
            <p class="muted" style="margin:0"><strong>Supporting Features:</strong> ${(res.supporting_features || []).map(esc).join(" • ") || "None highlighted"}</p>
          </div>`;
      } catch (err) {
        toast(err.message, true);
      }
    });
  }

  async function init() {
    bindEvents();
    if (state.token) {
      try {
        const user = await api("/auth/me");
        state.user = user;
        $("#current-username").textContent = user.username;
        showView("shell");
        loadHealth();
        navigatePage("dashboard");
        return;
      } catch {
        logout();
      }
    }
    showView("landing");
  }

  init();
})();
