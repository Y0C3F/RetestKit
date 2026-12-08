const RetestKitAPI = (() => {
  const TOKEN_KEY = "retestkit_jwt";
  const USER_KEY = "retestkit_user";

  const getToken = () => localStorage.getItem(TOKEN_KEY);
  const getStoredUser = () => {
    try { return JSON.parse(localStorage.getItem(USER_KEY) || "null"); } catch { return null; }
  };
  const setSession = (token, user) => {
    localStorage.setItem(TOKEN_KEY, token);
    localStorage.setItem(USER_KEY, JSON.stringify(user));
  };
  const clearSession = () => {
    localStorage.removeItem(TOKEN_KEY);
    localStorage.removeItem(USER_KEY);
  };

  async function req(path, opts = {}) {
    const isFD = opts.body instanceof FormData;
    const headers = isFD ? { ...(opts.headers || {}) } : { "Content-Type": "application/json", ...(opts.headers || {}) };
    const tok = getToken();
    if (tok) headers["Authorization"] = `Bearer ${tok}`;
    const resp = await fetch(path, { ...opts, headers });
    if (resp.status === 401) {
      clearSession();
      window.dispatchEvent(new CustomEvent("retestkit:auth-required"));
    }
    const ct = resp.headers.get("content-type") || "";
    const data = ct.includes("application/json") ? await resp.json() : await resp.text();
    if (!resp.ok) throw new Error(data?.detail || `HTTP ${resp.status}`);
    return data;
  }

  async function fetchBlobUrl(path) {
    const headers = {};
    const tok = getToken();
    if (tok) headers["Authorization"] = `Bearer ${tok}`;
    const resp = await fetch(path, { headers });
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    const blob = await resp.blob();
    return URL.createObjectURL(blob);
  }

  return {
    getToken, getStoredUser, setSession, clearSession, fetchBlobUrl,
    health: () => req("/api/health"),
    login: (username, password) => req("/api/auth/login", { method: "POST", body: JSON.stringify({ username, password }) }),
    summary: () => req("/api/dashboard/summary"),
    listFindings: (search = "", status = "", severity = "") => {
      const p = new URLSearchParams();
      if (search) p.set("search", search);
      if (status) p.set("status", status);
      if (severity) p.set("severity", severity);
      return req(`/api/findings?${p.toString()}`);
    },
    findingDetail: (id) => req(`/api/findings/${encodeURIComponent(id)}`),
    createFinding: (payload) => req("/api/findings", { method: "POST", body: JSON.stringify(payload) }),
    deleteFinding: (id) => req(`/api/findings/${encodeURIComponent(id)}`, { method: "DELETE" }),
    verifyEvidenceIntegrity: (execId) => req(`/api/evidence/${encodeURIComponent(execId)}/verify-integrity`),
    setEmergencyStop: (enabled) => req("/api/system/emergency-stop", { method: "POST", body: JSON.stringify({ enabled }) }),
    importFindings: (file) => { const fd = new FormData(); fd.append("file", file); return req("/api/findings/import", { method: "POST", body: fd }); },
    verifyFinding: (id, dryRun = false) => req(`/api/findings/${encodeURIComponent(id)}/verify?dry_run=${dryRun}`, { method: "POST" }),
    verifyAll: () => req("/api/findings/verify-all", { method: "POST" }),
    listAssets: () => req("/api/assets"),
    createAsset: (payload) => req("/api/assets", { method: "POST", body: JSON.stringify(payload) }),
    toggleAsset: (id) => req(`/api/assets/${encodeURIComponent(id)}/toggle`, { method: "POST" }),
    listTests: () => req("/api/tests"),
    getTestRaw: (id) => req(`/api/tests/${encodeURIComponent(id)}/raw`),
    createTestYaml: (filename, yaml_content) => req("/api/tests/create", { method: "POST", body: JSON.stringify({ filename, yaml_content }) }),
    validateTests: () => req("/api/tests/validate", { method: "POST" }),
    listSchedules: () => req("/api/schedules"),
    createSchedule: (payload) => req("/api/schedules", { method: "POST", body: JSON.stringify(payload) }),
    runSchedule: (id) => req(`/api/schedules/${encodeURIComponent(id)}/run`, { method: "POST" }),
    listAuditLogs: () => req("/api/audit-logs"),
    listNotifications: () => req("/api/notifications"),
    listReportFiles: () => req("/api/reports/files"),
    generateReport: (payload) => req("/api/reports/generate", { method: "POST", body: JSON.stringify(payload) }),
    homelabStatus: () => req("/api/homelab/status"),
    homelabStart: () => req("/api/homelab/start", { method: "POST" }),
    homelabToggleFix: () => req("/api/homelab/toggle-fix", { method: "POST" }),
    auditUrl: (payload) => req("/api/audit/url", { method: "POST", body: JSON.stringify(payload) }),
    auditHistory: () => req("/api/audit/history"),
  };
})();
