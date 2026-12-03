/* SecPilot 安测台 — 前端交互 */
(() => {
  "use strict";

  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));
  const TOKEN = document.querySelector('meta[name="secpilot-token"]').content;
  const VERSION = document.querySelector('meta[name="secpilot-version"]').content;

  const S = {
    boot: null,
    eng: null,
    view: { name: "overview", stage: null },
    filter: { sev: "all", q: "" },
    toolboxStage: "all",
    activeJobId: null,
    jobTimer: null,
    startedAt: 0,
    modal: null,
    reportFiles: [],
    notesDraft: null,
    sidebarOpen: false,
  };

  const SEV_ORDER = ["critical", "high", "medium", "low", "info"];
  const SEV_LABEL = { critical: "严重", high: "高危", medium: "中危", low: "低危", info: "信息" };
  const RISK_CLASS = { safe: "low", active: "mid", sensitive: "high", restricted: "restricted", import: "low", manual: "" };

  const ICONS = {
    dashboard: '<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/>',
    radar: '<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="4.5"/><path d="M12 12 19 5"/><circle cx="12" cy="12" r="1"/>',
    scan: '<path d="M12 3 20 6v6c0 4.5-3.4 8.2-8 9-4.6-.8-8-4.5-8-9V6l8-3Z"/><path d="m8.5 12 2.3 2.3L15.8 9"/>',
    globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.5 2.5 3.8 5.6 3.8 9S14.5 18.5 12 21c-2.5-2.5-3.8-5.6-3.8-9S9.5 5.5 12 3Z"/>',
    terminal: '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="m7 9 3 3-3 3M13 15h4"/>',
    key: '<circle cx="8" cy="15" r="4"/><path d="m11 12 8-8M16 6l2 2M18 4l2 2"/>',
    network: '<rect x="9" y="3" width="6" height="5" rx="1"/><rect x="3" y="16" width="6" height="5" rx="1"/><rect x="15" y="16" width="6" height="5" rx="1"/><path d="M12 8v4M6 16v-2h12v2"/>',
    report: '<path d="M5 3h10l4 4v14H5z"/><path d="M15 3v5h5M8 13h8M8 17h5"/>',
    findings: '<circle cx="11" cy="11" r="7"/><path d="m20 20-4-4M11 8v3M11 14h.01"/>',
    tool: '<path d="M14.5 6.5a3.5 3.5 0 0 0-4.9 4.9L3 18l3 3 6.6-6.6a3.5 3.5 0 0 0 4.9-4.9l-2.2 2.2-2.1-2.1 2.3-2.1Z"/>',
    settings: '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.9l.1.1-2.8 2.8-.1-.1a1.7 1.7 0 0 0-1.9-.3 1.7 1.7 0 0 0-1 1.5V21h-4v-.1a1.7 1.7 0 0 0-1-1.5 1.7 1.7 0 0 0-1.9.3l-.1.1-2.8-2.8.1-.1a1.7 1.7 0 0 0 .3-1.9 1.7 1.7 0 0 0-1.5-1H3v-4h.1a1.7 1.7 0 0 0 1.5-1 1.7 1.7 0 0 0-.3-1.9l-.1-.1 2.8-2.8.1.1a1.7 1.7 0 0 0 1.9.3 1.7 1.7 0 0 0 1-1.5V3h4v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.9-.3l.1-.1 2.8 2.8-.1.1a1.7 1.7 0 0 0-.3 1.9 1.7 1.7 0 0 0 1.5 1H21v4h-.1a1.7 1.7 0 0 0-1.5 1Z"/>',
    book: '<path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20V4H6.5A2.5 2.5 0 0 0 4 6.5v13Z"/><path d="M4 19.5A2.5 2.5 0 0 0 6.5 22H20v-5"/>',
    play: '<path d="m8 5 11 7-11 7V5Z"/>',
    download: '<path d="M12 3v12M7 10l5 5 5-5M4 21h16"/>',
    check: '<path d="m4 12 5 5L20 6"/>',
    alert: '<path d="M12 3 2 21h20L12 3Z"/><path d="M12 9v5M12 17h.01"/>',
    arrow: '<path d="M5 12h14M13 6l6 6-6 6"/>',
    clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
    file: '<path d="M6 3h8l4 4v14H6z"/><path d="M14 3v5h5"/>',
    plus: '<path d="M12 5v14M5 12h14"/>',
  };

  function icon(name, size = 16) {
    const p = ICONS[name] || ICONS.tool;
    return `<svg width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${p}</svg>`;
  }

  function esc(value) {
    return String(value == null ? "" : value)
      .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
  }

  function stripHtml(s) { return String(s || "").replace(/<[^>]+>/g, ""); }

  function sevBadge(id) {
    return `<span class="sev sev-${esc(id)}">${esc(SEV_LABEL[id] || id)}</span>`;
  }

  function statePill(tool) {
    const a = tool.availability || {};
    const map = { ready: "ready", builtin: "builtin", import: "import", needs_config: "missing", not_installed: "missing", manual: "manual" };
    return `<span class="state-pill ${map[a.state] || ""}">${esc(a.label || a.state || "未知")}</span>`;
  }

  function riskPill(tool) {
    const cls = RISK_CLASS[tool.risk] || "";
    return `<span class="risk-pill ${cls}">${esc(tool.risk_label || "")}</span>`;
  }

  function fmtTime(iso) {
    if (!iso) return "-";
    const d = String(iso).replace("T", " ");
    return d.slice(0, 16);
  }

  function toast(message, type = "info", ms = 3600) {
    const root = $("#toast-root");
    const el = document.createElement("div");
    el.className = "toast " + type;
    el.textContent = message;
    root.appendChild(el);
    setTimeout(() => { el.style.opacity = "0"; el.style.transition = ".25s"; setTimeout(() => el.remove(), 260); }, ms);
  }

  async function api(path, opts = {}) {
    const headers = Object.assign({}, opts.headers || {});
    if (opts.body !== undefined && !(opts.body instanceof FormData)) headers["Content-Type"] = "application/json";
    headers["X-SecPilot-Token"] = TOKEN;
    const res = await fetch(path, Object.assign({}, opts, {
      headers,
      body: opts.body !== undefined && !(opts.body instanceof FormData) ? JSON.stringify(opts.body) : opts.body,
    }));
    const text = await res.text();
    let data = {};
    try { data = text ? JSON.parse(text) : {}; } catch (e) { data = { error: text || "响应格式错误" }; }
    if (!res.ok) throw new Error(data.error || ("请求失败（HTTP " + res.status + "）"));
    return data;
  }

  function allTools() {
    const out = [];
    (S.boot.stages || []).forEach(st => (st.tools || []).forEach(t => out.push(t)));
    return out;
  }

  function toolById(id) { return allTools().find(t => t.id === id); }

  function stageById(id) { return (S.boot.stages || []).find(s => s.id === id); }

  function currentStage() { return S.view.name === "stage" ? stageById(S.view.stage) : null; }

  function visibleFindings() {
    if (!S.eng) return [];
    return (S.eng.findings || []).filter(f => f.status !== "false_positive");
  }

  function findingsFor(stage) {
    return visibleFindings().filter(f => f.stage === stage);
  }

  function severityCounts(list) {
    const c = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    (list || []).forEach(f => { if (c[f.severity] != null) c[f.severity] += 1; });
    return c;
  }

  function topFindings(n = 5) {
    return visibleFindings().slice().sort((a, b) => SEV_ORDER.indexOf(a.severity) - SEV_ORDER.indexOf(b.severity)).slice(0, n);
  }

  function riskOf() {
    return (S.eng && S.eng.risk) || { score: 0, label: "暂未发现风险", counts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 } };
  }

  function scoreColor(score) {
    if (score >= 70) return "#f87171";
    if (score >= 40) return "#fb923c";
    if (score >= 15) return "#fbbf24";
    if (score > 0) return "#38bdf8";
    return "#34d399";
  }

  function targetHost(value) {
    if (!value) return "";
    try {
      if (/^https?:\/\//i.test(value)) return new URL(value).hostname;
      return value.replace(/^[a-z]+:\/\//i, "").split("/")[0].split(":")[0];
    } catch (e) { return value; }
  }

  function targetCandidates(tool) {
    if (!S.eng || !tool.scope_required) return [];
    const raw = S.eng.candidate_targets || [];
    const scope = S.eng.scope || {};
    let list = [];
    const kind = tool.target_kind;
    if (kind === "url") {
      list = raw.filter(v => /^https?:\/\//i.test(v));
      if (!list.length) {
        (scope.domains || []).forEach(d => list.push("https://" + d));
        (scope.ips || []).forEach(ip => list.push("https://" + ip));
      }
    } else if (kind === "domain") {
      (scope.domains || []).forEach(d => list.push(d));
      raw.forEach(v => { const h = targetHost(v); if (h) list.push(h); });
    } else if (kind === "host") {
      const cidrTool = tool.id === "nmap" || tool.id === "nmap_vuln";
      list = raw.map(v => {
        if (cidrTool && v.includes("/") && !/^https?:/i.test(v)) return v;
        return targetHost(v) || v;
      }).filter(Boolean);
    } else {
      const base = raw.filter(v => !(v.includes("/") && !/^https?:/i.test(v) && tool.id !== "nmap" && tool.id !== "nmap_vuln"));
      list = base.slice();
    }
    return Array.from(new Set(list.filter(Boolean)));
  }

  // ---------------------------------------------------------------- onboarding
  function showOnboarding() {
    $("#onboarding").classList.remove("hidden");
    $("#shell").classList.add("hidden");
    $("#boot").classList.add("hidden");
    const form = $("#new-project");
    if (form && !form.dataset.bound) {
      form.addEventListener("submit", createProject);
      form.addEventListener("change", ev => {
        if (ev.target.name === "mode") {
          $$(".mode-option").forEach(l => l.classList.toggle("active", l.querySelector("input").checked));
        }
      });
      form.dataset.bound = "1";
    }
    const demo = $("#demo-btn");
    if (demo && !demo.dataset.bound) { demo.addEventListener("click", createDemo); demo.dataset.bound = "1"; }
    renderOnboardingTools();
  }

  function renderOnboardingTools() {
    if (!S.boot) return;
    const tools = allTools();
    const ready = tools.filter(t => ["ready", "builtin", "import"].includes(t.availability.state)).length;
    $("#tool-count").textContent = `${ready} / ${tools.length} 个工具可直接使用（其余可演示）`;
    $("#hero-tools").innerHTML = ["Nmap", "sqlmap", "Xray", "Burp Suite", "Metasploit", "BloodHound", "Shodan", "Hydra", "内置体检"]
      .map(x => `<span>${esc(x)}</span>`).join("");
    const groups = [
      ["信息收集", "recon"], ["漏洞扫描", "vuln"], ["Web 测试", "web"],
      ["验证与提权", "exploit"], ["口令安全", "creds"], ["流量与内网", "intel"],
    ];
    $("#tool-groups").innerHTML = groups.map(([name, id]) => {
      const st = stageById(id);
      const ts = (st && st.tools) || [];
      return `<div class="tool-group"><h4>${esc(name)}</h4>${ts.map(t => {
        const cls = ["ready", "builtin", "import"].includes(t.availability.state) ? "" : "style=\"opacity:.55\"";
        return `<span ${cls} title="${esc(t.availability.label)}">${esc(t.name)}${t.availability.state === "builtin" ? " · 内置" : ""}</span>`;
      }).join("")}</div>`;
    }).join("");
  }

  async function createProject(ev) {
    ev.preventDefault();
    const form = ev.target;
    const fd = new FormData(form);
    const btn = $("#start-btn");
    const body = {
      name: (fd.get("name") || "").trim(),
      client: (fd.get("client") || "").trim(),
      operator: (fd.get("operator") || "").trim(),
      targets: (fd.get("targets") || "").trim(),
      mode: fd.get("mode") || "quick",
      include_subdomains: fd.get("include_subdomains") === "1",
      authorized: !!fd.get("authorized"),
    };
    if (!body.name) return toast("请填写项目名称。", "warn");
    if (!body.targets) return toast("请填写至少一个授权目标。", "warn");
    if (!body.authorized) return toast("请先勾选授权声明。", "warn");
    btn.disabled = true; btn.textContent = "正在创建…";
    try {
      const res = await api("/api/project", { method: "POST", body });
      S.eng = res.engagement;
      S.notesDraft = null; S.reportFiles = []; S.filter = { sev: "all", q: "" }; S.toolboxStage = "all";
      await refreshCatalog();
      enterShell();
      location.hash = "#/overview";
      toast("项目已创建。建议先运行「内置安全体检」。", "ok");
    } catch (e) {
      toast(e.message, "err", 6000);
    } finally {
      btn.disabled = false; btn.innerHTML = '开始安全体检 <span class="arrow">→</span>';
    }
  }

  async function createDemo() {
    try {
      const res = await api("/api/project", { method: "POST", body: { demo: true, name: "演示项目 · DemoShop 商城" } });
      S.eng = res.engagement;
      S.notesDraft = null; S.reportFiles = []; S.filter = { sev: "all", q: "" }; S.toolboxStage = "all";
      await refreshCatalog();
      enterShell();
      location.hash = "#/overview";
      toast("演示项目已载入：所有数据均为内置样例。", "warn", 5000);
    } catch (e) { toast(e.message, "err", 6000); }
  }

  // ---------------------------------------------------------------- shell
  function enterShell() {
    $("#onboarding").classList.add("hidden");
    $("#shell").classList.remove("hidden");
    $("#boot").classList.add("hidden");
    renderShell();
  }

  function renderShell() {
    renderSidebar();
    renderTopbar();
    renderDemoBanner();
    renderView();
    renderRail();
  }

  function renderDemoBanner() {
    const el = $("#demo-banner");
    if (S.eng && S.eng.demo) el.classList.remove("hidden");
    else el.classList.add("hidden");
  }

  function renderSidebar() {
    if (!S.eng) return;
    const scopeText = S.eng.scope_text || "未设置范围";
    $("#project-card").innerHTML = `
      <div class="pc-name">${esc(S.eng.name)}</div>
      <div class="pc-meta">
        <span class="pc-mode">${esc(S.eng.mode_label || S.eng.mode)}</span>
        ${S.eng.demo ? '<span class="pc-demo">演示</span>' : ""}
        <span class="chip ${S.eng.risk && S.eng.risk.score >= 40 ? "red" : S.eng.risk && S.eng.risk.score > 0 ? "amber" : "green"}">风险 ${S.eng.risk ? S.eng.risk.score : 0}</span>
      </div>
      <div class="pc-scope" title="${esc(scopeText)}">${esc(scopeText)}</div>`;

    const stages = (S.boot.stages || []).filter(s => s.id !== "overview");
    const activeId = S.view.name === "stage" ? S.view.stage : S.view.name;
    const nav = [`<a class="step-link ${activeId === "overview" ? "active" : ""}" href="#/overview" data-nav>
        <span class="step-num">00</span><span class="step-label">项目总览</span>
        <span class="step-count">${S.eng.findings ? S.eng.findings.length : 0}</span></a>`];
    stages.forEach(st => {
      const stageFindings = findingsFor(st.id).filter(f => f.status !== "resolved");
      const n = stageFindings.length;
      const active = S.view.name === "stage" && S.view.stage === st.id;
      nav.push(`<a class="step-link ${active ? "active" : ""} ${n ? "has-findings" : ""}" href="#/stage/${st.id}">
        <span class="step-num">${String(st.num).padStart(2, "0")}</span>
        <span class="step-label">${esc(st.name)}</span>
        ${n ? `<span class="step-count">${n}</span>` : ""}</a>`);
    });
    $("#steps").innerHTML = nav.join("");

    const links = [
      ["findings", "findings", "全部发现", S.eng.findings ? S.eng.findings.length : 0],
      ["toolbox", "tool", "工具箱", allTools().length],
      ["report", "report", "报告中心", ""],
      ["settings", "settings", "设置", ""],
      ["help", "book", "使用说明", ""],
    ];
    $("#side-links").innerHTML = links.map(([id, ic, label, n]) =>
      `<a class="step-link ${S.view.name === id ? "active" : ""}" href="#/${id}">
        <span class="step-num">${icon(ic, 12)}</span><span class="step-label">${label}</span>
        ${n !== "" ? `<span class="step-count">${n}</span>` : ""}</a>`).join("");
  }

  function renderTopbar() {
    if (!S.eng) return;
    const titles = {
      overview: "项目总览", findings: "全部发现", toolbox: "工具箱", report: "报告中心",
      settings: "设置", help: "使用说明",
    };
    const title = S.view.name === "stage" ? (currentStage() || {}).title : titles[S.view.name] || "项目总览";
    $("#crumb").innerHTML = `
      <span class="c-kicker">SECPILOT / 项目</span>
      <span class="c-title">${esc(S.eng.name)}</span>
      <span class="sep">/</span>
      <span class="c-title" style="color:var(--muted)">${esc(title || "")}</span>`;
    $("#top-actions").innerHTML = `
      <button class="icon-btn mobile-menu" data-action="toggle-sidebar" title="打开导航">☰</button>
      <span class="chip ${S.eng.demo ? "amber" : "cyan"}">${S.eng.demo ? "演示数据" : "授权项目"}</span>
      <button class="btn sm ghost" data-action="nav" data-view="report">${icon("report", 14)} 报告</button>
      <button class="btn sm ghost" data-action="new-project">新建项目</button>
      <button class="icon-btn" data-action="nav" data-view="help" title="使用说明">?</button>`;
  }

  function renderRail() {
    const rail = $("#rail");
    if (!S.eng) { rail.innerHTML = ""; return; }
    if (["findings", "toolbox", "report", "settings", "help"].includes(S.view.name)) {
      $("#shell").classList.add("no-rail");
      rail.innerHTML = "";
      return;
    }
    $("#shell").classList.remove("no-rail");
    const risk = riskOf();
    const counts = risk.counts || {};
    const top = topFindings(4);
    const stage = currentStage();
    let conclusion = "";
    if (S.eng.demo) conclusion = "当前是演示项目。所有数据都是内置样例，用来展示工作流和报告效果，不代表真实系统。";
    else if (!S.eng.findings || !S.eng.findings.length) conclusion = "还没有结果。建议先运行内置体检，它会用低影响请求快速摸清暴露面。";
    else if (risk.score >= 70) conclusion = "风险指数偏高，说明存在可直接利用或影响较大的问题。先处理严重/高危项，再补做深度测试。";
    else if (risk.score >= 40) conclusion = "存在需要优先处理的问题。建议先修复高危项，再决定是否进入口令与内网验证。";
    else if (risk.score > 0) conclusion = "整体可控。剩余问题多为配置类，按优先级排期修复即可。";
    else conclusion = "暂时没有发现明显问题。可以继续做目录扫描、Web 漏洞测试和业务逻辑验证。";
    const stageFindings = stage ? findingsFor(stage.id) : visibleFindings();
    const railFindings = (stage ? stageFindings : top).slice(0, 4);
    const nextSteps = stage ? [
      ["运行本阶段推荐工具", "打开工具箱，选择已安装工具或演示"],
      ["查看全部发现", "按严重度筛选，标记已修复/误报"],
      ["生成阶段报告", "报告中心会自动汇总当前结果"],
    ] : [
      ["先做内置体检", "无需安装工具，低影响"],
      ["再看暴露端口", "Nmap 或内置体检"],
      ["最后出报告", "一键导出 HTML / Word"],
    ];
    rail.innerHTML = `
      <div class="rail-head"><h3>${stage ? "阶段提示" : "项目侧栏"}</h3><span class="chip">${esc(risk.label)}</span></div>
      <div class="rail-card">
        <h4>${icon("findings", 14)} 本次结论</h4>
        <div class="rail-conclusion">${esc(conclusion)}</div>
        <div class="sev-strip" style="margin-top:12px">
          ${SEV_ORDER.map(s => `<div class="ss"><b style="color:var(--${s === "critical" ? "red" : s === "high" ? "orange" : s === "medium" ? "amber" : s === "low" ? "blue" : "muted"})">${counts[s] || 0}</b><span>${SEV_LABEL[s]}</span></div>`).join("")}
        </div>
      </div>
      <div class="rail-card">
        <h4>${icon("alert", 14)} ${stage ? "本阶段发现" : "优先处理"}</h4>
        ${railFindings.length ? railFindings.map(f => `
          <div class="rail-finding" data-action="open-finding" data-fid="${esc(f.id)}">
            ${sevBadge(f.severity)}<div class="rf-title">${esc(f.title)}</div>
            <div class="rf-target">${esc(f.target)}</div>
          </div>`).join("") : `<div class="rail-empty">暂无发现。运行工具后，结果会自动出现在这里。</div>`}
      </div>
      <div class="rail-card">
        <h4>${icon("arrow", 14)} ${stage ? "阶段操作" : "下一步"}</h4>
        <div class="rail-actions">
          ${stage ? `<a class="rail-action" href="#/stage/${stage.id}"><span class="ra-ico">→</span> 查看本阶段工具</a>
          <a class="rail-action" href="#/findings"><span class="ra-ico">→</span> 按严重度查看发现</a>
          <a class="rail-action" href="#/report"><span class="ra-ico">→</span> 生成交付报告</a>`
          : `<a class="rail-action" href="#/stage/recon"><span class="ra-ico">→</span> 开始信息收集</a>
          <a class="rail-action" href="#/findings"><span class="ra-ico">→</span> 查看全部发现</a>
          <a class="rail-action" href="#/report"><span class="ra-ico">→</span> 导出报告</a>`}
        </div>
      </div>
      <div class="rail-card">
        <h4>${icon("clock", 14)} 最近活动</h4>
        <div class="activity">
          ${(S.eng.runs || []).slice(0, 5).map(r => `
            <div class="activity-item ${r.status === "done" ? "done" : r.status === "failed" ? "fail" : ""}">
              <span class="ai-dot"></span><div class="ai-body"><b>${esc(r.tool_name)}</b>
              <div>${esc(r.summary || r.status || "")}</div>
              <div class="ai-time">${fmtTime(r.started_at)}</div></div>
            </div>`).join("") || `<div class="rail-empty">还没有运行记录。</div>`}
        </div>
      </div>`;
  }

  function navigate(name, stage) {
    location.hash = name === "stage" ? `#/stage/${stage}` : `#/${name}`;
  }

  function route() {
    if (!S.eng) { showOnboarding(); return; }
    const raw = (location.hash || "").replace(/^#\/?/, "");
    const parts = raw.split("/").filter(Boolean);
    if (parts[0] === "stage" && parts[1] && stageById(parts[1])) {
      if (parts[1] === "report") { S.view = { name: "report", stage: null }; }
      else S.view = { name: "stage", stage: parts[1] };
    } else if (["overview", "findings", "toolbox", "report", "settings", "help"].includes(parts[0])) {
      S.view = { name: parts[0], stage: null };
    } else {
      S.view = { name: "overview", stage: null };
    }
    const side = $(".sidebar"); if (side) side.classList.remove("open");
    const bd = $(".sidebar-backdrop"); if (bd) bd.remove();
    if ($("#shell").classList.contains("hidden")) enterShell();
    else { renderShell(); }
    window.scrollTo({ top: 0, behavior: "auto" });
  }

  async function refreshState() {
    const res = await api("/api/state");
    S.eng = res.engagement;
    if (S.eng) { renderSidebar(); renderTopbar(); renderDemoBanner(); renderView(); renderRail(); }
  }

  async function refreshCatalog() {
    const res = await api("/api/bootstrap");
    S.boot = res;
    if (res.engagement) S.eng = res.engagement;
    renderOnboardingTools();
  }

  // ---------------------------------------------------------------- overview
  function renderView() {
    if (!S.eng) return;
    if (S.view.name === "overview") return renderOverview();
    if (S.view.name === "stage") return renderStage();
    if (S.view.name === "findings") return renderFindingsPage();
    if (S.view.name === "toolbox") return renderToolbox();
    if (S.view.name === "report") return renderReport();
    if (S.view.name === "settings") return renderSettings();
    if (S.view.name === "help") return renderHelp();
    renderOverview();
  }

  function renderOverview() {
    const risk = riskOf();
    const counts = risk.counts || {};
    const stages = (S.boot.stages || []).filter(s => s.id !== "overview");
    const tools = allTools();
    const ready = tools.filter(t => ["ready", "builtin", "import"].includes(t.availability.state)).length;
    const top = topFindings(5);
    const latestRuns = (S.eng.runs || []).slice(0, 4);
    const gaugeStyle = `background: conic-gradient(${scoreColor(risk.score)} ${Math.max(1, risk.score) * 3.6}deg, rgba(148,163,184,.12) 0deg)`;
    const stageTiles = stages.map(st => {
      const fs = findingsFor(st.id);
      const hs = fs.filter(f => f.severity === "critical" || f.severity === "high").length;
      return `<div class="stage-tile" data-action="nav" data-view="stage" data-stage="${st.id}">
        <div class="st-top"><span class="st-num">STEP ${String(st.num).padStart(2, "0")}</span>
          <span class="chip ${hs ? "red" : fs.length ? "amber" : ""}">${fs.length ? fs.length + " 项" : "待开始"}</span></div>
        <div class="st-name">${esc(st.name)}</div>
        <div class="st-desc">${esc(st.subtitle)}</div>
        <div class="st-count"><span>${st.id === "report" ? "生成交付报告" : (st.ready || 0) + "/" + (st.total || 0) + " 工具可用"}</span>${hs ? `<b>${hs} 高危</b>` : ""}</div>
      </div>`;
    }).join("");
    const headline = S.eng.demo
      ? "这是一份演示体检报告，用来展示从发现到交付的完整过程。"
      : (risk.score >= 70 ? "先处理最危险的问题，再扩大测试深度。"
        : risk.score >= 40 ? "有几项问题需要优先处理，其余可以排期修复。"
        : "先把暴露面看清楚，再决定测试做到多深。");
    $("#view").innerHTML = `
      <div class="view-head">
        <div>
          <div class="view-kicker"><span class="line"></span> SECPILOT ASSESSMENT</div>
          <h1>${S.eng.demo ? "演示项目总览" : "项目总览"}</h1>
          <p>${esc(S.eng.scope_text || "未设置范围")} · ${esc(S.eng.mode_label || S.eng.mode)} · 创建于 ${fmtTime(S.eng.created_at)}</p>
        </div>
        <div class="head-actions">
          <button class="btn ghost sm" data-action="new-project">${icon("plus", 14)} 新建项目</button>
          <button class="btn primary sm" data-action="run-tool" data-tool="native">${icon("play", 14)} 运行内置体检</button>
        </div>
      </div>

      <div class="overview-hero">
        <div class="hero-card">
          <div class="eyebrow"><span class="pulse-dot"></span> ${S.eng.demo ? "DEMO WORKSPACE" : "AUTHORIZED SCOPE"}</div>
          <h2>${esc(headline)}</h2>
          <p>${S.eng.demo ? "演示数据全部为内置样例，不会向真实目标发包。你可以直接点开任意工具，体验「配置 → 运行 → 结果解释」的完整流程。" : "不要求你记住命令。每一步都有可视化的窗口：实时过程、精炼结果、白话解释。先跑内置体检，再按需接入专业工具。"}</p>
          <div class="hc-actions">
            <button class="btn primary" data-action="run-tool" data-tool="native">${icon("scan", 15)} 开始内置安全体检</button>
            <button class="btn ghost" data-action="nav" data-view="toolbox">浏览全部 ${tools.length} 个工具</button>
            <button class="btn ghost" data-action="nav" data-view="report">${icon("report", 14)} 生成报告</button>
          </div>
        </div>
        <div class="hero-side">
          <div class="gauge" style="${gaugeStyle}"><div class="g-inner">
            <div class="g-score" style="color:${scoreColor(risk.score)}">${risk.score}</div>
            <div class="g-label">RISK SCORE</div></div></div>
          <div class="risk-level" style="color:${scoreColor(risk.score)}">${esc(risk.label)}<small>基于 ${visibleFindings().length} 条发现的加权评分</small></div>
          <div class="sev-strip">
            ${SEV_ORDER.map(s => `<div class="ss"><b style="color:${s === "critical" ? "#f87171" : s === "high" ? "#fb923c" : s === "medium" ? "#fbbf24" : s === "low" ? "#38bdf8" : "#94a3b8"}">${counts[s] || 0}</b><span>${SEV_LABEL[s]}</span></div>`).join("")}
          </div>
        </div>
      </div>

      <div class="kpi-row" style="margin-bottom:16px">
        <div class="kpi"><b>${S.eng.assets ? S.eng.assets.length : 0}</b><span>资产</span></div>
        <div class="kpi"><b>${S.eng.counts ? S.eng.counts.findings : 0}</b><span>发现</span></div>
        <div class="kpi"><b>${(counts.critical || 0) + (counts.high || 0)}</b><span>严重 / 高危</span></div>
        <div class="kpi"><b>${S.eng.runs ? S.eng.runs.length : 0}</b><span>工具运行</span></div>
      </div>

      <div class="section-title"><h2>七个步骤，一条清晰的路径</h2><span class="hint">点击任意步骤进入</span></div>
      <div class="stage-grid">${stageTiles}</div>

      <div class="grid-2" style="margin-top:18px">
        <div class="card">
          <div class="card-head"><h3>优先处理</h3><a class="chip" href="#/findings">查看全部 →</a></div>
          <div class="card-pad" style="padding-top:6px;padding-bottom:8px">
            ${top.length ? `<div class="mini-findings">${top.map(f => `
              <div class="mini-finding" data-action="open-finding" data-fid="${esc(f.id)}">
                ${sevBadge(f.severity)}
                <div class="mf-body"><div class="mf-title">${esc(f.title)}</div>
                <div class="mf-meta">${esc(f.target)} · ${esc(f.source || "")}</div></div>
              </div>`).join("")}</div>` : `<div class="empty" style="margin:16px 0"><b>还没有发现</b>运行一次内置体检，结果会出现在这里。</div>`}
          </div>
        </div>
        <div class="card">
          <div class="card-head"><h3>本机工具环境</h3><span class="sub">${ready}/${tools.length} 可用</span></div>
          <div class="card-pad">
            <div class="env-strip">
              ${tools.slice(0, 18).map(t => `<span class="env-pill ${t.availability.state === "ready" ? "ready" : t.availability.state === "builtin" ? "builtin" : "missing"}" title="${esc(t.availability.detail || "")}">${esc(t.name)}</span>`).join("")}
            </div>
            <div style="display:flex;gap:8px;margin-top:14px;flex-wrap:wrap">
              <a class="btn sm ghost" href="#/toolbox">查看工具状态与安装说明</a>
              <a class="btn sm ghost" href="#/settings">配置工具路径</a>
            </div>
            <div class="important-bar" style="margin-bottom:0">${icon("alert", 15)} 未安装的专业工具可以使用「演示」查看效果；真实运行前请确认授权范围。</div>
          </div>
        </div>
      </div>

      <div class="section-title"><h2>最近活动</h2><span class="hint">所有运行都会写入本地审计日志</span></div>
      <div class="card">
        ${latestRuns.length ? `<div class="table-wrap" style="border:0"><table class="data">
          <thead><tr><th>工具</th><th>目标</th><th>状态</th><th>结果</th><th>时间</th></tr></thead>
          <tbody>${latestRuns.map(r => `<tr><td>${esc(r.tool_name)}</td><td><code>${esc(r.target || "-")}</code></td>
            <td>${r.status === "done" ? '<span class="chip green">完成</span>' : r.status === "failed" ? '<span class="chip red">失败</span>' : esc(r.status)}</td>
            <td>${esc(r.summary || "-")}</td><td class="muted">${fmtTime(r.started_at)}</td></tr>`).join("")}</tbody>
        </table></div>` : `<div class="empty" style="margin:18px"><b>还没有运行记录</b>从内置体检开始，或打开工具箱选择工具。</div>`}
      </div>`;
  }

  // ---------------------------------------------------------------- stage / tools
  function renderStage() {
    const st = currentStage();
    if (!st) return renderOverview();
    const tools = st.tools || [];
    const fs = findingsFor(st.id);
    const ready = tools.filter(t => t.availability.can_run).length;
    const high = fs.filter(f => f.severity === "critical" || f.severity === "high").length;
    let recAction = "", recLabel = "", recDemo = "";
    if (S.eng.demo) {
      const demoRec = tools.find(t => t.demo);
      if (demoRec) { recAction = "run-tool"; recLabel = "演示推荐工具 · " + demoRec.name; recDemo = ' data-demo="1" data-tool="' + esc(demoRec.id) + '"'; }
    } else {
      const realRec = tools.find(t => t.availability.can_run && !["import", "manual"].includes(t.mode));
      if (realRec) { recAction = "run-tool"; recLabel = "运行推荐工具 · " + realRec.name; recDemo = ' data-tool="' + esc(realRec.id) + '"'; }
      else {
        const impRec = tools.find(t => t.mode === "import");
        const demoRec = tools.find(t => t.demo);
        if (impRec) { recAction = "import-tool"; recLabel = "导入扫描结果 · " + impRec.name; recDemo = ' data-tool="' + esc(impRec.id) + '"'; }
        else if (demoRec) { recAction = "run-tool"; recLabel = "演示推荐工具 · " + demoRec.name; recDemo = ' data-demo="1" data-tool="' + esc(demoRec.id) + '"'; }
      }
    }
    $("#view").innerHTML = `
      <div class="view-head">
        <div>
          <div class="view-kicker"><span class="line"></span> STEP ${String(st.num).padStart(2, "0")} / ${esc(st.short)}</div>
          <h1>${esc(st.title)}</h1>
          <p>${esc(st.intro)}</p>
        </div>
        <div class="head-actions">
          ${recAction ? `<button class="btn primary sm" data-action="${recAction}"${recDemo}>${icon(recAction === "import-tool" ? "file" : "play", 14)} ${esc(recLabel)}</button>` : ""}
          <button class="btn ghost sm" data-action="nav" data-view="toolbox">全部工具</button>
        </div>
      </div>
      <div class="stage-summary">
        <div class="stage-stat"><b>${tools.length}</b><span>个工具</span></div>
        <div class="stage-stat"><b>${ready}</b><span>可直接运行</span></div>
        <div class="stage-stat"><b>${fs.length}</b><span>本阶段发现</span></div>
        <div class="stage-stat"><b style="color:${high ? "var(--red)" : "inherit"}">${high}</b><span>严重 / 高危</span></div>
        <span class="chip ${S.eng.demo ? "amber" : "cyan"}">${S.eng.demo ? "演示项目：可运行任意工具的演示" : "当前模式：" + esc(S.eng.mode_label)}</span>
      </div>
      <div class="important-bar">${icon("alert", 15)} <span><b>先看说明再运行。</b>每个工具卡片都标了风险等级；敏感操作需要额外确认。演示数据不会发给真实目标。</span></div>
      <div class="tool-grid">
        ${tools.map(t => toolCard(t)).join("")}
      </div>
      <div class="section-title"><h2>本阶段结果</h2><a class="hint" href="#/findings">查看全部发现 →</a></div>
      <div class="card">
        ${fs.length ? `<div class="card-pad" style="padding-top:8px;padding-bottom:8px">
          ${fs.slice(0, 6).map(f => `<div class="mini-finding" data-action="open-finding" data-fid="${esc(f.id)}">
            ${sevBadge(f.severity)}<div class="mf-body"><div class="mf-title">${esc(f.title)}</div>
            <div class="mf-meta">${esc(f.target)} · ${esc(f.source || "")} · ${esc(f.confidence || "")}</div></div></div>`).join("")}
        </div>` : `<div class="empty" style="margin:16px"><b>本阶段还没有结果</b>运行上面的工具后，精炼后的发现会自动汇总到这里。</div>`}
      </div>
      <div class="section-title"><h2>怎么做才不留坑</h2><span class="hint">阶段提示</span></div>
      <div class="grid-3">
        <div class="card card-pad"><h3 style="font-size:13px;margin:0 0 6px">先确认范围</h3><p class="muted" style="font-size:11.5px;margin:0">子域名、第三方托管、共享 CDN 不在授权内的一律不测。目标越界会被直接拒绝。</p></div>
        <div class="card card-pad"><h3 style="font-size:13px;margin:0 0 6px">保存证据</h3><p class="muted" style="font-size:11.5px;margin:0">每次运行都会写入本地 evidence 目录；报告引用的是精炼后的证据，不会把原始敏感数据放进去。</p></div>
        <div class="card card-pad"><h3 style="font-size:13px;margin:0 0 6px">别把扫描当结论</h3><p class="muted" style="font-size:11.5px;margin:0">自动化结果需要人工复核。报告里会标注「确认 / 待验证 / 线索」，请如实保留。</p></div>
      </div>`;
  }

  function toolCard(t) {
    const a = t.availability;
    const can = a.can_run && !S.eng.demo;
    const demo = t.demo;
    const actions = [];
    if (t.mode === "import") {
      actions.push(`<button class="btn sm cyan" data-action="import-tool" data-tool="${esc(t.id)}">${icon("file", 13)} 导入结果</button>`);
    } else if (t.mode === "manual") {
      actions.push(`<button class="btn sm ghost" data-action="explain-tool" data-tool="${esc(t.id)}">查看说明</button>`);
    } else {
      if (can) actions.push(`<button class="btn sm cyan" data-action="run-tool" data-tool="${esc(t.id)}">${icon("play", 12)} 运行</button>`);
      if (demo && (S.eng.demo || !a.can_run)) actions.push(`<button class="btn sm ${S.eng.demo ? "primary" : "ghost"}" data-action="run-tool" data-tool="${esc(t.id)}" data-demo="1">演示</button>`);
      if (!a.can_run && !demo) actions.push(`<button class="btn sm ghost" data-action="explain-tool" data-tool="${esc(t.id)}">安装说明</button>`);
    }
    if (!actions.length) actions.push(`<button class="btn sm ghost" data-action="explain-tool" data-tool="${esc(t.id)}">查看说明</button>`);
    return `<div class="tool-card ${!a.can_run ? "unavailable" : ""}">
      <div class="tc-top">
        <div class="tool-glyph" style="background:linear-gradient(145deg, ${esc(t.icon_color || "#22d3ee")}, ${esc(t.icon_color || "#22d3ee")}99)">${esc(t.short)}</div>
        <div style="flex:1;min-width:0">
          <div class="tc-name">${esc(t.name)} ${statePill(t)}</div>
          <div class="tc-cn">${esc(t.cn || "")}</div>
        </div>
        <div class="risk-pill ${RISK_CLASS[t.risk] || ""}">${esc(t.risk_label || "")}</div>
      </div>
      <div class="tc-tag">${esc(t.tagline || t.desc || "")}</div>
      <div class="tc-foot">
        <span class="chip">${t.mode === "import" ? "结果导入" : t.mode === "manual" ? "人工操作" : t.availability.state === "builtin" ? "内置" : "CLI"}</span>
        ${t.min_mode && t.min_mode !== "quick" ? `<span class="chip ${t.min_mode === "deep" ? "red" : "amber"}">需 ${esc(t.min_mode === "deep" ? "深度" : "标准")} 模式</span>` : ""}
        <span class="spacer"></span>
        ${actions.join("")}
      </div>
    </div>`;
  }

  // ---------------------------------------------------------------- findings
  function renderFindingsPage() {
    const list = visibleFindings();
    const counts = severityCounts(list);
    const filtered = list.filter(f => (S.filter.sev === "all" || f.severity === S.filter.sev)
      && (!S.filter.q || (f.title + " " + f.target + " " + (f.source || "")).toLowerCase().includes(S.filter.q.toLowerCase())));
    $("#view").innerHTML = `
      <div class="view-head">
        <div>
          <div class="view-kicker"><span class="line"></span> FINDINGS</div>
          <h1>全部发现</h1>
          <p>按严重程度排序。每条都包含证据、影响、修复建议和复测方法；演示数据与真实数据会明确区分。</p>
        </div>
        <div class="head-actions">
          <button class="btn ghost sm" data-action="nav" data-view="report">${icon("report", 14)} 生成报告</button>
        </div>
      </div>
      ${S.eng.demo ? `<div class="notice">当前为演示项目：共 ${list.length} 条样例发现，用于展示报告效果。</div>` : ""}
      <div class="filter-bar">
        <button class="filter-chip ${S.filter.sev === "all" ? "active" : ""}" data-action="filter-sev" data-sev="all">全部 <span class="n">${list.length}</span></button>
        ${SEV_ORDER.map(s => `<button class="filter-chip ${S.filter.sev === s ? "active" : ""}" data-action="filter-sev" data-sev="${s}">${SEV_LABEL[s]} <span class="n">${counts[s] || 0}</span></button>`).join("")}
        <div class="search-box"><input id="finding-search" placeholder="搜索标题、目标或来源…" value="${esc(S.filter.q)}"></div>
      </div>
      <div class="findings-list" id="findings-list">${findingCards(filtered)}</div>`;
    const input = $("#finding-search");
    if (input) input.addEventListener("input", () => { S.filter.q = input.value; paintFindings(); });
  }

  function paintFindings() {
    const list = visibleFindings();
    const filtered = list.filter(f => (S.filter.sev === "all" || f.severity === S.filter.sev)
      && (!S.filter.q || (f.title + " " + f.target + " " + (f.source || "")).toLowerCase().includes(S.filter.q.toLowerCase())));
    const container = $("#findings-list");
    if (container) container.innerHTML = findingCards(filtered);
    $$(".filter-chip[data-action='filter-sev']").forEach(b => b.classList.toggle("active", b.dataset.sev === S.filter.sev));
  }

  function findingCards(list) {
    if (!list.length) return `<div class="empty"><b>没有匹配的发现</b>换个筛选条件，或先运行一次工具。</div>`;
    return list.map(f => `<div class="finding-card" id="finding-${esc(f.id)}">
      <div class="fc-head" data-action="toggle-finding">
        ${sevBadge(f.severity)}
        <div class="fc-main">
          <div class="fc-title">${esc(f.title)} ${f.demo ? '<span class="chip amber">演示</span>' : ""} ${f.status === "resolved" ? '<span class="chip green">已修复</span>' : ""}</div>
          <div class="fc-meta"><code>${esc(f.target || "-")}</code><span>${esc(f.source || "")}</span><span>置信度 ${esc(f.confidence || "确认")}</span><span>${fmtTime(f.first_seen)}</span></div>
        </div>
        <span class="fc-chev">⌄</span>
      </div>
      <div class="finding-body">
        <div class="fc-block"><div class="label">证据</div><pre>${esc(f.evidence || "无")}</pre></div>
        <div class="grid-2">
          <div class="fc-block"><div class="label">这意味着什么</div><p>${esc(f.what || "见证据。")}</p></div>
          <div class="fc-block"><div class="label">可能的影响</div><p>${esc(f.impact || "需结合业务判断。")}</p></div>
          <div class="fc-block"><div class="label">修复建议</div><p>${esc(f.fix || "按厂商建议修复。")}</p></div>
          <div class="fc-block"><div class="label">如何复测</div><p>${esc(f.verify || "修复后重新执行对应检查。")}</p></div>
        </div>
        ${f.refs && f.refs.length ? `<div class="fc-block"><div class="label">参考</div><p>${f.refs.map(esc).join("、")}</p></div>` : ""}
        <div class="fc-actions">
          <span class="fc-status">状态：${f.status === "resolved" ? "已修复" : f.status === "false_positive" ? "误报" : "待处理"} · 来源 ${esc(f.source_tool || f.source || "")}</span>
          <span style="flex:1"></span>
          ${f.status !== "resolved" ? `<button class="btn sm ghost" data-action="set-status" data-fid="${esc(f.id)}" data-status="resolved">标记已修复</button>` : `<button class="btn sm ghost" data-action="set-status" data-fid="${esc(f.id)}" data-status="open">重新打开</button>`}
          <button class="btn sm ghost" data-action="set-status" data-fid="${esc(f.id)}" data-status="false_positive">标记误报</button>
        </div>
      </div>
    </div>`).join("");
  }

  // ---------------------------------------------------------------- toolbox
  function renderToolbox() {
    const tools = allTools();
    const stages = (S.boot.stages || []).filter(s => s.id !== "overview");
    const filtered = S.toolboxStage === "all" ? tools : tools.filter(t => t.stage === S.toolboxStage);
    const ready = tools.filter(t => t.availability.can_run).length;
    $("#view").innerHTML = `
      <div class="view-head">
        <div>
          <div class="view-kicker"><span class="line"></span> TOOLBOX</div>
          <h1>工具箱</h1>
          <p>清单里的 ${tools.length} 个工具都在这里。已安装的直接调用；未安装的可查看安装说明或用演示数据体验结果。</p>
        </div>
        <div class="head-actions">
          <button class="btn ghost sm" data-action="nav" data-view="settings">${icon("settings", 14)} 工具路径</button>
          <button class="btn ghost sm" data-action="refresh-catalog">${icon("radar", 14)} 重新检测</button>
        </div>
      </div>
      <div class="kpi-row" style="margin-bottom:16px">
        <div class="kpi"><b>${tools.length}</b><span>工具总数</span></div>
        <div class="kpi"><b>${ready}</b><span>可直接运行</span></div>
        <div class="kpi"><b>${tools.filter(t => t.availability.state === "builtin").length}</b><span>内置能力</span></div>
        <div class="kpi"><b>${tools.filter(t => t.availability.state === "import").length}</b><span>结果导入</span></div>
      </div>
      <div class="card" style="margin-bottom:16px">
        <div class="card-head"><h3>导入商用扫描器结果</h3><span class="sub">Nessus · OpenVAS · AWVS · Burp · Nmap</span></div>
        <div class="card-pad">
          <div class="import-zone" data-action="open-import">
            <b>点击打开导入窗口，选择或拖入文件</b>
            <span>支持 .nessus / .xml / .json；统一转换成中文发现，自动过滤范围外目标。</span>
          </div>
        </div>
      </div>
      <div class="toolbox-toolbar">
        <div class="seg">
          <button class="${S.toolboxStage === "all" ? "active" : ""}" data-action="toolbox-stage" data-stage="all">全部</button>
          ${stages.filter(s => s.id !== "report").map(s => `<button class="${S.toolboxStage === s.id ? "active" : ""}" data-action="toolbox-stage" data-stage="${s.id}">${esc(s.name)}</button>`).join("")}
        </div>
        <span class="muted" style="font-size:11px">共 ${filtered.length} 个</span>
      </div>
      <div class="tool-grid">
        ${filtered.map(t => toolCard(t)).join("")}
      </div>
      <div class="section-title"><h2>工具可用状态</h2><span class="hint">路径可以在设置里手动指定</span></div>
      <div class="table-wrap">
        <table class="data"><thead><tr><th>工具</th><th>类别</th><th>状态</th><th>风险</th><th>接入方式</th><th>说明</th></tr></thead>
        <tbody>${tools.map(t => `<tr>
          <td><b>${esc(t.name)}</b><div class="muted" style="font-size:10px">${esc(t.cn || "")}</div></td>
          <td>${esc((stageById(t.stage) || {}).name || "")}</td>
          <td>${statePill(t)}</td>
          <td>${riskPill(t)}</td>
          <td>${t.mode === "import" ? "结果导入" : t.mode === "manual" ? "人工" : t.mode === "api" ? "API" : t.mode === "local" ? "本地分析" : t.mode === "native" ? "内置" : "命令行"}</td>
          <td class="muted" style="font-size:10.5px">${esc(t.availability.detail || t.install.note || "")}</td>
        </tr>`).join("")}</tbody></table>
      </div>`;
  }

  // ---------------------------------------------------------------- report
  function renderReport() {
    const risk = riskOf();
    const counts = risk.counts || {};
    const total = visibleFindings().length;
    const generated = S.reportFiles.length ? `<div class="generated-list">${S.reportFiles.map(r => `
      <div class="generated-item"><span class="chip">${esc(r.format.toUpperCase())}</span>
      <a href="${esc(r.url)}" target="_blank" rel="noopener">${esc(r.file)}</a>
      <span class="muted">${fmtTime(r.at)}</span></div>`).join("")}</div>` : `<div class="muted" style="font-size:11px">本次会话还没有导出记录。</div>`;
    $("#view").innerHTML = `
      <div class="view-head">
        <div>
          <div class="view-kicker"><span class="line"></span> DELIVERABLE</div>
          <h1>报告中心</h1>
          <p>把过程变成可交付的结论。报告默认只包含授权范围内的真实结果；演示项目会带明显水印。</p>
        </div>
        <div class="head-actions">
          <button class="btn ghost sm" data-action="nav" data-view="findings">检查全部发现</button>
        </div>
      </div>
      <div class="report-grid">
        <div>
          <div class="report-cover">
            <div class="rc-brand">SECPILOT · AUTHORIZED SECURITY ASSESSMENT</div>
            <h2>${esc(S.eng.name)}<br><span style="font-size:15px;font-weight:400;color:#bae6fd">安全评估报告</span></h2>
            <p>${esc(S.eng.scope_text || "未设置范围")}</p>
            <div class="rc-meta"><span>风险指数 ${risk.score} / 100</span><span>${total} 条发现</span><span>${S.eng.assets ? S.eng.assets.length : 0} 个资产</span><span>${esc(S.eng.mode_label || "")}</span></div>
          </div>
          <div class="card" style="margin-top:14px">
            <div class="card-head"><h3>报告会包含什么</h3><span class="sub">自动汇总</span></div>
            <div class="card-pad">
              <div class="quick-list">
                <div class="quick-item"><span class="qi-num">01</span><span class="qi-text">执行摘要：一句话结论、风险分布、优先行动</span></div>
                <div class="quick-item"><span class="qi-num">02</span><span class="qi-text">授权范围、测试方法与边界</span></div>
                <div class="quick-item"><span class="qi-num">03</span><span class="qi-text">资产清单：域名、IP、端口与服务</span></div>
                <div class="quick-item"><span class="qi-num">04</span><span class="qi-text">逐条发现：证据、影响、修复、复测</span></div>
                <div class="quick-item"><span class="qi-num">05</span><span class="qi-text">工具运行记录与未覆盖范围</span></div>
              </div>
            </div>
          </div>
          <div class="card" style="margin-top:14px">
            <div class="card-head"><h3>项目备注</h3><span class="sub">会写入报告前的人工补充</span></div>
            <div class="card-pad">
              <textarea class="notes-area" id="notes-area" placeholder="例如：本次测试窗口、客户联系人、已知业务限制、需要特别说明的误报……">${esc(S.notesDraft != null ? S.notesDraft : (S.eng.notes || ""))}</textarea>
              <div style="display:flex;justify-content:flex-end;margin-top:8px"><button class="btn sm cyan" data-action="save-notes">保存备注</button></div>
            </div>
          </div>
        </div>
        <div>
          <div class="card">
            <div class="card-head"><h3>导出</h3><span class="sub">本地生成</span></div>
            <div class="card-pad">
              <div class="export-list">
                <div class="export-item"><div class="ei-ico">HTML</div><div class="ei-body"><b>HTML 报告</b><span>适合浏览、打印为 PDF</span></div><button class="btn sm primary" data-action="export-report" data-format="html">生成</button></div>
                <div class="export-item"><div class="ei-ico">DOCX</div><div class="ei-body"><b>Word 报告</b><span>适合交付、二次编辑</span></div><button class="btn sm ghost" data-action="export-report" data-format="docx">生成</button></div>
                <div class="export-item"><div class="ei-ico">MD</div><div class="ei-body"><b>Markdown</b><span>适合 Git / 知识库归档</span></div><button class="btn sm ghost" data-action="export-report" data-format="md">生成</button></div>
              </div>
              <div class="notice" style="margin-top:14px">${S.eng.demo ? "这是演示项目：导出的报告会带「演示报告 · 非真实数据」水印，不能作为正式交付物。" : "导出前请确认所有发现的置信度与状态。标注「待验证」的内容不要写成「已确认」。"}</div>
              <div style="margin-top:14px"><div class="label" style="font-size:10px;color:var(--cyan);letter-spacing:.1em;font-weight:700">本次生成</div>${generated}</div>
            </div>
          </div>
          <div class="card" style="margin-top:14px">
            <div class="card-head"><h3>快速检查</h3><span class="sub">导出前</span></div>
            <div class="card-pad">
              <div class="quick-list">
                <div class="quick-item"><span class="qi-num">✓</span><span class="qi-text">已确认真实发现与演示数据分开</span></div>
                <div class="quick-item"><span class="qi-num">✓</span><span class="qi-text">高危项都有证据与修复建议</span></div>
                <div class="quick-item"><span class="qi-num">✓</span><span class="qi-text">范围外资产没有被测试</span></div>
                <div class="quick-item"><span class="qi-num">✓</span><span class="qi-text">命令行与报告中没有明文凭据</span></div>
              </div>
            </div>
          </div>
          <div class="card" style="margin-top:14px">
            <div class="card-head"><h3>风险摘要</h3></div>
            <div class="card-pad">
              ${SEV_ORDER.map(s => `<div style="display:flex;justify-content:space-between;padding:5px 0;font-size:11.5px"><span>${sevBadge(s)}</span><b>${counts[s] || 0}</b></div>`).join("")}
              <div class="rail-sep"></div>
              <div style="display:flex;justify-content:space-between;font-size:11.5px"><span class="muted">风险指数</span><b style="color:${scoreColor(risk.score)}">${risk.score} / 100</b></div>
            </div>
          </div>
        </div>
      </div>`;
  }

  // ---------------------------------------------------------------- settings / help
  function renderSettings() {
    const settings = (S.boot && S.boot.settings) || {};
    const tools = allTools();
    const binSet = new Set();
    tools.forEach(t => (t.binary || []).forEach(b => binSet.add(b)));
    const paths = Array.from(binSet).sort();
    const api = settings.api || {};
    $("#view").innerHTML = `
      <div class="view-head">
        <div>
          <div class="view-kicker"><span class="line"></span> CONFIGURATION</div>
          <h1>设置</h1>
          <p>配置工具路径与接口密钥。所有内容只保存在本机的 data/settings.json，不会上传。</p>
        </div>
        <div class="head-actions"><button class="btn ghost sm" data-action="refresh-catalog">重新检测工具</button></div>
      </div>
      <form id="settings-form">
        <div class="settings-grid">
          <div class="settings-section">
            <h3>工具路径</h3>
            <div class="sec-desc">系统会自动从 PATH 检测；检测不到时，在这里填写可执行文件的绝对路径。</div>
            <div class="settings-fields">
              ${paths.map(b => `<div class="path-row"><span class="pr-name">${esc(b)}</span><input data-path="${esc(b)}" placeholder="自动检测" value="${esc((settings.tool_paths || {})[b] || "")}"></div>`).join("")}
            </div>
          </div>
          <div>
            <div class="settings-section">
              <h3>接口密钥</h3>
              <div class="sec-desc">Shodan 使用实时 API；商用扫描器通过结果导入接入，无需密钥。</div>
              <div class="settings-fields">
                <label class="field"><span>Shodan API Key</span>
                  <input data-secret="shodan_key" data-set="${api.shodan_key_set ? "1" : "0"}" type="password" placeholder="${api.shodan_key_set ? "已设置，留空保持不变" : "粘贴 API Key"}">
                  <small>在 account.shodan.io 获取；只用于被动查询。</small>
                </label>
                <label class="field"><span>字典路径（可选）</span>
                  <input data-setting="wordlist" value="${esc(settings.wordlist || "")}" placeholder="留空使用自带精简字典">
                </label>
                <label class="field"><span>请求速率上限（次/秒）</span>
                  <input data-setting="rate_limit" type="number" min="1" max="60" value="${esc(settings.rate_limit || 8)}">
                </label>
                <label class="field"><span>User-Agent</span>
                  <input data-setting="user_agent" value="${esc(settings.user_agent || "")}">
                </label>
              </div>
              <div class="settings-actions">
                <button class="btn primary sm" type="submit">保存设置</button>
                <span class="settings-note">保存后会自动重新检测工具状态</span>
              </div>
            </div>
            <div class="settings-section" style="margin-top:14px">
              <h3>安全与数据</h3>
              <div class="sec-desc">默认只监听 127.0.0.1；不提供远程访问。</div>
              <div class="quick-list">
                <div class="quick-item"><span class="qi-num">⌂</span><span class="qi-text">数据目录：<code>${esc(S.boot.app.data_dir)}</code></span></div>
                <div class="quick-item"><span class="qi-num">⌁</span><span class="qi-text">审计日志：logs/audit-YYYYMM.jsonl</span></div>
                <div class="quick-item"><span class="qi-num">◈</span><span class="qi-text">口令只保存在本机临时文件，报告自动脱敏</span></div>
              </div>
            </div>
          </div>
        </div>
      </form>`;
    const form = $("#settings-form");
    form.addEventListener("submit", saveSettings);
  }

  async function saveSettings(ev) {
    ev.preventDefault();
    const body = { tool_paths: {}, api: {} };
    $$("[data-path]").forEach(el => { body.tool_paths[el.dataset.path] = el.value.trim(); });
    $$("[data-secret]").forEach(el => {
      if (el.value) body.api[el.dataset.secret] = el.value;
      else if (el.dataset.set === "1") body.api[el.dataset.secret] = "__KEEP__";
      else body.api[el.dataset.secret] = "";
    });
    $$("[data-setting]").forEach(el => {
      const key = el.dataset.setting;
      body[key] = key === "rate_limit" ? Number(el.value) : el.value;
    });
    try {
      const res = await api("/api/settings", { method: "POST", body });
      S.boot.settings = res.settings;
      if (res.stages) S.boot.stages = res.stages;
      await refreshCatalog();
      renderSettings();
      toast("设置已保存，工具状态已重新检测。", "ok");
    } catch (e) { toast(e.message, "err", 5000); }
  }

  function renderHelp() {
    const tools = allTools();
    const install = tools.filter(t => t.binary && t.binary.length && t.mode === "cli");
    $("#view").innerHTML = `
      <div class="view-head">
        <div>
          <div class="view-kicker"><span class="line"></span> GUIDE</div>
          <h1>使用说明</h1>
          <p>三分钟上手。SecPilot 不替代专业判断，它只是把工具、过程和结果放到同一个工作台里。</p>
        </div>
      </div>
      <div class="grid-2">
        <div class="card card-pad">
          <div class="eyebrow muted">QUICKSTART</div>
          <h2 style="font-size:20px;margin:10px 0 14px">第一次使用，照这个顺序来</h2>
          <div class="steps-guide">
            <div class="sg"><b>1. 新建授权项目</b><p>填目标、选模式、勾选授权声明。范围外的请求会被拒绝。</p></div>
            <div class="sg"><b>2. 跑内置体检</b><p>不用安装任何工具，先查端口、响应头、证书、敏感文件。</p></div>
            <div class="sg"><b>3. 按阶段补工具</b><p>信息收集 → 漏洞扫描 → Web 测试；敏感步骤会要求确认。</p></div>
            <div class="sg"><b>4. 复核并出报告</b><p>在发现页标记已修复/误报，然后导出 HTML 或 Word。</p></div>
          </div>
          <div class="notice" style="margin-top:14px">所有演示数据都有「演示」标记。正式报告默认排除演示数据。</div>
        </div>
        <div class="card card-pad">
          <div class="eyebrow muted">SAFETY</div>
          <h2 style="font-size:20px;margin:10px 0 14px">必须守住的三条线</h2>
          <div class="help-block"><h3>只测授权资产</h3><p>子域名、共享 CDN、第三方托管、云厂商共享设施都可能不在范围内。授权书写了什么，就测什么。</p></div>
          <div class="help-block"><h3>敏感操作逐项确认</h3><p>口令测试、域内枚举、漏洞检查都可能影响业务。SecPilot 会要求你确认「确认」两个字，并保留操作记录。</p></div>
          <div class="help-block"><h3>数据最小化</h3><p>不导出业务数据、不保留明文口令、不把客户数据上传到第三方。报告只写已验证的结论。</p></div>
        </div>
      </div>
      <div class="section-title"><h2>工具安装速查</h2><span class="hint">都在官方渠道获取</span></div>
      <div class="table-wrap">
        <table class="data"><thead><tr><th>工具</th><th>Windows</th><th>Kali</th><th>状态</th></tr></thead>
        <tbody>${install.map(t => `<tr><td><b>${esc(t.name)}</b></td><td class="muted">${esc(t.install.windows || t.install.note || "-")}</td><td class="muted">${esc(t.install.kali || "-")}</td><td>${statePill(t)}</td></tr>`).join("")}</tbody></table>
      </div>
      <div class="section-title"><h2>常见问题</h2></div>
      <div class="grid-2">
        <div class="card card-pad"><h3 style="font-size:13px;margin:0 0 5px">为什么工具显示「未安装」？</h3><p class="muted" style="font-size:11.5px;margin:0">SecPilot 默认从系统 PATH 检测。你可以在「设置 → 工具路径」填写绝对路径，或点「重新检测」。没有安装也能用演示数据。</p></div>
        <div class="card card-pad"><h3 style="font-size:13px;margin:0 0 5px">演示数据会和真实结果混在一起吗？</h3><p class="muted" style="font-size:11.5px;margin:0">会明确标记「演示」，默认不计入风险指数和正式报告；演示项目的报告带水印。</p></div>
        <div class="card card-pad"><h3 style="font-size:13px;margin:0 0 5px">Nessus / OpenVAS / AWVS / Burp 怎么接入？</h3><p class="muted" style="font-size:11.5px;margin:0">在对应工具里完成扫描，导出 .nessus / XML / JSON，然后在「工具箱 → 导入」中上传。SecPilot 会统一成中文发现并过滤范围外目标。</p></div>
        <div class="card card-pad"><h3 style="font-size:13px;margin:0 0 5px">数据存在哪里？</h3><p class="muted" style="font-size:11.5px;margin:0"><code>${esc(S.boot.app.data_dir)}</code>。项目 JSON、证据、报告、审计日志都在这里。不会上传。</p></div>
      </div>
      <div class="section-title"><h2>命令不会用？</h2></div>
      <div class="card card-pad" style="display:flex;gap:16px;align-items:center;flex-wrap:wrap">
        <div style="flex:1;min-width:220px"><b>直接打开工具箱，点「运行」。</b><p class="muted" style="font-size:11.5px;margin:4px 0 0">参数用表单填，命令由 SecPilot 生成并在任务窗口里展示。你不需要复制任何终端命令。</p></div>
        <a class="btn primary sm" href="#/toolbox">打开工具箱</a>
      </div>`;
  }

  // ---------------------------------------------------------------- events
  document.addEventListener("click", async (ev) => {
    const el = ev.target.closest("[data-action]");
    if (!el) return;
    const action = el.dataset.action;
    try {
      if (action === "nav") {
        if (S.modal) closeModal(true);
        const view = el.dataset.view;
        if (view === "stage") navigate("stage", el.dataset.stage);
        else navigate(view);
      } else if (action === "new-project") {
        askNewProject();
      } else if (action === "toggle-sidebar") {
        const side = $(".sidebar");
        const open = !side.classList.contains("open");
        side.classList.toggle("open", open);
        let backdrop = $(".sidebar-backdrop");
        if (open) {
          if (!backdrop) {
            backdrop = document.createElement("div");
            backdrop.className = "sidebar-backdrop";
            backdrop.addEventListener("click", () => {
              side.classList.remove("open");
              backdrop.remove();
            });
            document.body.appendChild(backdrop);
          }
        } else if (backdrop) {
          backdrop.remove();
        }
      } else if (action === "run-tool") {
        openTool(el.dataset.tool, el.dataset.demo === "1");
      } else if (action === "import-tool" || action === "open-import") {
        openImport(el.dataset.tool || "");
      } else if (action === "explain-tool") {
        openExplain(el.dataset.tool);
      } else if (action === "toggle-finding") {
        const card = el.closest(".finding-card");
        if (card) card.classList.toggle("open");
      } else if (action === "open-finding") {
        openFinding(el.dataset.fid);
      } else if (action === "filter-sev") {
        S.filter.sev = el.dataset.sev;
        paintFindings();
      } else if (action === "set-status") {
        await setFindingStatus(el.dataset.fid, el.dataset.status);
      } else if (action === "export-report") {
        await exportReport(el.dataset.format, el);
      } else if (action === "save-notes") {
        await saveNotes();
      } else if (action === "refresh-catalog") {
        await refreshCatalog();
        renderShell();
        toast("工具状态已重新检测。", "ok");
      } else if (action === "toolbox-stage") {
        S.toolboxStage = el.dataset.stage;
        renderToolbox();
      } else if (action === "close-modal") {
        closeModal();
      } else if (action === "modal-tab") {
        switchModalTab(el.dataset.tab);
      } else if (action === "start-run") {
        await startRun(el, el.dataset.demo === "1");
      } else if (action === "cancel-job") {
        await cancelJob();
      } else if (action === "demo-run") {
        startRun(el, true);
      } else if (action === "pick-file") {
        const input = $("#import-file");
        if (input) input.click();
      } else if (action === "submit-import") {
        await submitImport(el);
      } else if (action === "open-file" || action === "open-report") {
        ev.preventDefault();
        window.open(el.dataset.url || el.getAttribute("href"), "_blank", "noopener");
      } else if (action === "copy") {
        try { await navigator.clipboard.writeText(el.dataset.text || ""); toast("已复制。", "ok"); } catch (e) { toast("复制失败，请手动选择。", "warn"); }
      }
    } catch (e) {
      toast(e.message || String(e), "err", 6000);
    }
  });

  document.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape") {
      if (S.modal) closeModal();
      else {
        const side = $(".sidebar"); if (side) side.classList.remove("open");
        const bd = $(".sidebar-backdrop"); if (bd) bd.remove();
      }
    }
  });

  window.addEventListener("hashchange", route);

  // ---------------------------------------------------------------- help functions
  function askNewProject() {
    openModal(`
      <div class="modal-head">
        <div class="mh-ico" style="background:linear-gradient(145deg,#67e8f9,#0ea5e9)">NEW</div>
        <div class="mh-body"><h2>新建项目</h2><div class="mh-sub">当前项目会保留在本地，但不再显示</div></div>
        <button class="modal-close" data-action="close-modal">×</button>
      </div>
      <div class="modal-body"><p style="font-size:12.5px;color:var(--muted);line-height:1.8">新建项目需要重新确认授权范围。当前项目的数据不会删除，可在 <code>data/engagements/</code> 中找回。</p>
      <div class="notice">如果只是想换目标，建议新建项目并在授权声明中写清楚新范围。</div></div>
      <div class="modal-foot"><span class="spacer"></span><button class="btn ghost" data-action="close-modal">取消</button><button class="btn primary" data-action="confirm-new" id="confirm-new">继续新建</button></div>`, "small");
    $("#confirm-new").addEventListener("click", () => { closeModal(true); S.eng = null; S.view = { name: "overview", stage: null }; S.notesDraft = null; S.reportFiles = []; S.filter = { sev: "all", q: "" }; S.toolboxStage = "all"; $("#shell").classList.add("hidden"); $("#onboarding").classList.remove("hidden"); $("#new-project").reset(); location.hash = ""; showOnboarding(); });
  }

  async function setFindingStatus(id, status) {
    const res = await api(`/api/findings/${encodeURIComponent(id)}`, { method: "POST", body: { status } });
    S.eng = res.engagement;
    renderSidebar(); renderTopbar(); renderRail();
    if (S.view.name === "findings") { S.filter.q = $("#finding-search") ? $("#finding-search").value : S.filter.q; renderFindingsPage(); }
    else renderView();
    toast(status === "resolved" ? "已标记为修复。" : status === "false_positive" ? "已标记为误报。" : "已重新打开。", "ok");
  }

  async function saveNotes() {
    const text = $("#notes-area") ? $("#notes-area").value : "";
    await api("/api/notes", { method: "POST", body: { notes: text } });
    S.eng.notes = text; S.notesDraft = text;
    toast("备注已保存。", "ok");
  }

  async function exportReport(fmt, btn) {
    if (btn) { btn.disabled = true; btn.textContent = "生成中…"; }
    try {
      const res = await api("/api/report", { method: "POST", body: { format: fmt } });
      S.reportFiles.unshift({ file: res.file, url: res.url, download: res.download, format: fmt, at: new Date().toISOString() });
      if (fmt === "html") window.open(res.url, "_blank", "noopener");
      else {
        const a = document.createElement("a");
        a.href = res.download; a.download = res.file; document.body.appendChild(a); a.click(); a.remove();
      }
      renderReport();
      toast(fmt === "html" ? "HTML 报告已生成并在新标签页打开。" : "报告已生成，开始下载。", "ok", 5000);
    } catch (e) { toast(e.message, "err", 6000); if (btn) { btn.disabled = false; btn.textContent = "生成"; } }
  }

  function openFinding(fid) {
    const f = (S.eng.findings || []).find(x => x.id === fid);
    if (!f) return;
    if (S.modal) closeModal(true);
    S.view = { name: "findings", stage: null };
    location.hash = "#/findings";
    setTimeout(() => {
      const card = document.getElementById("finding-" + fid);
      if (card) { card.classList.add("open"); card.scrollIntoView({ behavior: "smooth", block: "center" }); }
    }, 80);
  }


  // ---------------------------------------------------------------- modal core
  function openModal(inner, size = "") {
    closeModal(true);
    const root = $("#modal-root");
    root.innerHTML = `<div class="modal-backdrop" data-backdrop="1"><div class="modal ${size}" role="dialog" aria-modal="true">${inner}</div></div>`;
    document.body.style.overflow = "hidden";
    const backdrop = root.querySelector("[data-backdrop]");
    if (backdrop) backdrop.addEventListener("mousedown", ev => { if (ev.target === backdrop) closeModal(); });
    setTimeout(() => { const c = root.querySelector(".modal-close"); if (c) c.focus(); }, 30);
  }

  function closeModal(force = false) {
    if (S.modal && S.modal.phase === "running" && !force) {
      toast("任务正在运行。请先取消，或等它结束。", "warn");
      return;
    }
    if (S.jobTimer) { clearInterval(S.jobTimer); S.jobTimer = null; }
    $("#modal-root").innerHTML = "";
    document.body.style.overflow = "";
    S.modal = null;
  }

  function switchModalTab(tab) {
    $$(".tab-btn[data-action='modal-tab']").forEach(b => b.classList.toggle("active", b.dataset.tab === tab));
    $$(".tab-pane").forEach(p => p.classList.toggle("active", p.dataset.pane === tab));
  }

  function fieldHTML(f) {
    const id = "fld-" + f.key;
    const val = f.default != null ? f.default : "";
    const full = f.type === "textarea" ? ' style="grid-column:1/-1"' : "";
    let control = "";
    if (f.type === "select") {
      control = `<select id="${id}" data-field="${esc(f.key)}">${(f.options || []).map(o => `<option value="${esc(o.value)}" ${String(o.value) === String(val) ? "selected" : ""}>${esc(o.label)}</option>`).join("")}</select>`;
    } else if (f.type === "textarea") {
      control = `<textarea id="${id}" data-field="${esc(f.key)}" rows="${f.rows || 6}" placeholder="${esc(f.placeholder || "")}">${esc(val)}</textarea>`;
    } else {
      const type = f.type === "number" ? "number" : f.type === "password" ? "password" : "text";
      const extra = f.type === "number" ? `min="${f.min != null ? f.min : ""}" max="${f.max != null ? f.max : ""}"` : "";
      control = `<input id="${id}" data-field="${esc(f.key)}" type="${type}" ${extra} value="${esc(val)}" placeholder="${esc(f.placeholder || "")}" autocomplete="off">`;
    }
    return `<label class="field"${full}><span>${esc(f.label)}${f.required ? " <i>*</i>" : ""}</span>${control}${f.help ? `<small>${esc(f.help)}</small>` : ""}</label>`;
  }

  function toolPanel(tool) {
    const a = tool.availability || {};
    return `<div class="availability-box">
      <b>${esc(tool.name)}</b> · ${statePill(tool)} · ${riskPill(tool)}
      ${a.detail ? `<div style="margin-top:4px">${esc(a.detail)}</div>` : ""}
      ${a.install_hint ? `<div style="margin-top:4px;color:var(--muted-2)">${esc(a.install_hint)}</div>` : ""}
    </div>`;
  }

  function openTool(toolId, demoWanted = false) {
    const tool = toolById(toolId);
    if (!tool) { toast("工具不存在。", "err"); return; }
    if (tool.mode === "import") return openImport(tool.id);
    if (tool.mode === "manual") return openExplain(tool.id);
    const demo = !!(S.eng.demo || demoWanted);
    const canReal = !!tool.availability.can_run && !S.eng.demo;
    const targets = targetCandidates(tool);
    if (tool.scope_required && !targets.length) {
      toast("当前项目的授权范围里没有适用于该工具的目标。请新建项目并补充目标。", "err", 6000);
      return;
    }
    const explain = `<div class="explain-tool">
      <h3>${esc(tool.name)} · ${esc(tool.cn || "")}</h3>
      <p>${esc(tool.desc || tool.tagline || "")}</p>
      <div class="ex-label">它具体做什么</div><p>${esc(tool.what || "")}</p>
      <div class="ex-label">结果怎么读</div><p>${esc(tool.reading || "")}</p>
      <div class="ex-label">下一步</div><p>${esc(tool.next || "")}</p>
      ${(tool.reading_tips || []).length ? `<div class="ex-label">小提示</div><ul class="explain-tips">${tool.reading_tips.map(x => `<li>${esc(x)}</li>`).join("")}</ul>` : ""}
      <div class="ex-label">安装 / 授权</div>
      <p>${esc(tool.install.note || tool.install.windows || "见官方文档")}${tool.install.url ? `<br><a href="${esc(tool.install.url)}" target="_blank" rel="noopener">打开官方页面 ↗</a>` : ""}</p>
      ${tool.mode === "api" ? `<div class="notice">需要先在「设置 → 接口密钥」中填写 Key。</div>` : ""}
      ${tool.risk === "restricted" ? `<div class="notice red">这是受限工具：只有深度模式 + 明确授权 + 输入确认后才能运行。</div>` : ""}
    </div>`;
    const targetField = tool.scope_required ? (tool.target_kind === "url"
      ? `<label class="field"><span>测试目标</span>
        <input id="run-target" list="run-targets" value="${esc(targets[0] || "")}" autocomplete="off">
        <datalist id="run-targets">${targets.map(t => `<option value="${esc(t)}"></option>`).join("")}</datalist>
        <small>可以补充路径和参数，但主机必须在授权范围内。</small></label>`
      : `<label class="field"><span>测试目标</span>
        <select id="run-target">${targets.map((t, i) => `<option value="${esc(t)}" ${i === 0 ? "selected" : ""}>${esc(t)}</option>`).join("")}</select>
        <small>只列出本项目授权范围内的目标。</small></label>`)
      : `<div class="target-line"><span class="tl-label">目标</span><code>本地分析 / 不发起网络请求</code></div>`;
    const fields = (tool.fields || []).map(fieldHTML).join("");
    const ack = (!demo && (tool.risk === "sensitive" || tool.risk === "restricted")) ? `<label class="ackbox"><input type="checkbox" id="ack-risk">
      <span>我确认已获得目标所有者的书面授权，理解该操作可能影响业务，并已准备好回滚方案。</span></label>
      ${tool.risk === "restricted" ? `<div class="confirm-word"><span>请输入「确认」以继续：</span><input id="confirm-word" placeholder="确认"></div>` : ""}` : "";
    const demoHint = demo ? `<div class="warn-item" style="margin-bottom:12px">当前将使用内置演示数据，不会向真实目标发包；结果会标记为「演示」。演示模式不要求填写真实文件或凭据。</div>` : "";
    const primary = demo
      ? `<button class="btn primary" data-action="start-run" data-demo="1">${icon("play", 14)} 开始演示</button>${canReal ? `<button class="btn ghost" data-action="start-run">真实运行</button>` : ""}`
      : `<button class="btn primary" data-action="start-run">${icon("play", 14)} 开始运行</button>${tool.demo && canReal ? `<button class="btn ghost" data-action="start-run" data-demo="1">演示模式</button>` : ""}`;
    const modalState = { type: "tool", tool, demoWanted: demo, phase: "form", canReal };
    openModal(`
      <div class="modal-head">
        <div class="mh-ico" style="background:linear-gradient(145deg,${esc(tool.icon_color || "#22d3ee")},${esc(tool.icon_color || "#22d3ee")}99)">${esc(tool.short)}</div>
        <div class="mh-body"><h2>${esc(tool.name)} <span class="chip ${demo ? "amber" : "cyan"}">${demo ? "演示" : "准备运行"}</span></h2>
        <div class="mh-sub">${esc(tool.tagline || "")}</div></div>
        <button class="modal-close" data-action="close-modal" aria-label="关闭">×</button>
      </div>
      <div class="modal-tabs">
        <button class="tab-btn active" data-action="modal-tab" data-tab="run">执行过程</button>
        <button class="tab-btn" data-action="modal-tab" data-tab="result">结果提炼 <span class="tab-n" id="result-tab-n">0</span></button>
        <button class="tab-btn" data-action="modal-tab" data-tab="explain">工具说明</button>
      </div>
      <div class="modal-body">
        <div class="tab-pane active" data-pane="run">
          ${demoHint}
          <div id="preflight-box"></div>
          <div id="run-config">
            ${targetField}
            ${fields ? `<div class="pref" style="grid-template-columns:1fr 1fr">${fields}</div>` : ""}
            ${ack}
          </div>
          <div id="run-stream" class="hidden">
            <div class="run-status" id="modal-run-status"><span class="rs-dot"></span><span id="run-status-text">任务运行中…</span><span id="run-elapsed" style="margin-left:auto;color:var(--muted-2)">00:00</span></div>
            <div class="terminal" id="terminal"><div class="terminal-empty">等待工具输出……</div></div>
          </div>
        </div>
        <div class="tab-pane" data-pane="result" id="result-pane">
          <div class="empty"><b>运行后显示结果</b>这里会把原始输出精炼成结论、指标与发现，并给出解释。</div>
        </div>
        <div class="tab-pane" data-pane="explain">${explain}</div>
      </div>
      <div class="modal-foot">
        <span class="run-status" id="foot-status">${tool.availability.can_run || demo ? "准备就绪" : "工具未安装"}</span>
        <span class="spacer"></span>
        <button class="btn ghost" data-action="close-modal">关闭</button>
        ${primary}
      </div>`, "");
    S.modal = modalState;
  }

  function collectParams() {
    const out = {};
    $$("[data-field]").forEach(el => {
      const key = el.dataset.field;
      if (!key) return;
      let v = el.value;
      if (el.type === "number" && v !== "") v = Number(v);
      out[key] = v;
    });
    return out;
  }

  async function startRun(btn, forceDemo = false) {
    if (!S.modal || S.modal.type !== "tool" || S.modal.phase === "running") return;
    const tool = S.modal.tool;
    const demo = !!(S.eng.demo || forceDemo || S.modal.demoWanted);
    const target = $("#run-target") ? $("#run-target").value : "";
    const ackEl = $("#ack-risk");
    const confirmEl = $("#confirm-word");
    if (!demo && (tool.risk === "sensitive" || tool.risk === "restricted")) {
      if (!ackEl || !ackEl.checked) { toast("请先勾选授权确认。", "warn"); if (ackEl) ackEl.focus(); return; }
    }
    if (!demo && tool.risk === "restricted") {
      if (!confirmEl || confirmEl.value.trim() !== "确认") { toast("请输入「确认」两个字。", "warn"); if (confirmEl) confirmEl.focus(); return; }
    }
    const params = collectParams();
    const body = { tool: tool.id, target, params, demo, ack: !!(ackEl && ackEl.checked), confirm: confirmEl ? confirmEl.value.trim() : "" };
    const old = btn ? btn.innerHTML : "";
    if (btn) { btn.disabled = true; btn.textContent = "检查环境…"; }
    try {
      const pre = await api("/api/preflight", { method: "POST", body });
      renderPreflight(pre);
      if (pre.import_required) { closeModal(true); return openImport(tool.id); }
      const runRes = await api("/api/run", { method: "POST", body });
      S.modal.phase = "running";
      S.modal.jobId = runRes.job.id;
      S.modal.demo = demo;
      $("#run-config").classList.add("hidden");
      $("#run-stream").classList.remove("hidden");
      $("#run-status-text").textContent = demo ? "演示运行中…" : "任务运行中…";
      $("#foot-status").className = "run-status";
      $("#foot-status").innerHTML = '<span class="rs-dot"></span><span>任务运行中</span>';
      const foot = $(".modal-foot");
      foot.innerHTML = `<span class="spacer"></span><button class="btn ghost" data-action="close-modal">关闭</button><button class="btn danger" data-action="cancel-job">取消任务</button>`;
      switchModalTab("run");
      startJobTimer();
      streamJob(runRes.job.id);
    } catch (e) {
      toast(e.message, "err", 6500);
      const box = $("#preflight-box");
      if (box) box.innerHTML = `<div class="warn-item red" style="margin-bottom:12px">${esc(e.message)}</div>`;
      if (btn) { btn.disabled = false; btn.innerHTML = old; }
    }
  }

  function renderPreflight(pre) {
    const box = $("#preflight-box");
    if (!box) return;
    const warnings = pre.warnings || [];
    box.innerHTML = `<div class="command-box">${esc(pre.command || "命令将在任务启动后显示")}</div>
      ${warnings.length ? `<div class="warn-list" style="margin-top:8px">${warnings.map(w => `<div class="warn-item">${esc(w)}</div>`).join("")}</div>` : ""}
      <div class="muted" style="font-size:10px;margin:6px 0 2px">${esc(pre.mode_label || "")} · 目标 ${esc(pre.target || "本地")} · ${pre.demo ? "演示" : "真实执行"}</div>`;
  }

  function startJobTimer() {
    S.startedAt = Date.now();
    if (S.jobTimer) clearInterval(S.jobTimer);
    S.jobTimer = setInterval(() => {
      const el = $("#run-elapsed");
      if (!el) return;
      const sec = Math.floor((Date.now() - S.startedAt) / 1000);
      el.textContent = String(Math.floor(sec / 60)).padStart(2, "0") + ":" + String(sec % 60).padStart(2, "0");
    }, 500);
  }

  async function streamJob(jobId) {
    let ended = false;
    try {
      const res = await fetch(`/api/jobs/${encodeURIComponent(jobId)}/stream?token=${encodeURIComponent(TOKEN)}`);
      if (!res.ok || !res.body) { pollJob(jobId); return; }
      const reader = res.body.getReader();
      const dec = new TextDecoder("utf-8");
      let buf = "";
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buf += dec.decode(value, { stream: true });
        const chunks = buf.split(/\r?\n\r?\n/);
        buf = chunks.pop() || "";
        for (const chunk of chunks) {
          const data = chunk.split(/\r?\n/).filter(x => x.startsWith("data:")).map(x => x.slice(5).trim()).join("");
          if (!data) continue;
          let ev;
          try { ev = JSON.parse(data); } catch (e) { continue; }
          if (ev.type === "line") addTerminalLine(ev.line);
          else if (ev.type === "status") updateJobStatus(ev);
          else if (ev.type === "end") { ended = true; await finishJob(jobId, ev); }
        }
      }
    } catch (e) {
      if (!ended) { addTerminalLine({ t: "--:--:--", text: "实时连接中断，改用状态轮询…", stream: "stderr" }); pollJob(jobId); return; }
    }
    if (!ended) pollJob(jobId);
  }

  function addTerminalLine(line) {
    const term = $("#terminal");
    if (!term) return;
    const empty = term.querySelector(".terminal-empty");
    if (empty) empty.remove();
    const text = String(line.text || "");
    let cls = "";
    if (line.stream === "system") cls = "sys";
    else if (/^\[!\]|^\[-\]|error|failed|失败|拒绝|超时/i.test(text)) cls = "err";
    else if (/^\[\+\]|命中|vulnerable|完成|found|open /i.test(text)) cls = "hit";
    else if (/^WARNING|警告|warn/i.test(text)) cls = "warn";
    const div = document.createElement("div");
    div.className = "ln " + cls;
    const t = document.createElement("span");
    t.className = "t"; t.textContent = line.t || "";
    const x = document.createElement("span");
    x.className = "x"; x.textContent = text;
    div.appendChild(t); div.appendChild(x);
    term.appendChild(div);
    while (term.children.length > 2600) term.removeChild(term.firstChild);
    term.scrollTop = term.scrollHeight;
  }

  function updateJobStatus(ev) {
    const text = $("#run-status-text");
    if (!text) return;
    const map = { queued: "排队中…", running: "任务运行中…", succeeded: "已完成", failed: "运行失败", cancelled: "已取消" };
    text.textContent = map[ev.status] || ev.status;
    const status = $("#modal-run-status");
    if (status) status.className = "run-status " + (ev.status === "succeeded" ? "done" : (ev.status === "failed" || ev.status === "cancelled") ? "fail" : "");
  }

  async function pollJob(jobId) {
    let job = null;
    for (let i = 0; i < 1800; i++) {
      try { job = (await api("/api/jobs/" + encodeURIComponent(jobId))).job; } catch (e) { await new Promise(r => setTimeout(r, 1500)); continue; }
      const term = $("#terminal");
      if (term) {
        term.innerHTML = "";
        (job.lines || []).forEach(addTerminalLine);
      }
      if (["succeeded", "failed", "cancelled"].includes(job.status)) { await finishJob(jobId, { status: job.status, error: job.error }); return; }
      await new Promise(r => setTimeout(r, 1400));
    }
    toast("任务状态查询超时，请刷新页面查看。", "err");
  }

  async function finishJob(jobId, ev) {
    if (!S.modal || S.modal.finished) return;
    S.modal.finished = true;
    if (S.jobTimer) { clearInterval(S.jobTimer); S.jobTimer = null; }
    let job = null;
    try { job = (await api("/api/jobs/" + encodeURIComponent(jobId))).job; } catch (e) { /* ignore */ }
    S.modal.phase = "done";
    S.activeJobId = null;
    const status = ev.status || (job && job.status) || "succeeded";
    const error = ev.error || (job && job.error) || "";
    const foot = $(".modal-foot");
    if (foot) foot.innerHTML = `<span class="run-status ${status === "succeeded" ? "done" : "fail"}"><span class="rs-dot"></span><span>${status === "succeeded" ? "任务完成" : status === "cancelled" ? "任务已取消" : "任务失败"}</span></span>
      <span class="spacer"></span><button class="btn ghost" data-action="close-modal">关闭</button>
      <button class="btn primary" data-action="nav" data-view="findings">查看全部发现</button>`;
    if (job) renderJobResult(job, status, error);
    try { await refreshState(); } catch (e) { /* ignore */ }
    if (status === "succeeded") toast("任务完成，结果已精炼并写入项目。", "ok", 4200);
    else if (status === "failed") toast(error || "任务失败，请查看终端输出。", "err", 7000);
    else toast("任务已取消。", "warn");
  }

  async function cancelJob() {
    if (!S.modal || !S.modal.jobId) return;
    try { await api("/api/jobs/" + encodeURIComponent(S.modal.jobId) + "/cancel", { method: "POST", body: {} }); toast("已发送取消请求…", "warn"); }
    catch (e) { toast(e.message, "err"); }
  }

  function renderJobResult(job, status, error) {
    const pane = $("#result-pane");
    if (!pane) return;
    const result = job.result || {};
    const summary = result.summary || {};
    const findings = result.findings || [];
    const assets = result.assets || [];
    const metrics = summary.metrics || [];
    const counts = result.counts || {};
    const n = findings.length;
    const tabN = $("#result-tab-n"); if (tabN) tabN.textContent = String(n);
    if (status === "failed") {
      pane.innerHTML = `<div class="notice red"><b>任务失败</b><br>${esc(error || job.error || "请查看终端输出。")}</div>
        <div class="result-section"><div class="label">命令</div><div class="command-box">${esc(job.command || "-")}</div></div>`;
      return;
    }
    const demoNote = job.demo ? `<div class="warn-item" style="margin-bottom:12px">这是演示结果：数据为内置样例，不会写入正式风险指数。</div>` : "";
    pane.innerHTML = `${demoNote}
      <div class="result-headline">${esc(summary.headline || (status === "cancelled" ? "任务已取消。" : "任务完成。"))}</div>
      ${metrics.length ? `<div class="metric-grid">${metrics.map(m => `<div class="metric"><b>${esc(m.value)}</b><span>${esc(m.label)}</span></div>`).join("")}</div>` : ""}
      ${(summary.bullets || []).length ? `<div class="result-section"><div class="label">关键结论</div><ul class="result-bullets">${summary.bullets.map(b => `<li>${esc(b)}</li>`).join("")}</ul></div>` : ""}
      <div class="result-section"><div class="label">新增发现 · ${n}</div>
        ${findings.length ? findings.map(f => `<div class="result-finding" data-action="open-finding" data-fid="${esc(f.id || "")}">
          ${sevBadge(f.severity)}<div class="rfm"><div class="rtitle">${esc(f.title)}</div><div class="rtarget">${esc(f.target)} · ${esc(f.confidence || "")}</div></div></div>`).join("") : `<div class="muted" style="font-size:11.5px">没有新增发现。阴性结果同样有价值。</div>`}
      </div>
      ${assets.length ? `<div class="result-section"><div class="label">新增资产 · ${assets.length}</div><div class="muted" style="font-size:11px">${assets.slice(0, 8).map(a => esc(a.value)).join(" · ")}${assets.length > 8 ? " …" : ""}</div></div>` : ""}
      ${result.evidence_file ? `<div class="result-section"><div class="label">证据文件</div><div class="muted" style="font-size:10.5px;word-break:break-all">${esc(result.evidence_file)}</div></div>` : ""}
      ${job.command ? `<div class="result-section"><div class="label">执行命令（已脱敏）</div><div class="command-box">${esc(job.command)}</div></div>` : ""}
      ${(job.warnings || []).length ? `<div class="result-section"><div class="label">注意事项</div><div class="warn-list">${job.warnings.map(w => `<div class="warn-item">${esc(w)}</div>`).join("")}</div></div>` : ""}
      <div style="margin-top:16px;display:flex;gap:8px;flex-wrap:wrap"><button class="btn sm ghost" data-action="nav" data-view="findings">在发现页查看</button><button class="btn sm ghost" data-action="nav" data-view="report">生成报告</button></div>`;
  }

  function openImport(toolId) {
    const importTools = allTools().filter(t => t.mode === "import");
    if (!importTools.length) { toast("没有可导入的工具。", "err"); return; }
    let tool = toolId ? toolById(toolId) : importTools[0];
    if (!tool || tool.mode !== "import") tool = importTools[0];
    const targets = (S.eng && S.eng.candidate_targets) || [];
    const formatOptions = [["", "自动识别"], ["nessus", "Nessus (.nessus)"], ["openvas", "OpenVAS XML"], ["awvs", "AWVS JSON"], ["burp", "Burp JSON"], ["nmap", "Nmap XML"]];
    const modalState = { type: "import", tool, phase: "form", importContent: "", importName: "" };
    openModal(`
      <div class="modal-head">
        <div class="mh-ico" style="background:linear-gradient(145deg,#c4b5fd,#8b5cf6)">IN</div>
        <div class="mh-body"><h2>导入扫描结果</h2><div class="mh-sub">Nessus · OpenVAS · AWVS · Burp · Nmap</div></div>
        <button class="modal-close" data-action="close-modal">×</button>
      </div>
      <div class="modal-body">
        <div class="pref">
          <label class="field"><span>结果类型</span><select id="import-tool">${importTools.map(t => `<option value="${esc(t.id)}" ${t.id === tool.id ? "selected" : ""}>${esc(t.name)}</option>`).join("")}</select></label>
          <label class="field"><span>文件格式</span><select id="import-format">${formatOptions.map(([v, l]) => `<option value="${v}">${l}</option>`).join("")}</select></label>
        </div>
        <div class="import-zone" id="import-zone" data-action="pick-file">
          <b>点击选择文件，或拖到这里</b>
          <span>支持 .nessus / .xml / .json，最大 30MB；文件只在本机解析。</span>
        </div>
        <input type="file" id="import-file" accept=".nessus,.xml,.json,.txt" style="display:none">
        <div id="import-selected"></div>
        <div class="field" style="margin-top:12px"><span>关联目标（可选）</span>
          <select id="import-target"><option value="">不指定，按文件内主机过滤</option>${targets.map(t => `<option value="${esc(t)}">${esc(t)}</option>`).join("")}</select>
          <small>导入时会自动过滤掉不在授权范围内的主机。</small>
        </div>
        <div class="notice" style="margin-top:12px">导入不会重新发起扫描；扫描器自身的误报仍然需要人工复核。</div>
      </div>
      <div class="modal-foot"><span class="run-status" id="import-status">等待选择文件</span><span class="spacer"></span>
        <button class="btn ghost" data-action="close-modal">取消</button>
        <button class="btn primary" data-action="submit-import" id="submit-import-btn" disabled>开始导入</button>
      </div>`, "medium");
    S.modal = modalState;
    const input = $("#import-file");
    input.addEventListener("change", () => readImportFile(input.files[0]));
    const zone = $("#import-zone");
    ["dragenter", "dragover"].forEach(ev => zone.addEventListener(ev, e => { e.preventDefault(); zone.style.borderColor = "var(--cyan)"; }));
    ["dragleave", "drop"].forEach(ev => zone.addEventListener(ev, e => { e.preventDefault(); zone.style.borderColor = ""; }));
    zone.addEventListener("drop", e => { if (e.dataTransfer.files && e.dataTransfer.files[0]) readImportFile(e.dataTransfer.files[0]); });
  }

  async function readImportFile(file) {
    if (!file) return;
    if (file.size > 30 * 1024 * 1024) { toast("文件超过 30MB，请先裁剪。", "err"); return; }
    $("#import-status").textContent = "读取中…";
    try {
      const content = await file.text();
      S.modal.importContent = content; S.modal.importName = file.name;
      $("#import-selected").innerHTML = `<div class="import-file"><div class="ei-ico" style="width:30px;height:30px;border-radius:7px;background:rgba(34,211,238,.08);color:var(--cyan);display:grid;place-items:center;font-size:9px;font-weight:800">FILE</div><div class="if-body"><b>${esc(file.name)}</b><span>${(file.size / 1024).toFixed(1)} KB · 已读取</span></div></div>`;
      $("#import-status").textContent = "文件已就绪";
      $("#submit-import-btn").disabled = false;
      const lower = file.name.toLowerCase();
      const fmt = $("#import-format");
      if (lower.endsWith(".nessus")) fmt.value = "nessus";
      else if (lower.endsWith(".xml")) fmt.value = "openvas";
      else if (lower.endsWith(".json")) fmt.value = "awvs";
    } catch (e) { toast("读取文件失败：" + e.message, "err"); }
  }

  async function submitImport(btn) {
    if (!S.modal || !S.modal.importContent) { toast("请先选择结果文件。", "warn"); return; }
    const toolId = $("#import-tool").value;
    const format = $("#import-format").value;
    const target = $("#import-target").value;
    btn.disabled = true; btn.textContent = "导入中…";
    $("#import-status").textContent = "解析文件…";
    let res;
    try {
      res = await api("/api/import", { method: "POST", body: { tool: toolId, filename: S.modal.importName, content: S.modal.importContent, format, target } });
    } catch (e) {
      toast(e.message, "err", 6000);
      $("#import-status").textContent = "导入失败";
      btn.disabled = false; btn.textContent = "重试导入";
      return;
    }
    S.eng = res.engagement;
    closeModal(true);
    showImportResult(res);
    renderSidebar(); renderTopbar(); renderDemoBanner(); renderView(); renderRail();
    toast("导入完成：" + (res.result.summary ? res.result.summary.headline : ""), "ok", 5000);
  }

  function showImportResult(res) {
    const result = res.result || {};
    const tool = toolById(result.tool_id) || { name: "扫描结果导入", short: "IN", icon_color: "#a78bfa" };
    const modalState = { type: "import-result", phase: "done" };
    openModal(`
      <div class="modal-head">
        <div class="mh-ico" style="background:linear-gradient(145deg,${esc(tool.icon_color || "#a78bfa")},${esc(tool.icon_color || "#a78bfa")}99)">${esc(tool.short || "IN")}</div>
        <div class="mh-body"><h2>导入结果 · ${esc(tool.name)} <span class="chip green">已完成</span></h2>
        <div class="mh-sub">${esc(res.filename || result.filename || "扫描结果")} · 只在本机解析</div></div>
        <button class="modal-close" data-action="close-modal">×</button>
      </div>
      <div class="modal-tabs"><button class="tab-btn active" data-action="modal-tab" data-tab="result">结果提炼 <span class="tab-n" id="result-tab-n">${(result.findings || []).length}</span></button></div>
      <div class="modal-body">
        <div class="tab-pane active" data-pane="result" id="result-pane"></div>
      </div>
      <div class="modal-foot">
        <span class="run-status done"><span class="rs-dot"></span><span>导入完成</span></span>
        <span class="spacer"></span>
        <button class="btn ghost" data-action="close-modal">关闭</button>
        <button class="btn primary" data-action="nav" data-view="findings">查看全部发现</button>
      </div>`, "");
    S.modal = modalState;
    renderJobResult({ status: "succeeded", result: result, demo: false,
      command: "导入：" + (result.filename || ""), warnings: result.warnings || [] }, "succeeded", "");
  }

  function openExplain(toolId) {
    const tool = toolById(toolId);
    if (!tool) return;
    const modalState = { type: "explain", tool, phase: "form" };
    const btn = tool.mode === "import"
      ? `<button class="btn primary" data-action="import-tool" data-tool="${esc(tool.id)}">导入结果</button>`
      : (tool.demo ? `<button class="btn primary" data-action="run-tool" data-tool="${esc(tool.id)}" data-demo="1">演示看效果</button>` : "");
    openModal(`
      <div class="modal-head">
        <div class="mh-ico" style="background:linear-gradient(145deg,${esc(tool.icon_color || "#22d3ee")},${esc(tool.icon_color || "#22d3ee")}99)">${esc(tool.short)}</div>
        <div class="mh-body"><h2>${esc(tool.name)} · ${esc(tool.cn || "")}</h2><div class="mh-sub">${esc(tool.tagline || "")}</div></div>
        <button class="modal-close" data-action="close-modal">×</button>
      </div>
      <div class="modal-body">
        ${toolPanel(tool)}
        <div class="explain-tool">
          <p>${esc(tool.desc || "")}</p>
          <div class="ex-label">它具体做什么</div><p>${esc(tool.what || "")}</p>
          <div class="ex-label">结果怎么读</div><p>${esc(tool.reading || "")}</p>
          <div class="ex-label">下一步</div><p>${esc(tool.next || "")}</p>
          ${(tool.reading_tips || []).length ? `<div class="ex-label">小提示</div><ul class="explain-tips">${tool.reading_tips.map(x => `<li>${esc(x)}</li>`).join("")}</ul>` : ""}
          <div class="ex-label">安装 / 授权</div>
          <p>${esc(tool.install.note || tool.install.windows || "见官方文档")}${tool.install.url ? `<br><a href="${esc(tool.install.url)}" target="_blank" rel="noopener">打开官方页面 ↗</a>` : ""}</p>
          ${tool.mode === "manual" ? `<div class="notice red">该工具需要人工操作，SecPilot 不会自动调用。请确保已购买授权并遵守客户边界。</div>` : ""}
        </div>
      </div>
      <div class="modal-foot"><span class="spacer"></span><button class="btn ghost" data-action="close-modal">关闭</button>${btn}</div>`, "medium");
    S.modal = modalState;
  }

  // ---------------------------------------------------------------- boot
  async function init() {
    try {
      const boot = await api("/api/bootstrap");
      S.boot = boot;
      if (boot.engagement) {
        S.eng = boot.engagement;
        enterShell();
        route();
      } else {
        showOnboarding();
      }
    } catch (e) {
      const el = $("#boot");
      if (el) el.innerHTML = `<div class="boot-text" style="color:#fca5a5;max-width:520px;text-align:center;line-height:1.8">无法连接 SecPilot 本地服务：${esc(e.message)}<br>请确认服务窗口仍在运行，然后刷新页面。</div>`;
    }
  }

  init();
})();

