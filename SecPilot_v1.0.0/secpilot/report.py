# -*- coding: utf-8 -*-
"""生成可交付的中文安全评估报告：HTML / Markdown / Word。"""
import html
import os
import re
import time
from pathlib import Path

from . import config, model, registry, scope as scope_mod

SEV_COLOR = {
    "critical": "#b91c1c", "high": "#c2410c", "medium": "#a16207",
    "low": "#0369a1", "info": "#475569",
}
SEV_BG = {
    "critical": "#fee2e2", "high": "#ffedd5", "medium": "#fef9c3",
    "low": "#e0f2fe", "info": "#f1f5f9",
}


def _e(value):
    return html.escape(str(value if value is not None else ""), quote=True)


def _active(findings):
    return [f for f in findings if f.get("status", "open") not in ("false_positive",)]


def _report_data(eng, include_demo=None):
    if include_demo is None:
        include_demo = bool(eng.get("demo"))
    findings = [f for f in eng.get("findings", [])
                if (include_demo or not f.get("demo")) and f.get("status") != "false_positive"]
    findings = sorted(findings, key=lambda f: (model.SEV_INDEX.get(f.get("severity"), 9),
                                                f.get("first_seen", "")))
    assets = [a for a in eng.get("assets", []) if include_demo or not a.get("demo")]
    runs = [r for r in eng.get("runs", []) if include_demo or not r.get("demo")]
    runs = sorted(runs, key=lambda r: r.get("started_at", ""), reverse=True)
    risk = model.risk_score(eng.get("findings", []), include_demo=include_demo)
    counts = risk["counts"]
    active = [f for f in findings if f.get("status", "open") != "resolved"]
    top = [f for f in active if f.get("severity") in ("critical", "high")][:5]
    return {
        "eng": eng, "findings": findings, "assets": assets, "runs": runs,
        "risk": risk, "counts": counts, "active": active, "top": top,
        "include_demo": include_demo,
        "demo": bool(eng.get("demo")),
        "generated": time.strftime("%Y-%m-%d %H:%M"),
        "date": time.strftime("%Y-%m-%d"),
    }


def _headline(data):
    counts = data["counts"]
    total = sum(counts.values())
    if total == 0:
        return "在本次授权范围内，未发现需要立即处理的安全问题。"
    return "本次评估确认 %d 个问题，其中严重 %d 个、高危 %d 个、中危 %d 个，最需要优先处理的是「%s」。" % (
        total, counts.get("critical", 0), counts.get("high", 0), counts.get("medium", 0),
        data["active"][0]["title"] if data["active"] else "无",
    )


def _actions(data):
    out = []
    for f in data["active"]:
        if f.get("severity") in ("critical", "high") and f.get("fix"):
            out.append(f["fix"])
        if len(out) >= 4:
            break
    if not out:
        out = ["保持现有安全基线，定期复测。", "对新增资产执行同样的体检流程。"]
    return out


def _scope_rows(eng):
    s = eng.get("scope") or {}
    rows = []
    for d in s.get("domains", []):
        rows.append(("域名", d))
    for ip in s.get("ips", []):
        rows.append(("IP", ip))
    for c in s.get("cidrs", []):
        rows.append(("网段", c))
    for u in s.get("urls", []):
        rows.append(("URL", u))
    return rows


def _status_label(status):
    return {"open": "待处理", "resolved": "已修复", "false_positive": "误报"}.get(status, status or "待处理")


# ---------------- Markdown ----------------
def build_markdown(eng, include_demo=None):
    data = _report_data(eng, include_demo)
    lines = []
    lines.append("# %s 安全评估报告" % eng.get("name"))
    lines.append("")
    lines.append("> 报告编号：%s　|　生成时间：%s　|　模式：%s%s" % (
        eng.get("id"), data["generated"], eng.get("mode_label") or
        registry.MODE_LABELS.get(eng.get("mode"), eng.get("mode")),
        "　|　**演示报告**" if data["demo"] else "　|　机密"))
    lines.append("")
    lines.append("| 项目 | 内容 |")
    lines.append("|---|---|")
    lines.append("| 项目名称 | %s |" % eng.get("name", ""))
    lines.append("| 客户 | %s |" % (eng.get("client") or "未填写"))
    lines.append("| 执行人 | %s |" % (eng.get("operator") or "未填写"))
    lines.append("| 测试模式 | %s |" % (eng.get("mode_label") or eng.get("mode")))
    lines.append("| 授权范围 | %s |" % scope_mod.scope_summary(eng.get("scope") or {}))
    lines.append("| 授权声明 | %s |" % ((eng.get("authorized") or {}).get("statement") or "已确认"))
    lines.append("| 风险指数 | %s / 100（%s） |" % (data["risk"]["score"], data["risk"]["label"]))
    lines.append("")
    if data["demo"]:
        lines.append("> **演示报告**：本报告中的资产、发现与证据均为内置样例数据，不代表任何真实系统，不能作为正式交付物。")
        lines.append("")
    lines.append("## 1. 执行摘要")
    lines.append("")
    lines.append("**一句话结论：**" + _headline(data))
    lines.append("")
    lines.append("### 1.1 风险分布")
    lines.append("")
    lines.append("| 严重 | 高危 | 中危 | 低危 | 信息 | 合计 |")
    lines.append("|---|---|---|---|---|---|")
    c = data["counts"]
    total = sum(c.values())
    lines.append("| %d | %d | %d | %d | %d | %d |" % (
        c.get("critical", 0), c.get("high", 0), c.get("medium", 0), c.get("low", 0),
        c.get("info", 0), total))
    lines.append("")
    lines.append("### 1.2 优先行动")
    lines.append("")
    for i, a in enumerate(_actions(data), 1):
        lines.append("%d. %s" % (i, a))
    lines.append("")
    lines.append("## 2. 范围与方法")
    lines.append("")
    lines.append("| 类型 | 目标 |")
    lines.append("|---|---|")
    for t, v in _scope_rows(eng):
        lines.append("| %s | `%s` |" % (t, v))
    lines.append("")
    lines.append("授权声明：%s" % ((eng.get("authorized") or {}).get("statement") or "已确认"))
    lines.append("")
    lines.append("测试模式：%s。仅测试授权范围内的资产；范围外目标一律未测试。" % (
        eng.get("mode_label") or registry.MODE_LABELS.get(eng.get("mode"), eng.get("mode"))))
    lines.append("")
    lines.append("## 3. 资产清单")
    lines.append("")
    lines.append("| 类型 | 资产 | 端口/服务 | 来源 |")
    lines.append("|---|---|---|---|")
    for a in data["assets"][:200]:
        port = ""
        if a.get("port"):
            port = "%s/%s" % (a["port"], a.get("protocol") or "tcp")
        if a.get("service"):
            port = (port + " " if port else "") + a["service"]
        lines.append("| %s | `%s` | %s | %s |" % (
            model.ASSET_TYPES.get(a.get("type"), a.get("type")), a.get("value"),
            port or "-", a.get("source") or "-"))
    lines.append("")
    lines.append("## 4. 漏洞与风险详情")
    lines.append("")
    if not data["findings"]:
        lines.append("本次评估未发现可确认的安全问题。")
        lines.append("")
    for i, f in enumerate(data["findings"], 1):
        sev = f.get("severity", "info")
        lines.append("### 4.%d 【%s】%s" % (i, model.SEV_LABEL.get(sev, "信息"), f.get("title")))
        lines.append("")
        lines.append("| 项 | 内容 |")
        lines.append("|---|---|")
        lines.append("| 严重程度 | %s |" % model.SEV_LABEL.get(sev, "信息"))
        lines.append("| 目标 | `%s` |" % f.get("target", ""))
        lines.append("| 置信度 | %s |" % f.get("confidence", "确认"))
        lines.append("| 来源 | %s |" % f.get("source", ""))
        lines.append("| 状态 | %s |" % _status_label(f.get("status")))
        lines.append("")
        lines.append("**证据**")
        lines.append("")
        lines.append("```")
        lines.append(str(f.get("evidence") or "无"))
        lines.append("```")
        lines.append("")
        lines.append("**这意味着什么：**" + (f.get("what") or "见证据。"))
        lines.append("")
        lines.append("**可能的影响：**" + (f.get("impact") or "需结合业务判断。"))
        lines.append("")
        lines.append("**修复建议：**" + (f.get("fix") or "按厂商建议修复。"))
        lines.append("")
        lines.append("**如何复测：**" + (f.get("verify") or "修复后重新执行对应检查。"))
        lines.append("")
    lines.append("## 5. 测试过程与工具")
    lines.append("")
    lines.append("| 时间 | 工具 | 目标 | 状态 | 发现 | 演示 |")
    lines.append("|---|---|---|---|---|---|")
    for r in data["runs"][:80]:
        lines.append("| %s | %s | `%s` | %s | %s | %s |" % (
            (r.get("started_at") or "")[:19].replace("T", " "), r.get("tool_name", ""),
            r.get("target", ""), r.get("status", ""), r.get("findings", 0),
            "是" if r.get("demo") else "否"))
    lines.append("")
    has_notes = bool((eng.get("notes") or "").strip())
    if has_notes:
        lines.append("## 6. 项目备注")
        lines.append("")
        lines.append(eng.get("notes").strip())
        lines.append("")
    lines.append("## %d. 未覆盖范围与限制" % (7 if has_notes else 6))
    lines.append("")
    lines.append("- 未测试范围外的域名、IP、子域和第三方托管资产。")
    lines.append("- 未进行拒绝服务、压力测试、物理接触或社会工程测试。")
    lines.append("- 登录态业务、越权、支付和业务逻辑问题需要单独提供账号并安排人工测试。")
    lines.append("- 自动化扫描结果可能存在误报；本报告已标注置信度，仍需人工复核。")
    lines.append("- 演示数据不计入正式结论。")
    lines.append("")
    lines.append("---")
    lines.append("")
    lines.append("本报告仅用于授权的安全评估。报告中的信息属于机密，请按约定范围分发和保存。")
    lines.append("")
    return "\n".join(lines)


# ---------------- HTML ----------------
def build_html(eng, include_demo=None):
    data = _report_data(eng, include_demo)
    c = data["counts"]
    total = sum(c.values())
    sev_cards = "".join(
        '<div class="sev-card" style="border-color:%s"><span>%s</span><strong>%d</strong></div>'
        % (SEV_COLOR[s["id"]], s["label"], c.get(s["id"], 0))
        for s in model.SEVERITIES
    )
    asset_rows = []
    for a in data["assets"][:300]:
        port = ""
        if a.get("port"):
            port = "%s/%s" % (a["port"], a.get("protocol") or "tcp")
        if a.get("service"):
            port = (port + " " if port else "") + a["service"]
        monogram = (a.get("value") or "?")[:2].upper()
        asset_rows.append(
            "<tr><td><span class='asset-type'>%s</span></td>"
            "<td><code>%s</code></td><td>%s</td><td>%s</td></tr>"
            % (_e(model.ASSET_TYPES.get(a.get("type"), a.get("type"))), _e(a.get("value")),
               _e(port or "-"), _e(a.get("source") or "-")))
    findings_html = []
    for i, f in enumerate(data["findings"], 1):
        sev = f.get("severity", "info")
        badge = ("<span class='badge' style='background:%s'>%s</span>"
                 % (SEV_COLOR.get(sev, "#475569"), _e(model.SEV_LABEL.get(sev, "信息"))))
        refs = ""
        if f.get("refs"):
            refs = "<p class='refs'>参考：" + "、".join(_e(x) for x in f["refs"]) + "</p>"
        findings_html.append("""
        <section class="finding" id="f%d">
          <div class="finding-head">
            <div class="finding-num">%02d</div>
            <div class="finding-title"><h3>%s</h3>
              <div class="finding-meta">%s <span>目标：<code>%s</code></span>
              <span>来源：%s</span><span>置信度：%s</span><span>状态：%s</span></div>
            </div>
          </div>
          <div class="finding-body">
            <div class="evidence"><div class="label">证据</div><pre>%s</pre></div>
            <div class="explain-grid">
              <div><div class="label">这意味着什么</div><p>%s</p></div>
              <div><div class="label">可能的影响</div><p>%s</p></div>
              <div><div class="label">修复建议</div><p>%s</p></div>
              <div><div class="label">如何复测</div><p>%s</p></div>
            </div>
            %s
          </div>
        </section>""" % (i, i, _e(f.get("title")), badge, _e(f.get("target")),
                          _e(f.get("source")), _e(f.get("confidence")), _e(_status_label(f.get("status"))),
                          _e(f.get("evidence") or "无"), _e(f.get("what") or "见证据"),
                          _e(f.get("impact") or "需结合业务判断"), _e(f.get("fix") or "按厂商建议修复"),
                          _e(f.get("verify") or "修复后重新执行对应检查"), refs))
    run_rows = []
    for r in data["runs"][:100]:
        run_rows.append("<tr><td>%s</td><td>%s</td><td><code>%s</code></td><td>%s</td><td>%s</td></tr>" % (
            _e((r.get("started_at") or "")[:19].replace("T", " ")), _e(r.get("tool_name")),
            _e(r.get("target")), _e(r.get("status")), _e(r.get("findings", 0))))
    scope_rows = "".join("<tr><td>%s</td><td><code>%s</code></td></tr>" % (_e(t), _e(v))
                         for t, v in _scope_rows(eng)) or "<tr><td colspan='2'>未设置</td></tr>"
    actions = "".join("<li>%s</li>" % _e(a) for a in _actions(data))
    watermark = '<div class="watermark">演示报告 · 非真实数据</div>' if data["demo"] else ""
    demo_note = ('<div class="note danger">本报告为演示报告：所有资产、发现与证据均为内置样例，'
                 '不代表任何真实系统，不能作为正式交付物。</div>' if data["demo"] else "")
    empty = ""
    if not data["findings"]:
        empty = "<div class='empty'>本次评估未发现可确认的安全问题。</div>"
    generated = data["generated"]
    project = _e(eng.get("name"))
    scope_text = _e(scope_mod.scope_summary(eng.get("scope") or {}))
    score = data["risk"]["score"]
    score_color = "#b91c1c" if score >= 70 else "#c2410c" if score >= 40 else "#a16207" if score >= 15 else "#0369a1" if score > 0 else "#047857"
    out = """<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>%s · 安全评估报告</title>
<style>
  :root { --ink:#0f172a; --muted:#64748b; --line:#e2e8f0; --navy:#0b1f3a; --accent:#0e7490; }
  * { box-sizing: border-box; }
  body { margin:0; background:#edf2f7; color:var(--ink);
    font-family:"Microsoft YaHei","PingFang SC","Noto Sans CJK SC",-apple-system,Segoe UI,sans-serif;
    line-height:1.75; font-size:14px; }
  .page { max-width: 1040px; margin: 24px auto; background:#fff; box-shadow:0 18px 50px rgba(15,23,42,.12); }
  .cover { background: linear-gradient(135deg,#0b1f3a 0%%,#12395c 55%%,#0e7490 100%%); color:#fff;
    padding:72px 64px 56px; position:relative; overflow:hidden; }
  .cover:after { content:""; position:absolute; width:420px; height:420px; border-radius:50%%;
    border:1px solid rgba(255,255,255,.18); right:-120px; top:-140px; }
  .cover:before { content:""; position:absolute; width:260px; height:260px; border-radius:50%%;
    border:1px solid rgba(255,255,255,.12); right:20px; top:-40px; }
  .brand { display:flex; align-items:center; gap:12px; font-weight:700; letter-spacing:.12em;
    font-size:12px; color:#a5f3fc; text-transform:uppercase; }
  .brand .dot { width:28px; height:28px; border:2px solid #67e8f9; border-radius:8px; position:relative; }
  .brand .dot:after { content:""; position:absolute; inset:6px; background:#67e8f9; border-radius:3px; }
  .cover h1 { font-size:40px; line-height:1.25; margin:40px 0 12px; letter-spacing:.02em; }
  .cover .sub { font-size:16px; color:#bae6fd; }
  .cover .meta { margin-top:44px; display:grid; grid-template-columns:repeat(2,1fr); gap:10px 32px;
    font-size:12.5px; color:#cbd5e1; border-top:1px solid rgba(255,255,255,.18); padding-top:20px; }
  .cover .meta b { color:#fff; font-weight:600; margin-left:8px; }
  .cover .score-badge { position:absolute; right:64px; top:300px; text-align:center; }
  .cover .score-badge .num { font-size:64px; font-weight:800; color:%s; line-height:1; }
  .cover .score-badge .lbl { font-size:12px; color:#cbd5e1; letter-spacing:.2em; margin-top:8px; }
  .content { padding:44px 64px 56px; }
  h2 { font-size:20px; margin:40px 0 14px; padding-bottom:10px; border-bottom:2px solid #0f172a;
    letter-spacing:.02em; }
  h2:first-child { margin-top:0; }
  h3 { font-size:16px; margin:0; }
  p { margin:8px 0; }
  code { background:#f1f5f9; padding:1px 5px; border-radius:4px; font-size:12.5px;
    font-family:Consolas,"SFMono-Regular",monospace; color:#0f172a; word-break:break-all; }
  .summary { background:#f8fafc; border-left:4px solid var(--accent); padding:18px 22px; margin:16px 0;
    font-size:15px; }
  .sev-grid { display:grid; grid-template-columns:repeat(5,1fr); gap:10px; margin:18px 0 8px; }
  .sev-card { border:1px solid var(--line); border-top:4px solid; border-radius:8px; padding:12px 14px;
    background:#fff; }
  .sev-card span { display:block; font-size:12px; color:var(--muted); }
  .sev-card strong { font-size:26px; line-height:1.4; }
  .note { padding:12px 16px; border-radius:8px; font-size:13px; margin:16px 0; }
  .note.danger { background:#fef2f2; border:1px solid #fecaca; color:#991b1b; }
  .note.info { background:#eff6ff; border:1px solid #bfdbfe; color:#1e40af; }
  .kpis { display:grid; grid-template-columns:repeat(4,1fr); gap:12px; margin:16px 0; }
  .kpi { border:1px solid var(--line); border-radius:8px; padding:12px 14px; }
  .kpi b { display:block; font-size:20px; }
  .kpi span { font-size:12px; color:var(--muted); }
  table { width:100%%; border-collapse:collapse; margin:14px 0; font-size:13px; }
  th, td { border:1px solid var(--line); padding:8px 10px; text-align:left; vertical-align:top; }
  th { background:#f8fafc; font-weight:600; color:#334155; }
  .actions { background:#fffbeb; border:1px solid #fde68a; border-radius:8px; padding:14px 18px 14px 38px; }
  .actions li { margin:6px 0; }
  .finding { border:1px solid var(--line); border-radius:10px; margin:20px 0; overflow:hidden;
    page-break-inside:avoid; }
  .finding-head { display:flex; gap:14px; padding:16px 18px; background:#f8fafc; border-bottom:1px solid var(--line); }
  .finding-num { font-size:24px; font-weight:800; color:#cbd5e1; line-height:1; min-width:40px; }
  .finding-title { flex:1; }
  .finding-meta { display:flex; flex-wrap:wrap; gap:6px 14px; margin-top:8px; font-size:12px;
    color:var(--muted); align-items:center; }
  .badge { color:#fff; padding:2px 9px; border-radius:999px; font-size:11.5px; font-weight:600; }
  .finding-body { padding:16px 18px 18px; }
  .label { font-size:11.5px; letter-spacing:.12em; text-transform:uppercase; color:var(--accent);
    font-weight:700; margin:10px 0 4px; }
  pre { background:#0b1220; color:#d7e3f4; padding:12px 14px; border-radius:8px; overflow:auto;
    font-family:Consolas,"SFMono-Regular",monospace; font-size:12px; line-height:1.6; white-space:pre-wrap;
    word-break:break-word; margin:6px 0; }
  .explain-grid { display:grid; grid-template-columns:1fr 1fr; gap:6px 26px; margin-top:6px; }
  .explain-grid p { margin:2px 0 10px; font-size:13px; }
  .refs { font-size:12px; color:var(--muted); }
  .watermark { position:fixed; top:45%%; left:50%%; transform:translate(-50%%,-50%%) rotate(-28deg);
    font-size:78px; font-weight:900; color:rgba(185,28,28,.08); pointer-events:none; z-index:99;
    letter-spacing:.1em; white-space:nowrap; }
  .footer { border-top:1px solid var(--line); margin-top:36px; padding-top:16px; color:var(--muted);
    font-size:12px; }
  .toc a { color:#0e7490; text-decoration:none; }
  .empty { padding:28px; text-align:center; color:var(--muted); border:1px dashed var(--line);
    border-radius:8px; }
  .print-btn { position:fixed; right:24px; bottom:24px; z-index:20; border:0; border-radius:999px;
    background:#0e7490; color:#fff; padding:11px 18px; font:600 13px "Microsoft YaHei",sans-serif;
    box-shadow:0 10px 28px rgba(14,116,144,.35); cursor:pointer; }
  .print-btn:hover { background:#155e75; }
  @media print { .print-btn { display:none !important; } }
  @media print {
    body { background:#fff; }
    .page { box-shadow:none; margin:0; max-width:none; }
    .cover { -webkit-print-color-adjust:exact; print-color-adjust:exact; }
    .no-print { display:none; }
    .finding { page-break-inside:avoid; }
    h2 { page-break-after:avoid; }
    @page { size:A4; margin:14mm; }
  }
  @media (max-width: 760px) {
    .content, .cover { padding:28px 22px; }
    .cover h1 { font-size:30px; }
    .cover .score-badge { position:static; text-align:left; margin-top:20px; }
    .sev-grid, .kpis { grid-template-columns:repeat(2,1fr); }
    .explain-grid { grid-template-columns:1fr; }
  }
</style></head><body>
%s
<button class="print-btn no-print" onclick="window.print()">打印 / 保存为 PDF</button>
<div class="page">
  <header class="cover">
    <div class="brand"><span class="dot"></span> SecPilot · 安测台 / Security Assessment</div>
    <h1>%s<br><span style="font-size:24px;color:#bae6fd;font-weight:400">安全评估报告</span></h1>
    <div class="sub">授权范围内的资产发现、漏洞验证与修复建议</div>
    <div class="meta">
      <div>报告编号：<b>%s</b></div><div>生成时间：<b>%s</b></div>
      <div>客户：<b>%s</b></div><div>执行人：<b>%s</b></div>
      <div>测试模式：<b>%s</b></div><div>授权范围：<b>%s</b></div>
    </div>
    <div class="score-badge"><div class="num" style="color:%s">%d</div>
      <div class="lbl">RISK SCORE / 100</div><div class="lbl">%s</div></div>
  </header>
  <main class="content">
    %s
    <h2>01 · 执行摘要</h2>
    <div class="summary"><strong>一句话结论：</strong>%s</div>
    <div class="sev-grid">%s</div>
    <div class="kpis">
      <div class="kpi"><b>%d</b><span>资产</span></div>
      <div class="kpi"><b>%d</b><span>发现问题</span></div>
      <div class="kpi"><b>%d</b><span>高风险</span></div>
      <div class="kpi"><b>%s</b><span>风险等级</span></div>
    </div>
    <div class="label">优先行动</div>
    <ol class="actions">%s</ol>
    <h2>02 · 授权范围与方法</h2>
    <table><thead><tr><th style="width:120px">类型</th><th>目标</th></tr></thead>
      <tbody>%s</tbody></table>
    <p><strong>授权声明：</strong>%s</p>
    <p><strong>测试边界：</strong>仅测试上述授权范围内资产；未对范围外目标发起请求。测试模式为 %s。</p>
    <h2>03 · 资产清单</h2>
    <table><thead><tr><th style="width:90px">类型</th><th>资产</th><th>端口 / 服务</th><th>来源</th></tr></thead>
      <tbody>%s</tbody></table>
    <h2>04 · 漏洞与风险详情</h2>
    <p class="toc">按严重程度排序。每条发现都包含证据、影响、修复建议与复测方法；无法确认的内容标注为「待验证」。</p>
    %s
    <h2>05 · 测试过程与工具</h2>
    <table><thead><tr><th>时间</th><th>工具</th><th>目标</th><th>状态</th><th>发现</th></tr></thead>
      <tbody>%s</tbody></table>
    <h2>06 · 未覆盖范围与限制</h2>
    <ul>
      <li>未测试范围外的域名、IP、子域和第三方托管资产。</li>
      <li>未进行拒绝服务、压力测试、物理接触或社会工程测试。</li>
      <li>登录态业务、越权、支付与业务逻辑问题需要单独提供账号并安排人工测试。</li>
      <li>自动化扫描结果可能存在误报；本报告已标注置信度，仍需人工复核。</li>
      <li>演示数据不计入正式结论。</li>
    </ul>
    __SECPILOT_NOTES__
    <div class="footer">
      <p>本报告仅用于授权的安全评估，属于机密信息，请按约定范围分发与保存。</p>
      <p>SecPilot 安测台 · 报告生成于 %s</p>
    </div>
  </main>
</div>
</body></html>""" % (
        project, score_color, watermark, project, _e(eng.get("id")), generated,
        _e(eng.get("client") or "未填写"), _e(eng.get("operator") or "未填写"),
        _e(eng.get("mode_label") or registry.MODE_LABELS.get(eng.get("mode"), eng.get("mode"))),
        scope_text, score_color, data["risk"]["score"], _e(data["risk"]["label"]), demo_note,
        _e(_headline(data)), sev_cards, len(data["assets"]), total,
        c.get("critical", 0) + c.get("high", 0), _e(data["risk"]["label"]), actions,
        scope_rows, _e((eng.get("authorized") or {}).get("statement") or "已确认"),
        _e(eng.get("mode_label") or registry.MODE_LABELS.get(eng.get("mode"), eng.get("mode"))),
        "".join(asset_rows), "".join(findings_html) or empty, "".join(run_rows), generated,
    )
    notes = (eng.get("notes") or "").strip()
    if notes:
        out = out.replace("__SECPILOT_NOTES__",
                          '<div class="note info"><b>项目备注：</b>' +
                          _e(notes).replace("\n", "<br>") + '</div>')
    else:
        out = out.replace("__SECPILOT_NOTES__", "")
    return out


# ---------------- Word ----------------
def build_docx(eng, include_demo=None):
    try:
        from docx import Document
        from docx.shared import Pt, Cm, RGBColor
        from docx.enum.text import WD_ALIGN_PARAGRAPH
        from docx.enum.table import WD_TABLE_ALIGNMENT
        from docx.oxml.ns import qn
    except ImportError:
        raise RuntimeError("未安装 python-docx，无法导出 Word。可先导出 HTML 后打印为 PDF。")
    data = _report_data(eng, include_demo)
    c = data["counts"]
    total = sum(c.values())
    doc = Document()
    section = doc.sections[0]
    section.top_margin = Cm(2.0)
    section.bottom_margin = Cm(2.0)
    section.left_margin = Cm(2.2)
    section.right_margin = Cm(2.2)

    style = doc.styles["Normal"]
    style.font.name = "Microsoft YaHei"
    style.font.size = Pt(10.5)
    style._element.rPr.rFonts.set(qn("w:eastAsia"), "Microsoft YaHei")

    def para(text, size=10.5, bold=False, color=None, space_after=6, align=None):
        p = doc.add_paragraph()
        p.paragraph_format.space_after = Pt(space_after)
        if align is not None:
            p.alignment = align
        run = p.add_run(text)
        run.font.size = Pt(size)
        run.bold = bold
        if color:
            run.font.color.rgb = RGBColor(*color)
        run.font.name = "Microsoft YaHei"
        run._element.rPr.rFonts.set(qn("w:eastAsia"), "Microsoft YaHei")
        return p

    def heading(text, level=1):
        h = doc.add_heading(level=level)
        run = h.add_run(text)
        run.font.name = "Microsoft YaHei"
        run._element.rPr.rFonts.set(qn("w:eastAsia"), "Microsoft YaHei")
        run.font.color.rgb = RGBColor(0x0B, 0x1F, 0x3A)
        return h

    def shade(cell, hex_color):
        from docx.oxml import OxmlElement
        tcPr = cell._tc.get_or_add_tcPr()
        shd = OxmlElement("w:shd")
        shd.set(qn("w:fill"), hex_color)
        tcPr.append(shd)

    para("SecPilot · 安测台", 10, True, (0x0E, 0x74, 0x90), 4)
    para(eng.get("name") or "安全评估报告", 24, True, (0x0B, 0x1F, 0x3A), 6)
    para("安全评估报告", 16, False, (0x47, 0x55, 0x69), 18)
    if data["demo"]:
        para("【演示报告】以下内容为内置样例数据，不代表任何真实系统。", 10, True, (0xB9, 0x1C, 0x1C), 12)
    meta = [
        ("报告编号", eng.get("id")), ("生成时间", data["generated"]),
        ("客户", eng.get("client") or "未填写"), ("执行人", eng.get("operator") or "未填写"),
        ("测试模式", eng.get("mode_label") or eng.get("mode")),
        ("授权范围", scope_mod.scope_summary(eng.get("scope") or {})),
        ("风险指数", "%d / 100（%s）" % (data["risk"]["score"], data["risk"]["label"])),
    ]
    table = doc.add_table(rows=0, cols=2)
    table.style = "Table Grid"
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    for k, v in meta:
        row = table.add_row().cells
        row[0].text = k
        row[1].text = str(v or "")
        shade(row[0], "F1F5F9")
    doc.add_paragraph()
    heading("1. 执行摘要", 1)
    para(_headline(data), 11, True, (0x0F, 0x17, 0x2A), 10)
    sev_table = doc.add_table(rows=2, cols=5)
    sev_table.style = "Table Grid"
    for i, s in enumerate(model.SEVERITIES):
        sev_table.rows[0].cells[i].text = s["label"]
        sev_table.rows[1].cells[i].text = str(c.get(s["id"], 0))
        shade(sev_table.rows[0].cells[i], "E2E8F0")
    doc.add_paragraph()
    heading("优先行动", 2)
    for i, a in enumerate(_actions(data), 1):
        para("%d. %s" % (i, a), 10.5)
    heading("2. 授权范围与方法", 1)
    para("授权声明：" + ((eng.get("authorized") or {}).get("statement") or "已确认"), 10)
    para("测试边界：仅测试授权范围内资产，未对范围外目标发起请求。", 10)
    heading("3. 资产清单", 1)
    at = doc.add_table(rows=1, cols=4)
    at.style = "Table Grid"
    for i, h in enumerate(("类型", "资产", "端口/服务", "来源")):
        at.rows[0].cells[i].text = h
        shade(at.rows[0].cells[i], "E2E8F0")
    for a in data["assets"][:120]:
        row = at.add_row().cells
        row[0].text = model.ASSET_TYPES.get(a.get("type"), a.get("type") or "")
        row[1].text = str(a.get("value") or "")
        port = ("%s/%s " % (a.get("port"), a.get("protocol") or "tcp")) if a.get("port") else ""
        row[2].text = (port + (a.get("service") or "")).strip()
        row[3].text = str(a.get("source") or "")
    heading("4. 漏洞与风险详情", 1)
    if not data["findings"]:
        para("本次评估未发现可确认的安全问题。", 10)
    for i, f in enumerate(data["findings"], 1):
        heading("4.%d 【%s】%s" % (i, model.SEV_LABEL.get(f.get("severity"), "信息"), f.get("title")), 2)
        para("目标：%s　|　来源：%s　|　置信度：%s　|　状态：%s" % (
            f.get("target"), f.get("source"), f.get("confidence"), _status_label(f.get("status"))), 9,
            False, (0x64, 0x74, 0x8B), 6)
        para("证据：", 10, True)
        ev = doc.add_paragraph()
        ev.paragraph_format.left_indent = Cm(0.5)
        run = ev.add_run(str(f.get("evidence") or "无"))
        run.font.name = "Consolas"
        run.font.size = Pt(9)
        para("这意味着什么：" + (f.get("what") or ""), 10)
        para("可能的影响：" + (f.get("impact") or ""), 10)
        para("修复建议：" + (f.get("fix") or ""), 10)
        para("如何复测：" + (f.get("verify") or ""), 10)
    heading("5. 测试过程与工具", 1)
    rt = doc.add_table(rows=1, cols=4)
    rt.style = "Table Grid"
    for i, h in enumerate(("时间", "工具", "目标", "状态")):
        rt.rows[0].cells[i].text = h
        shade(rt.rows[0].cells[i], "E2E8F0")
    for r in data["runs"][:80]:
        row = rt.add_row().cells
        row[0].text = (r.get("started_at") or "")[:19].replace("T", " ")
        row[1].text = r.get("tool_name") or ""
        row[2].text = r.get("target") or ""
        row[3].text = r.get("status") or ""
    has_notes = bool((eng.get("notes") or "").strip())
    if has_notes:
        heading("6. 项目备注", 1)
        para(eng.get("notes").strip(), 10)
    heading("%d. 未覆盖范围与限制" % (7 if has_notes else 6), 1)
    for text in ("未测试范围外的域名、IP、子域和第三方托管资产。",
                 "未进行拒绝服务、压力测试、物理接触或社会工程测试。",
                 "登录态业务、越权、支付与业务逻辑问题需要单独提供账号并安排人工测试。",
                 "自动化扫描结果可能存在误报；本报告已标注置信度，仍需人工复核。",
                 "演示数据不计入正式结论。"):
        p = doc.add_paragraph(style="List Bullet")
        p.add_run(text).font.size = Pt(10)
    para("本报告仅用于授权的安全评估，属于机密信息，请按约定范围分发与保存。", 9,
         False, (0x64, 0x74, 0x8B), 2)
    path = _report_path(eng, "docx")
    doc.save(str(path))
    return path


def _report_path(eng, fmt):
    config.ensure_dirs()
    name = re.sub(r'[\\/:*?"<>|\s]+', "_", eng.get("name") or "report")[:60]
    stamp = time.strftime("%Y%m%d-%H%M%S")
    path = config.REPORT_DIR / ("%s_%s_安全评估报告.%s" % (stamp, name, fmt))
    return path


def build(eng, fmt="html", include_demo=None):
    config.ensure_dirs()
    if fmt == "html":
        path = _report_path(eng, "html")
        path.write_text(build_html(eng, include_demo), encoding="utf-8")
    elif fmt == "md":
        path = _report_path(eng, "md")
        path.write_text(build_markdown(eng, include_demo), encoding="utf-8")
    elif fmt == "docx":
        path = build_docx(eng, include_demo)
    else:
        raise ValueError("不支持的格式")
    return path
