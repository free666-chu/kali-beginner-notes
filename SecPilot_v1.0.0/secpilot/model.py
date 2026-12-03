# -*- coding: utf-8 -*-
"""发现（Finding）、资产（Asset）与风险评分的统一数据结构。"""
import hashlib
import time

SEVERITIES = [
    {"id": "critical", "label": "严重", "weight": 40, "color": "#ef4444"},
    {"id": "high", "label": "高危", "weight": 20, "color": "#f97316"},
    {"id": "medium", "label": "中危", "weight": 8, "color": "#eab308"},
    {"id": "low", "label": "低危", "weight": 2, "color": "#38bdf8"},
    {"id": "info", "label": "信息", "weight": 0, "color": "#94a3b8"},
]
SEV_INDEX = {s["id"]: i for i, s in enumerate(SEVERITIES)}
SEV_LABEL = {s["id"]: s["label"] for s in SEVERITIES}
SEV_WEIGHT = {s["id"]: s["weight"] for s in SEVERITIES}

ASSET_TYPES = {
    "domain": "域名",
    "ip": "IP 地址",
    "url": "Web 地址",
    "service": "网络服务",
    "cert": "TLS 证书",
    "host": "主机",
}


def now_iso():
    return time.strftime("%Y-%m-%dT%H:%M:%S%z")


def now_display():
    return time.strftime("%Y-%m-%d %H:%M")


def short_hash(text, n=10):
    return hashlib.sha1(text.encode("utf-8", "replace")).hexdigest()[:n]


def new_finding(title, severity, target, source_tool, stage, **kw):
    severity = severity if severity in SEV_INDEX else "info"
    base = {
        "title": title.strip(),
        "severity": severity,
        "category": kw.get("category", "配置与暴露面"),
        "target": target or "",
        "stage": stage or "recon",
        "source": kw.get("source", source_tool or "工具"),
        "source_tool": source_tool or "",
        "evidence": kw.get("evidence", ""),
        "what": kw.get("what", ""),
        "impact": kw.get("impact", ""),
        "fix": kw.get("fix", ""),
        "verify": kw.get("verify", ""),
        "confidence": kw.get("confidence", "确认"),
        "tags": kw.get("tags", []),
        "demo": bool(kw.get("demo", False)),
        "status": "open",
        "occurrences": 1,
        "first_seen": now_iso(),
        "run_id": kw.get("run_id", ""),
        "refs": kw.get("refs", []),
    }
    # 同一个目标上的同一个问题，即使被多个工具发现也只保留一条。
    key = "%s|%s" % (base["target"], base["title"])
    base["dedupe_key"] = kw.get("dedupe_key") or short_hash(key, 16)
    return base


def new_asset(value, asset_type="host", source_tool="", **kw):
    return {
        "value": value,
        "type": asset_type if asset_type in ASSET_TYPES else "host",
        "host": kw.get("host", ""),
        "ip": kw.get("ip", ""),
        "port": kw.get("port", None),
        "protocol": kw.get("protocol", ""),
        "service": kw.get("service", ""),
        "product": kw.get("product", ""),
        "version": kw.get("version", ""),
        "source": source_tool or kw.get("source", ""),
        "demo": bool(kw.get("demo", False)),
        "first_seen": now_iso(),
        "meta": kw.get("meta", {}),
    }


def asset_key(a):
    return "%s|%s|%s|%s" % (a.get("type"), a.get("value"), a.get("port") or "", a.get("protocol") or "")


def finding_key(f):
    return f.get("dedupe_key") or short_hash(
        "%s|%s|%s" % (f.get("source_tool"), f.get("target"), f.get("title")), 16
    )


def is_active_finding(f):
    return f.get("status", "open") not in ("resolved", "false_positive")


def risk_score(findings, include_demo=False):
    """0-100 风险指数。演示数据默认不计分。"""
    score = 0
    counts = {s["id"]: 0 for s in SEVERITIES}
    seen = set()
    for f in findings or []:
        if f.get("demo") and not include_demo:
            continue
        if not is_active_finding(f):
            continue
        k = finding_key(f)
        if k in seen:
            continue
        seen.add(k)
        sev = f.get("severity", "info")
        counts[sev] = counts.get(sev, 0) + 1
        score += SEV_WEIGHT.get(sev, 0)
    score = min(100, score)
    if score >= 70:
        level, label = "critical", "亟需处理"
    elif score >= 40:
        level, label = "high", "风险较高"
    elif score >= 15:
        level, label = "medium", "需要关注"
    elif score > 0:
        level, label = "low", "整体可控"
    else:
        level, label = "none", "暂未发现风险"
    return {"score": score, "level": level, "label": label, "counts": counts}


def sort_findings(findings, include_demo=False):
    out = [f for f in (findings or []) if include_demo or not f.get("demo")]
    return sorted(
        out,
        key=lambda f: (SEV_INDEX.get(f.get("severity"), 9), f.get("first_seen", "")),
    )


def severity_label(sev):
    return SEV_LABEL.get(sev, "信息")
