# -*- coding: utf-8 -*-
"""导入商用扫描器与 Nmap 的结果文件，统一成中文发现。

这样 Nessus / OpenVAS / AWVS / Burp 不必重复开发 API 客户端，
也能把既有扫描结果纳入同一份报告。
"""
import json
import re
import xml.etree.ElementTree as ET

from . import model, parsers, scope as scope_mod


class ImportError(ValueError):
    pass


def _local(tag):
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _find(obj, name):
    for child in obj.iter():
        if _local(child.tag) == name:
            return child
    return None


def _findall(obj, name):
    return [c for c in obj.iter() if _local(c.tag) == name]


def _text(obj, name, default=""):
    el = _find(obj, name)
    if el is None:
        return default
    return (el.text or default).strip()


def _add(assets, findings, seen, finding):
    k = (finding.get("target", ""), finding.get("title", ""))
    if k in seen:
        return
    seen.add(k)
    findings.append(finding)


def _target_in_scope(scope, value):
    if not scope:
        return True
    return scope_mod.is_in_scope(scope, value)


def _nessus(content, ctx):
    try:
        root = ET.fromstring(content)
    except ET.ParseError as exc:
        raise ImportError("Nessus XML 解析失败：%s" % exc)
    findings, assets, seen = [], [], set()
    for host in _findall(root, "ReportHost"):
        hostname = host.get("name", "")
        props = {}
        hp = _find(host, "HostProperties")
        if hp is not None:
            for tag in hp:
                if _local(tag.tag) == "tag":
                    props[tag.get("name", "")] = (tag.text or "").strip()
        ip = props.get("host-ip", "")
        target = hostname or ip
        if not _target_in_scope(ctx.get("scope"), target):
            continue
        assets.append(model.new_asset(target, "ip" if _is_ip(target) else "domain",
                                      "Nessus 导入", host=target, ip=ip))
        for item in _findall(host, "ReportItem"):
            plugin = item.get("pluginName", "未命名插件")
            port = item.get("port", "")
            proto = item.get("protocol", "")
            sev_num = _to_int(item.get("severity", "0"))
            sev_map = {0: "info", 1: "low", 2: "medium", 3: "high", 4: "critical"}
            severity = sev_map.get(sev_num, "info")
            desc = _text(item, "description")
            solution = _text(item, "solution")
            output = _text(item, "plugin_output")
            risk = _text(item, "risk_factor")
            cves = [c.text.strip() for c in _findall(item, "cve") if c.text]
            cvss = _text(item, "cvss3_base_score") or _text(item, "cvss_base_score")
            if not _target_in_scope(ctx.get("scope"), target):
                continue
            url = "%s:%s" % (target, port) if port else target
            evidence = "Nessus 插件 %s%s；端口 %s/%s" % (
                item.get("pluginID", "-"), "；CVE " + "、".join(cves[:3]) if cves else "",
                port or "-", proto or "-")
            if output:
                evidence += "；输出：" + parsers._redact(output)[:500]
            _add(assets, findings, seen, model.new_finding(
                "Nessus：%s" % plugin, severity, url, "Nessus", "vuln",
                category=item.get("pluginFamily", "漏洞扫描"), confidence="待验证",
                evidence=evidence,
                what=desc or "Nessus 插件判定该目标存在此问题。",
                impact=("风险等级：%s。若结果准确，可能被利用导致数据泄露或权限提升。" % (risk or "未知")),
                fix=solution or "按插件说明和厂商公告修复；先确认版本与配置。",
                verify="在 Nessus 中复扫，或人工核对版本/配置；保留插件 ID 便于回查。",
                refs=["CVE " + c for c in cves[:3]],
                tags=["Nessus"] + (["CVE"] if cves else []),
            ))
    return _wrap("Nessus", findings, assets)


def _openvas(content, ctx):
    try:
        root = ET.fromstring(content)
    except ET.ParseError as exc:
        raise ImportError("OpenVAS XML 解析失败：%s" % exc)
    findings, assets, seen = [], [], set()
    for result in _findall(root, "result"):
        name = _text(result, "name") or "OpenVAS 结果"
        host = _text(result, "host") or ""
        port = _text(result, "port") or ""
        severity_text = _text(result, "severity") or "0"
        try:
            score = float(severity_text)
        except ValueError:
            score = 0.0
        if score >= 9:
            severity = "critical"
        elif score >= 7:
            severity = "high"
        elif score >= 4:
            severity = "medium"
        elif score > 0:
            severity = "low"
        else:
            severity = "info"
        if not _target_in_scope(ctx.get("scope"), host):
            continue
        target = "%s:%s" % (host, port) if port else host
        qod = ""
        qel = _find(result, "qod")
        if qel is not None:
            qod = _text(qel, "value")
        desc = _text(result, "description")
        solution = _text(result, "solution")
        nvt = _find(result, "nvt")
        nvt_name = _text(nvt, "name") if nvt is not None else ""
        refs = []
        if nvt is not None:
            for ref in _findall(nvt, "ref"):
                if ref.get("id"):
                    refs.append("%s %s" % (ref.get("type", ""), ref.get("id")))
        assets.append(model.new_asset(host, "ip" if _is_ip(host) else "domain", "OpenVAS 导入",
                                      host=host))
        evidence = "OpenVAS severity %.1f%s；主机 %s%s" % (
            score, ("；QoD " + qod + "%") if qod else "", host, ("；端口 " + port) if port else "")
        if desc:
            evidence += "；" + desc[:400]
        _add(assets, findings, seen, model.new_finding(
            "OpenVAS：%s" % (nvt_name or name), severity, target, "OpenVAS", "vuln",
            category="漏洞扫描", confidence="待验证" if qod and qod.isdigit() and int(qod) < 70 else "确认",
            evidence=evidence,
            what=desc or "OpenVAS 检测到该问题。",
            impact="严重度由 CVSS 分数换算（%.1f）。若结果准确，可能影响机密性、完整性或可用性。" % score,
            fix=solution or "按 NVT 说明修复并复测。",
            verify="在 Greenbone 中查看结果详情，或人工复现；QoD 低的条目要谨慎采信。",
            refs=refs[:4], tags=["OpenVAS"],
        ))
    return _wrap("OpenVAS", findings, assets)


def _awvs(content, ctx):
    try:
        data = json.loads(content)
    except json.JSONDecodeError as exc:
        raise ImportError("AWVS JSON 解析失败：%s" % exc)
    items = []
    if isinstance(data, list):
        items = data
    elif isinstance(data, dict):
        for key in ("vulnerabilities", "vulnerability", "issues", "data", "results"):
            if isinstance(data.get(key), list):
                items = data[key]
                break
    if not items:
        raise ImportError("没有在 AWVS JSON 中找到 vulnerabilities 数组。")
    findings, assets, seen = [], [], set()
    for item in items:
        if not isinstance(item, dict):
            continue
        title = item.get("vt_name") or item.get("name") or item.get("title") or "AWVS 漏洞"
        url = item.get("affects_url") or item.get("url") or item.get("target") or ""
        if not _target_in_scope(ctx.get("scope"), url):
            continue
        raw_sev = str(item.get("severity") or item.get("severity_level") or "medium").lower()
        severity = {"critical": "critical", "high": "high", "medium": "medium",
                    "low": "low", "info": "info", "informational": "info"}.get(raw_sev, "medium")
        if raw_sev.isdigit():
            severity = {"4": "critical", "3": "high", "2": "medium", "1": "low", "0": "info"}.get(raw_sev, "medium")
        detail = item.get("details") or item.get("description") or ""
        fix_text = item.get("recommendation") or item.get("solution") or ""
        evidence = "受影响 URL：%s" % url
        if item.get("parameter"):
            evidence += "；参数：%s" % item.get("parameter")
        if item.get("evidence"):
            evidence += "；证据：%s" % parsers._redact(str(item.get("evidence")))[:400]
        assets.append(model.new_asset(url, "url", "AWVS 导入", host=scope_mod.host_of(url)))
        _add(assets, findings, seen, model.new_finding(
            "AWVS：%s" % title, severity, url, "AWVS", "web", category="Web 漏洞",
            confidence="待验证", evidence=evidence,
            what=detail or "AWVS 检测到该 Web 漏洞。",
            impact="若漏洞真实存在，可能导致数据泄露、会话劫持或服务被控制。",
            fix=fix_text or "按漏洞类型修复：输入校验、输出编码、最小权限。",
            verify="在 Burp 中复现请求，确认响应差异；修复后重新扫描。",
            tags=["AWVS"],
        ))
    return _wrap("AWVS", findings, assets)


def _burp(content, ctx):
    try:
        data = json.loads(content)
    except json.JSONDecodeError as exc:
        raise ImportError("Burp JSON 解析失败：%s" % exc)
    items = []
    if isinstance(data, list):
        items = data
    elif isinstance(data, dict):
        if isinstance(data.get("issue_events"), list):
            for ev in data["issue_events"]:
                if isinstance(ev, dict) and isinstance(ev.get("issue"), dict):
                    items.append(ev["issue"])
        for key in ("issues", "vulnerabilities", "data"):
            if isinstance(data.get(key), list):
                items.extend(data[key])
    if not items:
        raise ImportError("没有在 Burp JSON 中找到 issue_events 或 issues。")
    findings, assets, seen = [], [], set()
    for item in items:
        if not isinstance(item, dict):
            continue
        name = item.get("name") or item.get("title") or "Burp Issue"
        severity = str(item.get("severity") or "medium").lower()
        if severity not in ("critical", "high", "medium", "low", "info"):
            severity = "medium"
        path = item.get("path") or item.get("url") or ""
        host = item.get("host") or ""
        url = path
        if host and path and not path.startswith("http"):
            url = "https://" + host + (path if path.startswith("/") else "/" + path)
        if not url or not _target_in_scope(ctx.get("scope"), url):
            continue
        evidence = "Burp 置信度：%s；%s" % (item.get("confidence", "未知"), url)
        if item.get("description"):
            evidence += "；" + str(item["description"])[:400]
        assets.append(model.new_asset(url, "url", "Burp 导入", host=scope_mod.host_of(url)))
        _add(assets, findings, seen, model.new_finding(
            "Burp：%s" % name, severity, url, "Burp Suite", "web", category="Web 漏洞",
            confidence="待验证", evidence=evidence,
            what=item.get("issue_background") or item.get("description") or "Burp Scanner 检测到该问题。",
            impact="需结合业务场景评估；扫描器结果应在 Repeater 中人工复现。",
            fix=item.get("remediation_background") or item.get("remediation_detail") or "按漏洞类型修复。",
            verify="在 Burp Repeater 中复现，保留请求响应；修复后复扫。",
            tags=["Burp"],
        ))
    return _wrap("Burp", findings, assets)


def _nmap(content, ctx):
    tool = {"id": "nmap", "name": "Nmap 导入"}
    result = parsers._nmap(tool, content, {"target": ctx.get("target") or "", "paths": {}})
    return _wrap("Nmap", result.get("findings", []), result.get("assets", []))


def _wrap(name, findings, assets):
    high = len([f for f in findings if f["severity"] in ("critical", "high")])
    summary = {
        "headline": "%s 结果导入完成：%d 条发现、%d 个资产。" % (name, len(findings), len(assets)),
        "bullets": [
            "导入的是扫描器已有结果，SecPilot 没有重新发起扫描。",
            "高危/严重 %d 条；请按严重度排序复核。" % high,
            "范围外的目标已在导入时过滤。",
        ],
        "metrics": [
            {"label": "发现", "value": len(findings)},
            {"label": "高危", "value": high},
            {"label": "资产", "value": len(assets)},
        ],
    }
    return {"assets": assets, "findings": findings, "summary": summary,
            "format": name, "warnings": ["导入结果可能包含扫描器误报，请人工复核。"]}


def _is_ip(value):
    import ipaddress
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _to_int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def detect_format(filename, content):
    name = (filename or "").lower()
    head = (content or "")[:4000].lstrip()
    if name.endswith(".nessus") or "<NessusClientData" in head:
        return "nessus"
    if name.endswith(".xml") or head.startswith("<?xml") or "<report" in head:
        if "<NessusClientData" in content[:20000]:
            return "nessus"
        if "<nmaprun" in content[:20000]:
            return "nmap"
        if "<report" in content[:20000] or "<get_reports_response" in content[:20000]:
            return "openvas"
    if head.startswith("[") or head.startswith("{"):
        try:
            data = json.loads(content)
        except Exception:
            data = None
        if isinstance(data, dict):
            if "issue_events" in data or "issues" in data:
                return "burp"
            if "vulnerabilities" in data or "vt_name" in content[:20000]:
                return "awvs"
            if "results" in data and "target" in data:
                return "awvs"
        if name.endswith(".json"):
            return "awvs"
    return ""


def run(format_name, content, filename, ctx):
    f = (format_name or "").lower().strip()
    if not f:
        f = detect_format(filename, content)
    if not f:
        raise ImportError("无法识别文件格式。支持 .nessus、OpenVAS XML、AWVS/Burp JSON、Nmap XML。")
    if len(content or "") > 30 * 1024 * 1024:
        raise ImportError("文件超过 30MB，请先在扫描器中裁剪范围。")
    if f == "nessus":
        return _nessus(content, ctx)
    if f == "openvas":
        return _openvas(content, ctx)
    if f == "awvs":
        return _awvs(content, ctx)
    if f == "burp":
        return _burp(content, ctx)
    if f == "nmap":
        return _nmap(content, ctx)
    raise ImportError("暂不支持该格式：%s" % f)
