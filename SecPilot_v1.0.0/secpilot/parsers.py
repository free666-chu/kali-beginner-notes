# -*- coding: utf-8 -*-
"""把不同工具的原始输出，精炼成统一的资产与发现。

每个解析器只做「有证据的归纳」：不凭版本号推断 CVE，不把扫描器的
“可能”写成“确认”。找不到结果时明确输出阴性结论。
"""
import json
import os
import re
import urllib.parse
import xml.etree.ElementTree as ET

from . import model, native, scope as scope_mod


def _f(title, severity, target, tool, stage, **kw):
    return model.new_finding(title, severity, target, tool, stage, **kw)


def _summary(headline, bullets, metrics):
    return {"headline": headline, "bullets": bullets, "metrics": metrics}


def _read(path):
    try:
        with open(path, "rb") as fh:
            raw = fh.read(20 * 1024 * 1024)
        for enc in ("utf-8", "gb18030"):
            try:
                return raw.decode(enc)
            except UnicodeDecodeError:
                continue
        return raw.decode("utf-8", "replace")
    except OSError:
        return ""


def _redact(text):
    if not text:
        return ""
    text = re.sub(r"(?i)(cookie|authorization|set-cookie)\s*:\s*[^\r\n]+", r"\1: ******", text)
    text = re.sub(r"(?i)(password|passwd|pwd)\s*[=:]\s*[^\s,&;]+", r"\1=******", text)
    text = re.sub(r"(?i)(api[_-]?key|access[_-]?key|secret)\s*[=:]\s*[^\s,&;]+", r"\1=******", text)
    return text


def _mask(value, n=1):
    value = str(value or "")
    if len(value) <= 2 * n:
        return "*" * len(value)
    return value[:n] + "*" * (len(value) - 2 * n) + value[-n:]


def _counts(findings):
    c = {}
    for f in findings:
        c[f["severity"]] = c.get(f["severity"], 0) + 1
    return c


# ---------------- Nmap ----------------
def _nmap(tool, output, ctx):
    path = (ctx.get("paths") or {}).get("xml")
    text = _read(path) if path else ""
    if not text.strip():
        text = output
    findings = []
    assets = []
    hosts = 0
    open_total = 0
    scripts_hit = 0
    if "<nmaprun" in text:
        try:
            root = ET.fromstring(text)
        except ET.ParseError:
            root = None
        if root is not None:
            for host in root.findall("host"):
                status = host.find("status")
                if status is not None and status.get("state") == "down":
                    continue
                hosts += 1
                addr = ""
                for a in host.findall("address"):
                    if a.get("addrtype") in ("ipv4", "ipv6"):
                        addr = a.get("addr", "")
                        break
                hostnames = [h.get("name", "") for h in host.findall("hostnames/hostname")]
                name = hostnames[0] if hostnames else addr
                target = name or ctx.get("target")
                if name:
                    assets.append(model.new_asset(name, "domain" if not _is_ip(name) else "ip",
                                                  tool["name"], host=name, ip=addr))
                if addr:
                    assets.append(model.new_asset(addr, "ip", tool["name"], host=name, ip=addr))
                for port in host.findall("ports/port"):
                    state = port.find("state")
                    if state is None or state.get("state") != "open":
                        continue
                    portid = int(port.get("portid", "0") or 0)
                    proto = port.get("protocol", "tcp")
                    svc = port.find("service")
                    if svc is None:
                        svc = {}
                    service = svc.get("name", "") or ""
                    product = svc.get("product", "") or ""
                    version = svc.get("version", "") or ""
                    extra = svc.get("extrainfo", "") or ""
                    open_total += 1
                    assets.append(model.new_asset("%s:%d" % (name, portid), "service", tool["name"],
                                                  host=name, ip=addr, port=portid, protocol=proto,
                                                  service=service, product=product, version=version,
                                                  meta={"extra": extra}))
                    info = native.PORT_INFO.get(portid)
                    if info:
                        t, sev, what, fix = info
                        findings.append(_f("%s 端口 %d 对公网开放" % (t, portid), sev, name,
                                           tool["name"], "recon", category="暴露面",
                                           confidence="确认",
                                           evidence="Nmap：%s %d/%s open %s %s %s" % (
                                               name, portid, proto, service, product, version),
                                           what=what,
                                           impact="端口暴露会扩大攻击面；是否可利用取决于服务配置和版本。",
                                           fix=fix,
                                           verify="修复后用 Nmap 复扫，确认端口已关闭或限制来源。",
                                           tags=["端口暴露"]))
                    for script in port.findall("script"):
                        sid = script.get("id", "")
                        sout = script.get("output", "")
                        if "VULNERABLE" in sout.upper() or "STATE: VULNERABLE" in sout.upper():
                            scripts_hit += 1
                            findings.append(_f("NSE 脚本 %s 判定可能存在漏洞" % sid, "high", name,
                                               tool["name"], "vuln", category="已知漏洞",
                                               confidence="待验证",
                                               evidence=("端口 %d；脚本输出：%s" % (portid, _redact(sout)))[:900],
                                               what="Nmap 的漏洞检测脚本在目标上匹配到了已知漏洞特征。",
                                               impact="漏洞若真实存在，可能导致信息泄露、权限提升或远程代码执行。",
                                               fix="根据脚本对应的 CVE/厂商公告确认版本并升级补丁；无法升级时增加访问控制。",
                                               verify="人工核对组件版本和补丁状态，优先使用只读方式复现。",
                                               tags=["NSE", sid]))
                for script in host.findall("hostscript/script"):
                    sid = script.get("id", "")
                    sout = script.get("output", "")
                    if "VULNERABLE" in sout.upper():
                        scripts_hit += 1
                        findings.append(_f("NSE 主机脚本 %s 判定可能存在漏洞" % sid, "high", name,
                                           tool["name"], "vuln", category="已知漏洞", confidence="待验证",
                                           evidence=_redact(sout)[:900],
                                           what="Nmap 主机脚本匹配到漏洞特征。",
                                           impact="需要结合业务确认影响。",
                                           fix="根据脚本对应的公告修复，并做回归验证。",
                                           verify="在授权范围内人工复核。", tags=["NSE", sid]))
    if hosts == 0:
        # 文本兜底
        for line in text.splitlines():
            m = re.match(r"(\d+)/(tcp|udp)\s+open\s+(\S+)\s*(.*)", line.strip())
            if m:
                portid = int(m.group(1))
                open_total += 1
                name = ctx.get("target") or "目标"
                svc = m.group(3)
                assets.append(model.new_asset("%s:%d" % (name, portid), "service", tool["name"],
                                              host=name, port=portid, service=svc))
                info = native.PORT_INFO.get(portid)
                if info:
                    t, sev, what, fix = info
                    findings.append(_f("%s 端口 %d 对公网开放" % (t, portid), sev, name,
                                       tool["name"], "recon", category="暴露面", confidence="确认",
                                       evidence=line.strip()[:300], what=what,
                                       impact="端口暴露会扩大攻击面。", fix=fix,
                                       verify="修复后复扫。", tags=["端口暴露"]))
    if not findings:
        bullets = ["未发现需要立即处理的高风险端口。" if open_total == 0 else
                   "开放端口未命中内置的高风险服务清单，但仍需结合业务判断。",
                   "如果目标有防火墙，部分端口可能显示为 filtered，属于正常现象。"]
    else:
        top = sorted(findings, key=lambda f: model.SEV_INDEX.get(f["severity"], 9))[:3]
        bullets = ["优先处理：%s" % top[0]["title"],
                   "开放端口共 %d 个，命中高风险服务 %d 个。" % (
                       open_total, len([f for f in findings if f["severity"] in ("critical", "high")]))]
    headline = "Nmap 扫描完成：%d 个主机、%d 个开放端口、%d 条发现。" % (max(hosts, 1), open_total, len(findings))
    if scripts_hit:
        headline += "（NSE 脚本命中 %d 处）" % scripts_hit
    return {"assets": assets, "findings": findings,
            "summary": _summary(headline, bullets, [
                {"label": "主机", "value": hosts or 1},
                {"label": "开放端口", "value": open_total},
                {"label": "NSE 命中", "value": scripts_hit},
                {"label": "发现", "value": len(findings)},
            ])}


def _is_ip(value):
    import ipaddress
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


# ---------------- Amass ----------------
def _amass(tool, output, ctx):
    target = ctx.get("target") or ""
    root = scope_mod.host_of(target)
    subs = []
    for line in output.splitlines():
        line = line.strip()
        if not line or line.startswith(("[", "(", "#")):
            continue
        m = re.search(r"([a-z0-9][a-z0-9._-]*\.[a-z]{2,})", line, re.I)
        if not m:
            continue
        host = m.group(1).lower().rstrip(".")
        if root and (host == root or host.endswith("." + root)) and host not in subs:
            subs.append(host)
    scope = ctx.get("scope") or {}
    if scope:
        subs = [h for h in subs if scope_mod.is_in_scope(scope, h)]
    assets = [model.new_asset(h, "domain", tool["name"], host=h) for h in subs[:200]]
    job = ctx.get("job")
    if job:
        for h in subs[:80]:
            job.emit("[子域] " + h, "stdout")
    headline = "子域名收集完成：发现 %d 个关联域名。" % len(subs)
    bullets = [
        "确认每个子域名的归属后再测试；共享 CDN / 第三方托管资产不在授权范围内。",
        "优先关注命名包含 test、dev、admin、api、old 的子域名。",
    ]
    if not subs:
        bullets = ["没有发现新的子域名。可能是被动数据源覆盖不足，或目标本身资产很少。"]
    return {"assets": assets, "findings": [],
            "summary": _summary(headline, bullets, [
                {"label": "子域名", "value": len(subs)},
                {"label": "数据来源", "value": "被动"},
            ])}


# ---------------- Xray ----------------
PLUGIN_NAMES = {
    "sql_injection": "SQL 注入", "xss": "跨站脚本", "cmd_injection": "命令注入",
    "ssrf": "服务端请求伪造", "path_traversal": "路径穿越", "xxe": "XXE",
    "baseline": "基线问题", "brute_force": "弱口令", "jsonp": "JSONP 信息泄露",
    "redirect": "开放重定向", "crlf_injection": "CRLF 注入", "file_upload": "文件上传",
    "csrf": "CSRF", "directory_listing": "目录列表", "sensitive_information": "敏感信息泄露",
}
PLUGIN_FIX = {
    "SQL 注入": "使用参数化查询，避免拼接 SQL；对输入做类型和长度校验。",
    "跨站脚本": "对输出做上下文相关的编码，配置 CSP，避免把用户输入插入 HTML。",
    "命令注入": "避免把用户输入拼接进系统命令；使用安全的 API 和参数白名单。",
    "服务端请求伪造": "对服务端请求做目标白名单，禁止访问内网和元数据地址。",
    "路径穿越": "规范化路径并校验目标必须位于允许目录内。",
    "XXE": "禁用 XML 外部实体解析。",
    "开放重定向": "对跳转目标做白名单校验，避免直接使用用户传入的 URL。",
}


def _json_items(text):
    items = []
    text = text.strip()
    if not text:
        return items
    try:
        data = json.loads(text)
        if isinstance(data, list):
            return data
        return [data]
    except json.JSONDecodeError:
        pass
    for line in text.splitlines():
        line = line.strip()
        if not (line.startswith("{") and line.endswith("}")):
            continue
        try:
            items.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return items


def _xray(tool, output, ctx):
    path = (ctx.get("paths") or {}).get("json")
    text = _read(path) if path and os.path.exists(path) else output
    items = _json_items(text)
    findings = []
    assets = []
    seen = set()
    base = ctx.get("target")
    for item in items:
        if not isinstance(item, dict):
            continue
        detail = item.get("detail") if isinstance(item.get("detail"), dict) else item
        plugin = str(detail.get("plugin") or detail.get("plugin_name") or item.get("plugin") or "").lower()
        title = str(detail.get("title") or detail.get("name") or "")
        if not plugin and not title:
            continue
        cn = PLUGIN_NAMES.get(plugin, title or plugin)
        sev = str(detail.get("severity") or item.get("severity") or "medium").lower()
        if sev in ("critical", "high", "medium", "low", "info"):
            severity = sev
        elif sev in ("严重", "高危", "中危", "低危", "信息"):
            severity = {"严重": "critical", "高危": "high", "中危": "medium",
                        "低危": "low", "信息": "info"}[sev]
        else:
            severity = "medium"
        tgt = detail.get("target") or item.get("target") or {}
        if isinstance(tgt, dict):
            url = tgt.get("url") or tgt.get("host") or base
        else:
            url = str(tgt)
        url = url or base
        key = (cn, url)
        if key in seen:
            continue
        seen.add(key)
        payload = detail.get("payload") or detail.get("request") or ""
        evidence = "插件：%s；目标：%s" % (cn, url)
        if payload:
            evidence += "；证据：%s" % _redact(str(payload))[:500]
        findings.append(_f("Xray 发现：%s" % cn, severity, url, "Xray", "web",
                           category="Web 漏洞", confidence="待验证",
                           evidence=evidence,
                           what="Xray 的爬虫和检测规则在目标上匹配到了该漏洞特征。",
                           impact="若漏洞真实存在，攻击者可能读取数据、执行脚本或进一步控制服务。",
                           fix=PLUGIN_FIX.get(cn, "根据漏洞类型修复：输入校验、输出编码、最小权限和补丁更新。"),
                           verify="在 Burp/浏览器中人工复现，保留请求响应作为证据。",
                           tags=["Xray"]))
        assets.append(model.new_asset(url, "url", "Xray", host=scope_mod.host_of(url)))
    if not findings:
        job = ctx.get("job")
        if job:
            job.emit("未解析到 Xray 漏洞条目，可能是未发现漏洞或输出格式不兼容。", "stdout")
        return {"assets": [], "findings": [],
                "summary": _summary("Xray 扫描完成：未发现可确认的 Web 漏洞。", [
                    "阴性结果不代表绝对安全，登录态和业务逻辑需要人工测试。",
                    "请确认输出文件包含 JSON 结果。",
                ], [{"label": "发现", "value": 0}])}
    return {"assets": assets, "findings": findings,
            "summary": _summary("Xray 扫描完成：发现 %d 个 Web 漏洞。" % len(findings), [
                "按严重度排序，优先复核 SQL 注入、命令注入等可直接控制数据的问题。",
                "自动化结果需要人工复现后再写入正式报告。",
            ], [{"label": "发现", "value": len(findings)},
                {"label": "高危", "value": len([f for f in findings if f["severity"] in ("critical", "high")])}])}


# ---------------- sqlmap ----------------
def _sqlmap(tool, output, ctx):
    target = ctx.get("target") or ""
    text = _redact(output)
    findings = []
    blocks = re.split(r"(?im)^\s*Parameter:\s*", text)
    for block in blocks[1:]:
        first, _, rest = block.partition("\n")
        m = re.match(r"([^\s(]+)\s*\(([^)]+)\)", first.strip())
        param = m.group(1) if m else first.strip()[:60]
        where = m.group(2) if m else ""
        types = re.findall(r"(?im)^\s*Type:\s*(.+)$", rest)
        titles = re.findall(r"(?im)^\s*Title:\s*(.+)$", rest)
        payloads = re.findall(r"(?im)^\s*Payload:\s*(.+)$", rest)
        if not types and "vulnerable" not in rest.lower():
            continue
        dbms = ""
        dm = re.search(r"(?im)^\s*back-end DBMS:\s*(.+)$", rest)
        if dm:
            dbms = dm.group(1).strip()
        evidence = "参数 %s（%s）；类型：%s；Payload：%s" % (
            param, where, "、".join(types[:3]) or "见输出",
            (payloads[0][:300] if payloads else "见原始输出"))
        if dbms:
            evidence += "；DBMS：%s" % dbms
        findings.append(_f("SQL 注入：参数 %s" % param, "critical", target, "sqlmap", "web",
                           category="注入漏洞", confidence="确认",
                           evidence=evidence,
                           what="应用程序把用户输入直接拼接到 SQL 查询中，输入改变了查询语义。",
                           impact="攻击者可能读取、修改或删除数据库中的全部数据，严重时可通过数据库功能执行系统命令。",
                           fix="使用参数化查询/预编译语句；限制数据库账号权限；对输入做类型校验；部署 WAF 只能作为缓解。",
                           verify="修复后用同一请求重新测试，注入 payload 应不再改变响应；结合代码审计确认。",
                           tags=["SQLi"]))
    if not findings:
        negative = ("all tested parameters do not appear to be injectable" in text.lower()
                    or "does not seem to be injectable" in text.lower()
                    or "not injectable" in text.lower())
        bullet = ("sqlmap 的测试范围内未发现注入点。" if negative else
                  "sqlmap 未返回可解析的注入结论，请查看原始输出。")
        return {"assets": [model.new_asset(target, "url", "sqlmap", host=scope_mod.host_of(target))],
                "findings": [],
                "summary": _summary("SQL 注入检测完成：未发现注入点。", [
                    bullet,
                    "登录态接口、POST 参数和 JSON 参数需要单独提供，自动化扫描覆盖有限。",
                ], [{"label": "测试参数", "value": max(0, len(blocks) - 1)},
                    {"label": "发现", "value": 0}])}
    dbms = ""
    m = re.search(r"(?im)^\s*back-end DBMS:\s*(.+)$", text)
    if m:
        dbms = m.group(1).strip()
    return {"assets": [model.new_asset(target, "url", "sqlmap", host=scope_mod.host_of(target))],
            "findings": findings,
            "summary": _summary("SQL 注入检测完成：确认 %d 个注入参数。" % len(findings), [
                "注入类型和 Payload 已记录在证据中；未执行数据导出。",
                "数据库类型：%s" % (dbms or "未识别"),
                "下一步：评估可访问的数据范围，但不要批量拉取业务数据。",
            ], [{"label": "注入参数", "value": len(findings)},
                {"label": "DBMS", "value": dbms or "-"}])}


# ---------------- 目录扫描 ----------------
SENSITIVE_PATHS = {
    ".git": ("Git 元数据", "critical", "可还原源码、历史提交和硬编码密钥。"),
    ".env": ("环境变量文件", "critical", "常包含数据库密码、API Key 和云厂商密钥。"),
    ".svn": ("SVN 元数据", "high", "可能还原历史源码。"),
    "web.config": ("IIS 配置文件", "high", "可能包含数据库连接串和认证配置。"),
    "backup": ("备份文件", "high", "可能包含源码、数据库或配置备份。"),
    ".sql": ("SQL 导出文件", "high", "可能包含完整业务数据。"),
    ".bak": ("备份文件", "high", "可能包含源码或配置。"),
    "phpinfo": ("phpinfo 页面", "medium", "泄露 PHP 配置和服务器路径。"),
    "actuator": ("Spring Boot 管理端点", "high", "可能泄露环境变量、配置和数据库连接。"),
    "swagger": ("接口文档", "medium", "暴露内部接口和参数结构。"),
    "api-docs": ("接口文档", "medium", "暴露内部接口和参数结构。"),
    "server-status": ("服务器状态页", "medium", "泄露请求和客户端信息。"),
    "admin": ("管理后台", "medium", "可能成为暴力破解和越权测试入口。"),
    "manage": ("管理入口", "medium", "可能成为暴力破解和越权测试入口。"),
    "console": ("管理控制台", "high", "管理控制台暴露可能导致系统被控制。"),
    "debug": ("调试入口", "medium", "调试信息可能泄露内部实现。"),
    "test": ("测试入口", "low", "测试页面可能包含调试功能。"),
    "upload": ("上传入口", "medium", "需要检查文件类型与权限校验。"),
}


def _path_findings(rows, tool_name, base, stage="web"):
    findings = []
    assets = []
    for row in rows[:300]:
        url = row.get("url") or ""
        path = row.get("path") or urllib.parse.urlparse(url).path
        status = int(row.get("status") or 0)
        if not path:
            continue
        low = path.lower()
        if status in (200, 206, 403) and len(path) < 300:
            assets.append(model.new_asset(url, "url", tool_name,
                                          host=scope_mod.host_of(url),
                                          meta={"status": status, "size": row.get("size")}))
        matched = None
        for key, info in SENSITIVE_PATHS.items():
            if key in low:
                matched = (key, info)
                break
        if not matched:
            continue
        key, (label, sev, impact) = matched
        if status not in (200, 206, 403, 301, 302):
            continue
        if status == 403:
            sev = "low"
        findings.append(_f("%s可访问：%s" % (label, path), sev, url, tool_name, stage,
                           category="敏感路径", confidence="确认" if status in (200, 206) else "待验证",
                           evidence="HTTP %s，路径 %s%s" % (
                               status, path, ("，大小 " + str(row.get("size"))) if row.get("size") else ""),
                           what="目录扫描发现了一个通常不应公开的路径。",
                           impact=impact,
                           fix="移除不必要的文件/页面；为管理入口增加认证、MFA 和来源限制；在网关层拦截敏感路径。",
                           verify="未登录访问该 URL 应返回 404/403；确认后加入回归检查。",
                           tags=["目录扫描"]))
        if len(findings) >= 25:
            break
    return findings, assets


def _dirsearch(tool, output, ctx):
    target = ctx.get("target") or ""
    path = (ctx.get("paths") or {}).get("json")
    rows = []
    text = _read(path) if path and os.path.exists(path) and os.path.getsize(path) > 0 else ""
    if text:
        try:
            data = json.loads(text)
            results = data.get("results") if isinstance(data, dict) else data
            if isinstance(results, dict):
                merged = []
                for k, v in data.items():
                    if isinstance(v, list):
                        merged.extend(v)
                results = merged
            if isinstance(results, dict):
                results = []
            for item in results or []:
                if not isinstance(item, dict):
                    continue
                url = item.get("url") or item.get("path") or ""
                if url and not url.startswith("http"):
                    url = urllib.parse.urljoin(target, url)
                rows.append({"url": url, "path": item.get("path") or urllib.parse.urlparse(url).path,
                             "status": item.get("status") or item.get("status_code"),
                             "size": item.get("size") or item.get("content_length")})
        except Exception:
            rows = []
    if not rows:
        for line in output.splitlines():
            line = line.strip()
            m = re.match(r"^(\d{3})\s+-\s+(\S+)\s+-\s+(\S+)\s+-\s+(.*)$", line)
            if not m:
                continue
            status, size, p, _rest = m.groups()
            url = urllib.parse.urljoin(target, p.strip())
            rows.append({"url": url, "path": p.strip(), "status": int(status), "size": size})
    if not rows:
        return {"assets": [], "findings": [],
                "summary": _summary("目录扫描完成：没有发现可解析的有效路径。", [
                    "可能是目标全部返回 404，或 WAF 统一拦截。",
                    "可以尝试降低线程、更换 User-Agent 或使用登录态 Cookie。",
                ], [{"label": "发现", "value": 0}])}
    findings, assets = _path_findings(rows, tool["name"], target)
    job = ctx.get("job")
    if job:
        for r in rows[:40]:
            job.emit("[%s] %s" % (r.get("status"), r.get("path")), "stdout")
    headline = "目录扫描完成：发现 %d 个有效路径，其中 %d 个敏感路径。" % (
        len([r for r in rows if r.get("status") in (200, 301, 302, 403)]), len(findings))
    bullets = ["敏感路径需要人工确认内容，不要把 403 直接当成漏洞。",
               "后台入口建议做认证与 MFA 检查。"]
    if findings:
        bullets.insert(0, "优先处理：%s" % findings[0]["title"])
    return {"assets": assets, "findings": findings,
            "summary": _summary(headline, bullets, [
                {"label": "有效路径", "value": len([r for r in rows if r.get("status") in (200, 301, 302, 403)])},
                {"label": "敏感路径", "value": len(findings)},
                {"label": "请求路径", "value": len(rows)},
            ])}


def _gobuster(tool, output, ctx):
    target = ctx.get("target") or ""
    rows = []
    for line in output.splitlines():
        line = line.strip()
        m = re.match(r"^(\S+)\s+\(Status:\s*(\d+)\)\s*(?:\[Size:\s*(\d+)\])?", line)
        if not m:
            continue
        p, status, size = m.group(1), int(m.group(2)), m.group(3)
        rows.append({"url": urllib.parse.urljoin(target, p), "path": p,
                     "status": status, "size": size})
    if not rows:
        return {"assets": [], "findings": [],
                "summary": _summary("gobuster 扫描完成：没有发现有效路径。", [
                    "可能是字典太小、目标全部 404，或请求被 WAF 拦截。",
                ], [{"label": "发现", "value": 0}])}
    findings, assets = _path_findings(rows, tool["name"], target)
    headline = "gobuster 扫描完成：发现 %d 个有效路径，其中 %d 个敏感路径。" % (
        len([r for r in rows if r["status"] in (200, 301, 302, 403)]), len(findings))
    return {"assets": assets, "findings": findings,
            "summary": _summary(headline, [
                "403 只代表存在但禁止访问，不一定是漏洞。",
                "对管理入口做认证、MFA 和越权检查。",
            ], [{"label": "路径", "value": len(rows)},
                {"label": "敏感", "value": len(findings)}])}


# ---------------- XSSer ----------------
def _xsser(tool, output, ctx):
    target = ctx.get("target") or ""
    findings = []
    for line in output.splitlines():
        low = line.lower()
        if "xss" not in low:
            continue
        if any(x in low for x in ("not vulnerable", "no xss", "failed", "[-]")):
            continue
        if ("vulnerable" in low or "injection" in low or "payload" in low) and (
                "http" in low or "url" in low or "parameter" in low):
            findings.append(_f("反射型 XSS：%s" % target[:80], "medium", target, "XSSer", "web",
                               category="Web 漏洞", confidence="待验证",
                               evidence=_redact(line.strip())[:400],
                               what="XSSer 发现输入被反射到响应中，可能执行脚本。",
                               impact="攻击者可以窃取会话、伪造操作或钓鱼。",
                               fix="按输出上下文做 HTML/JS/URL 编码，配置 CSP，避免 innerHTML 拼接。",
                               verify="在浏览器中确认脚本实际执行，并保留请求响应。",
                               tags=["XSS"]))
            break
    if not findings:
        return {"assets": [], "findings": [],
                "summary": _summary("XSS 检测完成：未自动确认反射型 XSS。", [
                    "存储型 XSS 需要登录后提交内容，自动化工具覆盖不到。",
                    "建议结合 Burp 手工测试评论、昵称、搜索等输入点。",
                ], [{"label": "发现", "value": 0}])}
    return {"assets": [model.new_asset(target, "url", "XSSer", host=scope_mod.host_of(target))],
            "findings": findings,
            "summary": _summary("XSS 检测完成：发现 %d 个疑似反射点。" % len(findings), [
                "反射不等于可执行，需要在浏览器中复核。",
                "检查是否配置了 CSP 以及输出编码是否正确。",
            ], [{"label": "发现", "value": len(findings)}])}


# ---------------- Hydra ----------------
def _hydra(tool, output, ctx):
    text = output
    path = (ctx.get("paths") or {}).get("out")
    if path and os.path.exists(path):
        text += "\n" + _read(path)
    target = ctx.get("target") or ""
    findings = []
    hits = []
    for m in re.finditer(r"\[(\d+)\]\[([\w-]+)\]\s+host:\s*(\S+)\s+login:\s*(\S+)\s+password:\s*(.*)", text):
        port, service, host, login, password = m.groups()
        key = (host, port, login)
        if key in hits:
            continue
        hits.append(key)
        masked = _mask(password)
        findings.append(_f("%s 弱口令：账号 %s" % (service.upper(), login), "critical", host,
                           "Hydra", "creds", category="口令安全", confidence="确认",
                           evidence="服务 %s，端口 %s，账号 %s，密码 %s（长度 %d，已脱敏）" % (
                               service, port, login, masked, len(password)),
                           what="目标服务的账号使用了容易猜到的口令，Hydra 成功登录。",
                           impact="攻击者可以直接登录该服务，读取或修改数据，并以此为跳板进一步渗透。",
                           fix="立即修改口令为强随机值，启用 MFA，限制登录来源，检查异常登录日志。",
                           verify="用新口令登录应成功，旧口令应失败；确认没有其他账号复用同一口令。",
                           tags=["弱口令"]))
    if not findings:
        return {"assets": [], "findings": [],
                "summary": _summary("口令测试完成：未发现命中。", [
                    "这不代表账号安全，可能是字典太小或账号已锁定。",
                    "请检查客户是否收到大量失败登录告警。",
                ], [{"label": "尝试账号", "value": 1},
                    {"label": "命中", "value": 0}])}
    return {"assets": [model.new_asset("%s:%s" % (h[0], h[1]), "service", "Hydra",
                                       host=h[0], port=int(h[1]) if h[1].isdigit() else None,
                                       service=h[2]) for h in hits],
            "findings": findings,
            "summary": _summary("口令测试完成：发现 %d 组弱口令。" % len(findings), [
                "立即通知客户修改口令，并检查登录日志。",
                "报告中的口令已脱敏，原始口令只保留在客户侧。",
                "同一口令可能在其他系统复用，建议全面排查。",
            ], [{"label": "命中", "value": len(findings)}])}


# ---------------- John ----------------
def _john(tool, output, ctx):
    text = output
    path = None
    findings = []
    seen = set()
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(("Loaded", "Will run", "Press", "Warning", "Note:", "Use the")):
            continue
        if "password hash" in line.lower() or "password hashes cracked" in line.lower():
            continue
        m = re.match(r"^([^:\s]{1,80}):(.+)$", line)
        if m and len(m.group(2)) < 200:
            user, password = m.group(1), m.group(2)
        else:
            m = re.match(r"^(.+?)\s+\(([^)]+)\)$", line)
            if not m:
                continue
            password, user = m.group(1), m.group(2)
        key = user.lower()
        if key in seen or not password:
            continue
        seen.add(key)
        findings.append(_f("弱口令（John 恢复）：%s" % user, "high", "本地哈希", "John", "creds",
                           category="口令安全", confidence="确认",
                           evidence="账号 %s，口令 %s（已脱敏）" % (user, _mask(password)),
                           what="John 从本地哈希文件中恢复出了账号口令。",
                           impact="口令强度不足，攻击者拿到哈希后可离线破解并登录相关系统。",
                           fix="改用长随机口令并启用 MFA；使用 bcrypt/Argon2 等慢哈希存储。",
                           verify="用新口令更新后重新生成哈希并测试。",
                           tags=["弱口令"]))
    if not findings:
        return {"assets": [], "findings": [],
                "summary": _summary("John 运行完成：本次字典未恢复出口令。", [
                    "可以尝试更大的字典或规则，但要注意项目时间盒。",
                    "未恢复不代表口令强，可能只是字典没覆盖。",
                ], [{"label": "恢复", "value": 0}])}
    return {"assets": [], "findings": findings,
            "summary": _summary("John 恢复出口令：%d 个账号。" % len(findings), [
                "口令已脱敏，原始值不应写入报告正文。",
                "检查相同口令是否在多个系统复用。",
            ], [{"label": "恢复", "value": len(findings)}])}


# ---------------- Hashcat ----------------
def _hashcat(tool, output, ctx):
    path = (ctx.get("paths") or {}).get("out")
    findings = []
    if path and os.path.exists(path):
        for line in _read(path).splitlines():
            line = line.strip()
            if not line or ":" not in line:
                continue
            h, plain = line.split(":", 1)
            if not h or not plain:
                continue
            findings.append(_f("弱口令（Hashcat 恢复）", "high", "本地哈希", "Hashcat", "creds",
                               category="口令安全", confidence="确认",
                               evidence="哈希 %s… 对应的口令为 %s（已脱敏）" % (h[:10], _mask(plain)),
                               what="Hashcat 从本地哈希文件中恢复了口令。",
                               impact="口令强度不足，相关账号存在被登录的风险。",
                               fix="使用长随机口令 + MFA，采用 Argon2/bcrypt 存储。",
                               verify="更新口令后重新测试。", tags=["弱口令"]))
    recovered = 0
    m = re.search(r"Recovered\.+:\s*(\d+)/(\d+)", output)
    if m:
        recovered = int(m.group(1))
    if not findings:
        return {"assets": [], "findings": [],
                "summary": _summary("Hashcat 运行完成：本次未恢复出口令。", [
                    "检查输出中的 Recovered 计数和硬件错误。",
                    "虚拟机/无 GPU 环境速度会很慢，可改用 John。",
                ], [{"label": "恢复", "value": recovered}])}
    return {"assets": [], "findings": findings,
            "summary": _summary("Hashcat 恢复出口令：%d 个。" % len(findings), [
                "口令已脱敏。",
                "检查账号是否复用口令。",
            ], [{"label": "恢复", "value": max(recovered, len(findings))}])}


# ---------------- Metasploit ----------------
def _msf(tool, output, ctx):
    target = ctx.get("target") or ""
    findings = []
    assets = []
    for line in output.splitlines():
        clean = line.strip()
        if clean.startswith("[+]"):
            text = clean[3:].strip()
            if "vulnerable" in text.lower():
                findings.append(_f("Metasploit 检查判定目标可能存在漏洞", "high", target,
                                   "Metasploit", "exploit", category="已知漏洞", confidence="待验证",
                                   evidence=_redact(text)[:500],
                                   what="Metasploit 的 check/auxiliary 模块认为目标可能存在漏洞。",
                                   impact="若结论成立，攻击者可能利用该漏洞获取权限。",
                                   fix="核对版本与补丁，按厂商公告修复；在修复前限制访问来源。",
                                   verify="人工核对版本，优先使用只读方式验证。",
                                   tags=["MSF"]))
            elif "version" in text.lower() or "banner" in text.lower():
                assets.append(model.new_asset(target, "host", "Metasploit", host=target,
                                              meta={"banner": text[:200]}))
    if not findings:
        return {"assets": assets, "findings": [],
                "summary": _summary("Metasploit 检查完成：未发现可直接确认的漏洞。", [
                    "只运行了 auxiliary 检查模块，没有执行 exploit。",
                    "版本信息已作为资产记录，可进一步比对补丁。",
                ], [{"label": "模块", "value": 1},
                    {"label": "发现", "value": 0}])}
    return {"assets": assets, "findings": findings,
            "summary": _summary("Metasploit 检查完成：%d 条待复核结论。" % len(findings), [
                "check 结果不是利用成功，需要人工复核。",
                "任何利用动作都必须在书面授权和变更窗口内进行。",
            ], [{"label": "发现", "value": len(findings)}])}


# ---------------- tcpdump ----------------
def _tcpdump(tool, output, ctx):
    path = (ctx.get("paths") or {}).get("pcap")
    m = re.search(r"(\d+)\s+packets?\s+captured", output, re.I)
    count = int(m.group(1)) if m else None
    exists = bool(path and os.path.exists(path))
    size = os.path.getsize(path) if exists else 0
    if exists:
        ctx.get("job").emit("抓包文件：%s（%d 字节）" % (path, size), "system")
    return {"assets": [], "findings": [],
            "summary": _summary("抓包完成：%s" % (
                ("捕获 %d 个数据包。" % count) if count is not None else
                ("已生成抓包文件（%d 字节）。" % size if exists else "没有生成抓包文件。")), [
                "用 Wireshark 打开 pcap 文件分析明文协议和异常流量。",
                "抓包文件可能包含个人信息，项目结束后按约定删除。",
            ], [{"label": "数据包", "value": count if count is not None else "-"},
                {"label": "文件", "value": ("%.1f KB" % (size / 1024.0)) if exists else "-"}])}


# ---------------- Impacket ----------------
def _impacket(tool, output, ctx):
    path = (ctx.get("paths") or {}).get("out")
    text = output + ("\n" + _read(path) if path and os.path.exists(path) else "")
    target = ctx.get("target") or ""
    findings = []
    seen = set()
    for line in text.splitlines():
        if "$krb5asrep$" in line:
            m = re.search(r"\$krb5asrep\$\d+\$([^@:]+)@", line)
            user = m.group(1) if m else "未知账号"
            if user.lower() in seen:
                continue
            seen.add(user.lower())
            findings.append(_f("账号可 AS-REP Roast：%s" % user, "high", target, "Impacket",
                               "intel", category="域安全", confidence="确认",
                               evidence="GetNPUsers 获取到 AS-REP 哈希（已脱敏，长度 %d）。" % len(line),
                               what="该账号关闭了 Kerberos 预认证，任何人都可以请求加密票据。",
                               impact="攻击者可离线破解票据，获得账号口令。",
                               fix="启用 Kerberos 预认证；使用强随机口令并限制账号权限。",
                               verify="复测 GetNPUsers，应不再返回哈希。", tags=["AS-REP"]))
        elif "$krb5tgs$" in line:
            m = re.search(r"\$krb5tgs\$\d+\$\*?([^$*]+)\$", line)
            user = m.group(1) if m else "未知账号"
            if user.lower() in seen:
                continue
            seen.add(user.lower())
            findings.append(_f("服务账号可 Kerberoast：%s" % user, "high", target, "Impacket",
                               "intel", category="域安全", confidence="确认",
                               evidence="GetUserSPNs 获取到服务票据哈希（已脱敏）。",
                               what="该服务账号配置了 SPN，域用户可以请求其票据。",
                               impact="攻击者可离线破解服务票据，获得账号口令。",
                               fix="改用 gMSA，使用长随机口令，限制服务账号权限。",
                               verify="复测票据请求，并评估口令强度。", tags=["Kerberoast"]))
    if not findings:
        return {"assets": [], "findings": [],
                "summary": _summary("Impacket 枚举完成：未获取到可破解票据。", [
                    "这不代表域内没有风险，可能只是账号列表或凭据不足。",
                    "检查输出中的错误信息（认证失败、域不可达等）。",
                ], [{"label": "发现", "value": 0}])}
    return {"assets": [model.new_asset(target, "host", "Impacket", host=target)],
            "findings": findings,
            "summary": _summary("Impacket 枚举完成：发现 %d 个可破解账号。" % len(findings), [
                "哈希已脱敏，不写入报告正文。",
                "建议启用预认证、改用 gMSA，并限制服务账号权限。",
            ], [{"label": "发现", "value": len(findings)}])}


def parse(tool, output, ctx):
    tid = tool["id"]
    if tid in ("nmap", "nmap_vuln"):
        return _nmap(tool, output, ctx)
    if tid == "amass":
        return _amass(tool, output, ctx)
    if tid == "xray":
        return _xray(tool, output, ctx)
    if tid == "sqlmap":
        return _sqlmap(tool, output, ctx)
    if tid == "dirsearch":
        return _dirsearch(tool, output, ctx)
    if tid == "gobuster":
        return _gobuster(tool, output, ctx)
    if tid == "xsser":
        return _xsser(tool, output, ctx)
    if tid == "hydra":
        return _hydra(tool, output, ctx)
    if tid == "john":
        return _john(tool, output, ctx)
    if tid == "hashcat":
        return _hashcat(tool, output, ctx)
    if tid == "msf":
        return _msf(tool, output, ctx)
    if tid == "tcpdump":
        return _tcpdump(tool, output, ctx)
    if tid == "impacket":
        return _impacket(tool, output, ctx)
    return {"assets": [], "findings": [],
            "summary": _summary("工具执行完成。", ["没有为这个工具配置结果解析器。"], [])}
