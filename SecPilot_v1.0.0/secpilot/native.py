# -*- coding: utf-8 -*-
"""SecPilot 内置安全检查：端口、HTTP 安全头、TLS 证书、敏感路径、Whois、DNS。

这些检查不依赖任何第三方工具，全部使用 Python 标准库，
默认只做低影响请求，目的是让没有安全工具的人也能完成第一步体检。
"""
import ipaddress
import json
import re
import socket
import ssl
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed

from . import model, scope as scope_mod

TOP_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
    1433, 1521, 2049, 2375, 3000, 3306, 3389, 5432, 5900, 6379, 8000, 8080,
    8443, 8888, 9200, 11211, 27017,
]
EXTRA_PORTS = [
    20, 69, 123, 161, 389, 636, 873, 1080, 1194, 1723, 2082, 2083, 2181,
    3001, 4443, 5000, 5601, 6443, 7001, 7002, 8081, 8082, 8088, 8090, 8161,
    8500, 9000, 9042, 9090, 9092, 10000, 27018, 50000, 61616,
]

SENSITIVE_PATHS = [
    ("/.git/HEAD", b"ref:", "critical", "Git 仓库元数据", "攻击者可以还原源码、历史提交和硬编码密钥。"),
    ("/.env", b"=", "critical", "环境变量文件", "常包含数据库密码、API Key、云厂商密钥。"),
    ("/.DS_Store", b"Bud1", "low", "macOS 目录索引", "会泄露目录结构和文件名。"),
    ("/server-status", b"Apache Server Status", "medium", "Apache 状态页", "会泄露请求、客户端 IP 和内部路径。"),
    ("/actuator/env", b"propertySources", "high", "Spring Boot 环境端点", "可能泄露配置、数据库连接串和环境变量。"),
    ("/swagger-ui.html", b"swagger", "medium", "Swagger 接口文档", "暴露内部接口和参数结构，便于进一步攻击。"),
    ("/phpinfo.php", b"PHP Version", "medium", "phpinfo 页面", "泄露 PHP 配置、路径、扩展和服务器环境。"),
    ("/backup.zip", b"PK\x03\x04", "high", "备份压缩包", "可能包含源码、数据库备份或配置文件。"),
    ("/.svn/entries", b"dir", "medium", "SVN 元数据", "可能还原历史源码。"),
    ("/web.config", b"<configuration", "high", "IIS 配置文件", "可能包含数据库连接串和认证配置。"),
]

PORT_INFO = {
    21: ("FTP 服务", "high", "FTP 使用明文传输账号和文件，且常配置匿名访问。", "关闭公网访问，改用 SFTP/FTPS，并禁用匿名登录。"),
    22: ("SSH 远程管理", "low", "SSH 暴露在公网会持续遭遇暴力破解。", "限制来源 IP，禁用密码登录，改用密钥 + MFA。"),
    23: ("Telnet 服务", "high", "Telnet 明文传输所有内容，包括口令。", "立即关闭 Telnet，改用 SSH。"),
    25: ("SMTP 邮件服务", "medium", "邮件服务暴露可能被用于垃圾邮件投递或用户枚举。", "限制中继、启用认证和速率限制。"),
    111: ("rpcbind", "high", "rpcbind 常与 NFS 等内部服务关联，可能泄露挂载信息。", "关闭公网访问，使用防火墙限制。"),
    445: ("SMB 文件共享", "high", "SMB 是勒索软件横向移动的重点目标。", "禁止公网访问，关闭 SMBv1，启用签名。"),
    1433: ("MSSQL 数据库", "high", "数据库端口直接暴露会面临暴力破解和漏洞利用。", "限制来源 IP，启用强口令和最小权限账号。"),
    1521: ("Oracle 数据库", "high", "数据库端口直接暴露会面临暴力破解和漏洞利用。", "通过防火墙或 VPN 限制访问。"),
    2049: ("NFS 文件共享", "high", "NFS 配置不当会导致任意文件读写。", "限制 exports 网段，启用 root_squash。"),
    2375: ("Docker API", "critical", "未加密的 Docker API 可被直接控制，等同于宿主机权限。", "立即关闭公网暴露，启用 TLS 客户端认证。"),
    3306: ("MySQL 数据库", "high", "数据库端口直接暴露会面临暴力破解和漏洞利用。", "绑定内网地址，限制来源 IP，使用强口令。"),
    3389: ("RDP 远程桌面", "high", "RDP 是勒索软件入侵的高频入口，存在暴力破解和 BlueKeep 类风险。", "关闭公网 RDP，使用 VPN/堡垒机，启用 NLA 和 MFA。"),
    5432: ("PostgreSQL 数据库", "high", "数据库端口直接暴露会面临暴力破解和漏洞利用。", "修改 pg_hba.conf 限制来源，绑定内网地址。"),
    5900: ("VNC 远程桌面", "high", "VNC 常使用弱口令且部分版本无认证。", "关闭公网访问，启用强口令和加密隧道。"),
    6379: ("Redis", "critical", "Redis 默认无认证，配置不当可写入文件甚至执行命令。", "绑定 127.0.0.1，启用 requirepass/ACL，禁止公网访问。"),
    9200: ("Elasticsearch", "critical", "Elasticsearch 默认无认证，可能导致数据泄露。", "启用安全认证，限制访问来源。"),
    11211: ("Memcached", "critical", "Memcached 无认证，可被读取缓存数据或用于放大攻击。", "绑定内网，禁用 UDP，启用 SASL。"),
    27017: ("MongoDB", "critical", "MongoDB 早期版本默认无认证，可能导致数据泄露。", "启用认证，绑定内网地址。"),
    2181: ("ZooKeeper", "high", "ZooKeeper 未授权可读取配置甚至控制集群。", "限制访问来源，启用 ACL。"),
    50000: ("SAP 管理服务", "high", "SAP 管理接口暴露可能导致业务系统被控制。", "通过防火墙限制，仅允许运维网段。"),
    61616: ("ActiveMQ", "high", "消息中间件暴露可能导致消息泄露或反序列化攻击。", "启用认证，限制访问来源。"),
    8500: ("Consul", "high", "Consul 暴露可能泄露服务拓扑和配置。", "启用 ACL，限制访问来源。"),
    9042: ("Cassandra", "high", "Cassandra 暴露可能导致数据泄露。", "限制访问来源，启用认证。"),
}

SECURITY_HEADERS = {
    "strict-transport-security": (
        "未启用 HSTS（Strict-Transport-Security）", "low",
        "浏览器可能先走 HTTP 再跳转，给中间人降级攻击留下窗口。",
        "在 HTTPS 响应中增加 Strict-Transport-Security: max-age=31536000; includeSubDomains。",
    ),
    "content-security-policy": (
        "未配置内容安全策略（CSP）", "low",
        "缺少 CSP 会降低对 XSS、恶意脚本注入的纵深防御能力。",
        "按业务需要配置 Content-Security-Policy，先以 Report-Only 模式观察再收紧。",
    ),
    "x-content-type-options": (
        "未设置 X-Content-Type-Options", "low",
        "浏览器可能对响应做 MIME 嗅探，把非脚本内容当成脚本执行。",
        "增加 X-Content-Type-Options: nosniff。",
    ),
    "referrer-policy": (
        "未设置 Referrer-Policy", "low",
        "跨站跳转时可能把完整 URL（含查询参数）泄露给第三方。",
        "增加 Referrer-Policy: strict-origin-when-cross-origin 或更严格策略。",
    ),
}


def _sev_counts(findings):
    counts = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    return counts


def _finding(title, severity, target, source, stage, **kw):
    return model.new_finding(title, severity, target, source, stage, **kw)


def _resolve(host):
    out = []
    try:
        for item in socket.getaddrinfo(host, None):
            ip = item[4][0]
            if ip not in out:
                out.append(ip)
    except socket.gaierror:
        pass
    return out


def _is_private(ip):
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def _port_open(host, port, timeout=0.8):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _banner(host, port, timeout=1.0):
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
            if port in (80, 8000, 8080, 8081, 8888, 3000):
                try:
                    s.sendall(b"HEAD / HTTP/1.0\r\nHost: " + host.encode("ascii", "ignore") + b"\r\n\r\n")
                except OSError:
                    pass
            data = s.recv(256)
            text = data.decode("utf-8", "replace").strip().splitlines()
            return text[0][:160] if text else ""
    except OSError:
        return ""


def _http_fetch(url, timeout=10, ua="SecPilot", max_bytes=524288, check_scope=None, follow=True,
                extra_headers=None):
    """返回 dict：status, headers, body(bytes), final_url, redirects, error。"""
    result = {"status": 0, "headers": {}, "body": b"", "final_url": url, "redirects": [],
              "error": "", "elapsed": 0}
    context = ssl._create_unverified_context()
    current = url
    started = time.time()
    for _ in range(6):
        try:
            req = urllib.request.Request(current, method="GET")
            req.add_header("User-Agent", ua)
            req.add_header("Accept", "text/html,application/json,*/*;q=0.8")
            req.add_header("Accept-Encoding", "identity")
            for k, v in (extra_headers or {}).items():
                req.add_header(k, v)
            try:
                resp = urllib.request.urlopen(req, timeout=timeout, context=context)
            except urllib.error.HTTPError as exc:
                resp = exc
            status = getattr(resp, "status", 0) or getattr(resp, "code", 0)
            headers = {}
            for k, v in resp.headers.items():
                headers.setdefault(k.lower(), v)
            body = resp.read(max_bytes + 1)
            if len(body) > max_bytes:
                body = body[:max_bytes]
            result.update(status=status, headers=headers, body=body, final_url=current)
            result["elapsed"] = round(time.time() - started, 2)
            location = headers.get("location", "")
            if follow and status in (301, 302, 303, 307, 308) and location:
                nxt = urllib.parse.urljoin(current, location)
                if check_scope and not check_scope(nxt):
                    result["error"] = "重定向到授权范围外，已停止跟随。"
                    break
                result["redirects"].append(nxt)
                current = nxt
                continue
            break
        except (urllib.error.URLError, ssl.SSLError, socket.timeout, OSError, ValueError) as exc:
            result["error"] = str(getattr(exc, "reason", exc))
            result["elapsed"] = round(time.time() - started, 2)
            break
    return result


def _cert_info(host, port=443, timeout=8):
    info = {"ok": False, "error": "", "not_after": "", "days_left": None, "issuer": "",
            "subject": "", "san": [], "version": "", "cipher": "", "trusted": None}
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as s:
                info["version"] = s.version() or ""
                cipher = s.cipher()
                info["cipher"] = cipher[0] if cipher else ""
                der = s.getpeercert(binary_form=True)
        if not der:
            info["error"] = "未获取到证书"
            return info
        pem = ssl.DER_cert_to_PEM_cert(der)
        fd, path = tempfile.mkstemp(suffix=".pem")
        try:
            with __import__("os").fdopen(fd, "w", encoding="ascii") as fh:
                fh.write(pem)
            cert = ssl._ssl._test_decode_cert(path)
        finally:
            try:
                __import__("os").unlink(path)
            except OSError:
                pass
        info["subject"] = _name_tuple(cert.get("subject", ()))
        info["issuer"] = _name_tuple(cert.get("issuer", ()))
        info["san"] = [v for k, v in cert.get("subjectAltName", ()) if k in ("DNS", "IP")]
        info["not_after"] = cert.get("notAfter", "")
        if info["not_after"]:
            left = int((ssl.cert_time_to_seconds(info["not_after"]) - time.time()) / 86400)
            info["days_left"] = left
        # 校验信任链（自签名 / 过期 / 主机名不匹配会失败）
        try:
            vctx = ssl.create_default_context()
            with socket.create_connection((host, port), timeout=timeout) as raw2:
                with vctx.wrap_socket(raw2, server_hostname=host):
                    pass
            info["trusted"] = True
        except ssl.SSLCertVerificationError as exc:
            info["trusted"] = False
            info["trust_error"] = str(exc)
        except Exception:
            info["trusted"] = None
        info["ok"] = True
    except Exception as exc:
        info["error"] = str(exc)
    return info


def _name_tuple(value):
    parts = []
    for rdn in value or ():
        for k, v in rdn:
            if k in ("commonName", "organizationName"):
                parts.append(v)
    return ", ".join(parts)


def _safe_body_text(body):
    try:
        return body.decode("utf-8", "replace")[:200000]
    except Exception:
        return ""


def _title_of(body):
    text = _safe_body_text(body)
    m = re.search(r"<title[^>]*>(.*?)</title>", text, re.I | re.S)
    if m:
        return re.sub(r"\s+", " ", m.group(1)).strip()[:120]
    return ""


def _tech_tags(headers, body):
    tags = set()
    server = (headers.get("server", "") + " " + headers.get("x-powered-by", "")).lower()
    for name, key in (("Nginx", "nginx"), ("Apache", "apache"), ("IIS", "microsoft-iis"),
                      ("PHP", "php"), ("ASP.NET", "asp.net"), ("OpenResty", "openresty"),
                      ("Tomcat", "tomcat"), ("Jetty", "jetty")):
        if key in server:
            tags.add(name)
    text = _safe_body_text(body).lower()
    for name, key in (("WordPress", "wp-content"), ("Vue", "__vue__"), ("React", "react"),
                      ("jQuery", "jquery"), ("Spring Boot", "whitelabel"), ("Shiro", "rememberme")):
        if key in text:
            tags.add(name)
    return sorted(tags)


def _missing_headers(headers, is_https):
    findings = []
    h = headers or {}
    if is_https and "strict-transport-security" not in h:
        t, sev, impact, fix = SECURITY_HEADERS["strict-transport-security"]
        findings.append((t, sev, impact, fix))
    for key in ("content-security-policy", "x-content-type-options", "referrer-policy"):
        if key not in h:
            t, sev, impact, fix = SECURITY_HEADERS[key]
            findings.append((t, sev, impact, fix))
    if "x-frame-options" not in h and "frame-ancestors" not in h.get("content-security-policy", ""):
        findings.append((
            "未设置点击劫持防护（X-Frame-Options / frame-ancestors）", "medium",
            "攻击者可以把站点嵌入自己的页面，诱导用户点击后执行敏感操作。",
            "增加 X-Frame-Options: DENY 或 SAMEORIGIN，或在 CSP 中设置 frame-ancestors。",
        ))
    return findings


def _cookie_findings(headers, target, is_https):
    raw = headers.get("set-cookie", "")
    if not raw:
        return []
    findings = []
    for part in re.split(r",(?=[^;]+?=)", raw):
        first = part.split(";", 1)[0].strip()
        if "=" not in first:
            continue
        name = first.split("=", 1)[0].strip() or "Cookie"
        low = part.lower()
        issues = []
        if is_https and "secure" not in low:
            issues.append(("未设置 Secure", "medium", "Cookie 可能通过明文 HTTP 发送。",
                           "为 Cookie 增加 Secure 属性。"))
        if "httponly" not in low:
            issues.append(("未设置 HttpOnly", "low", "XSS 可能直接读取该 Cookie。",
                           "为会话 Cookie 增加 HttpOnly 属性。"))
        if "samesite" not in low:
            issues.append(("未设置 SameSite", "low", "跨站请求可能携带该 Cookie，增加 CSRF 风险。",
                           "设置 SameSite=Lax 或 Strict。"))
        for title, sev, impact, fix in issues:
            findings.append(_finding(
                "Cookie %s %s" % (name[:40], title), sev, target, "内置体检", "recon",
                category="Web 配置", confidence="确认",
                evidence="响应头 Set-Cookie: %s=…（值已隐藏）" % name,
                what="浏览器 Cookie 的安全属性不完整。",
                impact=impact, fix=fix,
                verify="在浏览器开发者工具 → Application → Cookies 中查看属性。",
            ))
    return findings


def _check_paths(job, base, target, scope, settings, findings, assets):
    rate = max(1, int(settings.get("rate_limit", 8)))
    delay = 1.0 / rate
    checked = 0
    for path, sig, severity, label, impact in SENSITIVE_PATHS:
        if job.cancelled:
            break
        url = urllib.parse.urljoin(base, path)
        if not scope_mod.is_in_scope(scope, url):
            continue
        job.emit("[路径] 检查 %-22s" % path, "stdout")
        r = _http_fetch(url, timeout=8, ua=settings.get("user_agent", "SecPilot"),
                        max_bytes=32768, check_scope=lambda u: scope_mod.is_in_scope(scope, u),
                        follow=False)
        checked += 1
        time.sleep(delay)
        body = r.get("body") or b""
        ctype = r.get("headers", {}).get("content-type", "")
        matched = False
        if r.get("status") in (200, 206) and body:
            if path == "/.env":
                head = body[:2000]
                matched = (b"=" in head and b"<html" not in head.lower()
                           and b"<!doctype" not in head.lower())
            elif path == "/backup.zip":
                matched = body.startswith(b"PK\x03\x04") or "zip" in ctype
            elif path == "/swagger-ui.html":
                matched = sig in body.lower() or b"swagger" in body.lower()
            else:
                matched = sig in body
        if matched:
            job.emit("[!] 命中敏感路径 %s（HTTP %s）" % (path, r.get("status")), "stderr")
            findings.append(_finding(
                "敏感文件可直接访问：%s" % path, severity, url, "内置体检", "recon",
                category="敏感信息暴露", confidence="确认",
                evidence="HTTP %s，响应 %d 字节；匹配到特征「%s」。为避免泄露，未保存响应正文。"
                         % (r.get("status"), len(body), label),
                what="%s（%s）可以被未登录用户直接下载或访问。" % (label, path),
                impact=impact + " 这类文件通常不在正常业务链接中，属于配置或发布流程遗漏。",
                fix="从 Web 根目录移除该文件；检查发布流程，禁止把 .git、.env、备份包部署到生产；必要时在网关层拦截。",
                verify="在未登录的浏览器中访问 %s，应返回 404/403，而不是文件内容。" % url,
                tags=["敏感文件"],
            ))
            assets.append(model.new_asset(url, "url", "内置体检", host=scope_mod.host_of(url),
                                          meta={"status": r.get("status"), "sensitive": True}))
    return checked


def _summary(headline, bullets, metrics):
    return {"headline": headline, "bullets": bullets, "metrics": metrics}


def _run_native(job, tool, target, params, settings, scope):
    host = scope_mod.host_of(target)
    if not host:
        raise ValueError("无法解析目标主机名。")
    if "/" in host:
        raise ValueError("内置体检一次只处理一个主机，请选择具体 URL 或域名。")
    profile = params.get("profile", "full")
    starts = time.time()
    findings = []
    assets = []
    open_ports = []
    web = None
    cert = None
    checked_paths = 0
    job.emit("目标：%s" % target, "system")
    job.emit("解析主机名……", "system")
    ips = _resolve(host)
    if ips:
        for ip in ips:
            job.emit("  → %s%s" % (ip, "（内网地址）" if _is_private(ip) else ""), "stdout")
            assets.append(model.new_asset(ip, "ip", "内置体检", host=host))
        assets.append(model.new_asset(host, "domain", "内置体检", host=host, ip=ips[0]))
    else:
        job.emit("[!] DNS 解析失败，仍尝试直接连接。", "stderr")
        assets.append(model.new_asset(host, "domain", "内置体检", host=host))

    port_list = list(TOP_PORTS)
    if params.get("ports") == "extended":
        port_list += EXTRA_PORTS
    explicit_port = scope_mod.port_of(target)
    if explicit_port and explicit_port not in port_list:
        port_list.append(explicit_port)
    if profile != "web":
        job.emit("检查 %d 个常用端口的连通性……" % len(port_list), "system")
        results = {}
        with ThreadPoolExecutor(max_workers=32) as pool:
            futures = {pool.submit(_port_open, host, p): p for p in port_list}
            done = 0
            for fut in as_completed(futures):
                p = futures[fut]
                done += 1
                try:
                    if fut.result():
                        results[p] = True
                except Exception:
                    pass
                if done % 10 == 0:
                    job.emit("  已检查 %d/%d" % (done, len(port_list)), "stdout")
        open_ports = sorted(results)
        job.emit("开放端口：%s" % (", ".join(str(p) for p in open_ports) or "未发现"), "stdout")
        for p in open_ports:
            banner = ""
            if p in (21, 22, 25, 80, 110, 143, 443, 445, 3306, 5432, 6379, 8080, 8443, 9200, 27017):
                banner = _banner(host, p)
            svc = PORT_INFO.get(p)
            service = svc[0] if svc else _guess_service(p)
            assets.append(model.new_asset("%s:%d" % (host, p), "service", "内置体检",
                                          host=host, port=p, protocol="tcp",
                                          service=service, product=banner[:80],
                                          meta={"banner": banner}))
            if svc:
                title, sev, what, fix = svc
                findings.append(_finding(
                    "%s 端口 %d 对公网开放" % (title, p), sev, host, "内置体检", "recon",
                    category="暴露面", confidence="确认",
                    evidence="TCP 连接成功：%s:%d%s" % (host, p, ("；服务标识：" + banner) if banner else ""),
                    what=what,
                    impact="如果该服务没有额外的访问控制，可能被未授权访问、暴力破解或利用已知漏洞。当前仅确认端口开放，未验证认证配置。",
                    fix=fix,
                    verify="从授权范围外的网络执行 `nc -vz %s %d`；如应仅内网访问，应连接失败。" % (host, p),
                    tags=["端口暴露"],
                ))
        if 80 in open_ports or 443 in open_ports:
            job.emit("发现 Web 端口，继续检查 HTTP 安全配置。", "stdout")
    if profile in ("web", "full"):
        candidates = []
        if target.startswith(("http://", "https://")):
            candidates.append(target)
        else:
            if explicit_port:
                scheme = "https" if explicit_port in (443, 8443) else "http"
                candidates.append("%s://%s:%d/" % (scheme, host, explicit_port))
            else:
                if 443 in open_ports or not open_ports:
                    candidates.append("https://%s/" % host)
                if 80 in open_ports or not open_ports:
                    candidates.append("http://%s/" % host)
        if not candidates:
            candidates = ["https://%s/" % host, "http://%s/" % host]
        for url in candidates:
            if job.cancelled:
                break
            job.emit("请求 %s" % url, "system")
            r = _http_fetch(url, timeout=int(settings.get("request_timeout", 10)),
                            ua=settings.get("user_agent", "SecPilot"), max_bytes=524288,
                            check_scope=lambda u: scope_mod.is_in_scope(scope, u),
                            extra_headers={"Origin": "https://secpilot.invalid"})
            if r.get("status"):
                web = r
                web["url"] = url
                break
            if r.get("error"):
                job.emit("  → 失败：%s" % r["error"], "stderr")
        if web:
            status = web["status"]
            final = web["final_url"]
            headers = web["headers"]
            body = web["body"]
            title = _title_of(body)
            job.emit("  → HTTP %s，%.2fs，%d 字节%s" % (status, web["elapsed"], len(body),
                                                     "，标题：" + title if title else ""), "stdout")
            for k in ("server", "content-type", "strict-transport-security",
                      "content-security-policy", "x-frame-options", "x-content-type-options"):
                if headers.get(k):
                    job.emit("    %-28s %s" % (k + ":", headers[k][:150]), "stdout")
            is_https = final.lower().startswith("https://")
            assets.append(model.new_asset(final, "url", "内置体检", host=host,
                                          meta={"status": status, "title": title,
                                                "server": headers.get("server", "")}))
            tags = _tech_tags(headers, body)
            if tags:
                job.emit("  技术栈：%s" % "、".join(tags), "stdout")
            # 安全响应头
            for t, sev, impact, fix in _missing_headers(headers, is_https):
                findings.append(_finding(
                    t, sev, final, "内置体检", "recon", category="Web 配置", confidence="确认",
                    evidence="响应头中未出现对应字段。",
                    what="Web 服务器返回的响应缺少一项推荐的安全头。",
                    impact=impact, fix=fix,
                    verify="修复后重新请求页面，在响应头中确认字段已出现。",
                    tags=["安全响应头"],
                ))
            # CORS
            acao = headers.get("access-control-allow-origin", "")
            acac = headers.get("access-control-allow-credentials", "")
            if acao == "https://secpilot.invalid" and acac.lower() == "true":
                findings.append(_finding(
                    "CORS 反射任意 Origin 且允许携带凭据", "high", final, "内置体检", "web",
                    category="Web 配置", confidence="确认",
                    evidence="Origin: https://secpilot.invalid → Access-Control-Allow-Origin 反射，且 Allow-Credentials: true。",
                    what="服务器会信任任意来源的跨域请求，并允许携带 Cookie。",
                    impact="攻击者构造恶意页面即可读取登录用户的敏感数据。",
                    fix="改为显式白名单，只放行可信域名；不要对任意 Origin 返回 Allow-Credentials: true。",
                    verify="用非白名单 Origin 重新请求，应不返回 Access-Control-Allow-Origin。",
                ))
            # Cookie
            findings.extend(_cookie_findings(headers, final, is_https))
            # 服务器版本泄露
            server = headers.get("server", "")
            if re.search(r"\d+\.\d+", server):
                findings.append(_finding(
                    "Server 响应头泄露版本号：%s" % server[:60], "info", final, "内置体检", "recon",
                    category="信息泄露", confidence="确认",
                    evidence="Server: %s" % server,
                    what="Web 服务器在响应中暴露了软件名称和版本。",
                    impact="攻击者可以据此匹配已知漏洞，减少探测成本。",
                    fix="在 Nginx/Apache 中关闭 server_tokens / ServerTokens，或由网关统一改写。",
                    verify="重新请求，Server 头不再包含具体版本号。",
                ))
            # 明文 HTTP
            if not is_https and web["status"] < 400:
                findings.append(_finding(
                    "站点可通过明文 HTTP 访问", "medium", final, "内置体检", "recon",
                    category="传输安全", confidence="确认",
                    evidence="HTTP 请求返回 %s，且未在检查中跳转到 HTTPS。" % status,
                    what="页面可以通过 HTTP 明文加载，登录凭据和 Cookie 可能被中间人窃取。",
                    impact="在公共 Wi-Fi、运营商链路等场景下，攻击者可篡改页面或窃取会话。",
                    fix="全站强制 HTTPS，HTTP 请求 301 跳转到 HTTPS，并启用 HSTS。",
                    verify="用 http:// 访问应直接 301 到 https://。",
                ))
            # 目录列表
            if "index of /" in _safe_body_text(body).lower() and "directory" in _safe_body_text(body).lower():
                findings.append(_finding(
                    "目录列表功能未关闭", "medium", final, "内置体检", "recon",
                    category="信息泄露", confidence="确认",
                    evidence="页面中出现 “Index of /” 目录索引特征。",
                    what="Web 服务器允许直接浏览目录内容。",
                    impact="可能泄露源码、备份、上传文件等敏感内容。",
                    fix="关闭 autoindex（Nginx）或 Options -Indexes（Apache）。",
                    verify="访问目录路径应返回 403/404。",
                ))
            # 证书
            if is_https:
                port = scope_mod.port_of(final, 443)
                job.emit("检查 TLS 证书……", "system")
                cert = _cert_info(host, port)
                if cert.get("ok"):
                    job.emit("  签发者：%s；到期：%s；剩余 %s 天；%s" %
                             (cert["issuer"] or "-", cert["not_after"] or "-",
                              cert["days_left"], cert["version"]), "stdout")
                    assets.append(model.new_asset("TLS %s" % host, "cert", "内置体检", host=host,
                                                  meta={k: cert.get(k) for k in
                                                        ("issuer", "subject", "not_after", "days_left",
                                                         "san", "version", "trusted")}))
                    if cert["days_left"] is not None and cert["days_left"] < 0:
                        findings.append(_finding("TLS 证书已过期", "high", final, "内置体检", "recon",
                                                 category="传输安全", confidence="确认",
                                                 evidence="证书到期时间：%s" % cert["not_after"],
                                                 what="浏览器会向用户显示证书过期警告。",
                                                 impact="用户可能被诱导忽略警告，或业务中断。",
                                                 fix="立即续签并部署新证书，配置到期提醒。",
                                                 verify="用浏览器或 openssl s_client 检查证书有效期。"))
                    elif cert["days_left"] is not None and cert["days_left"] < 30:
                        findings.append(_finding("TLS 证书将在 %d 天后过期" % cert["days_left"], "medium",
                                                 final, "内置体检", "recon", category="传输安全",
                                                 confidence="确认", evidence="到期时间：%s" % cert["not_after"],
                                                 what="证书即将到期。", impact="到期后浏览器会拦截访问。",
                                                 fix="提前续签并部署。", verify="检查新证书的 notAfter。"))
                    if cert.get("trusted") is False:
                        findings.append(_finding("TLS 证书不受信任（自签名或链不完整）", "medium", final,
                                                 "内置体检", "recon", category="传输安全", confidence="确认",
                                                 evidence=(cert.get("trust_error") or "证书链校验失败")[:300],
                                                 what="客户端无法用系统信任库验证该证书。",
                                                 impact="用户会看到安全警告，也可能习惯性忽略警告。",
                                                 fix="使用受信任 CA 签发的证书，并部署完整中间证书链。",
                                                 verify="用浏览器访问，地址栏应显示正常锁标志。"))
                    if cert["version"] in ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2"):
                        findings.append(_finding("TLS 协议版本过旧：%s" % cert["version"], "medium", final,
                                                 "内置体检", "recon", category="传输安全", confidence="确认",
                                                 evidence="握手协商结果：%s" % cert["version"],
                                                 what="旧版 TLS 存在已知弱点。",
                                                 impact="可能被降级或中间人攻击。",
                                                 fix="禁用 TLS 1.0/1.1，只保留 TLS 1.2/1.3。",
                                                 verify="用 openssl s_client -tls1 测试应失败。"))
                else:
                    job.emit("  → 证书检查失败：%s" % cert.get("error", ""), "stderr")
            # 敏感路径
            if profile == "full" and not job.cancelled:
                job.emit("检查常见敏感文件（只发 GET，不保存正文）……", "system")
                checked_paths = _check_paths(job, final, target, scope, settings, findings, assets)
        else:
            job.emit("[!] 未能建立 HTTP 连接，跳过 Web 检查。", "stderr")

    counts = _sev_counts(findings)
    elapsed = int(time.time() - starts)
    exposed = [p for p in open_ports if p in PORT_INFO and PORT_INFO[p][1] in ("critical", "high")]
    if findings:
        top = sorted(findings, key=lambda f: model.SEV_INDEX.get(f["severity"], 9))[:3]
        headline = "体检完成：发现 %d 个问题，其中 %d 个高风险项。" % (
            len(findings), len([f for f in findings if f["severity"] in ("critical", "high")]))
        bullets = ["优先处理：%s" % top[0]["title"]]
        if exposed:
            bullets.append("暴露的高风险端口：%s" % "、".join(str(p) for p in exposed[:6]))
        if web:
            bullets.append("Web 状态：HTTP %s，技术栈 %s。" % (web["status"],
                          "、".join(_tech_tags(web["headers"], web["body"])) or "未识别"))
        if cert and cert.get("days_left") is not None:
            bullets.append("证书剩余 %s 天。" % cert["days_left"])
    else:
        headline = "体检完成：基础项未发现明显问题。"
        bullets = ["已检查端口、HTTP 安全头、TLS 证书和常见敏感路径。",
                   "未发现问题不代表绝对安全，建议继续做目录扫描和业务逻辑测试。"]
    metrics = [
        {"label": "开放端口", "value": len(open_ports)},
        {"label": "发现", "value": len(findings)},
        {"label": "高危/严重", "value": counts.get("critical", 0) + counts.get("high", 0)},
        {"label": "耗时", "value": "%ds" % elapsed},
    ]
    if web:
        metrics.insert(3, {"label": "HTTP", "value": web["status"]})
    if checked_paths:
        metrics.append({"label": "敏感路径", "value": "%d 项" % checked_paths})
    summary = _summary(headline, bullets, metrics)
    job.emit("=" * 58, "system")
    job.emit(headline, "system")
    for b in bullets:
        job.emit("· " + b, "system")
    return {"assets": assets, "findings": findings, "summary": summary,
            "metrics": {"open_ports": open_ports, "duration": elapsed}}


def _guess_service(port):
    return {
        80: "HTTP", 443: "HTTPS", 8080: "HTTP-alt", 8443: "HTTPS-alt", 3000: "HTTP-alt",
        8000: "HTTP-alt", 8888: "HTTP-alt", 9090: "HTTP-alt", 5000: "HTTP-alt",
    }.get(port, "unknown")


# ---------------- Whois ----------------
WHOIS_SERVERS = {
    "com": "whois.verisign-grs.com", "net": "whois.verisign-grs.com",
    "org": "whois.pir.org", "cn": "whois.cnnic.cn", "io": "whois.nic.io",
    "co": "whois.nic.co", "ai": "whois.nic.ai", "dev": "whois.nic.google",
    "app": "whois.nic.google", "me": "whois.nic.me", "info": "whois.afilias.net",
    "xyz": "whois.nic.xyz", "top": "whois.nic.top", "cc": "ccwhois.verisign-grs.com",
    "jp": "whois.jprs.jp", "hk": "whois.hkirc.hk", "tw": "whois.twnic.net.tw",
    "uk": "whois.nic.uk", "de": "whois.denic.de", "fr": "whois.nic.fr",
}


def _whois_query(server, query, timeout=10):
    with socket.create_connection((server, 43), timeout=timeout) as s:
        s.settimeout(timeout)
        s.sendall((query + "\r\n").encode("ascii", "ignore"))
        chunks = []
        total = 0
        while True:
            data = s.recv(4096)
            if not data:
                break
            chunks.append(data)
            total += len(data)
            if total > 262144:
                break
        return b"".join(chunks).decode("utf-8", "replace")


def _run_whois(job, target, settings):
    domain = scope_mod.host_of(target)
    if not domain or "." not in domain:
        raise ValueError("Whois 需要完整的域名，例如 example.com。")
    tld = domain.rsplit(".", 1)[-1]
    server = WHOIS_SERVERS.get(tld)
    findings = []
    assets = [model.new_asset(domain, "domain", "Whois", host=domain)]
    raw = ""
    used = ""
    if server:
        job.emit("查询 %s（%s）……" % (domain, server), "system")
        try:
            raw = _whois_query(server, domain)
            used = server
        except Exception as exc:
            job.emit("[!] %s 查询失败：%s" % (server, exc), "stderr")
    if not raw:
        job.emit("尝试 IANA 重定向……", "system")
        try:
            first = _whois_query("whois.iana.org", domain)
            m = re.search(r"(?im)^refer:\s*(\S+)", first)
            if m:
                used = m.group(1)
                job.emit("  → 转到 %s" % used, "stdout")
                raw = _whois_query(used, domain)
        except Exception as exc:
            job.emit("[!] IANA 查询失败：%s" % exc, "stderr")
    if not raw.strip():
        raise ValueError("Whois 服务器没有返回内容。可能是网络限制或该后缀不支持 Whois。")
    for line in raw.splitlines()[:40]:
        if line.strip() and not line.startswith(("%", "#")):
            job.emit(line[:200], "stdout")
    job.emit("……（已截断显示）", "stdout")

    def grab(*keys):
        for key in keys:
            m = re.search(r"(?im)^\s*" + re.escape(key) + r"\s*:\s*(.+?)\s*$", raw)
            if m:
                return m.group(1).strip()
        return ""

    registrar = grab("Registrar", "Sponsoring Registrar", "registrar")
    created = grab("Creation Date", "Registered Date", "created")
    expiry = grab("Registry Expiry Date", "Registrar Registration Expiration Date",
                  "Expiry Date", "Expiration Date")
    updated = grab("Updated Date", "Last Updated")
    org = grab("Registrant Organization", "Registrant", "Organization")
    names = re.findall(r"(?im)^\s*Name Server\s*:\s*(\S+)", raw)
    status = re.findall(r"(?im)^\s*Domain Status\s*:\s*(\S+)", raw)
    info = {"registrar": registrar, "created": created, "expiry": expiry,
            "updated": updated, "org": org, "nameservers": names[:8], "status": status[:8],
            "whois_server": used}
    job.emit("", "stdout")
    for label, val in (("注册商", registrar), ("注册时间", created), ("到期时间", expiry),
                       ("注册组织", org), ("名称服务器", "、".join(names[:4])),
                       ("状态", "、".join(status[:4]))):
        if val:
            job.emit("%-8s %s" % (label + "：", val[:180]), "stdout")
    assets[0]["meta"] = info
    days_left = None
    for fmt in ("%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d", "%d-%b-%Y"):
        if expiry:
            try:
                days_left = int((time.mktime(time.strptime(expiry[:len(time.strftime(fmt))], fmt)) - time.time()) / 86400)
                break
            except Exception:
                continue
    if days_left is not None and days_left < 0:
        findings.append(_finding("域名已过期", "high", domain, "Whois", "recon",
                                 category="域名安全", confidence="确认",
                                 evidence="到期时间：%s" % expiry,
                                 what="域名注册已过期，可能随时失去解析控制权。",
                                 impact="业务中断，域名可能被抢注。",
                                 fix="立即续费并开启自动续费。",
                                 verify="Whois 到期时间应晚于当前日期。"))
    elif days_left is not None and days_left < 60:
        findings.append(_finding("域名将在 %d 天后到期" % days_left, "medium", domain, "Whois",
                                 "recon", category="域名安全", confidence="确认",
                                 evidence="到期时间：%s" % expiry,
                                 what="域名即将到期。", impact="忘记续费会导致业务中断和域名抢注风险。",
                                 fix="尽快续费，开启自动续费和到期提醒。",
                                 verify="确认注册商后台续费状态。"))
    headline = "Whois 查询完成：%s" % (("域名剩余 %d 天到期。" % days_left) if days_left is not None
                                       else "已获取注册信息，未解析到到期时间。")
    summary = _summary(headline, [
        "注册商：%s" % (registrar or "未获取"),
        "到期时间：%s" % (expiry or "未获取"),
        "名称服务器：%s" % ("、".join(names[:3]) or "未获取"),
    ], [
        {"label": "名称服务器", "value": len(names)},
        {"label": "到期剩余", "value": ("%d 天" % days_left) if days_left is not None else "-"},
        {"label": "发现", "value": len(findings)},
    ])
    return {"assets": assets, "findings": findings, "summary": summary}


# ---------------- DNS ----------------
def _nslookup(domain, rtype, timeout=8):
    if not __import__("shutil").which("nslookup"):
        return ""
    try:
        p = subprocess.run(["nslookup", "-type=" + rtype, domain],
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           timeout=timeout, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        return p.stdout.decode("utf-8", "replace")
    except Exception:
        return ""


def _parse_nslookup(text):
    values = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.lower().startswith(("server:", "address:", "non-authoritative", "name:")):
            continue
        if "=" in line and ":" in line:
            continue
        if line.lower().startswith(("preference", "text =", "canonical name", "primary name server")):
            continue
        if line.startswith(("", " ")):
            continue
        if re.match(r"^[\w.\-]+$", line) and "." in line:
            values.append(line)
        elif "text =" in line:
            values.append(line)
    return values


def _dns_records(domain, rtype):
    text = _nslookup(domain, rtype)
    vals = []
    for line in text.splitlines():
        s = line.strip()
        if not s:
            continue
        low = s.lower()
        if low.startswith(("server:", "address:", "name:", "non-authoritative", "***")):
            continue
        if rtype == "MX":
            m = re.match(r"MX preference\s*=\s*(\d+),\s*mail exchanger\s*=\s*(\S+)", s, re.I)
            if m:
                vals.append((m.group(1), m.group(2).rstrip(".")))
        elif rtype == "NS":
            m = re.match(r"(?:nameserver|name server)\s*=\s*(\S+)", s, re.I)
            if m:
                vals.append(m.group(1).rstrip("."))
        elif rtype == "TXT":
            m = re.search(r'text\s*=\s*"(.*)"', s, re.I)
            if m:
                vals.append(m.group(1))
        elif rtype == "CNAME":
            m = re.match(r"(?:canonical name|alias)\s*=\s*(\S+)", s, re.I)
            if m:
                vals.append(m.group(1).rstrip("."))
    return vals


def _run_dns(job, target, settings):
    domain = scope_mod.host_of(target)
    if not domain:
        raise ValueError("请输入要查询的域名。")
    findings = []
    assets = []
    records = {}
    job.emit("查询 %s 的解析记录……" % domain, "system")
    a = []
    aaaa = []
    try:
        for item in socket.getaddrinfo(domain, None):
            ip = item[4][0]
            if ":" in ip and ip not in aaaa:
                aaaa.append(ip)
            elif ":" not in ip and ip not in a:
                a.append(ip)
    except socket.gaierror:
        pass
    for ip in a:
        job.emit("A      %s" % ip, "stdout")
        assets.append(model.new_asset(ip, "ip", "DNS", host=domain))
    for ip in aaaa:
        job.emit("AAAA   %s" % ip, "stdout")
        assets.append(model.new_asset(ip, "ip", "DNS", host=domain))
    records["A"] = a
    records["AAAA"] = aaaa
    for rtype in ("NS", "MX", "TXT"):
        vals = _dns_records(domain, rtype)
        records[rtype] = vals
        for v in vals:
            if rtype == "MX":
                job.emit("MX     %s %s" % v, "stdout")
                assets.append(model.new_asset(v[1], "domain", "DNS", host=domain,
                                              meta={"mx_preference": v[0]}))
            elif rtype == "TXT":
                job.emit("TXT    %s" % (v[:160]), "stdout")
            else:
                job.emit("%-6s %s" % (rtype, v), "stdout")
                assets.append(model.new_asset(v, "domain", "DNS", host=domain,
                                              meta={"record": rtype}))
    dmarc = _dns_records("_dmarc." + domain, "TXT")
    records["DMARC"] = dmarc
    if dmarc:
        job.emit("DMARC  %s" % (dmarc[0][:180]), "stdout")
    spf = [t for t in records.get("TXT", []) if t.lower().startswith("v=spf1")]
    if not a and not aaaa:
        job.emit("[!] 没有解析到 A/AAAA 记录。", "stderr")
    if not spf:
        findings.append(_finding("域名未配置 SPF 记录", "low", domain, "DNS", "recon",
                                 category="邮件安全", confidence="确认",
                                 evidence="TXT 记录中未找到 v=spf1。",
                                 what="SPF 用于声明哪些服务器可以代表该域名发信。",
                                 impact="攻击者可以伪造该域名发送钓鱼邮件，收件方难以识别。",
                                 fix="发布 SPF 记录，例如 v=spf1 include:your-provider.com -all，并控制在 10 次 DNS 查询内。",
                                 verify="dig TXT domain 应返回 v=spf1 记录。"))
    else:
        low = spf[0].lower()
        if "+all" in low or low.endswith(" all") or "?all" in low:
            findings.append(_finding("SPF 策略过于宽松", "medium", domain, "DNS", "recon",
                                     category="邮件安全", confidence="确认",
                                     evidence="SPF: %s" % spf[0][:200],
                                     what="SPF 允许任意服务器代表该域名发信。",
                                     impact="钓鱼邮件更容易通过收件方检查。",
                                     fix="把结尾改为 -all（或 ~all），并用 include 精确列出授权发信源。",
                                     verify="用第三方 SPF 检查工具验证语法和查询次数。"))
    if not dmarc:
        findings.append(_finding("域名未配置 DMARC 记录", "low", domain, "DNS", "recon",
                                 category="邮件安全", confidence="确认",
                                 evidence="_dmarc.%s 未返回 TXT 记录。" % domain,
                                 what="DMARC 告诉收件方如何处理伪造该域名的邮件。",
                                 impact="缺少 DMARC 时，伪造邮件更容易进入收件箱。",
                                 fix="发布 _dmarc TXT 记录，建议从 p=none 观察，再逐步收紧到 quarantine/reject。",
                                 verify="dig TXT _dmarc.domain 应返回 v=DMARC1。"))
    else:
        low = dmarc[0].lower()
        if "p=none" in low:
            findings.append(_finding("DMARC 仅监控未拦截（p=none）", "low", domain, "DNS", "recon",
                                     category="邮件安全", confidence="确认",
                                     evidence="DMARC: %s" % dmarc[0][:200],
                                     what="DMARC 当前只收集报告，不阻止伪造邮件。",
                                     impact="钓鱼邮件仍可能投递成功。",
                                     fix="在确认报告无异常后，把策略调整为 p=quarantine 或 p=reject。",
                                     verify="检查 DMARC 记录的 p 值。"))
    headline = "DNS 查询完成：%d 个 A 记录、%d 个 MX、%d 条 TXT。" % (
        len(a), len(records.get("MX", [])), len(records.get("TXT", [])))
    summary = _summary(headline, [
        "A 记录：%s" % ("、".join(a[:4]) or "无"),
        "邮件策略：SPF %s / DMARC %s" % ("已配置" if spf else "缺失", "已配置" if dmarc else "缺失"),
        "名称服务器：%s" % ("、".join(records.get("NS", [])[:3]) or "未获取"),
    ], [
        {"label": "A 记录", "value": len(a)},
        {"label": "MX", "value": len(records.get("MX", []))},
        {"label": "TXT", "value": len(records.get("TXT", []))},
        {"label": "发现", "value": len(findings)},
    ])
    return {"assets": assets, "findings": findings, "summary": summary, "records": records}


def run(job, tool, target, params, settings, scope=None):
    if tool["id"] == "native":
        return _run_native(job, tool, target, params, settings, scope or {})
    if tool["id"] == "whois":
        return _run_whois(job, target, settings)
    if tool["id"] == "dns":
        return _run_dns(job, target, settings)
    raise ValueError("未知的内置检查：%s" % tool["id"])
