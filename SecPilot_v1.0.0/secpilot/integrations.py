# -*- coding: utf-8 -*-
"""需要 API Key 的外部服务接入（当前：Shodan）。"""
import json
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request

from . import model, native


class IntegrationError(Exception):
    pass


def _get_json(url, timeout=20):
    req = urllib.request.Request(url)
    req.add_header("User-Agent", "SecPilot/1.0")
    try:
        with urllib.request.urlopen(req, timeout=timeout,
                                    context=ssl.create_default_context()) as resp:
            return json.loads(resp.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", "replace")[:300]
        if exc.code == 401:
            raise IntegrationError("Shodan API Key 无效或已过期（HTTP 401）。")
        if exc.code == 429:
            raise IntegrationError("Shodan API 调用次数已用完（HTTP 429），请稍后再试或升级套餐。")
        raise IntegrationError("Shodan 返回 HTTP %d：%s" % (exc.code, body))
    except urllib.error.URLError as exc:
        raise IntegrationError("无法连接 Shodan：%s" % getattr(exc, "reason", exc))


def run(job, tool, target, params, settings):
    if tool["id"] == "shodan":
        return _shodan(job, target, settings)
    raise IntegrationError("暂不支持的服务：%s" % tool["id"])


def _shodan(job, target, settings):
    key = (settings.get("api") or {}).get("shodan_key", "").strip()
    if not key:
        raise IntegrationError("请先在「设置 → 接口密钥」中填写 Shodan API Key。")
    job.add_secret(key)
    host = target.replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]
    ip = host
    if not _is_ip(host):
        job.emit("解析 %s 的 IP 地址……" % host, "system")
        try:
            ip = socket.gethostbyname(host)
        except socket.gaierror:
            raise IntegrationError("域名无法解析：%s" % host)
        job.emit("  → %s" % ip, "stdout")
    if "/" in ip:
        raise IntegrationError("Shodan 查询一次只支持一个 IP 或域名。")
    job.emit("请求 Shodan 主机信息（被动查询，不接触目标）……", "system")
    query = urllib.parse.urlencode({"key": key})
    data = _get_json("https://api.shodan.io/shodan/host/%s?%s" % (ip, query))
    ports = data.get("ports") or []
    hostnames = data.get("hostnames") or []
    org = data.get("org") or data.get("isp") or ""
    os_name = data.get("os") or ""
    vulns = data.get("vulns") or {}
    job.emit("IP：%s" % ip, "stdout")
    job.emit("组织：%s" % (org or "未知"), "stdout")
    job.emit("开放端口：%s" % (", ".join(str(p) for p in ports) or "无记录"), "stdout")
    if hostnames:
        job.emit("主机名：%s" % "、".join(hostnames[:6]), "stdout")
    assets = [model.new_asset(ip, "ip", "Shodan", host=host,
                              meta={"org": org, "hostnames": hostnames, "source": "shodan"})]
    for p in ports:
        svc = native.PORT_INFO.get(p)
        assets.append(model.new_asset("%s:%s" % (ip, p), "service", "Shodan",
                                      host=host, ip=ip, port=p, protocol="tcp",
                                      service=svc[0] if svc else "unknown",
                                      meta={"source": "shodan"}))
    for hn in hostnames[:20]:
        assets.append(model.new_asset(hn, "domain", "Shodan", host=hn, ip=ip))
    findings = []
    for p in ports:
        svc = native.PORT_INFO.get(p)
        if svc:
            title, sev, what, fix = svc
            findings.append(model.new_finding(
                "Shodan 索引到 %s 端口 %d" % (title, p), sev, host, "Shodan", "recon",
                category="暴露面", confidence="待验证",
                evidence="Shodan 历史索引显示 %s:%d 开放；数据可能有延迟。" % (ip, p),
                what=what,
                impact="Shodan 是第三方历史数据，端口当前不一定仍开放，但值得现场复核。",
                fix=fix, verify="用 Nmap 对该端口做一次实时复核。", tags=["Shodan", "暴露面"],
            ))
    for cve, info in list(vulns.items())[:30]:
        score = info.get("cvss") if isinstance(info, dict) else ""
        sev = "high" if (isinstance(score, (int, float)) and score >= 7) else "medium"
        title = "Shodan 标记关联漏洞：%s" % cve
        findings.append(model.new_finding(
            title, sev, host, "Shodan", "vuln", category="已知漏洞", confidence="待验证",
            evidence="Shodan 关联 %s%s；这是第三方匹配结果，未在目标上复现。" % (
                cve, ("，CVSS " + str(score)) if score else ""),
            what="Shodan 的指纹匹配认为该资产可能受此漏洞影响。",
            impact="若匹配准确，攻击者可能利用该漏洞获取权限或数据。",
            fix="核对实际组件版本与补丁状态；确认受影响后按厂商公告升级。",
            verify="在授权范围内检查版本号，或使用只读 PoC 验证；不要直接运行利用代码。",
            tags=["CVE", "Shodan"],
        ))
    job.emit("发现漏洞标记：%d 个" % len(vulns), "stdout")
    for f in findings[:10]:
        job.emit("[%s] %s" % (model.SEV_LABEL.get(f["severity"]), f["title"]), "stdout")
    high = len([f for f in findings if f["severity"] in ("critical", "high")])
    headline = "Shodan 查询完成：历史索引 %d 个开放端口、%d 个漏洞标记。" % (len(ports), len(vulns))
    summary = {"headline": headline, "bullets": [
        "Shodan 是历史索引，端口和漏洞标记都需要实时复核。",
        "组织信息：%s" % (org or "未获取"),
        "高危标记：%d 个" % high,
    ], "metrics": [
        {"label": "端口", "value": len(ports)},
        {"label": "漏洞标记", "value": len(vulns)},
        {"label": "主机名", "value": len(hostnames)},
        {"label": "发现", "value": len(findings)},
    ]}
    return {"assets": assets, "findings": findings, "summary": summary}


def _is_ip(value):
    import ipaddress
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False
