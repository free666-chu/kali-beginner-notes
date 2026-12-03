# -*- coding: utf-8 -*-
"""本地文本/JSON 分析：LinPEAS / WinPEAS 提权线索、BloodHound 域内关系。

不上传、不连接目标，只分析用户粘贴的内容。
"""
import json
import re
import time

from . import model


def _finding(title, severity, target, source, stage, **kw):
    return model.new_finding(title, severity, target, source, stage, **kw)


def _emit_header(job, title):
    job.emit("=" * 58, "system")
    job.emit(title, "system")
    job.emit("=" * 58, "system")


def _linpeas(job, params):
    text = params.get("paste") or ""
    os_type = params.get("os", "auto")
    if not text.strip():
        raise ValueError("请粘贴 PEAS 的输出内容。")
    if len(text) > 2_000_000:
        text = text[:2_000_000]
        job.emit("[!] 输入过长，仅分析前 2MB。", "stderr")
    job.emit("正在解析 PEAS 输出（%d 行）……" % len(text.splitlines()), "system")
    findings = []
    assets = []
    seen = set()

    def add(title, sev, evidence, impact, fix, confidence="线索", target="本机"):
        key = title[:100]
        if key in seen:
            return
        seen.add(key)
        findings.append(_finding(title, sev, target, "PEAS 分析", "exploit",
                                 category="主机提权线索", confidence=confidence,
                                 evidence=evidence[:500], what="PEAS 输出中出现了与提权相关的配置或文件。",
                                 impact=impact, fix=fix,
                                 verify="在隔离测试环境中验证，不要直接在生产环境尝试提权。",
                                 tags=["提权线索"]))

    lines = text.splitlines()
    suid = []
    sudo_nopass = []
    writable = []
    win_issues = []
    kernel = ""
    for line in lines:
        low = line.lower()
        if "linux version" in low or re.search(r"kernel.*\d+\.\d+\.\d+", low):
            if not kernel:
                kernel = line.strip()[:180]
        if re.search(r"^-rws[rwx-]{6}\S*\s+", line) or ("suid" in low and "/" in line):
            m = re.search(r"(/[^\s,;]+)", line)
            if m and len(suid) < 12:
                suid.append((m.group(1), line.strip()[:220]))
        if "nopasswd" in low and "sudo" in low:
            sudo_nopass.append(line.strip()[:220])
        if ("world-writable" in low or "writable by" in low or "可写" in line) and "/" in line:
            if len(writable) < 8:
                writable.append(line.strip()[:220])
        if os_type in ("auto", "windows"):
            for token, label in (("alwaysinstallelevated", "AlwaysInstallElevated 已启用"),
                                 ("seimpersonateprivilege", "存在 SeImpersonatePrivilege"),
                                 ("seassignprimarytokenprivilege", "存在 SeAssignPrimaryTokenPrivilege"),
                                 ("unquoted service path", "发现未加引号的服务路径"),
                                 ("autologon", "发现 AutoLogon 凭据配置")):
                if token in low:
                    win_issues.append((label, line.strip()[:220]))
    for path, raw in suid[:8]:
        add("SUID 可执行文件：%s" % path, "medium", raw,
            "SUID 程序以文件所有者权限运行；若程序本身可执行命令或读取文件，可能被用于提权。",
            "移除不必要的 SUID 位；对必需程序升级到最新版本并限制可执行用户。")
    for raw in sudo_nopass[:4]:
        add("sudo 允许无密码执行命令", "high", raw,
            "拿到普通账号后，可直接以 root 身份执行被允许的命令，提权门槛很低。",
            "收紧 sudoers，要求密码，限制可执行命令和用户范围。")
    for raw in writable[:5]:
        add("发现可写路径或服务配置", "medium", raw,
            "如果该路径被高权限进程加载，可能通过替换文件实现提权。",
            "修正文件权限，移除组/其他用户的写权限，并检查服务加载路径。")
    for label, raw in win_issues[:6]:
        add("Windows 提权线索：%s" % label, "high" if "AlwaysInstall" in label or "SeImpersonate" in label else "medium",
            raw, "该配置可能被本地攻击者用于提升权限。",
            "按 Microsoft 安全基线收紧策略，移除不必要的特权和服务配置。")
    if kernel:
        job.emit("[内核] " + kernel, "stdout")
        assets.append(model.new_asset("本机内核", "host", "PEAS 分析",
                                      meta={"kernel": kernel, "source": "linpeas"}))
    for line in lines:
        if any(k in line.lower() for k in ("cve-", "vulnerable", "exploit")):
            job.emit("[线索] " + line.strip()[:200], "stdout")
    _emit_header(job, "分析完成")
    for f in findings:
        job.emit("[%s] %s" % (model.SEV_LABEL.get(f["severity"]), f["title"]), "stdout")
    if not findings:
        job.emit("未识别到明确的提权线索。PEAS 输出可能不完整，请确认粘贴了完整结果。", "stdout")
    high = len([f for f in findings if f["severity"] in ("critical", "high")])
    headline = "PEAS 分析完成：识别 %d 条提权线索，其中 %d 条高风险。" % (len(findings), high)
    summary = {"headline": headline, "bullets": [
        "所有结论均为「线索」，需要在隔离环境验证。",
        "优先关注 sudo NOPASSWD、SUID 和可写服务路径。",
        "不要把客户生产环境当作提权试验场。",
    ], "metrics": [
        {"label": "线索", "value": len(findings)},
        {"label": "高风险", "value": high},
        {"label": "分析行数", "value": len(lines)},
    ]}
    return {"assets": assets, "findings": findings, "summary": summary}


def _props(obj):
    """兼容 BloodHound v4/v5 的字段命名。"""
    p = obj.get("Properties") or obj.get("properties") or obj
    out = {}
    for k, v in p.items():
        out[str(k).lower()] = v
    for k, v in obj.items():
        if k.lower() not in out:
            out[k.lower()] = v
    return out


def _truthy(v):
    if isinstance(v, bool):
        return v
    if isinstance(v, (int, float)):
        return v != 0
    return str(v).lower() in ("true", "1", "yes")


def _bloodhound(job, params):
    text = params.get("paste") or ""
    if not text.strip():
        raise ValueError("请粘贴 BloodHound JSON 内容。")
    job.emit("解析 BloodHound JSON（%d 字符）……" % len(text), "system")
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError("JSON 格式不正确：第 %d 行第 %d 列附近。请粘贴完整的 users.json 或 computers.json。" % (exc.lineno, exc.colno))
    objects = []
    if isinstance(data, list):
        objects = data
    elif isinstance(data, dict):
        for key in ("users", "computers", "groups", "domains", "data"):
            if isinstance(data.get(key), list):
                objects.extend([dict(x, _bh_type=key[:-1] if key != "data" else "") for x in data[key] if isinstance(x, dict)])
        if not objects:
            objects = [data]
    if not objects:
        raise ValueError("没有从 JSON 中找到用户/计算机数据。")
    job.emit("对象数量：%d" % len(objects), "stdout")
    findings = []
    assets = []
    users = {}
    computers = {}
    for obj in objects:
        p = _props(obj)
        name = str(p.get("name") or p.get("samaccountname") or p.get("cn") or "").strip()
        otype = str(p.get("objecttype") or p.get("_bh_type") or obj.get("ObjectType") or "").lower()
        if not name:
            continue
        if "computer" in otype or p.get("operatingsystem") or p.get("operatingsystemversion"):
            computers[name.upper()] = p
        elif "user" in otype or p.get("samaccountname") or p.get("hasspn") is not None:
            users[name.upper()] = p
    job.emit("用户：%d，计算机：%d" % (len(users), len(computers)), "stdout")

    for name, p in list(users.items())[:500]:
        enabled = p.get("enabled", True)
        if str(enabled).lower() == "false":
            continue
        target = name
        if _truthy(p.get("hasspn")):
            findings.append(_finding("服务账号可被 Kerberoasting：%s" % name, "high", target,
                                     "BloodHound 分析", "intel", category="域安全", confidence="线索",
                                     evidence="hasspn=true（账号配置了 SPN）",
                                     what="该账号配置了服务主体名称（SPN），任何域用户都可以请求其服务票据。",
                                     impact="攻击者可以离线破解服务票据，获得该账号口令，进而访问对应服务。",
                                     fix="改用组托管服务账号（gMSA），使用 25 位以上随机口令，限制服务账号权限。",
                                     verify="用 GetUserSPNs 验证票据请求，并评估口令强度。",
                                     tags=["Kerberoast"]))
        if _truthy(p.get("dontreqpreauth")):
            findings.append(_finding("账号未启用预认证，可 AS-REP Roast：%s" % name, "high", target,
                                     "BloodHound 分析", "intel", category="域安全", confidence="线索",
                                     evidence="dontreqpreauth=true",
                                     what="该账号关闭了 Kerberos 预认证。",
                                     impact="攻击者无需任何凭据即可请求加密票据并离线破解。",
                                     fix="启用 Kerberos 预认证；如业务必须关闭，使用强随机口令并限制账号权限。",
                                     verify="用 GetNPUsers 请求票据，确认是否返回 AS-REP 哈希。",
                                     tags=["AS-REP"]))
        if _truthy(p.get("admincount")) or _truthy(p.get("highvalue")):
            findings.append(_finding("高权限域账号：%s" % name, "medium", target,
                                     "BloodHound 分析", "intel", category="域安全", confidence="线索",
                                     evidence="adminCount=1 / highvalue=true",
                                     what="该账号属于受保护的高权限组或曾被标记为管理账号。",
                                     impact="一旦该账号失陷，攻击者可能获得域内更高权限。",
                                     fix="审查账号权限，移除不必要的域管权限，启用 PAW 和 MFA。",
                                     verify="在 AD 中核对账号的组成员关系。",
                                     tags=["高权限"]))
        if _truthy(p.get("pwdneverexpires")):
            findings.append(_finding("账号口令永不过期：%s" % name, "low", target,
                                     "BloodHound 分析", "intel", category="域安全", confidence="线索",
                                     evidence="pwdneverexpires=true",
                                     what="该账号的口令不会自动过期。",
                                     impact="长期未更换的口令更容易被撞库或离线破解。",
                                     fix="设置合理的口令有效期，或改用强随机口令 + MFA。",
                                     verify="检查 AD 账号属性。",
                                     tags=["口令策略"]))
    for name, p in list(computers.items())[:500]:
        if _truthy(p.get("unconstraineddelegation")):
            findings.append(_finding("计算机启用了无约束委派：%s" % name, "high", name,
                                     "BloodHound 分析", "intel", category="域安全", confidence="线索",
                                     evidence="unconstraineddelegation=true",
                                     what="该计算机可以将任意用户的 Kerberos 凭据转发到其他服务。",
                                     impact="若该主机被控制，攻击者可能获取域管凭据。",
                                     fix="移除无约束委派，改用基于资源的约束委派（RBCD），并把高权限账号加入 Protected Users。",
                                     verify="在 AD 中检查委派设置。",
                                     tags=["委派"]))
        assets.append(model.new_asset(name, "host", "BloodHound 分析",
                                      meta={"os": p.get("operatingsystem", "")}))
    for name, p in list(users.items())[:100]:
        assets.append(model.new_asset(name, "host", "BloodHound 分析",
                                      meta={"object": "user", "enabled": p.get("enabled", "")}))
    _emit_header(job, "分析完成")
    for f in findings:
        job.emit("[%s] %s" % (model.SEV_LABEL.get(f["severity"]), f["title"]), "stdout")
    if not findings:
        job.emit("没有识别到明显的高风险对象；这不代表域环境安全。", "stdout")
    high = len([f for f in findings if f["severity"] in ("critical", "high")])
    summary = {"headline": "域内关系分析完成：%d 个用户、%d 台计算机，识别 %d 条风险线索。"
                           % (len(users), len(computers), len(findings)),
               "bullets": [
                   "Kerberoastable / AS-REP Roastable 是最常见的域内起点，优先处理。",
                   "线索需要结合凭据、网络位置和补丁情况验证。",
                   "所有分析均在本地完成，没有连接域控。",
               ],
               "metrics": [
                   {"label": "用户", "value": len(users)},
                   {"label": "计算机", "value": len(computers)},
                   {"label": "高风险线索", "value": high},
               ]}
    return {"assets": assets, "findings": findings, "summary": summary}


def run(job, tool, params):
    if tool["id"] == "linpeas":
        return _linpeas(job, params)
    if tool["id"] == "bloodhound":
        return _bloodhound(job, params)
    raise ValueError("未知的本地分析工具：%s" % tool["id"])
