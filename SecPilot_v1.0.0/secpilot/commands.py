# -*- coding: utf-8 -*-
"""把工具参数翻译成安全的 argv 列表（绝不使用 shell）。"""
import os
import shlex
import shutil
import sys
import tempfile

from . import config


class CommandError(Exception):
    pass


def _quote(value):
    value = str(value)
    if os.name == "nt":
        if not value or any(c in value for c in ' \t"'):
            return '"' + value.replace('"', '\\"') + '"'
        return value
    return shlex.quote(value)


def display(argv):
    return " ".join(_quote(a) for a in argv)


def _argv_for(binary):
    if binary.lower().endswith(".py"):
        return [sys.executable, binary]
    if binary.lower().endswith((".bat", ".cmd")):
        return [os.environ.get("COMSPEC", "cmd.exe"), "/c", binary]
    return [binary]


def _find(names, settings):
    for name in names:
        custom = (settings.get("tool_paths") or {}).get(name)
        if custom and os.path.exists(custom):
            return custom
        p = shutil.which(name)
        if p:
            return p
    return None


def _wordlist(params, settings):
    path = (params.get("wordlist") or "").strip() or settings.get("wordlist") or ""
    if not path:
        path = str(config.WORDLIST_DIR / "common.txt")
    if not os.path.exists(path):
        raise CommandError("字典文件不存在：%s" % path)
    if os.path.getsize(path) > 20 * 1024 * 1024:
        raise CommandError("字典文件过大（超过 20MB），请换一个小一点的字典。")
    return path


def _check_file(path, label="文件"):
    path = (path or "").strip().strip('"')
    if not path:
        raise CommandError("请填写%s路径。" % label)
    if not os.path.exists(path):
        raise CommandError("%s不存在：%s" % (label, path))
    if not os.path.isfile(path):
        raise CommandError("%s不是普通文件：%s" % (label, path))
    if os.path.getsize(path) > 50 * 1024 * 1024:
        raise CommandError("%s超过 50MB，请先拆分。" % label)
    return path


def _workdir(job_id):
    path = config.DATA_DIR / "tmp" / (job_id or "run")
    path.mkdir(parents=True, exist_ok=True)
    return path


def build(tool, params, target, ctx):
    settings = ctx.get("settings") or config.load_settings()
    job_id = ctx.get("job_id", "run")
    work = _workdir(job_id)
    tid = tool["id"]
    outputs = {}
    post = []
    secrets = []
    warnings = []
    cleanup = []
    env = {}

    def need(name, names=None):
        path = _find(names or [name], settings)
        if not path:
            raise CommandError("未找到 %s 可执行文件，请先在设置中填写路径或安装。" % name)
        return path

    if tid == "nmap":
        binary = need("nmap")
        scan = params.get("scan", "top100")
        xml = work / "nmap.xml"
        argv = _argv_for(binary) + ["-sT", "-Pn", "-T3", "--open", "-sV", "--version-light",
                                    "--max-retries", "2", "--host-timeout", "300s", "-oX", str(xml)]
        if scan == "custom":
            ports = (params.get("ports") or "").strip()
            if not ports:
                raise CommandError("选择了自定义端口，但没有填写端口范围。")
            if any(c not in "0123456789,-" for c in ports):
                raise CommandError("端口范围只能包含数字、逗号和连字符。")
            argv += ["-p", ports]
        elif scan == "top1000":
            argv += ["--top-ports", "1000"]
        else:
            argv += ["--top-ports", "100"]
        argv.append(target)
        outputs["xml"] = str(xml)
        return {"argv": argv, "display": argv, "post": post, "outputs": outputs,
                "workdir": str(work), "warnings": warnings, "secrets": secrets, "cleanup": cleanup}

    if tid == "nmap_vuln":
        binary = need("nmap")
        xml = work / "nmap-vuln.xml"
        ports = (params.get("ports") or "").strip()
        if ports and any(c not in "0123456789,-" for c in ports):
            raise CommandError("端口范围只能包含数字、逗号和连字符。")
        argv = _argv_for(binary) + ["-sT", "-Pn", "-T3", "-sV", "--version-light",
                                    "--script", params.get("script_set", "vuln"),
                                    "--script-timeout", "120s", "-oX", str(xml)]
        if ports:
            argv += ["-p", ports]
        else:
            argv += ["--top-ports", "100"]
        argv.append(target)
        outputs["xml"] = str(xml)
        warnings.append("NSE 脚本可能被目标 IDS/WAF 记录，建议在授权时间窗内执行。")
        return {"argv": argv, "display": argv, "post": post, "outputs": outputs,
                "workdir": str(work), "warnings": warnings, "secrets": secrets, "cleanup": cleanup}

    if tid == "amass":
        binary = need("amass")
        domain = target.replace("https://", "").replace("http://", "").split("/")[0]
        argv = _argv_for(binary) + ["enum", "-passive", "-d", domain, "-timeout", "4"]
        return {"argv": argv, "display": argv, "post": post, "outputs": outputs,
                "workdir": str(work), "warnings": ["被动模式只查公开数据源。"],
                "secrets": secrets, "cleanup": cleanup}

    if tid == "xray":
        binary = need("xray")
        out = work / "xray.json"
        argv = _argv_for(binary) + ["webscan", "--basic-crawler", target,
                                    "--json-output", str(out)]
        disp = list(argv)
        cookie = (params.get("cookie") or "").strip()
        if cookie:
            argv += ["--header", "Cookie: " + cookie]
            disp += ["--header", "Cookie: ******"]
            secrets.append(cookie)
        disp = disp or list(argv)
        outputs["json"] = str(out)
        return {"argv": argv, "display": disp, "post": post, "outputs": outputs,
                "workdir": str(work), "warnings": warnings, "secrets": secrets, "cleanup": cleanup}

    if tid == "sqlmap":
        binary = need("sqlmap", ["sqlmap", "sqlmap.py"])
        outdir = work / "sqlmap"
        outdir.mkdir(exist_ok=True)
        argv = _argv_for(binary) + ["-u", target, "--batch", "--smart", "--disable-coloring",
                                    "--level", str(params.get("level", "1")), "--risk", "1",
                                    "--threads", "2", "--timeout", "15", "--retries", "1",
                                    "--output-dir", str(outdir)]
        data = (params.get("data") or "").strip()
        disp = list(argv)
        if data:
            argv += ["--data", data]
            disp += ["--data", "******"]
        cookie = (params.get("cookie") or "").strip()
        if cookie:
            argv += ["--cookie", cookie]
            disp += ["--cookie", "******"]
            secrets.append(cookie)
        if "?" not in target and not data:
            warnings.append("URL 没有查询参数，sqlmap 可能找不到可测试的输入点。")
        return {"argv": argv, "display": disp, "post": post, "outputs": outputs,
                "workdir": str(work), "warnings": warnings, "secrets": secrets, "cleanup": cleanup}

    if tid == "xsser":
        binary = need("xsser")
        argv = _argv_for(binary) + ["--url", target, "--auto"]
        return {"argv": argv, "display": argv, "post": post, "outputs": outputs,
                "workdir": str(work), "warnings": warnings, "secrets": secrets, "cleanup": cleanup}

    if tid == "dirsearch":
        binary = need("dirsearch", ["dirsearch", "dirsearch.py"])
        out = work / "dirsearch.json"
        argv = _argv_for(binary) + ["-u", target, "-e", params.get("extensions", "php,html,js,txt"),
                                    "-t", str(params.get("threads", 8)), "--format=json",
                                    "-o", str(out), "--timeout=10", "--retries=1",
                                    "--exclude-status=404"]
        wl = (params.get("wordlist") or "").strip()
        if wl:
            if not os.path.exists(wl):
                raise CommandError("字典文件不存在：%s" % wl)
            argv += ["-w", wl]
        outputs["json"] = str(out)
        warnings.append("目录扫描会产生较多请求；如站点有 WAF，建议降低线程。")
        return {"argv": argv, "display": argv, "post": post, "outputs": outputs,
                "workdir": str(work), "warnings": warnings, "secrets": secrets, "cleanup": cleanup}

    if tid == "gobuster":
        binary = need("gobuster")
        wl = _wordlist(params, settings)
        argv = _argv_for(binary) + ["dir", "-u", target, "-w", wl,
                                    "-t", str(params.get("threads", 8)),
                                    "--no-error", "--timeout", "10s", "-q"]
        return {"argv": argv, "display": argv, "post": post, "outputs": outputs,
                "workdir": str(work), "warnings": ["目录扫描会产生较多请求。"],
                "secrets": secrets, "cleanup": cleanup}

    if tid == "msf":
        binary = need("msfconsole")
        rc = work / "msf.rc"
        module = params.get("module", "auxiliary/scanner/http/http_version")
        lines = ["use " + module, "set RHOSTS " + target, "set THREADS 4",
                 "run", "exit"]
        port = params.get("port")
        if port:
            lines.insert(3, "set RPORT %s" % port)
        rc.write_text("\n".join(x for x in lines if x) + "\n", encoding="utf-8")
        argv = _argv_for(binary) + ["-q", "-r", str(rc)]
        warnings.append("只调用 auxiliary 检查模块，不会执行 exploit 或建立会话。")
        return {"argv": argv, "display": argv, "post": post, "outputs": outputs,
                "workdir": str(work), "warnings": warnings, "secrets": secrets, "cleanup": cleanup}

    if tid == "hydra":
        binary = need("hydra")
        user = (params.get("username") or "").strip()
        passwords = (params.get("passwords") or "").replace("\r", "").split("\n")
        passwords = [p for p in passwords if p != ""]
        if not user:
            raise CommandError("请填写用户名。")
        if not passwords:
            raise CommandError("请至少填写一个密码。")
        if len(passwords) > 100:
            raise CommandError("密码数量超过 100，请缩小范围，避免锁定账号。")
        fd, pwfile = tempfile.mkstemp(prefix="sp-pw-", suffix=".txt", dir=str(work))
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write("\n".join(passwords) + "\n")
        try:
            os.chmod(pwfile, 0o600)
        except Exception:
            pass
        out = work / "hydra.txt"
        argv = _argv_for(binary) + ["-l", user, "-P", pwfile,
                                    "-t", str(params.get("threads", "1")), "-f", "-I",
                                    "-o", str(out)]
        port = params.get("port")
        if port:
            argv += ["-s", str(port)]
        argv += [target, params.get("service", "ssh")]
        secrets.append(user)
        for pwd in passwords:
            secrets.append(pwd)
        outputs["out"] = str(out)
        cleanup.append(pwfile)
        cleanup.append(str(out))
        warnings.append("命中后会立即停止；密码只写入本机临时文件。")
        return {"argv": argv, "display": argv, "post": post, "outputs": outputs,
                "workdir": str(work), "warnings": warnings, "secrets": secrets, "cleanup": cleanup}

    if tid == "john":
        binary = need("john")
        hash_file = _check_file(params.get("hash_file"), "哈希文件")
        wl = _wordlist(params, settings)
        argv = _argv_for(binary) + ["--wordlist=" + wl]
        fmt = (params.get("format") or "").strip()
        if fmt:
            argv += ["--format=" + fmt]
        argv.append(hash_file)
        post_argv = _argv_for(binary) + ["--show"]
        if fmt:
            post_argv += ["--format=" + fmt]
        post_argv.append(hash_file)
        post.append(post_argv)
        warnings.append("只在本机读取哈希文件，不会连接目标系统。")
        return {"argv": argv, "display": argv, "post": post, "outputs": outputs,
                "workdir": str(work), "warnings": warnings, "secrets": secrets, "cleanup": cleanup}

    if tid == "hashcat":
        binary = need("hashcat")
        hash_file = _check_file(params.get("hash_file"), "哈希文件")
        wl = _wordlist(params, settings)
        out = work / "hashcat.out"
        mode = params.get("hash_mode", 0)
        argv = _argv_for(binary) + ["-m", str(mode), "-a", "0", "--force",
                                    "--status", "--status-timer=10",
                                    "--outfile", str(out), "--outfile-format=1,2",
                                    "--potfile-disable", hash_file, wl]
        outputs["out"] = str(out)
        cleanup.append(str(out))
        warnings.append("Hashcat 需要可用的 OpenCL/GPU 运行时；失败时请改用 John。")
        return {"argv": argv, "display": argv, "post": post, "outputs": outputs,
                "workdir": str(work), "warnings": warnings, "secrets": secrets, "cleanup": cleanup}

    if tid == "tcpdump":
        is_dumpcap = _find(["dumpcap"], settings)
        if is_dumpcap:
            binary = is_dumpcap
            pcap = work / "capture.pcapng"
            argv = _argv_for(binary) + ["-i", str(params.get("interface", "1")),
                                        "-c", str(params.get("count", 200)),
                                        "-a", "duration:30", "-w", str(pcap)]
            flt = (params.get("filter") or "").strip()
            if flt:
                argv += ["-f", flt]
        else:
            binary = need("tcpdump")
            pcap = work / "capture.pcap"
            argv = _argv_for(binary) + ["-i", str(params.get("interface", "1")),
                                        "-c", str(params.get("count", 200)),
                                        "-nn", "-w", str(pcap)]
            flt = (params.get("filter") or "").strip()
            if flt:
                argv.append(flt)
        outputs["pcap"] = str(pcap)
        warnings.append("抓包通常需要管理员权限；文件会保存在本机任务目录。")
        return {"argv": argv, "display": argv, "post": post, "outputs": outputs,
                "workdir": str(work), "warnings": warnings, "secrets": secrets, "cleanup": cleanup}

    if tid == "impacket":
        module = params.get("module", "GetNPUsers")
        names = (["GetNPUsers.py", "impacket-GetNPUsers"]
                 if module == "GetNPUsers" else ["GetUserSPNs.py", "impacket-GetUserSPNs"])
        binary = _find(names, settings)
        if not binary:
            raise CommandError("未找到 %s，请安装 impacket 或填写脚本路径。" % " / ".join(names))
        domain = (params.get("domain") or "").strip()
        if not domain:
            raise CommandError("请填写域名（例如 CORP.LOCAL）。")
        out = work / "impacket.txt"
        argv = _argv_for(binary)
        if module == "GetNPUsers":
            users = (params.get("users") or "").replace("\r", "").split("\n")
            users = [u.strip() for u in users if u.strip()]
            usersfile = work / "users.txt"
            usersfile.write_text("\n".join(users) + ("\n" if users else ""), encoding="utf-8")
            argv += [domain + "/", "-dc-ip", target, "-usersfile", str(usersfile),
                     "-no-pass", "-format", "hashcat", "-outputfile", str(out)]
            if not users:
                warnings.append("没有提供用户名列表，枚举可能不完整。")
        else:
            username = (params.get("username") or "").strip()
            password = params.get("password") or ""
            if not username or not password:
                raise CommandError("GetUserSPNs 需要域账号和密码。")
            argv += ["%s/%s:%s" % (domain, username, password), "-dc-ip", target,
                     "-request", "-outputfile", str(out)]
            secrets.append(password)
        outputs["out"] = str(out)
        cleanup.append(str(out))
        warnings.append("只做枚举，不导出凭据；哈希在报告中脱敏。")
        disp = list(argv)
        if module != "GetNPUsers":
            for i, item in enumerate(disp):
                if item.startswith(domain + "/") and ":" in item:
                    disp[i] = item.split(":", 1)[0] + ":******"
        return {"argv": argv, "display": disp, "post": post, "outputs": outputs,
                "workdir": str(work), "warnings": warnings, "secrets": secrets, "cleanup": cleanup}

    raise CommandError("暂不支持的命令：%s" % tid)
