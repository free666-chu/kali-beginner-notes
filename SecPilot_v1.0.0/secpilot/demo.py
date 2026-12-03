# -*- coding: utf-8 -*-
"""演示项目与演示任务。

演示数据全部来自内置样例，不会向任何真实目标发包；报告与界面都会
明确标注「演示」，默认不计入正式风险指数。
"""
import copy
import time

from . import model

DEMO_HOST = "demo-shop.example.com"
DEMO_URL = "https://demo-shop.example.com/"
DEMO_IP = "203.0.113.42"


def _f(title, severity, target, tool, stage, **kw):
    return model.new_finding(title, severity, target, tool, stage, **kw)


def _findings():
    return [
        _f("SQL 注入：商品详情参数 id", "critical", DEMO_URL + "product?id=1", "sqlmap", "web",
           category="注入漏洞", confidence="确认", demo=True,
           evidence="参数 id（GET）；类型：boolean-based blind、time-based blind；"
                    "Payload: id=1 AND 1=1（样例数据）",
           what="商品详情页把 URL 中的 id 直接拼接到 SQL 查询里，输入 1 AND 1=1 和 1 AND 1=2 返回不同结果，确认存在布尔盲注。",
           impact="攻击者可以逐位读取数据库内容，包括管理员口令哈希、订单和用户信息；结合数据库权限还可能读写服务器文件。",
           fix="使用参数化查询（预编译语句），不要拼接 SQL；对 id 做整数校验；数据库账号只授予业务所需的最小权限。",
           verify="修复后使用同一 Payload 复测，页面响应应保持一致；结合代码审计确认所有同类参数。",
           tags=["SQLi", "演示"]),
        _f("Redis 端口 6379 对公网开放", "high", DEMO_HOST, "内置体检", "recon",
           category="暴露面", confidence="确认", demo=True,
           evidence="TCP 连接成功：demo-shop.example.com:6379；服务标识：-ERR wrong number of arguments（样例数据）",
           what="Redis 缓存服务直接监听在公网地址上。Redis 默认没有认证，配置不当时可以读写键值，甚至写入文件执行命令。",
           impact="可能导致缓存数据泄露、会话伪造；如果以高权限运行且可写目录，可能进一步控制服务器。",
           fix="将 Redis 绑定到 127.0.0.1 或内网地址；启用 requirepass/ACL；通过安全组限制来源；禁止公网访问。",
           verify="从授权范围外执行 nc -vz demo-shop.example.com 6379 应连接失败；使用 redis-cli 未认证访问应被拒绝。",
           tags=["端口暴露", "演示"]),
        _f("敏感文件可直接访问：/.git/HEAD", "high", DEMO_URL + ".git/HEAD", "dirsearch", "web",
           category="敏感信息暴露", confidence="确认", demo=True,
           evidence="HTTP 200，响应包含「ref: refs/heads/main」；为避免泄露，未保存完整仓库内容。",
           what="网站的 Git 元数据目录被部署到了 Web 根目录，攻击者可以用工具还原完整源码和历史提交。",
           impact="源码中可能包含数据库口令、API Key、内网地址和未修复的漏洞；历史提交还可能包含已删除的敏感文件。",
           fix="从生产环境移除 .git 目录；在发布流程中排除版本控制文件；检查源码中是否已有硬编码密钥并轮换。",
           verify="访问 https://demo-shop.example.com/.git/HEAD 应返回 404/403。",
           tags=["敏感文件", "演示"]),
        _f("反射型 XSS：搜索关键词参数 q", "medium", DEMO_URL + "search?q=demo", "xray", "web",
           category="Web 漏洞", confidence="待验证", demo=True,
           evidence="Payload: q=<script>alert(1)</script>（样例数据）；响应中原样出现该字符串。",
           what="搜索页把关键词直接输出到 HTML 中，没有做编码，构造的脚本会进入页面。",
           impact="攻击者可以诱导用户点击恶意链接，在其浏览器中执行脚本、窃取会话或伪造操作。",
           fix="按 HTML 上下文做输出编码；配置 CSP；避免使用 innerHTML 拼接用户输入。",
           verify="在浏览器中访问带 Payload 的链接，确认脚本是否执行；修复后应显示为纯文本。",
           tags=["XSS", "演示"]),
        _f("未配置内容安全策略（CSP）", "low", DEMO_URL, "内置体检", "recon",
           category="Web 配置", confidence="确认", demo=True,
           evidence="响应头中未出现 Content-Security-Policy。",
           what="站点没有通过 CSP 限制可加载的脚本来源。",
           impact="一旦出现 XSS 或第三方脚本被篡改，CSP 无法提供额外的拦截层。",
           fix="按业务需要配置 Content-Security-Policy，先使用 Report-Only 观察，再逐步收紧。",
           verify="修复后响应头应包含 CSP，且浏览器控制台没有大量拦截报错。",
           tags=["安全响应头", "演示"]),
        _f("未启用 HSTS（Strict-Transport-Security）", "low", DEMO_URL, "内置体检", "recon",
           category="Web 配置", confidence="确认", demo=True,
           evidence="HTTPS 响应头中未出现 Strict-Transport-Security。",
           what="浏览器没有被要求始终使用 HTTPS 访问该站点。",
           impact="在首次访问或跳转过程中，可能被中间人降级到 HTTP。",
           fix="增加 Strict-Transport-Security: max-age=31536000; includeSubDomains，确认全站 HTTPS 后再提交 preload。",
           verify="HTTPS 响应中应包含 HSTS 头，HTTP 请求应直接 301 到 HTTPS。",
           tags=["安全响应头", "演示"]),
        _f("TLS 证书将在 21 天后过期", "medium", DEMO_URL, "内置体检", "recon",
           category="传输安全", confidence="确认", demo=True,
           evidence="证书到期时间：2027-01-01；剩余 21 天（样例数据）。",
           what="站点使用的 TLS 证书即将到期。",
           impact="到期后浏览器会显示安全警告，可能导致业务中断或用户习惯性忽略警告。",
           fix="提前续签并部署新证书，配置到期前 30/7/1 天提醒。",
           verify="检查新证书的 notAfter，确保剩余有效期大于 90 天。",
           tags=["TLS", "演示"]),
        _f("Server 响应头泄露版本号：nginx/1.18.0", "info", DEMO_URL, "内置体检", "recon",
           category="信息泄露", confidence="确认", demo=True,
           evidence="Server: nginx/1.18.0",
           what="Web 服务器在响应中暴露了软件名称和版本。",
           impact="攻击者可以据此匹配已知漏洞，减少探测成本。",
           fix="关闭 server_tokens，或由网关统一改写 Server 头。",
           verify="重新请求，Server 头不再包含具体版本号。",
           tags=["信息泄露", "演示"]),
    ]


def _assets():
    return [
        model.new_asset(DEMO_HOST, "domain", "演示项目", host=DEMO_HOST, ip=DEMO_IP, demo=True),
        model.new_asset(DEMO_IP, "ip", "演示项目", host=DEMO_HOST, demo=True),
        model.new_asset(DEMO_URL, "url", "演示项目", host=DEMO_HOST, demo=True,
                        meta={"status": 200, "title": "DemoShop 商城"}),
        model.new_asset(DEMO_HOST + ":22", "service", "演示项目", host=DEMO_HOST, ip=DEMO_IP,
                        port=22, protocol="tcp", service="SSH", product="OpenSSH", version="7.4", demo=True),
        model.new_asset(DEMO_HOST + ":80", "service", "演示项目", host=DEMO_HOST, ip=DEMO_IP,
                        port=80, protocol="tcp", service="HTTP", product="nginx", version="1.18.0", demo=True),
        model.new_asset(DEMO_HOST + ":443", "service", "演示项目", host=DEMO_HOST, ip=DEMO_IP,
                        port=443, protocol="tcp", service="HTTPS", product="nginx", version="1.18.0", demo=True),
        model.new_asset(DEMO_HOST + ":3306", "service", "演示项目", host=DEMO_HOST, ip=DEMO_IP,
                        port=3306, protocol="tcp", service="MySQL", product="MySQL", version="5.7.31", demo=True),
        model.new_asset(DEMO_HOST + ":6379", "service", "演示项目", host=DEMO_HOST, ip=DEMO_IP,
                        port=6379, protocol="tcp", service="Redis", product="Redis", version="5.0.7", demo=True),
        model.new_asset(DEMO_HOST + ":8080", "service", "演示项目", host=DEMO_HOST, ip=DEMO_IP,
                        port=8080, protocol="tcp", service="HTTP-alt", product="Tomcat", version="9.0.31", demo=True),
        model.new_asset("TLS " + DEMO_HOST, "cert", "演示项目", host=DEMO_HOST, demo=True,
                        meta={"issuer": "Demo CA", "not_after": "2027-01-01", "days_left": 21}),
        model.new_asset("admin." + DEMO_HOST, "domain", "演示项目", host="admin." + DEMO_HOST, demo=True),
        model.new_asset("test." + DEMO_HOST, "domain", "演示项目", host="test." + DEMO_HOST, demo=True),
    ]


def seed(store, eng):
    """把演示资产、发现和运行记录写入空项目。"""
    findings = _findings()
    assets = _assets()
    store.merge_assets(eng, assets)
    store.merge_findings(eng, findings)
    runs = [
        ("native", "内置安全体检", "体检完成：发现 5 个问题，其中 2 个高风险项。"),
        ("whois", "Whois", "Whois 查询完成：域名剩余 328 天到期。"),
        ("dns", "dig / DNS", "DNS 查询完成：2 个 A 记录、1 个 MX、4 条 TXT。"),
        ("nmap", "Nmap", "Nmap 扫描完成：1 个主机、6 个开放端口、1 条发现。"),
        ("sqlmap", "sqlmap", "SQL 注入检测完成：确认 1 个注入参数。"),
        ("dirsearch", "dirsearch", "目录扫描完成：发现 23 个有效路径，其中 2 个敏感路径。"),
    ]
    for i, (tid, name, summary) in enumerate(runs, 1):
        store.add_run(eng, {
            "tool_id": tid, "tool_name": name, "target": DEMO_URL, "mode": "standard",
            "demo": True, "status": "done", "started_at": model.now_iso(),
            "ended_at": model.now_iso(), "command": "（演示数据）", "findings": 0,
            "assets": 0, "summary": summary, "seeded": True,
        })
    eng["notes"] = "演示项目：所有数据均为内置样例，不代表任何真实系统。"
    store.save(eng)
    return eng


DEMO_LINES = {
    "native": [
        "[*] SecPilot 内置体检启动",
        "[*] 目标：https://demo-shop.example.com/",
        "[*] 解析主机名……",
        "  → 203.0.113.42（文档保留地址）",
        "[*] 检查 33 个常用端口的连通性……",
        "  [open] 22/tcp   SSH",
        "  [open] 80/tcp   HTTP",
        "  [open] 443/tcp  HTTPS",
        "  [open] 3306/tcp MySQL",
        "  [open] 6379/tcp Redis",
        "  [open] 8080/tcp HTTP-alt",
        "[*] 请求 https://demo-shop.example.com/",
        "  → HTTP 200，0.21s，18432 字节，标题：DemoShop 商城",
        "    server: nginx/1.18.0",
        "    content-type: text/html; charset=utf-8",
        "[*] 检查 TLS 证书……",
        "  签发者：Demo CA；到期：2027-01-01；剩余 21 天；TLSv1.3",
        "[*] 检查常见敏感文件（只发 GET，不保存正文）……",
        "  [路径] 检查 /.git/HEAD",
        "  [!] 命中敏感路径 /.git/HEAD（HTTP 200）",
        "  [路径] 检查 /.env",
        "  [路径] 检查 /actuator/env",
        "[*] 检查响应头与 Cookie……",
        "  [!] 缺少 Content-Security-Policy",
        "  [!] 缺少 Strict-Transport-Security",
        "[*] 汇总结果……",
        "[*] 完成：新增 8 条发现、12 个资产（演示数据）",
    ],
    "whois": [
        "[*] 查询 demo-shop.example.com（whois.example.net）……",
        "Domain Name: DEMO-SHOP.EXAMPLE.COM",
        "Registrar: Example Registrar, Inc.",
        "Creation Date: 2021-05-18T02:11:09Z",
        "Registry Expiry Date: 2027-05-18T02:11:09Z",
        "Registrant Organization: Demo Commerce Ltd.",
        "Name Server: NS1.EXAMPLE.NET",
        "Name Server: NS2.EXAMPLE.NET",
        "Domain Status: clientTransferProhibited",
        "[*] 到期时间：2027-05-18，剩余 328 天",
        "[*] 完成（演示数据）",
    ],
    "dns": [
        "[*] 查询 demo-shop.example.com 的解析记录……",
        "A      203.0.113.42",
        "AAAA   2001:db8:2::42",
        "NS     ns1.example.net",
        "NS     ns2.example.net",
        "MX     10 mail.demo-shop.example.com",
        "TXT    \"v=spf1 include:_spf.example.net -all\"",
        "TXT    \"google-site-verification=demo\"",
        "DMARC  v=DMARC1; p=quarantine; rua=mailto:dmarc@example.com",
        "[*] 完成（演示数据）",
    ],
    "nmap": [
        "[*] Nmap 7.94 scan initiated (demo)",
        "Nmap scan report for demo-shop.example.com (203.0.113.42)",
        "Host is up (0.012s latency).",
        "Not shown: 994 filtered tcp ports",
        "PORT     STATE SERVICE  VERSION",
        "22/tcp   open  ssh      OpenSSH 7.4 (protocol 2.0)",
        "80/tcp   open  http     nginx 1.18.0",
        "443/tcp  open  ssl/http nginx 1.18.0",
        "3306/tcp open  mysql    MySQL 5.7.31",
        "6379/tcp open  redis    Redis 5.0.7",
        "8080/tcp open  http     Apache Tomcat 9.0.31",
        "Service detection performed. Please report any incorrect results.",
        "Nmap done: 1 IP address (1 host up) scanned in 34.21 seconds",
    ],
    "amass": [
        "[*] Amass 被动枚举（演示）",
        "[DNS] demo-shop.example.com",
        "[DNS] www.demo-shop.example.com",
        "[DNS] admin.demo-shop.example.com",
        "[DNS] test.demo-shop.example.com",
        "[DNS] api.demo-shop.example.com",
        "[*] 发现 5 个子域名，4 个为新增资产",
    ],
    "shodan": [
        "[*] 解析 demo-shop.example.com…… → 203.0.113.42",
        "[*] 请求 Shodan 主机信息（被动查询）……",
        "IP: 203.0.113.42",
        "Organization: Demo Commerce",
        "Hostnames: demo-shop.example.com, www.demo-shop.example.com",
        "Ports: 22, 80, 443, 3306, 6379, 8080",
        "Tags: e-commerce, nginx",
        "[!] 暴露服务：Redis 6379, MySQL 3306",
        "[*] 历史漏洞标记：1 个",
        "[*] 完成（演示数据）",
    ],
    "nmap_vuln": [
        "[*] 启动 Nmap NSE 漏洞检查（演示）",
        "PORT     STATE SERVICE",
        "443/tcp  open  ssl/http",
        "8080/tcp open  http",
        "| http-version: Apache Tomcat 9.0.31",
        "|_  VULNERABLE: 组件版本较旧，建议核对公开漏洞",
        "[*] 脚本执行完成：1 个命中，其余为 UNKNOWN",
    ],
    "xray": [
        "[*] Xray webscan 基础爬虫（演示）",
        "[*] 爬取 https://demo-shop.example.com/",
        "[*] 发现 18 个 URL，开始检测……",
        "[!] SQL 注入：/product?id=1 (boolean-based blind)",
        "[!] 反射型 XSS：/search?q=demo",
        "[*] 扫描完成：2 个漏洞，0 个风险误报",
    ],
    "sqlmap": [
        "[*] sqlmap 1.8.4 (demo)",
        "[*] testing connection to the target URL",
        "[*] testing if GET parameter 'id' is dynamic",
        "[+] GET parameter 'id' appears to be 'AND boolean-based blind' injectable",
        "Parameter: id (GET)",
        "    Type: boolean-based blind",
        "    Title: AND boolean-based blind - WHERE or HAVING clause",
        "    Payload: id=1 AND 1=1",
        "    Type: time-based blind",
        "    Title: MySQL >= 5.0.12 AND time-based blind",
        "    Payload: id=1 AND SLEEP(5)",
        "[*] back-end DBMS: MySQL >= 5.0.12",
        "[!] 已停止：SecPilot 安全模式不执行数据导出",
    ],
    "xsser": [
        "[*] XSSer 1.8 (demo)",
        "[*] Target: https://demo-shop.example.com/search?q=demo",
        "[*] Trying 12 payloads...",
        "[!] XSS found: q=<script>alert(1)</script>",
        "[*] Injection point: GET q",
        "[*] 完成：1 个疑似反射点",
    ],
    "dirsearch": [
        "[*] dirsearch 0.4.3 (demo)",
        "[*] Target: https://demo-shop.example.com/",
        "200 -  18KB - /index.html",
        "200 -   4KB - /login",
        "200 -   6KB - /admin/",
        "403 -   1KB - /server-status",
        "200 -   2KB - /.git/HEAD",
        "200 -   1KB - /robots.txt",
        "301 -    0B - /api -> /api/",
        "[*] 完成：23 个有效路径，2 个敏感路径",
    ],
    "gobuster": [
        "===============================================================",
        "Gobuster v3.6 (demo)",
        "===============================================================",
        "/admin                (Status: 200) [Size: 6012]",
        "/.git/HEAD            (Status: 200) [Size: 23]",
        "/login                (Status: 200) [Size: 4096]",
        "/api                  (Status: 301) [Size: 0]",
        "/robots.txt           (Status: 200) [Size: 92]",
        "===============================================================",
    ],
    "msf": [
        "[*] msfconsole 6.4 (demo)",
        "msf6 > use auxiliary/scanner/http/http_version",
        "msf6 auxiliary(scanner/http/http_version) > set RHOSTS demo-shop.example.com",
        "RHOSTS => demo-shop.example.com",
        "msf6 auxiliary(scanner/http/http_version) > run",
        "[+] http://demo-shop.example.com/ (Apache Tomcat 9.0.31)",
        "[*] Scanned 1 of 1 hosts (100% complete)",
        "[*] Auxiliary module execution completed",
        "[*] 未运行 exploit，未建立会话（演示）",
    ],
    "linpeas": [
        "[*] 读取 PEAS 输出（演示样例）……",
        "[-] SUID -rwsr-xr-x /usr/bin/find",
        "[-] sudo -l: (ALL) NOPASSWD: /usr/bin/systemctl",
        "[!] 发现 2 条提权线索",
        "[*] 完成：需要人工在隔离环境验证",
    ],
    "hydra": [
        "[*] Hydra v9.5 (demo)",
        "[*] Target: demo-shop.example.com:22",
        "[DATA] max 1 task per 1 server",
        "[22][ssh] host: demo-shop.example.com login: deploy password: D******9",
        "[*] 1 valid password found",
        "[!] 已停止（命中即停）；密码在报告中脱敏",
    ],
    "john": [
        "[*] John the Ripper (demo)",
        "Loaded 2 password hashes with 2 different salts",
        "Will run 4 OpenMP threads",
        "Press 'q' or Ctrl-C to abort",
        "deploy:D******9",
        "admin:A******3",
        "2 password hashes cracked, 0 left",
    ],
    "hashcat": [
        "[*] hashcat (v6.2.6) starting (demo)",
        "Hashmode: 0 - MD5",
        "Recovered........: 2/2 (100.00%) Digests",
        "[*] 结果已写入本地文件，报告中脱敏",
    ],
    "tcpdump": [
        "Capturing on 'Ethernet 2'",
        "1 packet captured",
        "2 packets captured",
        "3 packets captured",
        "200 packets captured",
        "200 packets received by filter",
        "0 packets dropped by kernel",
        "[*] 抓包文件：capture.pcapng（演示）",
    ],
    "bloodhound": [
        "[*] 解析 BloodHound JSON（演示样例）……",
        "对象数量：36",
        "用户：24，计算机：12",
        "[!] svc_sql 配置了 SPN（Kerberoastable）",
        "[!] test01 未启用预认证（AS-REP Roastable）",
        "[*] 完成：2 条高风险线索（本地分析，未连接域控）",
    ],
    "impacket": [
        "[*] Impacket GetNPUsers (demo)",
        "[-] Kerberos SessionError: KDC_ERR_C_PRINCIPAL_UNKNOWN",
        "[*] 尝试用户列表……",
        "test01@CORP.LOCAL:$krb5asrep$23$test01@CORP.LOCAL:******",
        "[*] 发现 1 个可 AS-REP Roast 的账号",
    ],
    "nessus": [
        "[*] 演示：Nessus 结果导入",
        "载入 example.nessus ...",
        "主机：demo-shop.example.com",
        "插件 51192：SSL 证书即将过期（Medium）",
        "插件 11219：Redis 未授权访问（High）",
        "完成：2 条发现（演示）",
    ],
    "openvas": [
        "[*] 演示：OpenVAS XML 导入",
        "解析 report.xml ...",
        "结果 1：Redis 未授权访问（High, QoD 90%）",
        "结果 2：TLS 证书过期（Medium, QoD 95%）",
        "完成：2 条发现（演示）",
    ],
    "awvs": [
        "[*] 演示：AWVS JSON 导入",
        "载入 awvs_export.json ...",
        "漏洞：SQL Injection（Critical）",
        "漏洞：Missing CSP（Low）",
        "完成：2 条发现（演示）",
    ],
    "burp": [
        "[*] 演示：Burp Scanner JSON 导入",
        "载入 burp_scan.json ...",
        "Issue: SQL injection (High)",
        "Issue: Cross-site scripting (Medium)",
        "完成：2 条发现（演示）",
    ],
}


def _result_for(tool):
    tid = tool["id"]
    all_findings = {f["title"]: f for f in _findings()}
    all_assets = {a["value"]: a for a in _assets()}
    mapping = {
        "native": (["Redis 端口 6379 对公网开放", "敏感文件可直接访问：/.git/HEAD",
                    "未配置内容安全策略（CSP）", "未启用 HSTS（Strict-Transport-Security）",
                    "TLS 证书将在 21 天后过期", "Server 响应头泄露版本号：nginx/1.18.0"],
                   [DEMO_HOST, DEMO_IP, DEMO_URL, DEMO_HOST + ":22", DEMO_HOST + ":80",
                    DEMO_HOST + ":443", DEMO_HOST + ":3306", DEMO_HOST + ":6379",
                    DEMO_HOST + ":8080", "TLS " + DEMO_HOST]),
        "whois": ([], [DEMO_HOST]),
        "dns": ([], [DEMO_HOST, DEMO_IP]),
        "nmap": (["Redis 端口 6379 对公网开放"],
                 [DEMO_HOST, DEMO_IP, DEMO_HOST + ":22", DEMO_HOST + ":80", DEMO_HOST + ":443",
                  DEMO_HOST + ":3306", DEMO_HOST + ":6379", DEMO_HOST + ":8080"]),
        "amass": ([], [DEMO_HOST, "admin." + DEMO_HOST, "test." + DEMO_HOST]),
        "shodan": (["Redis 端口 6379 对公网开放"], [DEMO_IP, DEMO_HOST + ":6379", DEMO_HOST + ":3306"]),
        "nmap_vuln": ([], [DEMO_HOST + ":8080"]),
        "xray": (["SQL 注入：商品详情参数 id", "反射型 XSS：搜索关键词参数 q"],
                 [DEMO_URL + "product?id=1", DEMO_URL + "search?q=demo"]),
        "sqlmap": (["SQL 注入：商品详情参数 id"], [DEMO_URL + "product?id=1"]),
        "xsser": (["反射型 XSS：搜索关键词参数 q"], [DEMO_URL + "search?q=demo"]),
        "dirsearch": (["敏感文件可直接访问：/.git/HEAD"], [DEMO_URL]),
        "gobuster": (["敏感文件可直接访问：/.git/HEAD"], [DEMO_URL]),
        "msf": ([], [DEMO_HOST, DEMO_HOST + ":8080"]),
        "hydra": (["演示：SSH 弱口令"], []),
        "john": (["演示：本地弱口令"], []),
        "hashcat": (["演示：本地弱口令"], []),
        "tcpdump": ([], []),
        "linpeas": (["SUID 可执行文件：/usr/bin/find", "sudo 允许无密码执行命令"], []),
        "bloodhound": (["服务账号可被 Kerberoasting：SVC_SQL",
                        "账号未启用预认证，可 AS-REP Roast：TEST01"], []),
        "impacket": (["账号可 AS-REP Roast：TEST01"], [DEMO_HOST]),
        "nessus": (["Redis 端口 6379 对公网开放", "TLS 证书将在 21 天后过期"], [DEMO_HOST]),
        "openvas": (["Redis 端口 6379 对公网开放", "TLS 证书将在 21 天后过期"], [DEMO_HOST]),
        "awvs": (["SQL 注入：商品详情参数 id", "未配置内容安全策略（CSP）"], [DEMO_URL]),
        "burp": (["SQL 注入：商品详情参数 id", "反射型 XSS：搜索关键词参数 q"], [DEMO_URL]),
    }
    titles, asset_values = mapping.get(tid, ([], []))
    findings = []
    for title in titles:
        if title in all_findings:
            findings.append(copy.deepcopy(all_findings[title]))
    assets = [copy.deepcopy(all_assets[v]) for v in asset_values if v in all_assets]
    # 演示专用的本地线索
    if tid == "linpeas":
        findings = [
            _f("SUID 可执行文件：/usr/bin/find", "medium", "本机", "PEAS 分析", "exploit",
               category="主机提权线索", confidence="线索", demo=True,
               evidence="-rwsr-xr-x 1 root root /usr/bin/find（演示样例）",
               what="find 带有 SUID 位，若版本支持 -exec，可能以 root 权限执行命令。",
               impact="拿到普通账号后可能直接提权到 root。",
               fix="移除 find 的 SUID 位，审计所有 SUID 程序。",
               verify="在隔离测试机执行 find . -exec id \\; 观察权限。", tags=["提权线索"]),
            _f("sudo 允许无密码执行 systemctl", "high", "本机", "PEAS 分析", "exploit",
               category="主机提权线索", confidence="线索", demo=True,
               evidence="(ALL) NOPASSWD: /usr/bin/systemctl（演示样例）",
               what="普通用户可以不输密码通过 sudo 调用 systemctl。",
               impact="可以通过创建或修改服务以 root 权限执行命令。",
               fix="收紧 sudoers，移除 NOPASSWD 和宽泛的 systemctl 权限。",
               verify="sudo -l 应不再显示 NOPASSWD。", tags=["提权线索"]),
        ]
    if tid == "bloodhound":
        findings = [
            _f("服务账号可被 Kerberoasting：SVC_SQL", "high", "SVC_SQL", "BloodHound 分析", "intel",
               category="域安全", confidence="线索", demo=True,
               evidence="hasspn=true（演示样例）",
               what="服务账号配置了 SPN，域用户可以请求其服务票据。",
               impact="可离线破解服务票据，获得账号口令。",
               fix="改用 gMSA，使用长随机口令。", verify="GetUserSPNs 复测。", tags=["Kerberoast"]),
            _f("账号未启用预认证，可 AS-REP Roast：TEST01", "high", "TEST01", "BloodHound 分析", "intel",
               category="域安全", confidence="线索", demo=True,
               evidence="dontreqpreauth=true（演示样例）",
               what="账号关闭了 Kerberos 预认证。", impact="无需凭据即可请求票据并离线破解。",
               fix="启用 Kerberos 预认证。", verify="GetNPUsers 复测。", tags=["AS-REP"]),
        ]
    if tid == "hydra":
        findings = [
            _f("SSH 弱口令：账号 deploy", "critical", DEMO_HOST, "Hydra", "creds",
               category="口令安全", confidence="确认", demo=True,
               evidence="服务 ssh，端口 22，账号 deploy，密码 D******9（演示样例，已脱敏）",
               what="SSH 账号使用了容易猜到的口令，Hydra 成功登录。",
               impact="攻击者可以直接登录服务器，读取或修改数据。",
               fix="立即修改为强随机口令，禁用密码登录，改用密钥 + MFA。",
               verify="新口令可登录，旧口令失败。", tags=["弱口令"]),
        ]
    if tid == "john" or tid == "hashcat":
        findings = [
            _f("弱口令（%s 恢复）：deploy" % ("John" if tid == "john" else "Hashcat"), "high",
               "本地哈希", "John" if tid == "john" else "Hashcat", "creds",
               category="口令安全", confidence="确认", demo=True,
               evidence="账号 deploy，口令 D******9（演示样例，已脱敏）",
               what="从本地哈希文件恢复出了账号口令。",
               impact="口令强度不足，拿到哈希后可离线破解。",
               fix="使用长随机口令 + MFA，采用慢哈希存储。",
               verify="更新口令后重新生成哈希测试。", tags=["弱口令"]),
        ]
    if tid == "impacket":
        findings = [
            _f("账号可 AS-REP Roast：TEST01", "high", DEMO_HOST, "Impacket", "intel",
               category="域安全", confidence="确认", demo=True,
               evidence="GetNPUsers 获取到 AS-REP 哈希（已脱敏，长度 184）。",
               what="账号关闭了 Kerberos 预认证。",
               impact="攻击者可离线破解票据，获得账号口令。",
               fix="启用预认证，使用强随机口令。", verify="复测 GetNPUsers。", tags=["AS-REP"]),
        ]
    if tid in ("nessus", "openvas", "awvs", "burp"):
        for f in findings:
            f["source_tool"] = tool["name"]
    summary = {
        "headline": "演示完成：本阶段展示的是内置样例数据，不对应任何真实系统。",
        "bullets": [
            "演示数据不会向目标发包，也不会计入正式风险指数。",
            "真实项目请先完成授权与范围设置，再运行工具。",
        ],
        "metrics": [
            {"label": "新增发现", "value": len(findings)},
            {"label": "新增资产", "value": len(assets)},
            {"label": "模式", "value": "演示"},
        ],
    }
    if tid == "whois":
        summary["headline"] = "Whois 演示：域名剩余 328 天到期。"
        summary["bullets"] = ["注册商：Example Registrar", "名称服务器：ns1/ns2.example.net"]
    if tid == "dns":
        summary["headline"] = "DNS 演示：A 记录 1 个、MX 1 个、TXT 3 条。"
        summary["bullets"] = ["SPF 与 DMARC 均已配置。", "邮件策略看起来是完整的。"]
    if tid == "nmap":
        summary["headline"] = "Nmap 演示：1 个主机、6 个开放端口。"
        summary["bullets"] = ["Redis 6379 直接暴露，是最高优先级。", "3306 MySQL 也应对公网关闭。"]
    if tid == "sqlmap":
        summary["headline"] = "SQL 注入演示：确认 1 个注入参数（critical）。"
    if tid == "dirsearch":
        summary["headline"] = "目录扫描演示：发现 23 个有效路径，2 个敏感路径。"
    if tid == "msf":
        summary["headline"] = "Metasploit 演示：只运行了版本检查，未执行 exploitation。"
    if tid == "tcpdump":
        summary["headline"] = "抓包演示：捕获 200 个数据包。"
        summary["bullets"] = ["真实抓包需要管理员权限。", "可用 Wireshark 打开 pcap 分析。"]
        summary["metrics"] = [{"label": "数据包", "value": 200}, {"label": "文件", "value": "capture.pcapng"}]
    return {"assets": assets, "findings": findings, "summary": summary,
            "demo": True, "warnings": ["以上为演示数据，不会写入正式风险指数。"]}


def run(job, tool, target, params):
    tid = tool["id"]
    if tid not in DEMO_LINES and tid not in ("nessus", "openvas", "awvs", "burp"):
        raise ValueError("该工具暂无演示数据。")
    lines = DEMO_LINES.get(tid) or [
        "[*] 演示模式：载入内置样例结果",
        "[*] 不会向真实目标发包",
    ]
    for line in lines:
        if job.cancelled:
            raise ValueError("任务已取消")
        job.emit(line, "stdout")
        time.sleep(0.025)
    result = _result_for(tool)
    job.emit("演示任务结束（未向真实目标发包）。", "system")
    return result
