# -*- coding: utf-8 -*-
"""工具注册表：26 个工具的定位、风险等级、检测方式、参数与白话说明。

设计原则：
1. 只用清单里的成熟工具，不重复造轮子；
2. 每个工具都告诉用户「它做什么、结果怎么看、下一步做什么」；
3. 有风险的动作分级：低影响 / 主动探测 / 敏感操作 / 仅指导；
4. 商用扫描器支持结果导入，开源 CLI 工具直接调用。
"""
import copy
import shutil

from . import config

STAGES = [
    {
        "id": "overview", "num": 0, "name": "总览", "short": "总览",
        "icon": "dashboard",
        "title": "项目总览",
        "subtitle": "先看结论，再决定下一步",
        "intro": "这里汇总本次授权测试的范围、风险指数和关键发现。",
    },
    {
        "id": "recon", "num": 1, "name": "信息收集", "short": "信息收集",
        "icon": "radar",
        "title": "第 1 步 · 信息收集",
        "subtitle": "先弄清楚目标长什么样",
        "intro": "查域名、看端口、识别服务。这个阶段只做低影响探测，不尝试入侵。",
    },
    {
        "id": "vuln", "num": 2, "name": "漏洞扫描", "short": "漏洞扫描",
        "icon": "scan",
        "title": "第 2 步 · 漏洞扫描",
        "subtitle": "把可能的弱点找出来",
        "intro": "用 Nmap 脚本或商用扫描器的结果，定位可能的漏洞；扫描结果需要人工复核。",
    },
    {
        "id": "web", "num": 3, "name": "Web 测试", "short": "Web 测试",
        "icon": "globe",
        "title": "第 3 步 · Web 测试",
        "subtitle": "检查网站最常见的几类问题",
        "intro": "目录、注入、跨站脚本——只做验证性测试，不导出数据、不上传后门。",
    },
    {
        "id": "exploit", "num": 4, "name": "验证与提权", "short": "验证提权",
        "icon": "terminal",
        "title": "第 4 步 · 验证与提权",
        "subtitle": "确认问题真的可利用，并评估影响",
        "intro": "这一步最敏感。默认只做「检查」不做「利用」，且必须逐项确认授权。",
    },
    {
        "id": "creds", "num": 5, "name": "口令安全", "short": "口令安全",
        "icon": "key",
        "title": "第 5 步 · 口令安全",
        "subtitle": "弱口令是最常见、也最危险的入口",
        "intro": "只对授权目标做小范围、限速的口令测试；密码一律脱敏保存。",
    },
    {
        "id": "intel", "num": 6, "name": "流量与内网", "short": "流量内网",
        "icon": "network",
        "title": "第 6 步 · 流量与内网",
        "subtitle": "看流量，理清域内关系",
        "intro": "抓包、域内信息梳理。多数操作需要本机管理员权限或域内凭据。",
    },
    {
        "id": "report", "num": 7, "name": "报告", "short": "报告",
        "icon": "report",
        "title": "第 7 步 · 报告",
        "subtitle": "把过程变成可以交付的结论",
        "intro": "自动汇总范围内的资产、发现、证据和修复建议，可导出 HTML / Word / Markdown。",
    },
]


def _f(key, label, ftype="text", **kw):
    d = {"key": key, "label": label, "type": ftype}
    d.update(kw)
    return d


def _t(**kw):
    return kw


TOOLS = [
    _t(
        id="native", name="内置安全体检", cn="SecPilot Check", short="体检", stage="recon",
        tagline="不用装任何工具，先把最明显的问题查一遍",
        desc="SecPilot 自带的安全基线检查：端口暴露、HTTP 安全响应头、TLS 证书、常见敏感文件。全部是低影响请求，适合第一次接触目标时使用。",
        what="连接目标常用端口，读取网页响应头与证书信息，并检查少量常见敏感路径（如 .git/HEAD、.env）。它不会尝试登录、注入或修改任何内容。",
        reading="先看「严重/高危」：数据库、Redis、Docker 等管理端口是否直接暴露；敏感文件是否可下载；证书是否过期。没有发现问题不代表绝对安全，只代表这些基础项通过了。",
        next="如果发现暴露的服务，先确认是否真的需要公网访问；Web 站点建议继续做目录扫描与注入验证。",
        risk="safe", risk_label="低影响", min_mode="quick", mode="native",
        binary=[], builtin=True, demo=True, scope_required=True,
        target_kind="any", target_label="要体检的网站或主机",
        fields=[
            _f("profile", "体检内容", "select", default="full", options=[
                {"value": "full", "label": "标准体检（端口 + Web + 敏感文件）"},
                {"value": "web", "label": "只看 Web：响应头、证书、页面"},
                {"value": "ports", "label": "只看端口暴露"},
            ]),
            _f("ports", "端口范围", "select", default="top", options=[
                {"value": "top", "label": "常用 33 个端口（快）"},
                {"value": "extended", "label": "扩展 67 个端口（稍慢）"},
            ], help="只做 TCP 连接测试，不发送漏洞利用载荷。"),
        ],
        install={"note": "无需安装，随 SecPilot 提供。", "url": ""},
        timeout=180, icon_color="#22d3ee",
        reading_tips=["端口暴露不等于一定有漏洞，但数据库/缓存/Docker 端口暴露风险很高。",
                      "缺少安全响应头属于配置问题，通常低危，但会影响纵深防御。",
                      "敏感文件能直接下载是实打实的高危问题，应立即处理。"],
    ),
    _t(
        id="whois", name="Whois", cn="域名注册信息", short="WHO", stage="recon",
        tagline="查域名是谁的、什么时候过期",
        desc="通过 Whois 协议查询域名的注册商、注册时间、到期时间和名称服务器。",
        what="连接到域名对应的 Whois 服务器，读取公开的注册信息。不会接触目标网站本身。",
        reading="重点看「到期时间」是否临近、「注册商/组织」是否与客户一致、「名称服务器」是否指向预期服务商。隐私保护开启时，注册人信息会显示为 REDACTED。",
        next="到期时间临近的域名存在被抢注风险；名称服务器异常可能意味着 DNS 被接管。",
        risk="safe", risk_label="公开信息", min_mode="quick", mode="native",
        binary=[], builtin=True, demo=True, scope_required=True,
        target_kind="domain", target_label="要查询的域名",
        fields=[],
        install={"note": "无需安装，内置 Whois 客户端。", "url": ""},
        timeout=45, icon_color="#38bdf8",
        reading_tips=["Whois 信息是公开的，查询本身不会惊动目标。",
                      "很多域名开启了隐私保护，看不到真实注册人，这是正常现象。"],
    ),
    _t(
        id="dns", name="dig / DNS", cn="DNS 记录", short="DNS", stage="recon",
        tagline="看域名的 A、MX、TXT、NS 记录",
        desc="查询域名解析记录，检查邮件安全策略（SPF/DMARC）和域名基础设施。",
        what="通过系统解析器和 nslookup 查询 A/AAAA、MX、TXT、NS 记录。Windows 下无需安装 dig。",
        reading="A/AAAA 是网站地址；MX 是邮件服务器；TXT 里常有 SPF、DMARC、站点验证信息。没有 SPF 或 DMARC 的域名容易被伪造发信。",
        next="如果邮件策略缺失，建议补 SPF 与 DMARC；如果发现陌生子域解析，继续用 Amass 做资产测绘。",
        risk="safe", risk_label="公开信息", min_mode="quick", mode="native",
        binary=[], builtin=True, demo=True, scope_required=True,
        target_kind="domain", target_label="要查询的域名",
        fields=[],
        install={"note": "无需安装，内置 DNS 查询。", "url": ""},
        timeout=45, icon_color="#60a5fa",
        reading_tips=["DNS 查询是公开行为，不会对目标服务器造成压力。",
                      "SPF/DMARC 缺失属于邮件安全配置问题，不等于网站有漏洞。"],
    ),
    _t(
        id="nmap", name="Nmap", cn="端口与服务识别", short="NMAP", stage="recon",
        tagline="网络探测的事实标准",
        desc="扫描目标开放的 TCP 端口，识别运行的服务和版本，为后续测试提供准确的攻击面清单。",
        what="向目标端口发起 TCP 连接（-sT，无需管理员权限），读取服务标识，输出结构化结果。默认只扫 Top 100 端口，节奏为 T3。",
        reading="开放端口越多，暴露面越大；重点看数据库、远程管理、缓存服务是否直接对外。版本号可用于判断是否存在已知漏洞，但需要进一步验证。",
        next="把开放的服务加入资产清单；对 Web 端口继续做目录扫描，对数据库端口检查是否真的需要公网访问。",
        risk="active", risk_label="主动探测", min_mode="standard", mode="cli",
        binary=["nmap"], builtin=False, demo=True, scope_required=True,
        target_kind="host", target_label="扫描目标（域名 / IP / 网段）",
        fields=[
            _f("scan", "扫描深度", "select", default="top100", options=[
                {"value": "top100", "label": "Top 100 端口 + 服务识别（推荐）"},
                {"value": "top1000", "label": "Top 1000 端口（更全，较慢）"},
                {"value": "custom", "label": "自定义端口"},
            ]),
            _f("ports", "自定义端口", "text", placeholder="例如 22,80,443,8000-8100", help="仅在「自定义端口」时生效。"),
        ],
        install={"windows": "下载安装包，安装时勾选 Npcap（可选）。", "kali": "sudo apt install nmap",
                 "url": "https://nmap.org/download.html"},
        timeout=420, icon_color="#34d399",
        reading_tips=["-sT 是普通 TCP 连接扫描，比 SYN 扫描更容易被日志记录，但不需要管理员权限。",
                      "服务版本是「识别」结果，不是漏洞结论；版本号需要人工核对。",
                      "扫描网段会耗时较长，请确保在授权窗口内。"],
    ),
    _t(
        id="amass", name="Amass", cn="子域名与资产测绘", short="AMS", stage="recon",
        tagline="找出那些你忘了的子域名",
        desc="OWASP 出品的资产测绘工具，通过被动数据源发现子域名和关联资产。",
        what="调用 Amass 的被动模式，从公开数据源收集与目标域名相关的子域名。不会对子域名发起主动扫描。",
        reading="新出现的子域名往往是测试环境、旧系统或第三方托管服务，安全投入通常较少。确认子域名归属后再测试，共享 CDN 或其他租户资产不在范围内。",
        next="把确认归属的子域名补充进授权范围，再逐个做基础体检。",
        risk="safe", risk_label="被动收集", min_mode="quick", mode="cli",
        binary=["amass"], builtin=False, demo=True, scope_required=True,
        target_kind="domain", target_label="要测绘的根域名",
        fields=[],
        install={"windows": "从 GitHub Releases 下载 Windows 版本并加入 PATH。", "kali": "sudo apt install amass",
                 "url": "https://github.com/owasp-amass/amass"},
        timeout=240, icon_color="#a78bfa",
        reading_tips=["被动模式不会直接请求目标，只查公开数据源。",
                      "发现的子域名可能已经过期或不属于客户，测试前要逐一确认。"],
    ),
    _t(
        id="shodan", name="Shodan", cn="网络空间搜索", short="SHO", stage="recon",
        tagline="不用碰目标，也能看到它暴露了什么",
        desc="全球联网设备搜索引擎。可以查看目标 IP 的开放端口、服务标题、证书和历史暴露记录。",
        what="通过 Shodan API 查询目标 IP 的公开索引信息。这是被动查询，不会向目标发包。需要配置 API Key。",
        reading="Shodan 的数据可能有延迟，端口列表不一定和当前一致；但它能发现你从外部扫不到的历史服务。重点关注数据库、远程桌面、工控协议。",
        next="用 Nmap 对 Shodan 显示的端口做一次实时复核，确认是否仍然开放。",
        risk="safe", risk_label="被动查询", min_mode="quick", mode="api",
        binary=[], builtin=False, demo=True, scope_required=True,
        api_keys=["shodan_key"], api_label="Shodan API Key",
        target_kind="any", target_label="要查询的 IP 或域名",
        fields=[],
        install={"note": "注册 Shodan 账号获取 API Key，在「设置」中填写。", "url": "https://account.shodan.io/"},
        timeout=60, icon_color="#f59e0b",
        reading_tips=["Shodan 是第三方历史数据，不是实时扫描结果。",
                      "查询本身不会向目标发送流量，但 API 调用有次数限制。"],
    ),
    _t(
        id="nmap_vuln", name="Nmap NSE 漏洞脚本", cn="NSE 漏洞检查", short="NSE", stage="vuln",
        tagline="用 Nmap 的脚本引擎做一次轻量漏洞检查",
        desc="调用 Nmap 的 NSE 漏洞脚本，对已知服务做模式匹配式检查。",
        what="在已发现的服务端口上运行 Nmap 的 vuln 脚本集，报告脚本判定为「可能存在」的问题。不会执行利用代码。",
        reading="NSE 的结论是「可能」，不是「已利用」。看到 VULNERABLE 需要人工复核版本、配置和实际影响；看到 ERROR/UNKNOWN 不代表安全。",
        next="对确认的问题做最小化验证（例如读取版本、比对补丁），不要直接上利用工具。",
        risk="active", risk_label="主动探测", min_mode="standard", mode="cli",
        binary=["nmap"], builtin=False, demo=True, scope_required=True,
        target_kind="host", target_label="要检查的主机",
        fields=[
            _f("ports", "检查端口", "text", default="21,22,25,80,443,445,3306,3389,5432,6379,8080,8443",
               help="留空则使用 Nmap 的 Top 100 端口。"),
            _f("script_set", "脚本集", "select", default="vuln", options=[
                {"value": "vuln", "label": "vuln（漏洞检查，推荐）"},
                {"value": "safe", "label": "safe（更温和，误报少）"},
            ]),
        ],
        install={"windows": "随 Nmap 安装。", "kali": "sudo apt install nmap",
                 "url": "https://nmap.org/book/nse.html"},
        timeout=900, icon_color="#fbbf24",
        reading_tips=["vuln 脚本数量多、耗时长，建议只对确认开放的服务端口运行。",
                      "脚本输出里的 CVE 编号只说明「检测逻辑匹配」，仍需人工确认。"],
    ),
    _t(
        id="nessus", name="Nessus", cn="商用综合漏洞扫描", short="NES", stage="vuln",
        tagline=" commercial 扫描器的结果，可以直接拖进来",
        desc="Tenable Nessus 是成熟的商用漏洞扫描器。SecPilot 读取它导出的 .nessus 结果，统一成中文发现。",
        what="在 Nessus 中完成扫描后，导出 .nessus 文件，在 SecPilot 中导入。系统会解析插件名称、严重级别、CVE、证据和修复建议。",
        reading="Nessus 的严重级别可以作为参考，但仍要结合业务判断。重点看可利用性强、暴露在公网、且有明确修复方案的问题。",
        next="按严重级别排修复顺序；修复后用同一策略复扫，确认问题关闭。",
        risk="import", risk_label="结果导入", min_mode="standard", mode="import",
        binary=[], builtin=False, demo=True, scope_required=True,
        target_kind="any", target_label="这批结果对应的目标",
        fields=[],
        import_formats=["nessus"], import_label="导入 .nessus 结果",
        install={"note": "需单独购买/部署 Nessus。在 Nessus 中导出 .nessus 文件即可接入。",
                 "url": "https://www.tenable.com/products/nessus"},
        timeout=120, icon_color="#f472b6",
        reading_tips=["导入的是扫描器已经跑完的结果，SecPilot 不会重新扫描。",
                      "商用扫描器也会有误报，报告里保留原始插件名和证据供复核。"],
    ),
    _t(
        id="openvas", name="OpenVAS", cn="开源漏洞扫描", short="OV", stage="vuln",
        tagline="开源扫描器的 XML 结果，统一进报告",
        desc="Greenbone OpenVAS 是开源漏洞扫描器。SecPilot 导入其 XML 报告并转换为中文发现。",
        what="在 Greenbone 中导出 XML 报告，导入 SecPilot。解析每个结果的名称、严重度、主机、端口和描述。",
        reading="OpenVAS 的 severity 是 CVSS 分数，0 为信息、4-7 中危、7-9 高危、9+ 严重。QoD（检测质量）低于 70% 的结果要谨慎采信。",
        next="优先处理 QoD 高、可利用性强的结果；对误报标记后从报告中排除。",
        risk="import", risk_label="结果导入", min_mode="standard", mode="import",
        binary=[], builtin=False, demo=True, scope_required=True,
        target_kind="any", target_label="这批结果对应的目标",
        fields=[],
        import_formats=["openvas"], import_label="导入 OpenVAS XML",
        install={"note": "使用 Greenbone/OpenVAS 扫描后导出 XML 报告。", "url": "https://www.openvas.org/"},
        timeout=120, icon_color="#4ade80",
        reading_tips=["XML 报告可能很大，导入时只保留与授权范围相关的目标。",
                      "QoD 低的检测结果建议人工复核后再写进报告。"],
    ),
    _t(
        id="xray", name="Xray", cn="国产 Web 漏洞扫描", short="XRAY", stage="vuln",
        tagline="长亭出品的 Web 漏洞扫描器",
        desc="Xray 是常用的国产 Web 漏洞扫描器，支持爬虫扫描和被动代理模式。",
        what="以基础爬虫模式扫描授权 URL，检测 SQL 注入、XSS、命令注入、SSRF 等 Web 漏洞。输出结构化结果。",
        reading="Xray 的漏洞等级和类型比较清晰，但爬虫覆盖有限；登录后的页面需要配置 Cookie 或使用被动代理。",
        next="对高危结果做最小化复现；登录态业务建议用浏览器代理模式，人工走一遍业务流程。",
        risk="active", risk_label="主动扫描", min_mode="standard", mode="cli",
        binary=["xray"], builtin=False, demo=True, scope_required=True,
        target_kind="url", target_label="要扫描的 Web 地址",
        fields=[
            _f("cookie", "Cookie（可选）", "text", placeholder="登录态 Cookie，只在本机使用"),
        ],
        install={"windows": "从 GitHub Releases 下载 xray_windows_amd64.exe，重命名为 xray.exe 并加入 PATH。",
                 "kali": "从 GitHub Releases 下载对应版本。",
                 "url": "https://github.com/chaitin/xray"},
        timeout=900, icon_color="#22d3ee",
        reading_tips=["爬虫扫描只覆盖能点到的页面，登录后的功能需要额外配置。",
                      "SQL 注入、命令执行类结果优先复核，XSS 需结合业务场景判断。"],
    ),
    _t(
        id="awvs", name="AWVS", cn="Acunetix Web 扫描", short="AWVS", stage="vuln",
        tagline="商用 Web 扫描器的结果接入",
        desc="Acunetix（AWVS）是商用 Web 应用漏洞扫描器。SecPilot 导入其 JSON 导出结果。",
        what="在 AWVS 中完成扫描并导出 JSON，导入 SecPilot 后按严重度、漏洞类型和目标统一展示。",
        reading="AWVS 对 Web 漏洞覆盖较好，但同样存在误报；重点关注有明确请求/响应证据的条目。",
        next="对高危问题做手工复现，修复后重新扫描确认。",
        risk="import", risk_label="结果导入", min_mode="standard", mode="import",
        binary=[], builtin=False, demo=True, scope_required=True,
        target_kind="any", target_label="这批结果对应的目标",
        fields=[],
        import_formats=["awvs"], import_label="导入 AWVS JSON",
        install={"note": "需单独购买/部署 AWVS。导出扫描结果为 JSON 后导入。",
                 "url": "https://www.acunetix.com/"},
        timeout=120, icon_color="#fb7185",
        reading_tips=["导入的是既有扫描结果，不会重新发起请求。",
                      "报告会保留原始漏洞名和受影响 URL，方便回查。"],
    ),
    _t(
        id="burp", name="Burp Suite", cn="Web 抓包与扫描", short="BURP", stage="web",
        tagline="Web 测试的核心工作台",
        desc="PortSwigger 出品的 Web 安全测试平台。SecPilot 支持导入 Burp Scanner 的 JSON 结果，并给出代理配置指引。",
        what="在 Burp 中完成抓包、改包和扫描后，导出 JSON 结果导入 SecPilot；也可以在「工具说明」中查看如何把浏览器代理到 Burp。",
        reading="Burp 的价值在于人工判断请求与响应。导入的扫描结果要结合 Repeater 中的实际复现来确认。",
        next="登录态、越权、业务逻辑类问题，建议在 Burp 中手工验证后，把结论补进报告。",
        risk="import", risk_label="结果导入 / 手工", min_mode="quick", mode="import",
        binary=[], builtin=False, demo=True, scope_required=True,
        target_kind="any", target_label="这批结果对应的目标",
        fields=[],
        import_formats=["burp"], import_label="导入 Burp JSON",
        install={"windows": "从 PortSwigger 官网下载 Community 或 Professional 版。",
                 "kali": "Kali 通常预装。", "url": "https://portswigger.net/burp"},
        timeout=120, icon_color="#f97316",
        reading_tips=["Community 版没有自动扫描，但抓包、重放完全够用。",
                      "导入的是扫描结果；手工测试的结论可以在报告页补充备注。"],
    ),
    _t(
        id="sqlmap", name="sqlmap", cn="SQL 注入检测", short="SQL", stage="web",
        tagline="SQL 注入检测的事实标准",
        desc="自动化 SQL 注入检测工具。SecPilot 只使用低风险、只读的检测参数，禁止导出数据。",
        what="对带参数的 URL 做布尔/时间/报错等注入检测，确认参数是否存在注入点。固定使用 --risk=1 --level=1~2、--batch、--smart，不执行 --dump、--os-shell 等动作。",
        reading="“parameter X is vulnerable”表示确认存在注入；会给出注入类型、DBMS 和 payload。没有注入不代表绝对安全，可能需要登录态或更多参数。",
        next="确认注入后，评估可访问的数据范围，但不要批量导出；修复建议优先使用参数化查询。",
        risk="active", risk_label="主动验证", min_mode="standard", mode="cli",
        binary=["sqlmap", "sqlmap.py"], builtin=False, demo=True, scope_required=True,
        target_kind="url", target_label="带参数的 URL",
        fields=[
            _f("level", "检测级别", "select", default="1", options=[
                {"value": "1", "label": "1 · 快速（推荐）"},
                {"value": "2", "label": "2 · 更全面（较慢）"},
            ]),
            _f("data", "POST 数据（可选）", "text", placeholder="例如 username=admin&password=1"),
            _f("cookie", "Cookie（可选）", "text", placeholder="登录态 Cookie，只在本机使用"),
        ],
        install={"windows": "安装 Python 后执行 pip install sqlmap，或下载源码后把目录加入 PATH。",
                 "kali": "Kali 预装。", "url": "https://sqlmap.org/"},
        timeout=420, icon_color="#ef4444",
        reading_tips=["SecPilot 禁用了数据导出和系统命令执行，只做注入存在性验证。",
                      "时间盲注检测会变慢，属于正常现象。",
                      "登录后的接口需要提供 Cookie 或 POST 数据。"],
    ),
    _t(
        id="xsser", name="XSSer", cn="XSS 漏洞测试", short="XSS", stage="web",
        tagline="跨站脚本的自动化检查",
        desc="开源的 XSS 检测工具，自动尝试常见的反射型跨站脚本 payload。",
        what="对目标 URL 的参数注入测试 payload，观察响应中是否原样反射。只做反射型检查，不涉及存储型。",
        reading="报告中的 “XSS” 表示 payload 在响应中出现；需要人工在浏览器确认是否可执行（编码、CSP、上下文都会影响）。",
        next="在浏览器中复现，确认弹窗或脚本执行；修复优先做输出编码和 CSP。",
        risk="active", risk_label="主动验证", min_mode="standard", mode="cli",
        binary=["xsser"], builtin=False, demo=True, scope_required=True,
        target_kind="url", target_label="要测试的 URL",
        fields=[],
        install={"windows": "建议在 Kali/WSL 中使用。", "kali": "sudo apt install xsser",
                 "url": "https://github.com/epsylon/xsser"},
        timeout=300, icon_color="#eab308",
        reading_tips=["反射不等于可执行；浏览器实际执行才算确认。",
                      "存储型 XSS 需要登录后提交内容，自动化工具覆盖不到。"],
    ),
    _t(
        id="dirsearch", name="dirsearch", cn="目录与路径扫描", short="DIR", stage="web",
        tagline="找出那些没有链接指向的页面",
        desc="基于字典的 Web 路径扫描器，发现后台、备份、接口文档等隐藏入口。",
        what="用内置的常用路径字典请求目标站点，按状态码和响应大小筛选有效路径。默认线程数较低，避免影响业务。",
        reading="200 是可直接访问；403 是存在但禁止访问；301/302 是跳转。备份文件、.git、管理后台、接口文档属于高价值目标。",
        next="对发现的后台尝试正常登录流程（需授权）；对备份文件确认内容后立即报告。",
        risk="active", risk_label="主动扫描", min_mode="standard", mode="cli",
        binary=["dirsearch", "dirsearch.py"], builtin=False, demo=True, scope_required=True,
        target_kind="url", target_label="要扫描的 Web 地址",
        fields=[
            _f("extensions", "文件扩展名", "text", default="php,asp,aspx,jsp,html,js,txt,zip,bak",
               help="用逗号分隔。"),
            _f("threads", "并发线程", "number", default=8, min=1, max=16,
               help="线程越高越快，也越容易被 WAF 拦截。"),
        ],
        install={"windows": "pip install dirsearch 或下载源码。", "kali": "sudo apt install dirsearch",
                 "url": "https://github.com/maurosoria/dirsearch"},
        timeout=420, icon_color="#818cf8",
        reading_tips=["403 不代表安全，可能只是当前路径被禁止访问。",
                      "响应大小可以帮你区分真实页面和自定义 404。",
                      "高并发会触发 WAF 或影响业务，默认值已经比较保守。"],
    ),
    _t(
        id="gobuster", name="gobuster", cn="目录与 DNS 爆破", short="GOB", stage="web",
        tagline="Go 写的高性能路径扫描器",
        desc="用字典快速枚举 Web 目录或 DNS 子域名。",
        what="以目录模式请求目标站点，输出状态码、大小和跳转地址。使用 SecPilot 自带的精简字典，避免上来就跑大字典。",
        reading="与 dirsearch 类似：200/403/301 都值得看。注意区分软 404（所有路径都返回 200）。",
        next="把有价值的路径加入手工测试清单；对后台页面做登录与权限测试。",
        risk="active", risk_label="主动扫描", min_mode="standard", mode="cli",
        binary=["gobuster"], builtin=False, demo=True, scope_required=True,
        target_kind="url", target_label="要扫描的 Web 地址",
        fields=[
            _f("threads", "并发线程", "number", default=8, min=1, max=16),
            _f("wordlist", "字典路径（可选）", "text", placeholder="留空使用 SecPilot 自带字典"),
        ],
        install={"windows": "从 GitHub Releases 下载 gobuster.exe 并加入 PATH。", "kali": "sudo apt install gobuster",
                 "url": "https://github.com/OJ/gobuster"},
        timeout=420, icon_color="#2dd4bf",
        reading_tips=["扫描前确认目标没有针对高频请求的封禁策略。",
                      "自带字典约一百条，适合快速摸底，不适合替代完整字典。"],
    ),
    _t(
        id="msf", name="Metasploit", cn="漏洞验证框架", short="MSF", stage="exploit",
        tagline="只做「检查」，不做「利用」",
        desc="Metasploit 是最常用的漏洞验证框架。SecPilot 只调用安全的 auxiliary 扫描模块和 check 动作，不发送 payload。",
        what="通过 msfconsole 资源脚本运行服务版本识别类 auxiliary 模块，确认目标服务类型与版本。不会执行 exploit、不会建立会话。",
        reading="模块输出里的 “vulnerable” 也需要人工复核；版本识别结果可以和公开漏洞库比对，但不要仅凭版本号下结论。",
        next="确认漏洞存在后，评估业务影响；利用动作必须在客户书面授权和变更窗口内，由人工执行。",
        risk="sensitive", risk_label="敏感操作", min_mode="deep", mode="cli",
        binary=["msfconsole"], builtin=False, demo=True, scope_required=True,
        target_kind="host", target_label="要检查的主机",
        fields=[
            _f("module", "检查模块", "select", default="auxiliary/scanner/http/http_version", options=[
                {"value": "auxiliary/scanner/http/http_version", "label": "HTTP 服务版本"},
                {"value": "auxiliary/scanner/ssh/ssh_version", "label": "SSH 服务版本"},
                {"value": "auxiliary/scanner/smb/smb_version", "label": "SMB 服务版本"},
                {"value": "auxiliary/scanner/mysql/mysql_version", "label": "MySQL 服务版本"},
                {"value": "auxiliary/scanner/ftp/ftp_version", "label": "FTP 服务版本"},
                {"value": "auxiliary/scanner/portscan/tcp", "label": "TCP 端口扫描"},
            ]),
            _f("port", "端口（可选）", "number", placeholder="留空使用模块默认端口"),
        ],
        install={"windows": "建议在 Kali/WSL 中安装。", "kali": "Kali 预装。",
                 "url": "https://www.metasploit.com/"},
        timeout=300, icon_color="#f43f5e",
        reading_tips=["SecPilot 不调用 exploit 模块，也不会生成 payload。",
                      "版本识别是后续漏洞判断的输入，不是漏洞结论。",
                      "任何利用行为都必须有明确书面授权和回滚方案。"],
    ),
    _t(
        id="cobaltstrike", name="Cobalt Strike", cn="商业后渗透平台", short="CS", stage="exploit",
        tagline="商业授权工具，只提供合规使用指引",
        desc="Cobalt Strike 是商业化的对手模拟与后渗透平台，需要购买授权。SecPilot 不自动调用，也不提供破解或绕过授权的能力。",
        what="本工具卡片只说明它在授权红队项目中的定位、使用前提和记录要求。请通过官方渠道购买授权，并在隔离环境中使用。",
        reading="Cobalt Strike 的 beacon 日志和团队服务器记录属于高敏感数据，应按客户要求加密保存、限期销毁。",
        next="如果项目需要后渗透，先确认合同允许、目标范围明确、有应急联系人，再由持证人员操作。",
        risk="manual", risk_label="仅指导", min_mode="deep", mode="manual",
        binary=[], builtin=False, demo=False, scope_required=True,
        target_kind="none", target_label="",
        fields=[],
        install={"note": "必须通过官方渠道购买商业授权；SecPilot 不提供下载或破解。",
                 "url": "https://www.cobaltstrike.com/"},
        timeout=0, icon_color="#dc2626",
        reading_tips=["未授权的后渗透操作可能触犯法律。",
                      "SecPilot 不会执行任何 Cobalt Strike 命令。"],
    ),
    _t(
        id="linpeas", name="LinPEAS / WinPEAS", cn="主机提权线索分析", short="PEAS", stage="exploit",
        tagline="把提权脚本的输出粘进来，自动标出线索",
        desc="PEASS-ng 系列脚本用于在已获得权限的主机上收集提权线索。SecPilot 不远程执行脚本，只分析你粘贴回来的文本。",
        what="识别 SUID、sudo 配置、可写服务、计划任务、凭据痕迹等常见提权线索，并给出验证建议。所有结论都标注为「线索」，需要人工确认。",
        reading="红色行通常是脚本认为的高风险项，但不等于可直接提权。重点看：SUID 程序是否能执行命令、sudo 是否允许无密码运行、服务路径是否可写。",
        next="在测试机上逐条验证，不要在客户生产环境直接尝试提权；把确认的路径和影响写进报告。",
        risk="safe", risk_label="本地分析", min_mode="standard", mode="local",
        binary=[], builtin=True, demo=True, scope_required=False,
        target_kind="local", target_label="",
        fields=[
            _f("os", "系统类型", "select", default="auto", options=[
                {"value": "auto", "label": "自动识别"},
                {"value": "linux", "label": "Linux（LinPEAS）"},
                {"value": "windows", "label": "Windows（WinPEAS）"},
            ]),
            _f("paste", "粘贴 PEAS 输出", "textarea", required=True, rows=12,
               placeholder="把 linpeas.sh 或 winPEAS 的终端输出粘贴到这里……",
               help="只在本机分析，不会上传到任何服务器。"),
        ],
        install={"note": "脚本从 PEASS-ng 官方仓库获取；SecPilot 只做本地文本分析。",
                 "url": "https://github.com/peass-ng/PEASS-ng"},
        timeout=60, icon_color="#fb923c",
        reading_tips=["提权脚本的输出量大，先看红色/高亮行。",
                      "任何「可能」都需要在隔离环境验证，不要直接打生产。"],
    ),
    _t(
        id="hydra", name="Hydra", cn="协议口令测试", short="HYD", stage="creds",
        tagline="限速、小范围的弱口令验证",
        desc="支持 SSH、FTP、RDP、HTTP 等协议的登录测试工具。SecPilot 强制限速、限制线程，并要求逐项确认授权。",
        what="用你提供的用户名和密码列表，对授权目标的指定服务做小范围登录尝试。默认单线程、失败即停，避免锁定账号。",
        reading="出现 login/password 表示命中。报告中的密码会自动脱敏，只保留首尾字符。命中后应立即通知客户，不要继续扩大测试。",
        next="协助客户修改弱口令、启用多因素认证；检查是否有异常登录日志。",
        risk="restricted", risk_label="敏感操作", min_mode="deep", mode="cli",
        binary=["hydra"], builtin=False, demo=True, scope_required=True,
        target_kind="host", target_label="登录服务所在主机",
        fields=[
            _f("service", "协议", "select", default="ssh", options=[
                {"value": "ssh", "label": "SSH"},
                {"value": "ftp", "label": "FTP"},
                {"value": "rdp", "label": "RDP"},
                {"value": "http-get", "label": "HTTP 基本认证"},
                {"value": "https-get", "label": "HTTPS 基本认证"},
            ]),
            _f("username", "用户名", "text", required=True, placeholder="例如 testuser"),
            _f("passwords", "密码列表", "textarea", required=True, rows=5,
               placeholder="每行一个密码；只写入本机临时文件，不进入报告"),
            _f("port", "端口（可选）", "number", placeholder="留空使用协议默认端口"),
            _f("threads", "并发", "select", default="1", options=[
                {"value": "1", "label": "1（最安全，推荐）"},
                {"value": "2", "label": "2（仍可能触发锁定）"},
            ]),
        ],
        install={"windows": "建议在 Kali/WSL 中使用。", "kali": "sudo apt install hydra",
                 "url": "https://github.com/vanhauser-thc/thc-hydra"},
        timeout=300, icon_color="#ef4444",
        reading_tips=["账号锁定、验证码、MFA 都会让测试失败或锁定账号，先和客户确认。",
                      "密码只保存在本机临时文件，SecPilot 报告里只显示脱敏值。",
                      "命中即停，不要用同一份字典继续扫其他账号。"],
    ),
    _t(
        id="john", name="John the Ripper", cn="哈希离线破解", short="JOHN", stage="creds",
        tagline="离线检查口令强度",
        desc="老牌离线口令恢复工具。SecPilot 只处理你本机的哈希文件，不接触目标系统。",
        what="调用 John 对本地哈希文件做字典或规则测试，读取已恢复的账号口令，并在报告中脱敏展示。",
        reading="恢复出的密码说明口令强度不足。John 的速度取决于哈希类型和 CPU；bcrypt 等慢哈希会很慢。",
        next="建议客户启用长口令、MFA，并检查相同口令是否在多个系统复用。",
        risk="sensitive", risk_label="本地敏感", min_mode="deep", mode="cli",
        binary=["john"], builtin=False, demo=True, scope_required=False,
        target_kind="local", target_label="",
        fields=[
            _f("hash_file", "哈希文件路径", "text", required=True,
               placeholder="例如 D:\\cases\\hashes.txt", help="只在本机读取，不会上传。"),
            _f("format", "哈希格式（可选）", "text", placeholder="例如 raw-md5、bcrypt；留空自动识别"),
            _f("wordlist", "字典路径（可选）", "text", placeholder="留空使用 SecPilot 自带小字典"),
        ],
        install={"windows": "下载 John the Ripper Jumbo Windows 版本。", "kali": "Kali 预装。",
                 "url": "https://www.openwall.com/john/"},
        timeout=600, icon_color="#f59e0b",
        reading_tips=["离线破解不接触目标系统，但哈希文件本身属于敏感数据。",
                      "字典只用于验证口令强度，不要用于未授权账号。"],
    ),
    _t(
        id="hashcat", name="Hashcat", cn="GPU 高速哈希恢复", short="HC", stage="creds",
        tagline="用 GPU 快速验证弱口令",
        desc="高性能离线哈希恢复工具，支持 GPU 加速。SecPilot 只处理本地哈希文件。",
        what="以字典模式调用 Hashcat，恢复本地哈希文件中的口令，并读取结果文件。需要本机有可用的 GPU/OpenCL 运行时。",
        reading="恢复速度快不代表目标系统一定弱，取决于哈希算法和字典质量。报告只展示脱敏后的口令和账号。",
        next="建议客户使用 Argon2/bcrypt 等高成本算法，并启用 MFA。",
        risk="sensitive", risk_label="本地敏感", min_mode="deep", mode="cli",
        binary=["hashcat"], builtin=False, demo=True, scope_required=False,
        target_kind="local", target_label="",
        fields=[
            _f("hash_file", "哈希文件路径", "text", required=True,
               placeholder="例如 D:\\cases\\hashes.txt"),
            _f("hash_mode", "哈希模式", "number", default=0,
               help="0=MD5，1000=NTLM，1800=sha512crypt 等；不确定可先留 0。"),
            _f("wordlist", "字典路径（可选）", "text", placeholder="留空使用 SecPilot 自带小字典"),
        ],
        install={"windows": "从 hashcat.net 下载二进制包。", "kali": "Kali 预装。",
                 "url": "https://hashcat.net/hashcat/"},
        timeout=900, icon_color="#fbbf24",
        reading_tips=["Hashcat 依赖 GPU 驱动，虚拟机里可能只能用 CPU，速度会慢很多。",
                      "只在本地处理客户提供的哈希，不要上传到第三方平台。"],
    ),
    _t(
        id="wireshark", name="Wireshark", cn="图形化流量分析", short="WS", stage="intel",
        tagline="看得见每一个数据包",
        desc="图形化网络协议分析器。SecPilot 不自动启动 GUI，但会给出抓包与分析方法。",
        what="Wireshark 适合人工分析抓包文件：跟踪 TCP 流、查看 HTTP 请求、检查 TLS 握手。建议先用 SecPilot 的 tcpdump 抓包，再用 Wireshark 打开 .pcap。",
        reading="重点看明文协议（HTTP、FTP、Telnet）、证书告警、异常 DNS 和大量重传。",
        next="把抓包文件作为证据归档；敏感流量要脱敏后再写进报告。",
        risk="manual", risk_label="本地工具", min_mode="standard", mode="manual",
        binary=[], builtin=False, demo=False, scope_required=False,
        target_kind="none", target_label="",
        fields=[],
        install={"windows": "安装 Wireshark 时勾选 Npcap。", "kali": "Kali 预装。",
                 "url": "https://www.wireshark.org/"},
        timeout=0, icon_color="#38bdf8",
        reading_tips=["Wireshark 是图形界面，SecPilot 只提供说明，不代替人工分析。",
                      "企业网络抓包需要明确授权，避免捕获他人隐私数据。"],
    ),
    _t(
        id="tcpdump", name="tcpdump / dumpcap", cn="命令行抓包", short="PCAP", stage="intel",
        tagline="抓一小段流量，留作证据",
        desc="命令行抓包工具。Windows 下优先使用 Wireshark 自带的 dumpcap，Linux/macOS 使用 tcpdump。",
        what="按网卡、包数量和过滤条件抓取一小段流量，保存为 .pcap 文件。SecPilot 会限制包数量，避免占满磁盘。",
        reading="抓包文件本身是证据；可用 Wireshark 打开分析。重点看是否有明文口令、敏感数据或异常外联。",
        next="把 .pcap 加入证据清单；涉及个人信息时先脱敏再交付。",
        risk="sensitive", risk_label="本机敏感", min_mode="deep", mode="cli",
        binary=["dumpcap", "tcpdump"], builtin=False, demo=True, scope_required=False,
        target_kind="local", target_label="",
        fields=[
            _f("interface", "网卡", "text", default="1",
               placeholder="网卡编号或名称", help="Windows 可先运行 dumpcap -D 查看编号。"),
            _f("count", "抓包数量", "number", default=200, min=10, max=2000),
            _f("filter", "过滤表达式（可选）", "text", placeholder="例如 tcp port 443"),
        ],
        install={"windows": "安装 Wireshark（含 dumpcap）或 Npcap+tcpdump。",
                 "kali": "Kali 预装 tcpdump。", "url": "https://www.wireshark.org/"},
        timeout=90, icon_color="#a78bfa",
        reading_tips=["抓包需要管理员权限；Windows 下建议用 dumpcap。",
                      "只抓授权范围内的流量，并在项目结束后删除原始数据。"],
    ),
    _t(
        id="bloodhound", name="BloodHound", cn="域内关系分析", short="BH", stage="intel",
        tagline="把域内的用户、组、机器关系理清楚",
        desc="BloodHound 用图数据库分析 Active Directory 中的权限关系。SecPilot 分析你粘贴的 BloodHound JSON 导出，不主动连接域控。",
        what="读取 BloodHound 导出的 users/computers/groups JSON，标出 Kerberoastable、AS-REP Roastable、无约束委派、adminCount 等高风险对象。",
        reading="这些是「可利用路径的起点」，不是已经拿到的权限。需要结合凭据、网络可达性和补丁情况判断。",
        next="在授权范围内验证高风险对象，优先修复过度授权和委派配置。",
        risk="safe", risk_label="本地分析", min_mode="standard", mode="local",
        binary=[], builtin=True, demo=True, scope_required=False,
        target_kind="local", target_label="",
        fields=[
            _f("paste", "粘贴 BloodHound JSON", "textarea", required=True, rows=12,
               placeholder="粘贴 users.json / computers.json 的内容，或一个包含数组的 JSON……",
               help="只在本机分析，不会连接域控或上传数据。"),
        ],
        install={"note": "用 SharpHound/BloodHound.py 采集后，把 JSON 粘贴进来；SecPilot 只做本地分析。",
                 "url": "https://bloodhound.readthedocs.io/"},
        timeout=60, icon_color="#f43f5e",
        reading_tips=["本地分析不会产生域内流量。",
                      "分析结论是「线索」，需要结合凭据与网络位置验证。"],
    ),
    _t(
        id="impacket", name="Impacket", cn="域协议工具集", short="IMP", stage="intel",
        tagline="域环境枚举的瑞士军刀",
        desc="Python 编写的网络协议工具集。SecPilot 只调用两个枚举脚本：GetNPUsers 和 GetUserSPNs，不执行凭据导出。",
        what="在获得授权和域信息的前提下，枚举不需要预认证的账号（AS-REP Roastable）和配置了 SPN 的服务账号（Kerberoastable）。输出哈希会脱敏。",
        reading="拿到 AS-REP/SPN 哈希说明账号配置存在风险，但离破解出明文还有距离。报告只展示账号和风险，不展示完整哈希。",
        next="建议客户关闭不需要的预认证豁免、使用强服务账号口令、启用 AES。",
        risk="restricted", risk_label="敏感操作", min_mode="deep", mode="cli",
        binary=["GetNPUsers.py", "GetUserSPNs.py", "impacket-GetNPUsers", "impacket-GetUserSPNs"],
        builtin=False, demo=True, scope_required=True,
        target_kind="host", target_label="域控 / 目标主机",
        fields=[
            _f("module", "枚举脚本", "select", default="GetNPUsers", options=[
                {"value": "GetNPUsers", "label": "GetNPUsers（AS-REP Roastable）"},
                {"value": "GetUserSPNs", "label": "GetUserSPNs（Kerberoastable）"},
            ]),
            _f("domain", "域名", "text", required=True, placeholder="例如 CORP.LOCAL"),
            _f("users", "用户名列表（可选）", "textarea", rows=4,
               placeholder="每行一个用户名；GetNPUsers 可留空尝试枚举"),
            _f("username", "域账号（可选）", "text", placeholder="GetUserSPNs 通常需要"),
            _f("password", "域密码（可选）", "password", placeholder="只在本机使用，不写入日志"),
        ],
        install={"windows": "pip install impacket，脚本会装到 Python 的 Scripts 目录。",
                 "kali": "Kali 预装。", "url": "https://github.com/fortra/impacket"},
        timeout=300, icon_color="#f87171",
        reading_tips=["SecPilot 只做枚举，不调用 secretsdump、psexec 等动作。",
                      "哈希在报告中脱敏显示；原始输出仍可能包含敏感信息，注意保管。",
                      "域内操作必须在客户明确授权和网络隔离条件下进行。"],
    ),
]

TOOL_MAP = {t["id"]: t for t in TOOLS}
STAGE_MAP = {s["id"]: s for s in STAGES}
MODE_LABELS = {"quick": "快速体检", "standard": "标准评估", "deep": "深度验证"}
MODE_ORDER = {"quick": 0, "standard": 1, "deep": 2}
RISK_ORDER = {"safe": 0, "active": 1, "sensitive": 2, "restricted": 3, "import": 0, "manual": 0}


def tools_for_stage(stage_id):
    return [t for t in TOOLS if t["stage"] == stage_id]


def mode_allows(tool, mode):
    return MODE_ORDER.get(mode, 0) >= MODE_ORDER.get(tool.get("min_mode", "quick"), 0)


def find_binary(tool, settings):
    """找到可执行文件，支持用户自定义路径。返回 (path, tried_list)。"""
    tried = []
    for name in tool.get("binary") or []:
        tried.append(name)
        custom = (settings.get("tool_paths") or {}).get(name)
        if custom:
            import os
            if os.path.exists(custom):
                return custom, tried
        path = shutil.which(name)
        if path:
            return path, tried
    return None, tried


def _api_configured(tool, settings):
    api = settings.get("api") or {}
    keys = tool.get("api_keys") or []
    if not keys:
        return True, []
    missing = [k for k in keys if not api.get(k)]
    return (not missing), missing


API_LABELS = {
    "shodan_key": "Shodan API Key",
    "nessus_url": "Nessus 地址",
    "nessus_access_key": "Nessus Access Key",
    "nessus_secret_key": "Nessus Secret Key",
    "openvas_url": "OpenVAS 地址",
    "openvas_user": "OpenVAS 用户名",
    "openvas_password": "OpenVAS 密码",
    "awvs_url": "AWVS 地址",
    "awvs_key": "AWVS API Key",
    "burp_url": "Burp REST 地址",
    "burp_key": "Burp REST Key",
}


def availability(tool, settings):
    """返回 {state, label, detail, can_run, demo, install_hint, url, binary}。"""
    result = {
        "state": "ready",
        "label": "可用",
        "detail": "",
        "can_run": True,
        "demo": bool(tool.get("demo")),
        "install_hint": "",
        "url": (tool.get("install") or {}).get("url", ""),
        "binary": "",
        "import_formats": tool.get("import_formats", []),
    }
    mode = tool.get("mode")
    if mode == "manual":
        result.update(state="manual", label="仅指导", can_run=False,
                      detail="按说明在本地/官方工具中人工操作，SecPilot 不自动调用。")
        return result
    if mode == "import":
        result.update(state="import", label="结果导入", can_run=True,
                      detail="在专业扫描器中完成扫描后，导入结果文件统一分析。")
        return result
    if tool.get("builtin"):
        result.update(state="builtin", label="内置", can_run=True,
                      detail="SecPilot 内置能力，无需安装。")
        return result
    if mode == "local" and tool.get("builtin"):
        result.update(state="builtin", label="内置分析", can_run=True, detail="本地文本分析，无需安装。")
        return result
    if tool.get("api_keys"):
        ok, missing = _api_configured(tool, settings)
        if not ok:
            result.update(state="needs_config", label="需配置",
                          can_run=False,
                          detail="需要填写：" + "、".join(API_LABELS.get(k, k) for k in missing),
                          install_hint="在「设置 → 接口密钥」中填写后立即可用。")
            return result
        result.update(state="ready", label="已配置", can_run=True)
        return result
    if mode == "local":
        result.update(state="builtin", label="内置分析", can_run=True)
        return result
    binary, tried = find_binary(tool, settings)
    if not binary:
        hint = "未检测到 " + " / ".join(tried) + "。可按说明安装，或先用演示模式看效果。"
        install = tool.get("install") or {}
        result.update(state="not_installed", label="未安装", can_run=False,
                      detail=hint, install_hint=install.get("windows") or install.get("note") or "",
                      install_kali=install.get("kali", ""))
        return result
    result.update(state="ready", label="已安装", can_run=True, binary=binary, detail=binary)
    return result


def catalog(settings):
    """给前端的完整目录（含实时可用状态）。"""
    out = []
    for t in TOOLS:
        item = copy.deepcopy(t)
        item["availability"] = availability(t, settings)
        out.append(item)
    return out


def stage_catalog(settings):
    tools = catalog(settings)
    stages = copy.deepcopy(STAGES)
    for s in stages:
        s["tools"] = [t for t in tools if t["stage"] == s["id"]]
        s["total"] = len(s["tools"])
        s["ready"] = len([t for t in s["tools"] if t["availability"]["can_run"]])
    return stages


def get_tool(tool_id):
    return TOOL_MAP.get(tool_id)


def defaults_for(tool):
    out = {}
    for f in tool.get("fields") or []:
        out[f["key"]] = f.get("default", "" if f.get("type") != "checkbox" else False)
    return out


def validate_fields(tool, params):
    """校验并补全字段；返回 (params, errors)。"""
    out = defaults_for(tool)
    errors = []
    if not isinstance(params, dict):
        params = {}
    for f in tool.get("fields") or []:
        key = f["key"]
        if key in params:
            value = params[key]
            if f.get("type") == "number" and value not in ("", None):
                try:
                    value = int(value)
                except (TypeError, ValueError):
                    errors.append("%s 必须是数字" % f["label"])
                    continue
                if f.get("min") is not None and value < f["min"]:
                    errors.append("%s 不能小于 %s" % (f["label"], f["min"]))
                if f.get("max") is not None and value > f["max"]:
                    errors.append("%s 不能大于 %s" % (f["label"], f["max"]))
            elif f.get("type") == "checkbox":
                value = bool(value)
            else:
                value = str(value).strip()
            if f.get("type") == "select":
                allowed = [str(o.get("value")) for o in (f.get("options") or [])]
                if allowed and str(value) not in allowed:
                    errors.append("「%s」的取值不在允许范围内。" % f["label"])
                    continue
            out[key] = value
        if f.get("required") and not str(out.get(key, "")).strip():
            errors.append("请填写「%s」" % f["label"])
    # 处理依赖字段
    if tool["id"] == "nmap" and out.get("scan") != "custom":
        out["ports"] = ""
    return out, errors
