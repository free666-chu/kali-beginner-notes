# SecPilot 安测台

**把专业渗透工具，变成一步步的安全体检。**

SecPilot 是一个在本机运行的授权安全测试工作台。它把信息收集、端口扫描、Web 漏洞验证、口令检查、域内分析、报告生成这些步骤，放进同一个可视化界面里：普通人不需要记命令，工程师也能看到完整的执行过程、原始输出和证据。

> **只允许测试你拥有或已获得书面授权的资产。** 未授权测试可能违法。使用前请阅读 [合规与安全边界](docs/LEGAL.md)。

![总览](docs/screenshots/dashboard.png)

![任务窗口](docs/screenshots/task-result.png)

![发现详情](docs/screenshots/findings.png)

---

## 1. 它解决什么问题

渗透工具很多，但普通人通常卡在四个地方：

1. **不会装、不会配**：每个工具的参数、依赖和输出格式都不一样；
2. **不知道先做什么**：一上来就跑扫描，结果范围失控、报告没法写；
3. **看不懂原始输出**：端口开了、脚本报 VULNERABLE，但不知道意味着什么；
4. **结果散落在终端里**：过程无法复现，报告要重新整理。

SecPilot 的做法：

- **7 步流程**：授权 → 信息收集 → 漏洞扫描 → Web 测试 → 验证与提权 → 口令安全 → 流量与内网 → 报告；
- **每个工具一个任务窗口**：实时终端、精炼结果、白话解释三栏；
- **结果自动归一**：资产、发现、严重度、置信度、证据、影响、修复、复测；
- **开箱即用**：内置体检不依赖任何外部工具，先查出最明显的问题；
- **安全护栏**：授权范围校验、命令预览、敏感操作二次确认、演示数据隔离、本地审计。

## 2. 30 秒启动

### 环境

- Windows 10/11（也支持 Linux/macOS）
- Python **3.8+**（仅标准库即可运行）
- 可选：`python-docx`（导出 Word 报告）

### 启动

```bat
cd D:\漏洞\SecPilot
start.bat
```

或者：

```bash
python app.py
```

浏览器会自动打开 `http://127.0.0.1:8765/`。如果 8765 被占用，会自动尝试后续端口，并在控制台打印实际地址。

### 第一次使用

1. 点「**先看演示项目**」，直接体验完整的界面、任务窗口和报告；
2. 或填项目名称、授权目标、勾选授权声明，点「**开始安全体检**」；
3. 在总览页点「**运行内置体检**」，它会检查端口、HTTP 安全头、TLS 证书和常见敏感文件；
4. 结果会自动出现在「全部发现」，按严重度排序，每条都有解释和修复建议；
5. 进入「报告中心」，一键导出 HTML / Word / Markdown。HTML 报告可以直接打印为 PDF。

## 3. 界面与流程

| 页面 | 作用 |
|---|---|
| 项目总览 | 风险指数、阶段进度、优先发现、工具环境、最近活动 |
| 第 1–6 步 | 每个阶段一组工具；点「运行/演示」弹出任务窗口 |
| 全部发现 | 按严重度筛选、搜索、展开证据、标记已修复/误报 |
| 工具箱 | 26 个工具的状态、安装说明、结果导入入口 |
| 报告中心 | 自动汇总、项目备注、HTML/Word/Markdown 导出 |
| 设置 | 工具路径、Shodan Key、字典、请求速率 |
| 使用说明 | 快速上手、安全边界、安装速查、常见问题 |

任务窗口有三个页签：

- **执行过程**：目标、参数、脱敏后的命令、实时终端、取消按钮；
- **结果提炼**：一句话结论、关键指标、新增发现、证据文件位置；
- **工具说明**：它做什么、结果怎么读、下一步是什么、风险提示。

## 4. 工具接入矩阵

完整清单见 [工具矩阵](docs/TOOL_MATRIX.md)。

| 接入方式 | 工具 | 说明 |
|---|---|---|
| 内置，无需安装 | 内置安全体检、Whois、DNS、LinPEAS/WinPEAS 分析、BloodHound 分析 | 开箱即用 |
| 命令行直连 | Nmap、Nmap NSE、Amass、Xray、sqlmap、XSSer、dirsearch、gobuster、Metasploit（仅检查）、Hydra、John、Hashcat、tcpdump/dumpcap、Impacket（仅枚举） | 自动检测 PATH，可在设置里指定绝对路径 |
| API | Shodan | 被动查询，需要 API Key |
| 结果导入 | Nessus、OpenVAS、AWVS、Burp Suite、Nmap XML | 在专业工具中跑完后导入，统一成中文发现 |
| 仅指导 | Cobalt Strike、Wireshark | 商业授权/图形工具，SecPilot 不自动调用，也不提供破解 |

> 商用扫描器不随附，也不会被破解。SecPilot 只读取你合法导出的结果。
> Metasploit 只调用 auxiliary 检查模块；Impacket 只做枚举；Hydra 需要深度模式 + 明确确认；Cobalt Strike 不提供任何自动化。

## 5. 安全设计

- **范围强制**：所有外发目标先经过 `scope.py` 校验；URL、IP、CIDR、域名均支持；范围外请求在预检阶段被拒绝。
- **本地优先**：服务只监听 `127.0.0.1`；数据保存在 `data/`，不上传。
- **令牌防 CSRF**：所有写操作要求页面内注入的随机令牌；SSE 和报告下载用短期查询令牌。
- **无 shell 执行**：所有命令以 argv 列表传给子进程，不经过 shell；参数有白名单校验。
- **敏感操作分级**：`低影响 / 主动探测 / 敏感操作 / 受限操作`；受限操作需要输入「确认」。
- **凭据脱敏**：命令行预览、实时日志、证据文件、报告中的口令/哈希/Cookie 均脱敏。
- **演示隔离**：演示数据标记 `demo=true`，不计入真实风险指数；真实报告默认排除演示数据。
- **审计**：运行、导入、设置变更、报告导出写入 `data/logs/audit-YYYYMM.jsonl`。
- **证据留存**：每次运行动作写入 `data/evidence/<项目>/<运行号>.log` 和 `.result.json`。

## 6. 数据目录

```
data/
├─ settings.json          # 工具路径、API Key（本机）
├─ active.json            # 当前项目指针
├─ engagements/           # 项目 JSON（资产、发现、运行记录）
├─ evidence/<项目>/       # 每次运行的证据日志与结果 JSON
├─ reports/               # 导出的 HTML / DOCX / MD
├─ logs/                  # 审计日志
└─ tmp/                   # 工具临时文件（自动清理）
```

## 7. 安装外部工具

SecPilot 不捆绑第三方工具。没有安装也能使用内置体检和全部演示。

- Windows：见 [工具安装指南](docs/INSTALL_TOOLS.md)；Nmap 需要 Npcap 时请从官方安装；
- Kali：大多数工具已预装，`sudo apt install nmap sqlmap dirsearch gobuster hydra john hashcat amass`；
- Python 工具（sqlmap/dirsearch/impacket）：`pip install ...` 或从官方仓库获取；
- 安装后在「设置 → 工具路径」点「重新检测」，或直接点「重新检测工具」。

## 8. 报告

- **HTML**：可直接浏览、打印为 PDF，适合交付；
- **Word**：适合二次编辑（需要 `python-docx`）；
- **Markdown**：适合 Git / 知识库归档；
- 报告包含：执行摘要、风险分布、优先行动、授权范围、资产清单、逐条发现（证据/含义/影响/修复/复测）、工具运行记录、未覆盖范围、项目备注。
- 演示项目报告带「演示报告 · 非真实数据」水印，不能作为正式交付物。

## 9. 开发者：目录与测试

```
SecPilot/
├─ app.py                 # 启动入口
├─ secpilot/
│  ├─ server.py           # 本地 HTTP 服务、API、SSE
│  ├─ engine.py           # 任务引擎、流式输出、证据
│  ├─ registry.py         # 26 个工具的元数据与参数
│  ├─ commands.py         # 参数 → argv（无 shell）
│  ├─ native.py           # 内置体检、Whois、DNS
│  ├─ parsers.py          # 工具输出 → 统一发现
│  ├─ analyzers.py        # LinPEAS / BloodHound 本地分析
│  ├─ importers.py        # Nessus / OpenVAS / AWVS / Burp / Nmap 导入
│  ├─ demo.py             # 演示项目与演示结果
│  ├─ report.py           # HTML / Word / Markdown
│  ├─ scope.py            # 授权范围校验
│  └─ store.py            # 项目、证据、审计持久化
├─ web/                   # 原生 HTML / CSS / JS（无前端构建）
├─ wordlists/common.txt   # 自带精简字典
├─ tests/                 # 解析器、命令、冒烟测试
└─ docs/                  # 文档与截图
```

测试：

```bash
python tests/test_parsers.py
python tests/test_commands.py
python app.py --no-browser
python tests/smoke.py
```

## 10. 已知边界

- 自动化结果可能有误报；报告保留「确认 / 待验证 / 线索」置信度，仍需人工复核。
- 商用扫描器通过结果导入接入，未实现厂商 API 直连（避免依赖未授权许可证和复杂环境）。
- 不做拒绝服务、压力测试、物理接触、社会工程、批量数据导出。
- 不做漏洞利用自动化；Metasploit 只做检查，Cobalt Strike 只给合规指引。
- 部分工具的参数随版本变化（如 Xray、dirsearch），如命令不兼容，可在设置里使用对应版本，或先跑演示看流程。
- Windows 抓包需要 Npcap/管理员权限；Wireshark 是图形工具，需要人工分析。
- SecPilot 不是「一键入侵」工具，也不替代授权、范围和专业判断。

## 11. 合规

使用 SecPilot 即表示你确认：

1. 你拥有目标资产，或已获得目标所有者的**书面授权**；
2. 你遵守授权书中的目标范围、时间窗和禁止动作；
3. 你不使用本工具攻击、入侵、窃取数据或干扰任何未授权系统；
4. 你遵守所在地区的法律法规。

作者不对任何未授权使用或由此造成的损失负责。详见 [docs/LEGAL.md](docs/LEGAL.md)。

---

**SecPilot v1.0.0** · 本地运行 · 数据不出机
