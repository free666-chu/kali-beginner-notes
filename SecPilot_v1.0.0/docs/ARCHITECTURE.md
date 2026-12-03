# 架构说明

## 1. 总览

SecPilot 是一个**单进程本地 Web 应用**：

```
浏览器（原生 HTML/CSS/JS）
   │  HTTP + SSE（127.0.0.1）
   ▼
server.py ── 路由 / 令牌 / SSE / 报告下载
   │
   ├── registry.py     工具元数据、状态检测、参数校验
   ├── scope.py        授权范围解析与强制校验
   ├── engine.py       任务线程、子进程流、超时、取消、证据
   ├── commands.py     参数 → argv（无 shell）
   ├── native.py       内置体检 / Whois / DNS
   ├── parsers.py      原始输出 → 统一发现
   ├── analyzers.py    LinPEAS / BloodHound 本地分析
   ├── importers.py    Nessus / OpenVAS / AWVS / Burp / Nmap 导入
   ├── demo.py         演示项目与演示结果
   ├── report.py       HTML / DOCX / Markdown
   └── store.py        项目 JSON、证据、审计
```

前端没有构建步骤：`web/index.html` + `app.css` + `app.js`，通过 `/assets/*` 提供。这样可以离线使用，也方便审计。

## 2. 数据模型

### Engagement（项目）

```json
{
  "id": "eng-...",
  "name": "官网安全体检",
  "mode": "quick|standard|deep",
  "demo": false,
  "scope": {
    "domains": [], "exact_hosts": [], "ips": [], "cidrs": [], "urls": [],
    "include_subdomains": true
  },
  "authorized": {"confirmed": true, "statement": "...", "at": "..."},
  "assets": [],
  "findings": [],
  "runs": [],
  "notes": ""
}
```

### Asset

统一表示域名、IP、URL、服务、证书：

```json
{"type":"service","value":"example.com:6379","host":"example.com",
 "port":6379,"service":"Redis","product":"Redis","version":"5.0.7","source":"Nmap"}
```

### Finding

```json
{
  "id": "F-001",
  "title": "Redis 端口 6379 对公网开放",
  "severity": "high",
  "target": "example.com",
  "source": "内置体检",
  "confidence": "确认|待验证|线索",
  "evidence": "TCP 连接成功……",
  "what": "这意味着什么",
  "impact": "可能的影响",
  "fix": "修复建议",
  "verify": "如何复测",
  "demo": false,
  "status": "open|resolved|false_positive",
  "dedupe_key": "…"
}
```

同一个目标上的同一个标题会去重；不同工具发现同一问题不会重复计数。

### Run

```json
{"id":"R-0007","tool_id":"native","tool_name":"内置安全体检",
 "status":"running|done|failed","demo":false,
 "command":"…","summary":"…","evidence_file":"data/evidence/…/R-0007.log"}
```

## 3. API

所有写操作需要请求头 `X-SecPilot-Token`。SSE 和报告下载使用查询参数 `?token=`。

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/` | 页面（注入 token / 版本） |
| GET | `/api/bootstrap` | 工具目录、阶段、设置、当前项目 |
| GET | `/api/state` | 当前项目全量状态 |
| POST | `/api/project` | 新建项目（含演示） |
| POST | `/api/preflight` | 预检：范围、模式、风险、命令预览 |
| POST | `/api/run` | 启动任务 |
| GET | `/api/jobs/{id}` | 任务快照（含日志和结果） |
| GET | `/api/jobs/{id}/stream?token=` | SSE 实时流 |
| POST | `/api/jobs/{id}/cancel` | 取消任务（杀进程树） |
| POST | `/api/import` | 导入扫描结果 |
| POST | `/api/report` | 生成报告 |
| GET | `/api/report/file/{name}?token=` | 打开报告 |
| GET | `/api/report/download/{name}?token=` | 下载报告 |
| POST | `/api/findings/{id}` | 修改发现状态 |
| POST | `/api/notes` | 保存项目备注 |
| GET/POST | `/api/settings` | 读取/保存设置 |

## 4. 任务生命周期

1. **预检**：校验工具、模式、字段、目标范围、风险确认；生成脱敏命令预览。
2. **创建任务**：写入 Run 记录，返回 job id。
3. **线程执行**：
   - 演示：内置样例流；
   - 内置：`native.py`；
   - CLI：`commands.build` → `Popen(argv)` → 逐行读取（UTF-8/GB18030）；
   - 本地分析：`analyzers.py`；
   - API：`integrations.py`。
4. **实时输出**：Job 维护环形日志（最多 4 万行），SSE 推送；前端用 fetch stream 消费。
5. **解析**：`parsers.parse` 把原始输出转成资产/发现/摘要；解析失败也保留原始输出和警告。
6. **入库**：`store.merge_assets/findings` 去重、真实数据优先于演示数据。
7. **证据**：写 `R-xxxx.log` 和 `R-xxxx.result.json`，命令/日志均已脱敏。
8. **完成**：更新 Run，前端刷新项目状态。

超时由 `threading.Timer` 触发，取消会执行 `taskkill /T /F`（Windows）或 terminate（POSIX）。

## 5. 范围与安全

- `scope.parse_targets` 支持域名、IP、CIDR、URL、host:port；国际化域名转 punycode。
- `scope.is_in_scope` 对 URL 逐跳校验；内置 HTTP 重定向到范围外会停止。
- 子域名默认包含；仅当显式设置 `include_subdomains=false` 时只允许列出的主机。
- 命令不使用 shell；字段有类型、数字范围、select 白名单校验。
- 工具风险分级：
  - `safe`：公开信息 / 低影响；
  - `active`：主动探测；
  - `sensitive`：需要勾选授权；
  - `restricted`：深度模式 + 勾选 + 输入「确认」。
- 商用扫描器只做结果导入，避免在未授权环境中自动发起扫描。

## 6. 前端

- 单页应用，hash 路由：`#/overview`、`#/stage/recon`、`#/findings`、`#/toolbox`、`#/report`、`#/settings`、`#/help`。
- 任务弹窗：预检表单 → 实时终端 → 结果提炼 → 工具说明。
- SSE 用 `fetch` + `ReadableStream` 解析，避免 EventSource 自动重连造成重复日志。
- 无外部 CDN、无框架、无构建；CSP 只允许同源脚本。

## 7. 报告

- `report._report_data` 统一过滤演示数据、误报、已修复状态；
- 风险指数为加权求和（严重 40 / 高危 20 / 中危 8 / 低危 2 / 信息 0，上限 100）；
- HTML 报告是单文件，带打印样式和「打印 / 保存为 PDF」按钮；
- DOCX 使用 python-docx，可选；
- Markdown 适合归档；
- 报告不含明文口令、完整哈希或 Cookie。

## 8. 测试

| 测试 | 覆盖 |
|---|---|
| `tests/test_parsers.py` | Nmap / sqlmap / dirsearch / Hydra / John / Hashcat / Xray / MSF / Impacket / 导入器 |
| `tests/test_commands.py` | 26 个工具的参数构建与敏感值脱敏 |
| `tests/smoke.py` | 页面令牌、bootstrap、演示项目、预检、SSE、报告、导入 |

## 9. 扩展新工具

1. 在 `registry.TOOLS` 增加元数据、`mode`、`risk`、`min_mode`、`fields`；
2. CLI 工具在 `commands.py` 增加 argv 构建；
3. 在 `parsers.py` 增加解析器；
4. 如需演示，在 `demo.py` 增加输出和结果；
5. 在 `tests/test_commands.py` 和 `test_parsers.py` 增加用例。

新增工具必须说明：它做什么、结果怎么读、下一步是什么、风险等级。
