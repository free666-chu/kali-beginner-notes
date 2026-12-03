# 工具接入矩阵

SecPilot 共 26 个工具/能力，覆盖清单中的信息收集、漏洞扫描、Web 测试、利用与提权、口令、流量与内网。

图例：

- **运行方式**：内置 / CLI / API / 导入 / 人工；
- **风险**：低影响 / 主动探测 / 敏感 / 受限 / 仅指导；
- **模式**：快速 / 标准 / 深度；
- 演示：是否提供内置演示数据。

## 信息收集

| 工具 | 用途 | 运行方式 | 风险 | 模式 | 前置条件 | 结果 |
|---|---|---|---|---|---|---|
| 内置安全体检 | 端口、HTTP 头、TLS、敏感文件 | 内置 | 低影响 | 快速 | 无 | 资产 + 发现 |
| Whois | 注册商、到期时间、NS | 内置 | 公开信息 | 快速 | 无 | 域名资产 |
| dig / DNS | A/AAAA/MX/TXT/NS、SPF/DMARC | 内置 | 公开信息 | 快速 | 无 | 资产 + 邮件配置发现 |
| Nmap | 端口与服务识别 | CLI | 主动探测 | 标准 | 安装 nmap | 资产 + 暴露面发现 |
| Amass | 被动子域名收集 | CLI | 被动收集 | 快速 | 安装 amass | 子域名资产 |
| Shodan | 第三方历史索引 | API | 被动查询 | 快速 | Shodan API Key | 端口/漏洞标记 |

## 漏洞扫描

| 工具 | 用途 | 运行方式 | 风险 | 模式 | 前置条件 | 结果 |
|---|---|---|---|---|---|---|
| Nmap NSE | 漏洞脚本检查 | CLI | 主动探测 | 标准 | 安装 nmap | NSE 发现（待验证） |
| Nessus | 商用综合扫描 | 导入 | 结果导入 | 标准 | 合法 Nessus + `.nessus` | 统一漏洞发现 |
| OpenVAS | 开源漏洞扫描 | 导入 | 结果导入 | 标准 | OpenVAS XML | 统一漏洞发现 |
| Xray | 国产 Web 扫描 | CLI | 主动扫描 | 标准 | 安装 xray | Web 漏洞 |
| AWVS | 商用 Web 扫描 | 导入 | 结果导入 | 标准 | 合法 AWVS + JSON | Web 漏洞 |

## Web 测试

| 工具 | 用途 | 运行方式 | 风险 | 模式 | 前置条件 | 结果 |
|---|---|---|---|---|---|---|
| Burp Suite | 抓包/重放/扫描 | 导入 / 人工 | 结果导入 | 快速 | 合法 Burp + JSON | Web 漏洞 |
| sqlmap | SQL 注入验证 | CLI | 主动验证 | 标准 | 安装 sqlmap | 注入发现（critical） |
| XSSer | 反射型 XSS 检测 | CLI | 主动验证 | 标准 | 安装 xsser | XSS（待验证） |
| dirsearch | 目录/路径扫描 | CLI | 主动扫描 | 标准 | 安装 dirsearch | 敏感路径/资产 |
| gobuster | 目录爆破 | CLI | 主动扫描 | 标准 | 安装 gobuster | 敏感路径/资产 |

## 验证与提权

| 工具 | 用途 | 运行方式 | 风险 | 模式 | 前置条件 | 结果 |
|---|---|---|---|---|---|---|
| Metasploit | 服务检查 | CLI | 敏感 | 深度 | 安装 msfconsole | 版本/check 结论 |
| Cobalt Strike | 商业后渗透 | 仅指导 | 仅指导 | 深度 | 官方商业授权 | 不自动执行 |
| LinPEAS / WinPEAS | 提权线索分析 | 内置分析 | 低影响 | 标准 | 粘贴 PEAS 输出 | 提权线索 |
| Impacket | 域内枚举 | CLI | 受限 | 深度 | 安装 impacket + 授权 | AS-REP/Kerberoast 线索 |

## 口令安全

| 工具 | 用途 | 运行方式 | 风险 | 模式 | 前置条件 | 结果 |
|---|---|---|---|---|---|---|
| Hydra | 协议口令测试 | CLI | 受限 | 深度 | 安装 hydra + 逐项确认 | 弱口令（脱敏） |
| John | 本地哈希恢复 | CLI | 敏感 | 深度 | 安装 john + 哈希文件 | 弱口令（脱敏） |
| Hashcat | GPU 哈希恢复 | CLI | 敏感 | 深度 | 安装 hashcat + 哈希文件 | 弱口令（脱敏） |

## 流量与内网

| 工具 | 用途 | 运行方式 | 风险 | 模式 | 前置条件 | 结果 |
|---|---|---|---|---|---|---|
| Wireshark | 图形化流量分析 | 人工 | 仅指导 | 标准 | 安装 Wireshark/Npcap | 人工分析 |
| tcpdump / dumpcap | 命令行抓包 | CLI | 敏感 | 深度 | 管理员权限 + 工具 | pcap 文件 |
| BloodHound | 域内关系分析 | 内置分析 | 低影响 | 标准 | 粘贴 BloodHound JSON | 域内风险线索 |
| Impacket | 域协议枚举 | CLI | 受限 | 深度 | 安装 impacket + 授权 | 可破解账号线索 |

## Kali Linux

Kali 是工具运行环境，不是单个工具。SecPilot 可以直接跑在 Kali 上，也可以跑在 Windows 上，再从 Kali 导入结果。Kali 常见安装：

```bash
sudo apt install -y nmap sqlmap dirsearch gobuster hydra john hashcat amass
sudo apt install -y metasploit-framework
```

## 未自动化的部分

以下动作**故意没有**做成一键按钮：

- Metasploit exploit / payload / 会话；
- Cobalt Strike 的任何命令；
- SQLMap 数据导出 / OS shell；
- Impacket secretsdump / psexec；
- Hydra 高并发或针对未授权账号；
- 拒绝服务、压力测试、物理接触、社会工程；
- 商用扫描器的 API 自动启动（通过导入结果接入）。

这些动作需要明确的书面授权、变更窗口和人工判断，不适合「普通人一键」。
