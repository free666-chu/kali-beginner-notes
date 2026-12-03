# 工具安装与接入指南

SecPilot 不捆绑第三方工具。没有安装任何工具时，内置体检和全部演示仍然可用。

> 只从官方渠道下载。不要使用破解版、修改版或来源不明的「整合包」。
> 商用工具（Nessus、AWVS、Cobalt Strike、Burp Pro）需要合法授权。

## 1. 环境检查

```bash
python --version        # 需要 3.8+
python app.py --no-browser
```

可选：

```bash
pip install python-docx   # Word 报告
```

SecPilot 会把检测到的路径显示在「工具箱 → 工具可用状态」。也可以在「设置 → 工具路径」里手动填写绝对路径。

## 2. Windows 推荐顺序

| 工具 | 方式 | 说明 |
|---|---|---|
| Nmap | 官方安装包 | 安装时可选 Npcap；`-sT` 扫描不需要管理员权限 |
| sqlmap | `git clone` 官方仓库 | 用 `python sqlmap.py` 运行；把目录加入 PATH 或填写 `sqlmap.py` 路径 |
| dirsearch | `git clone` / pip | 需要 Python 3.8+ |
| gobuster | GitHub Releases | 下载 `gobuster.exe`，加入 PATH |
| Amass | GitHub Releases | 下载 Windows 版本 |
| Xray | GitHub Releases | 下载 `xray_windows_amd64.exe`，重命名为 `xray.exe` |
| Npcap / dumpcap | Wireshark 安装包 | 抓包需要管理员权限 |
| Metasploit / Hydra / John / Hashcat | 建议 Kali/WSL | Windows 原生支持有限 |
| Impacket | `pip install impacket` | 脚本会装到 Python 的 `Scripts` 目录 |

### 常用命令

```powershell
# Nmap（官方安装包）
# https://nmap.org/download.html

# sqlmap
git clone https://github.com/sqlmapproject/sqlmap.git D:\tools\sqlmap
python D:\tools\sqlmap\sqlmap.py --version

# dirsearch
git clone https://github.com/maurosoria/dirsearch.git D:\tools\dirsearch
python D:\tools\dirsearch\dirsearch.py --version

# gobuster
# https://github.com/OJ/gobuster/releases

# Amass
# https://github.com/owasp-amass/amass/releases

# Xray
# https://github.com/chaitin/xray/releases

# Impacket
pip install impacket
```

安装后在 SecPilot「设置 → 工具路径」填写，例如：

```
sqlmap = D:\tools\sqlmap\sqlmap.py
dirsearch = D:\tools\dirsearch\dirsearch.py
nmap = C:\Program Files (x86)\Nmap\nmap.exe
```

## 3. Kali Linux

Kali 已预装大部分工具：

```bash
sudo apt update
sudo apt install -y nmap sqlmap dirsearch gobuster hydra john hashcat amass
# Metasploit
sudo apt install -y metasploit-framework
```

如果 SecPilot 跑在 Windows，而工具在 Kali 虚拟机里，有两种做法：

1. 在 Kali 里也运行一份 SecPilot（推荐，路径和权限最简单）；
2. 在 Windows 上只跑内置体检，把 Kali 的结果导出后用「导入结果」接入。

不要把 Kali 的 9390/8080 等管理端口直接暴露到公网。

## 4. 商用/图形工具

### Nessus

1. 从 Tenable 官方获取并部署 Nessus；
2. 完成扫描；
3. 导出 `.nessus` 文件；
4. 在 SecPilot「工具箱 → 导入商用扫描器结果」选择 Nessus，导入。

### OpenVAS / Greenbone

1. 在 Greenbone 完成扫描；
2. 导出 XML 报告；
3. 在 SecPilot 导入，格式选 OpenVAS。

### AWVS / Acunetix

1. 在 AWVS 完成扫描；
2. 导出 JSON；
3. 在 SecPilot 导入，格式选 AWVS。

### Burp Suite

1. 用 Burp 完成抓包、重放或 Scanner；
2. 导出 JSON（Scanner 结果）；
3. 在 SecPilot 导入，格式选 Burp；
4. 手工测试的结论可以在报告备注中补充。

Burp Community 没有自动扫描，但抓包/重放可用；SecPilot 不代替 Burp 的人工判断。

### Cobalt Strike / Wireshark

- Cobalt Strike 是商业后渗透平台，SecPilot **不自动调用**，也不提供破解。请通过官方渠道购买，并在合同允许的隔离环境中使用。
- Wireshark 是图形化分析工具，SecPilot 只提供抓包/分析指引；用 dumpcap/tcpdump 抓包后，用 Wireshark 打开 `.pcap`。

## 5. Shodan

1. 注册 Shodan 账号；
2. 在 <https://account.shodan.io/> 获取 API Key；
3. 在 SecPilot「设置 → 接口密钥」填写；
4. 在信息收集阶段运行 Shodan。

Shodan 是第三方历史索引，不会向目标发包；结果需要现场复核。

## 6. 结果导入格式

| 格式 | 文件 | 说明 |
|---|---|---|
| Nessus | `.nessus` | XML，Tenable 导出 |
| OpenVAS | `.xml` | Greenbone 报告 |
| AWVS | `.json` | vulnerabilities 数组 |
| Burp | `.json` | issue_events / issues |
| Nmap | `.xml` | `-oX` 输出 |

导入时会自动过滤授权范围外的主机；扫描器自身的误报仍需人工复核。

## 7. 排错

| 现象 | 处理 |
|---|---|
| 工具显示未安装，但命令行能运行 | 在设置里填绝对路径，点「重新检测」 |
| 命令参数不兼容（Xray/dirsearch 版本差异） | 查看工具 `--help`，使用官方推荐版本；或先演示 |
| Windows 抓包失败 | 安装 Npcap，使用管理员身份；`dumpcap -D` 查看网卡编号 |
| Hydra/John 不可用 | 建议 Kali/WSL；Windows 原生支持不稳定 |
| Word 导出失败 | `pip install python-docx` |
| 端口 8765 被占用 | 用 `python app.py --port 9000` |
| 中文乱码 | 用 `start.bat`（已设置 UTF-8）；或在终端 `chcp 65001` |

## 8. 版本兼容性说明

SecPilot 只对**参数和输出格式**做适配，不锁定工具版本。以下参数可能随工具版本变化：

- Xray `webscan --basic-crawler ... --json-output`
- dirsearch `--format=json -o`
- Amass `enum -passive -d ... -timeout`
- Metasploit resource 脚本语法
- Hashcat 的 OpenCL/GPU 依赖

如遇不兼容，先在任务窗口查看「执行命令」和终端错误，再调整安装版本或改用「演示 / 导入」路径。
