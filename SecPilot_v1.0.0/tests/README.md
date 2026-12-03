# 测试

这些测试只使用标准库，不需要安装第三方依赖。

## 解析器测试

```bash
python tests/test_parsers.py
```

覆盖：Nmap XML/NSE、sqlmap、dirsearch、Hydra、John、Hashcat、Xray、Metasploit、Impacket、Nessus/OpenVAS/AWVS/Burp 导入。

## 命令构建测试

```bash
python tests/test_commands.py
```

覆盖 14 类命令的参数构建，并检查 Cookie、密码、域凭据不会出现在显示命令中。
测试会在临时目录创建占位可执行文件，不会启动真实工具。

## 冒烟测试

先启动服务：

```bash
python app.py --no-browser
```

另一个终端：

```bash
python tests/smoke.py
```

覆盖：页面 token、bootstrap、演示项目、预检、任务、SSE、HTML/Markdown/Word 报告、Nessus 导入。

> 冒烟测试会向当前实例写入一个演示项目。正式使用前可删除 `data/` 重新开始。

## 手动验收建议

- 新建正式项目，目标填 `https://example.com`，跑内置体检；
- 运行一个已安装的 CLI 工具（如 Nmap），检查实时终端、取消、结果；
- 在工具箱导入一份 `.nessus`；
- 导出 HTML 并打印为 PDF；
- 在手机宽度下检查侧边栏、任务窗口和报告。
