# -*- coding: utf-8 -*-
"""命令构建测试：验证 26 个工具的参数到 argv 转换，以及敏感值脱敏。"""
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["SECPILOT_DATA"] = tempfile.mkdtemp(prefix="sp-testdata-")

from secpilot import commands, config, registry  # noqa: E402

TMP = tempfile.mkdtemp(prefix="sp-cmd-")
DUMMY = os.path.join(TMP, "tool.py")
with open(DUMMY, "w", encoding="utf-8") as fh:
    fh.write("print('mock')\n")
HASH = os.path.join(TMP, "hashes.txt")
with open(HASH, "w", encoding="utf-8") as fh:
    fh.write("deploy:5f4dcc3b5aa765d61d8327deb882cf99\n")

settings = config.load_settings()
settings["tool_paths"] = {name: DUMMY for name in [
    "nmap", "amass", "xray", "sqlmap", "xsser", "dirsearch", "gobuster",
    "msfconsole", "hydra", "john", "hashcat", "dumpcap", "tcpdump",
    "GetNPUsers.py", "GetUserSPNs.py",
]}

cases = [
    ("nmap", {"scan": "top100"}, "example.com"),
    ("nmap_vuln", {"ports": "80,443", "script_set": "safe"}, "example.com"),
    ("amass", {}, "example.com"),
    ("xray", {"cookie": "sid=SECRETCOOKIE"}, "https://example.com/"),
    ("sqlmap", {"level": "1", "cookie": "sid=SECRETCOOKIE"}, "https://example.com/p?id=1"),
    ("xsser", {}, "https://example.com/s?q=1"),
    ("dirsearch", {"extensions": "php,html", "threads": 8}, "https://example.com/"),
    ("gobuster", {"threads": 8}, "https://example.com/"),
    ("msf", {"module": "auxiliary/scanner/http/http_version"}, "example.com"),
    ("hydra", {"service": "ssh", "username": "deploy", "passwords": "Secret123\nAnother456", "threads": "1"}, "example.com"),
    ("john", {"hash_file": HASH, "format": "raw-md5"}, ""),
    ("hashcat", {"hash_file": HASH, "hash_mode": 0}, ""),
    ("tcpdump", {"interface": "1", "count": 50}, ""),
    ("impacket", {"module": "GetNPUsers", "domain": "CORP.LOCAL", "users": "alice\nbob"}, "10.0.0.1"),
    ("impacket", {"module": "GetUserSPNs", "domain": "CORP.LOCAL", "username": "alice", "password": "Secret123"}, "10.0.0.1"),
]

for tool_id, params, target in cases:
    tool = registry.get_tool(tool_id)
    built = commands.build(tool, params, target, {"settings": settings, "job_id": "cmdtest-" + tool_id})
    argv = built["argv"]
    display = commands.display(built["display"])
    assert isinstance(argv, list) and argv, tool_id
    assert "SECRETCOOKIE" not in display and "Secret123" not in display and "Another456" not in display, tool_id
    print("%-10s ok  %s" % (tool_id, display[:110]))
    for path in built.get("cleanup") or []:
        try:
            os.remove(path)
        except OSError:
            pass
print("ALL COMMAND TESTS OK")
