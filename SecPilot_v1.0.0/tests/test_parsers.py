# -*- coding: utf-8 -*-
"""解析器单元测试：不联网，用样例输出验证「原始输出 → 中文发现」。"""
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from secpilot import importers, parsers, registry, scope  # noqa: E402


class FakeJob:
    def emit(self, *args, **kwargs):
        pass


def ctx(target, paths=None, scope_dict=None):
    return {"target": target, "paths": paths or {}, "scope": scope_dict or {}, "job": FakeJob(),
            "params": {}, "exit_code": 0, "warnings": []}


def test_nmap():
    xml = '''<?xml version="1.0"?><nmaprun><host><status state="up"/>
    <address addr="203.0.113.5" addrtype="ipv4"/><hostnames><hostname name="shop.example.com"/></hostnames>
    <ports>
      <port protocol="tcp" portid="6379"><state state="open"/><service name="redis" product="Redis" version="5.0.7"/></port>
      <port protocol="tcp" portid="443"><state state="open"/><service name="https" product="nginx" version="1.18.0"/>
        <script id="ssl-cert" output="VULNERABLE: certificate expired"/></port>
    </ports></host></nmaprun>'''
    r = parsers.parse(registry.get_tool("nmap"), xml, ctx("shop.example.com", {"xml": ""}))
    assert len(r["assets"]) >= 3
    assert any(f["severity"] in ("high", "critical") and "Redis" in f["title"] for f in r["findings"])
    assert any("NSE" in f["title"] for f in r["findings"])
    print("nmap parser ok", len(r["findings"]))


def test_sqlmap():
    out = """sqlmap identified the following injection point(s):
Parameter: id (GET)
    Type: boolean-based blind
    Title: AND boolean-based blind - WHERE or HAVING clause
    Payload: id=1 AND 1=1
    Type: time-based blind
    Payload: id=1 AND SLEEP(5)
back-end DBMS: MySQL >= 5.0.12
"""
    r = parsers.parse(registry.get_tool("sqlmap"), out, ctx("https://shop.example.com/product?id=1"))
    assert len(r["findings"]) == 1 and r["findings"][0]["severity"] == "critical"
    assert "MySQL" in r["findings"][0]["evidence"]
    print("sqlmap parser ok")


def test_dirsearch():
    import json
    fd, path = tempfile.mkstemp(suffix=".json")
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump({"results": [
            {"url": "https://shop.example.com/.git/HEAD", "status": 200, "size": 23},
            {"url": "https://shop.example.com/admin/", "status": 200, "size": 500},
            {"url": "https://shop.example.com/missing", "status": 404, "size": 0},
        ]}, fh)
    try:
        r = parsers.parse(registry.get_tool("dirsearch"), "", ctx("https://shop.example.com/", {"json": path}))
        assert len(r["findings"]) == 2
        assert any("Git" in f["title"] for f in r["findings"])
    finally:
        os.remove(path)
    print("dirsearch parser ok")


def test_hydra_john_hashcat():
    out = "[22][ssh] host: 203.0.113.5 login: deploy password: Secret123\n1 valid password found\n"
    r = parsers.parse(registry.get_tool("hydra"), out, ctx("203.0.113.5"))
    assert len(r["findings"]) == 1
    assert "Secret123" not in r["findings"][0]["evidence"]
    assert r["findings"][0]["evidence"].startswith("服务 ssh") and "S" in r["findings"][0]["evidence"]

    out = "deploy:Secret123\n2 password hashes cracked, 0 left\n"
    r = parsers.parse(registry.get_tool("john"), out, ctx(""))
    assert len(r["findings"]) == 1 and "Secret123" not in r["findings"][0]["evidence"]

    fd, path = tempfile.mkstemp(suffix=".out")
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write("5f4dcc3b5aa765d61d8327deb882cf99:password\n")
    try:
        r = parsers.parse(registry.get_tool("hashcat"), "Recovered........: 1/1 (100.00%)", ctx("", {"out": path}))
        assert len(r["findings"]) == 1 and "password" not in r["findings"][0]["evidence"]
    finally:
        os.remove(path)
    print("credential parsers ok")


def test_xray_msf_impacket():
    xray = '{"type":"web_vulnerability","detail":{"plugin":"sql_injection","target":{"url":"https://shop.example.com/p?id=1"},"payload":"id=1 AND 1=1","severity":"high"}}\n'
    r = parsers.parse(registry.get_tool("xray"), xray, ctx("https://shop.example.com/"))
    assert len(r["findings"]) == 1 and "SQL" in r["findings"][0]["title"]

    msf = "[+] http://shop.example.com/ (nginx 1.18.0)\n[+] 203.0.113.5:80 - The target is vulnerable.\n"
    r = parsers.parse(registry.get_tool("msf"), msf, ctx("203.0.113.5"))
    assert len(r["findings"]) == 1

    fd, path = tempfile.mkstemp(suffix=".txt")
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write("test01@CORP.LOCAL:$krb5asrep$23$test01@CORP.LOCAL:abc123def456\n")
    try:
        r = parsers.parse(registry.get_tool("impacket"), "", ctx("10.0.0.1", {"out": path}))
        assert len(r["findings"]) == 1 and "TEST01" in r["findings"][0]["title"].upper()
        assert "abc123" not in r["findings"][0]["evidence"]
    finally:
        os.remove(path)
    print("web/domain parsers ok")


def test_importers():
    nessus = '''<?xml version="1.0"?><NessusClientData_v2><Report name="x"><ReportHost name="shop.example.com">
    <HostProperties><tag name="host-ip">203.0.113.5</tag></HostProperties>
    <ReportItem port="443" protocol="tcp" severity="3" pluginID="1" pluginName="SSL Weak" pluginFamily="General">
    <description>desc</description><solution>fix</solution><plugin_output>out</plugin_output><risk_factor>High</risk_factor>
    </ReportItem></ReportHost></Report></NessusClientData_v2>'''
    scope_dict = scope.parse_targets("shop.example.com")
    r = importers.run("nessus", nessus, "x.nessus", {"scope": scope_dict})
    assert len(r["findings"]) == 1 and r["findings"][0]["severity"] == "high"

    openvas = '''<?xml version="1.0"?><report><results><result><name>Redis</name><host>shop.example.com</host>
    <port>6379/tcp</port><severity>8.5</severity><qod><value>90</value></qod><description>d</description><solution>s</solution>
    <nvt><name>Redis unauth</name><ref type="cve" id="CVE-2022-0543"/></nvt></result></results></report>'''
    r = importers.run("openvas", openvas, "x.xml", {"scope": scope_dict})
    assert len(r["findings"]) == 1 and r["findings"][0]["severity"] == "high"

    awvs = '{"vulnerabilities":[{"vt_name":"SQL Injection","affects_url":"https://shop.example.com/p?id=1","severity":"high","details":"d","recommendation":"r"}]}'
    r = importers.run("awvs", awvs, "x.json", {"scope": scope_dict})
    assert len(r["findings"]) == 1

    burp = '{"issue_events":[{"issue":{"name":"XSS","severity":"medium","confidence":"Firm","host":"shop.example.com","path":"/search","description":"d","remediation_background":"r"}}]}'
    r = importers.run("burp", burp, "x.json", {"scope": scope_dict})
    assert len(r["findings"]) == 1
    print("importers ok")


if __name__ == "__main__":
    test_nmap()
    test_sqlmap()
    test_dirsearch()
    test_hydra_john_hashcat()
    test_xray_msf_impacket()
    test_importers()
    print("ALL PARSER TESTS OK")
