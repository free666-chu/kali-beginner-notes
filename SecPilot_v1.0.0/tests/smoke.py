# -*- coding: utf-8 -*-
"""SecPilot 冒烟测试：不依赖第三方库，针对已启动的本地服务运行。

用法：先启动 python app.py --no-browser，然后 python tests/smoke.py
"""
import json
import re
import sys
import time
import urllib.error
import urllib.request

BASE = "http://127.0.0.1:8765"


def http(path, method="GET", body=None, token=None, headers=None):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("X-SecPilot-Token", token)
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            raw = resp.read()
            ctype = resp.headers.get("Content-Type", "")
            if "json" in ctype:
                return json.loads(raw.decode("utf-8"))
            return raw.decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", "replace")
        raise RuntimeError("HTTP %d %s: %s" % (exc.code, path, raw))


def sse(path):
    req = urllib.request.Request(BASE + path)
    events = []
    with urllib.request.urlopen(req, timeout=120) as resp:
        for raw in resp:
            line = raw.decode("utf-8", "replace").strip()
            if line.startswith("data: "):
                events.append(json.loads(line[6:]))
    return events


def main():
    html = http("/")
    token = re.search(r'name="secpilot-token" content="([^"]+)"', html).group(1)
    print("[ok] index + token")
    boot = http("/api/bootstrap", token=token)
    print("[ok] bootstrap: %d tools, %d stages" % (sum(len(s["tools"]) for s in boot["stages"]), len(boot["stages"])))

    res = http("/api/project", "POST", {"demo": True, "name": "冒烟演示项目"}, token)
    eng = res["engagement"]
    print("[ok] demo project:", eng["id"], "findings", len(eng["findings"]))
    assert len(eng["findings"]) >= 5

    pre = http("/api/preflight", "POST", {"tool": "native", "target": "https://demo-shop.example.com/", "params": {}, "demo": True}, token)
    print("[ok] preflight:", pre.get("demo"), pre.get("warnings", [])[:1])
    job = http("/api/run", "POST", {"tool": "native", "target": "https://demo-shop.example.com/", "params": {}, "demo": True}, token)["job"]
    print("[ok] job started:", job["id"])
    events = sse("/api/jobs/%s/stream?token=%s" % (job["id"], token))
    kinds = [e["type"] for e in events]
    print("[ok] sse events:", len(events), "lines", kinds.count("line"), "end", "end" in kinds)
    snap = http("/api/jobs/" + job["id"], token=token)["job"]
    print("[ok] job status:", snap["status"], "findings", len((snap.get("result") or {}).get("findings", [])))

    for fmt in ("html", "md", "docx"):
        rep = http("/api/report", "POST", {"format": fmt}, token)
        print("[ok] report", fmt, rep["file"])

    state = http("/api/state", token=token)["engagement"]
    print("[ok] final state: findings", len(state["findings"]), "assets", len(state["assets"]), "risk", state["risk"]["score"])

    # Nessus 导入样例
    nessus = """<?xml version="1.0" ?><NessusClientData_v2><Report name="demo"><ReportHost name="demo-shop.example.com">
    <HostProperties><tag name="host-ip">203.0.113.42</tag></HostProperties>
    <ReportItem port="6379" svc_name="redis" protocol="tcp" severity="3" pluginID="11219" pluginName="Redis 未授权访问" pluginFamily="Databases">
    <description>Redis 可直接访问。</description><solution>限制访问并启用认证。</solution><plugin_output>PONG</plugin_output><risk_factor>High</risk_factor><cve>CVE-2022-0543</cve>
    </ReportItem></ReportHost></Report></NessusClientData_v2>"""
    imp = http("/api/import", "POST", {"tool": "nessus", "filename": "demo.nessus", "content": nessus,
                                       "format": "nessus"}, token)
    print("[ok] import:", imp["result"]["summary"]["headline"])
    print("SMOKE OK")


if __name__ == "__main__":
    sys.exit(main())
