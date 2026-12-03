# -*- coding: utf-8 -*-
"""SecPilot 本地 Web 服务（仅监听 127.0.0.1）。"""
import argparse
import copy
import json
import mimetypes
import os
import re
import secrets
import socket
import sys
import threading
import time
import traceback
import urllib.parse
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import config, demo, engine, importers, model, registry, report, scope as scope_mod, store as store_mod

TOKEN = secrets.token_urlsafe(24)
START_TIME = time.time()
HOST = "127.0.0.1"


class ApiError(Exception):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


def _safe_json(obj):
    return json.dumps(obj, ensure_ascii=False, default=str)


def _engagement_state(eng):
    if not eng:
        return None
    include_demo = bool(eng.get("demo"))
    findings = model.sort_findings(eng.get("findings", []), include_demo=include_demo)
    risk = model.risk_score(eng.get("findings", []), include_demo=include_demo)
    runs = sorted(eng.get("runs", []), key=lambda r: r.get("started_at", ""), reverse=True)
    assets = eng.get("assets", [])
    data = copy.deepcopy(eng)
    data["findings"] = findings
    data["runs"] = runs
    data["risk"] = risk
    data["counts"] = {
        "findings": len(findings),
        "real_findings": len([f for f in eng.get("findings", []) if not f.get("demo")]),
        "assets": len(assets),
        "runs": len(runs),
        "open": len([f for f in findings if f.get("status", "open") == "open"]),
    }
    data["mode_label"] = registry.MODE_LABELS.get(eng.get("mode"), eng.get("mode"))
    data["scope_text"] = scope_mod.scope_summary(eng.get("scope") or {})
    data["candidate_targets"] = scope_mod.in_scope_urls(eng.get("scope") or {})
    return data


def _settings_public():
    s = config.load_settings()
    return config.masked_settings(s)


class Handler(BaseHTTPRequestHandler):
    server_version = "SecPilot/" + config.VERSION
    protocol_version = "HTTP/1.0"

    def log_message(self, fmt, *args):
        # 避免把带 token 的 URL 写进控制台
        pass

    # ---------- 基础响应 ----------
    def _send(self, status, body=b"", content_type="application/json; charset=utf-8", headers=None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _json(self, obj, status=200):
        self._send(status, _safe_json(obj).encode("utf-8"))

    def _error(self, message, status=400):
        self._json({"error": message}, status)

    def _body(self, limit=2 * 1024 * 1024):
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0:
            return {}
        if length > limit:
            raise ApiError("请求体过大。", 413)
        raw = self.rfile.read(length)
        try:
            return json.loads(raw.decode("utf-8"))
        except Exception:
            raise ApiError("请求不是有效的 JSON。")

    def _check_token(self):
        token = self.headers.get("X-SecPilot-Token") or ""
        if not secrets.compare_digest(token, TOKEN):
            raise ApiError("会话令牌无效，请刷新页面。", 403)
        origin = self.headers.get("Origin")
        if origin:
            allowed = "http://%s:%d" % (HOST, self.server.server_port)
            if origin != allowed:
                raise ApiError("拒绝跨站请求。", 403)

    def _check_get_token(self):
        qs = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
        token = (qs.get("token") or [""])[0]
        if not secrets.compare_digest(token, TOKEN):
            raise ApiError("会话令牌无效，请刷新页面。", 403)

    # ---------- 路由 ----------
    def do_GET(self):
        try:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            if path in ("/", "/index.html"):
                return self._serve_index()
            if path == "/favicon.ico":
                return self._send(204, b"", "image/x-icon")
            if path.startswith("/assets/"):
                return self._serve_static(path[len("/assets/"):])
            if path == "/api/health":
                return self._json({"ok": True, "version": config.VERSION, "uptime": int(time.time() - START_TIME)})
            if path == "/api/bootstrap":
                return self._bootstrap()
            if path == "/api/state":
                return self._state()
            if path == "/api/projects":
                return self._json({"projects": store_mod.store.list_engagements(),
                                   "active": store_mod.store.active_id()})
            if path.startswith("/api/jobs/") and path.endswith("/stream"):
                return self._stream(path.split("/")[3])
            if path.startswith("/api/jobs/"):
                return self._job(path.split("/")[3])
            if path.startswith("/api/report/file/"):
                return self._report_file(path[len("/api/report/file/"):], inline=True)
            if path.startswith("/api/report/download/"):
                return self._report_file(path[len("/api/report/download/"):], inline=False)
            raise ApiError("接口不存在。", 404)
        except ApiError as exc:
            self._error(str(exc), exc.status)
        except Exception as exc:
            traceback.print_exc()
            self._error("服务器内部错误：%s" % exc, 500)

    def do_POST(self):
        try:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            if path == "/api/project":
                self._check_token()
                return self._create_project(self._body())
            if path == "/api/settings":
                self._check_token()
                return self._save_settings(self._body())
            if path == "/api/preflight":
                self._check_token()
                return self._preflight(self._body())
            if path == "/api/run":
                self._check_token()
                return self._run(self._body())
            if path == "/api/import":
                self._check_token()
                return self._import(self._body(limit=35 * 1024 * 1024))
            if path == "/api/report":
                self._check_token()
                return self._build_report(self._body())
            m = re.match(r"^/api/findings/([^/]+)$", path)
            if m:
                self._check_token()
                return self._update_finding(m.group(1), self._body())
            if path == "/api/notes":
                self._check_token()
                return self._save_notes(self._body())
            m = re.match(r"^/api/jobs/([^/]+)/cancel$", path)
            if m:
                self._check_token()
                job = engine.job_manager.get(m.group(1))
                if not job:
                    raise ApiError("任务不存在或已过期。", 404)
                job.cancel()
                return self._json({"ok": True, "job": job.snapshot(include_lines=False)})
            raise ApiError("接口不存在。", 404)
        except ApiError as exc:
            self._error(str(exc), exc.status)
        except engine.ToolError as exc:
            self._error(str(exc), 400)
        except importers.ImportError as exc:
            self._error(str(exc), 400)
        except BrokenPipeError:
            pass
        except Exception as exc:
            traceback.print_exc()
            self._error("服务器内部错误：%s" % exc, 500)

    # ---------- 页面 ----------
    def _serve_index(self):
        path = config.WEB_DIR / "index.html"
        if not path.exists():
            return self._error("界面文件缺失，请重新安装。", 500)
        html = path.read_text(encoding="utf-8")
        html = html.replace("__SECPILOT_TOKEN__", TOKEN)
        html = html.replace("__SECPILOT_VERSION__", config.VERSION)
        body = html.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
                         "img-src 'self' data:; connect-src 'self'; font-src 'self'; frame-ancestors 'none'")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(body)

    def _serve_static(self, name):
        safe = os.path.basename(urllib.parse.unquote(name))
        if safe != name or safe.startswith("."):
            raise ApiError("非法路径。", 400)
        path = config.WEB_DIR / safe
        if not path.exists() or not path.is_file():
            raise ApiError("文件不存在。", 404)
        ctype = mimetypes.guess_type(str(path))[0] or "application/octet-stream"
        if safe.endswith(".js"):
            ctype = "text/javascript; charset=utf-8"
        if safe.endswith(".css"):
            ctype = "text/css; charset=utf-8"
        body = path.read_bytes()
        self._send(200, body, ctype, {"Cache-Control": "no-cache"})

    # ---------- API ----------
    def _bootstrap(self):
        settings = _settings_public()
        eng = _engagement_state(store_mod.store.active())
        projects = store_mod.store.list_engagements()
        self._json({
            "app": {"name": config.APP_CN, "version": config.VERSION,
                    "python": config.python_version(), "data_dir": str(config.DATA_DIR)},
            "stages": registry.stage_catalog(config.load_settings()),
            "settings": settings,
            "engagement": eng,
            "projects": projects,
            "severity": model.SEVERITIES,
            "modes": [{"id": k, "label": v, "desc": {
                "quick": "只做公开信息与低影响体检，适合先摸底。",
                "standard": "加入端口服务、目录与 Web 漏洞扫描，适合常规评估。",
                "deep": "在书面授权下进行口令与域内验证，敏感操作逐项确认。",
            }[k]} for k, v in registry.MODE_LABELS.items()],
        })

    def _state(self):
        self._json({"engagement": _engagement_state(store_mod.store.active()),
                    "settings": _settings_public()})

    def _create_project(self, body):
        name = str(body.get("name") or "").strip()
        if not name:
            raise ApiError("请填写项目名称。")
        if len(name) > 80:
            raise ApiError("项目名称过长。")
        demo_mode = bool(body.get("demo"))
        if demo_mode:
            scope = scope_mod.parse_targets(demo.DEMO_HOST, include_subdomains=True)
            eng = store_mod.store.create(
                name or "演示项目 · DemoShop 商城", "演示客户", [demo.DEMO_HOST], scope,
                "standard", str(body.get("operator") or "演示用户"), "内置演示数据，不涉及真实目标",
                demo=True,
            )
            demo.seed(store_mod.store, eng)
            return self._json({"engagement": _engagement_state(eng), "demo": True})
        targets = str(body.get("targets") or "").strip()
        if not targets:
            raise ApiError("请填写授权目标（域名、IP 或 URL）。")
        if not body.get("authorized"):
            raise ApiError("请先勾选授权声明：你已获得目标所有者的书面授权。")
        mode = body.get("mode") or "quick"
        if mode not in registry.MODE_LABELS:
            raise ApiError("无效的测试模式。")
        include_subs = bool(body.get("include_subdomains", True))
        try:
            scope = scope_mod.parse_targets(targets, include_subdomains=include_subs)
        except scope_mod.ScopeError as exc:
            raise ApiError(str(exc))
        raw_targets = [t.strip() for t in re.split(r"[\r\n,;，；]+", targets) if t.strip()][:100]
        eng = store_mod.store.create(
            name, str(body.get("client") or ""), raw_targets, scope, mode,
            str(body.get("operator") or ""),
            str(body.get("statement") or "已确认获得目标所有者的书面授权，并遵守测试时间窗与禁止动作。"),
        )
        return self._json({"engagement": _engagement_state(eng)})

    def _save_settings(self, body):
        current = config.load_settings()
        updated = config.apply_setting_updates(current, body)
        saved = config.save_settings(updated)
        store_mod.store.audit("settings.update", {"keys": sorted((body or {}).keys())})
        return self._json({"settings": config.masked_settings(saved),
                           "stages": registry.stage_catalog(saved)})

    def _active(self):
        eng = store_mod.store.active()
        if not eng:
            raise ApiError("还没有项目，请先新建授权项目。")
        return eng

    def _preflight(self, body):
        eng = self._active()
        tool_id = body.get("tool")
        target = body.get("target") or ""
        params = body.get("params") or {}
        demo_mode = bool(body.get("demo"))
        ack = bool(body.get("ack"))
        confirm = body.get("confirm") or ""
        pre = engine.job_manager.preflight(eng, tool_id, target, params, eng.get("mode"),
                                           demo_mode=demo_mode, ack=ack, confirm=confirm)
        pre["mode"] = eng.get("mode")
        pre["mode_label"] = registry.MODE_LABELS.get(eng.get("mode"))
        self._json(pre)

    def _run(self, body):
        eng = self._active()
        tool_id = body.get("tool")
        pre = engine.job_manager.preflight(
            eng, tool_id, body.get("target") or "", body.get("params") or {},
            eng.get("mode"), demo_mode=bool(body.get("demo")),
            ack=bool(body.get("ack")), confirm=body.get("confirm") or "",
        )
        if pre.get("import_required"):
            raise ApiError("该工具通过导入结果使用，请点击「导入结果」。")
        job = engine.job_manager.start(
            eng, tool_id, body.get("target") or "", body.get("params") or {},
            eng.get("mode"), demo_mode=bool(body.get("demo")),
            ack=bool(body.get("ack")), confirm=body.get("confirm") or "",
        )
        self._json({"job": job.snapshot(include_lines=False), "token": TOKEN})

    def _job(self, job_id):
        job = engine.job_manager.get(job_id)
        if not job:
            raise ApiError("任务不存在或已过期。", 404)
        self._json({"job": job.snapshot(include_lines=True)})

    def _stream(self, job_id):
        self._check_get_token()
        job = engine.job_manager.get(job_id)
        if not job:
            raise ApiError("任务不存在。", 404)
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.send_header("X-Accel-Buffering", "no")
        self.end_headers()
        idx = 0
        last_status = None
        last_ping = time.time()
        try:
            while True:
                with job.cond:
                    lines = list(job.lines[idx:])
                    idx += len(lines)
                    status = job.status
                    job.cond.wait(timeout=1.0)
                for line in lines:
                    self._sse({"type": "line", "line": line})
                if status != last_status:
                    self._sse({"type": "status", "status": status,
                               "error": job.error, "demo": job.demo})
                    last_status = status
                if status not in ("queued", "running"):
                    if job.result:
                        self._sse({"type": "result_summary",
                                   "summary": (job.result.get("summary") or {}),
                                   "counts": job.result.get("counts") or {},
                                   "run_id": job.run_id})
                    self._sse({"type": "end", "status": status, "error": job.error,
                               "run_id": job.run_id})
                    break
                if time.time() - last_ping > 15:
                    self._sse({"type": "ping", "t": int(time.time())})
                    last_ping = time.time()
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
            return
        except Exception:
            return

    def _sse(self, obj):
        payload = ("data: " + _safe_json(obj) + "\n\n").encode("utf-8")
        self.wfile.write(payload)
        self.wfile.flush()

    def _import(self, body):
        eng = self._active()
        tool_id = body.get("tool")
        tool = registry.get_tool(tool_id)
        if not tool:
            raise ApiError("未知工具。")
        if tool.get("mode") != "import":
            raise ApiError("该工具不支持结果导入。")
        content = body.get("content") or ""
        if not content.strip():
            raise ApiError("文件内容为空。")
        filename = os.path.basename(str(body.get("filename") or "import.dat"))
        fmt = body.get("format") or ""
        run = store_mod.store.add_run(eng, {
            "tool_id": tool_id, "tool_name": tool["name"] + "（导入）",
            "target": body.get("target") or "", "mode": eng.get("mode"),
            "demo": False, "status": "running", "started_at": model.now_iso(),
            "command": "导入文件：%s" % filename,
        })
        try:
            result = importers.run(fmt, content, filename, {"scope": eng.get("scope"),
                                                            "target": body.get("target") or ""})
        except Exception as exc:
            store_mod.store.update_run(eng, run["id"], status="failed", ended_at=model.now_iso(),
                                   error=str(exc)[:300])
            raise
        result["demo"] = False
        result["tool_id"] = tool_id
        result["target"] = body.get("target") or ""
        result["run_id"] = run["id"]
        result["filename"] = filename
        with store_mod.store.lock:
            store_mod.store.merge_assets(eng, result["assets"], run["id"])
            store_mod.store.merge_findings(eng, result["findings"], run["id"])
        counts = {}
        for f in result["findings"]:
            counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        result["counts"] = counts
        store_mod.store.update_run(eng, run["id"], **{
            "status": "done", "ended_at": model.now_iso(),
            "findings": len(result["findings"]), "assets": len(result["assets"]),
            "summary": (result.get("summary") or {}).get("headline", ""),
        })
        store_mod.store.audit("import.done", {"project": eng["id"], "tool": tool_id,
                                              "filename": filename, "findings": len(result["findings"])})
        self._json({"result": result, "run_id": run["id"],
                    "engagement": _engagement_state(eng)})

    def _build_report(self, body):
        eng = self._active()
        fmt = (body.get("format") or "html").lower()
        if fmt not in ("html", "md", "docx"):
            raise ApiError("不支持的格式。")
        include_demo = body.get("include_demo")
        path = report.build(eng, fmt, include_demo=bool(include_demo) if include_demo is not None else None)
        name = os.path.basename(str(path))
        store_mod.store.audit("report.export", {"project": eng["id"], "format": fmt, "file": name})
        url = "/api/report/file/%s?token=%s" % (urllib.parse.quote(name), TOKEN)
        download = "/api/report/download/%s?token=%s" % (urllib.parse.quote(name), TOKEN)
        self._json({"file": name, "url": url, "download": download, "format": fmt})

    def _report_file(self, name, inline=True):
        self._check_get_token()
        name = urllib.parse.unquote(name)
        safe = os.path.basename(name)
        if safe != name:
            raise ApiError("非法文件名。", 400)
        path = config.REPORT_DIR / safe
        if not path.exists() or not path.is_file():
            raise ApiError("报告不存在。", 404)
        ctype = mimetypes.guess_type(str(path))[0] or "application/octet-stream"
        if safe.endswith(".html"):
            ctype = "text/html; charset=utf-8"
        headers = {}
        if not inline:
            ascii_name = safe.encode("ascii", "ignore").decode() or "secpilot-report"
            headers["Content-Disposition"] = 'attachment; filename="%s"' % ascii_name
        body = path.read_bytes()
        self._send(200, body, ctype, headers)

    def _update_finding(self, finding_id, body):
        eng = self._active()
        try:
            finding = store_mod.store.set_finding_status(eng, finding_id, body.get("status"))
        except store_mod.StoreError as exc:
            raise ApiError(str(exc), 404)
        self._json({"finding": finding, "engagement": _engagement_state(eng)})

    def _save_notes(self, body):
        eng = self._active()
        notes = str(body.get("notes") or "")[:20000]
        eng["notes"] = notes
        store_mod.store.save(eng)
        self._json({"ok": True, "notes": notes})


def run(port=8765, open_browser=True):
    config.ensure_dirs()
    store_mod.store = store_mod.Store()
    engine.init(store_mod.store)
    # 清理过期的临时目录
    try:
        tmp = config.DATA_DIR / "tmp"
        cutoff = time.time() - 3 * 86400
        if tmp.exists():
            for p in tmp.iterdir():
                try:
                    if p.is_dir() and p.stat().st_mtime < cutoff:
                        import shutil
                        shutil.rmtree(p, ignore_errors=True)
                except OSError:
                    pass
    except Exception:
        pass
    server = None
    chosen = port
    last_error = None
    for candidate in range(port, min(65535, port + 20)):
        try:
            server = ThreadingHTTPServer((HOST, candidate), Handler)
            chosen = candidate
            break
        except OSError as exc:
            last_error = exc
            continue
    if server is None:
        print("无法启动：端口 %d 附近都被占用（%s）。请用 --port 指定其他端口。" % (port, last_error))
        return
    server.daemon_threads = True
    url = "http://%s:%d/" % (HOST, chosen)
    print("")
    print("  %s  v%s" % (config.APP_CN, config.VERSION))
    print("  ─────────────────────────────────────────────")
    print("  本地地址：%s" % url)
    print("  数据目录：%s" % config.DATA_DIR)
    print("  仅监听 127.0.0.1；按 Ctrl+C 停止")
    print("")
    if open_browser:
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n正在停止……")
    finally:
        server.shutdown()
        server.server_close()


def main():
    parser = argparse.ArgumentParser(description="SecPilot 安测台")
    parser.add_argument("--port", type=int, default=int(os.environ.get("SECPILOT_PORT", "8765")))
    parser.add_argument("--no-browser", action="store_true")
    args = parser.parse_args()
    run(args.port, not args.no_browser)


if __name__ == "__main__":
    main()
