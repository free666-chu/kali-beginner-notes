# -*- coding: utf-8 -*-
"""任务引擎：校验 → 调用工具 → 实时输出 → 解析 → 入库。

所有会发起网络请求的动作都必须经过授权范围校验；
所有命令使用 argv 列表执行，不经过 shell。
"""
import copy
import json
import os
import re
import queue
import shutil
import subprocess
import sys
import threading
import time
import traceback
import uuid

from . import commands, config, demo, model, native, analyzers, integrations, parsers, registry, scope as scope_mod


class ToolError(Exception):
    pass


def _now():
    return time.strftime("%H:%M:%S")


class Job:
    def __init__(self, job_id, tool, target, demo_mode=False):
        self.id = job_id
        self.tool = tool
        self.tool_id = tool["id"]
        self.tool_name = tool["name"]
        self.target = target
        self.demo = demo_mode
        self.status = "queued"
        self.lines = []
        self.seq = 0
        self.result = None
        self.error = ""
        self.run_id = ""
        self.started_at = None
        self.ended_at = None
        self.proc = None
        self.cancelled = False
        self.timed_out = False
        self.cond = threading.Condition()
        self.created_at = model.now_iso()
        self.command_display = ""
        self.warnings = []
        self._truncated = False
        self._secrets = []

    def add_secret(self, value):
        if value and len(str(value)) >= 3:
            self._secrets.append(str(value))

    def _redact(self, text):
        for s in self._secrets:
            text = text.replace(s, "******")
        text = re.sub(r"\$krb5(asrep|tgs)\$[^\s]+", r"$krb5\1$******", text, flags=re.I)
        text = re.sub(r"(?i)(password\s*[:=]\s*)\S+", r"\1******", text)
        text = re.sub(r"(?i)((?:cookie|authorization)\s*:\s*)[^\r\n]+", r"\1******", text)
        return text

    def emit(self, text, stream="stdout"):
        text = self._redact(str(text)).rstrip("\r\n")
        if not text:
            return
        with self.cond:
            for line in text.splitlines() or [""]:
                self.seq += 1
                if len(self.lines) < 40000:
                    self.lines.append({
                        "seq": self.seq,
                        "t": _now(),
                        "text": line[:4000],
                        "stream": stream,
                    })
                else:
                    self._truncated = True
            self.cond.notify_all()

    def set_status(self, status, error=""):
        with self.cond:
            self.status = status
            if error:
                self.error = error
            self.cond.notify_all()

    def finish(self, status, result=None, error=""):
        with self.cond:
            if self.status == "cancelled":
                status = "cancelled"
            self.status = status
            self.result = result
            if error:
                self.error = error
            self.ended_at = model.now_iso()
            self.cond.notify_all()

    def cancel(self):
        with self.cond:
            self.cancelled = True
            self.cond.notify_all()
        self._kill_proc()

    def _kill_proc(self):
        proc = self.proc
        if not proc or proc.poll() is not None:
            return
        try:
            if os.name == "nt":
                subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                               creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            else:
                proc.terminate()
        except Exception:
            pass
        try:
            proc.wait(timeout=3)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass

    def snapshot(self, include_lines=False):
        data = {
            "id": self.id,
            "tool_id": self.tool_id,
            "tool_name": self.tool_name,
            "target": self.target,
            "demo": self.demo,
            "status": self.status,
            "error": self.error,
            "run_id": self.run_id,
            "created_at": self.created_at,
            "started_at": self.started_at,
            "ended_at": self.ended_at,
            "command": self.command_display,
            "warnings": self.warnings,
            "seq": self.seq,
            "truncated": self._truncated,
        }
        if include_lines:
            data["lines"] = list(self.lines)
            data["result"] = self.result
        return data


class JobManager:
    def __init__(self, store):
        self.store = store
        self.lock = threading.RLock()
        self.jobs = {}
        self.order = []

    # ---------- 预检 ----------
    def _normalize_target(self, tool, target, eng):
        target = (target or "").strip()
        kind = tool.get("target_kind")
        if tool.get("scope_required") and not target:
            raise ToolError("请选择或填写测试目标。")
        if kind == "url":
            if target and not target.startswith(("http://", "https://")):
                target = "https://" + target
        elif kind in ("host", "domain", "any"):
            if target.startswith(("http://", "https://")):
                if kind == "host":
                    target = scope_mod.host_of(target)
                elif kind == "domain":
                    target = scope_mod.host_of(target)
        if tool.get("scope_required"):
            if not scope_mod.is_in_scope(eng.get("scope"), target):
                raise ToolError("目标 %s 不在授权范围内，已拒绝执行。" % target)
        return target

    def preflight(self, eng, tool_id, target, params, mode, demo_mode=False, ack=False, confirm=""):
        tool = registry.get_tool(tool_id)
        if not tool:
            raise ToolError("未知工具：%s" % tool_id)
        if tool.get("mode") == "import":
            return {"import_required": True, "tool": tool_id, "formats": tool.get("import_formats", [])}
        if tool.get("mode") == "manual":
            raise ToolError("该工具需要人工操作，SecPilot 不自动调用。请查看工具说明。")
        if not demo_mode and not registry.mode_allows(tool, mode):
            need = registry.MODE_LABELS.get(tool.get("min_mode"), tool.get("min_mode"))
            raise ToolError("当前项目模式为「%s」，该工具需要「%s」模式。可在项目设置中调整模式。"
                            % (registry.MODE_LABELS.get(mode, mode), need))
        params, errors = registry.validate_fields(tool, params or {})
        if errors and not demo_mode:
            raise ToolError("；".join(errors))
        if demo_mode:
            errors = []
        target = self._normalize_target(tool, target, eng)
        if tool.get("scope_required") and not target:
            raise ToolError("请选择或填写测试目标。")
        if tool.get("risk") in ("sensitive", "restricted") and not demo_mode and not ack:
            raise ToolError("该工具属于敏感操作，需要先确认授权与风险。")
        if tool.get("risk") == "restricted" and not demo_mode:
            if str(confirm).strip() != "确认":
                raise ToolError("请输入「确认」两个字，表示你已获得书面授权并理解风险。")
        settings = config.load_settings()
        av = registry.availability(tool, settings)
        if demo_mode:
            if not tool.get("demo"):
                raise ToolError("该工具没有演示数据。")
        elif not av.get("can_run"):
            raise ToolError(av.get("detail") or "工具当前不可用。")
        pre = {
            "tool": tool_id,
            "tool_name": tool["name"],
            "target": target,
            "demo": bool(demo_mode),
            "risk": tool.get("risk"),
            "risk_label": tool.get("risk_label"),
            "availability": av,
            "warnings": [],
            "command": "",
        }
        if tool.get("mode") == "cli" and not demo_mode:
            try:
                if tool["id"] in ("hydra", "impacket"):
                    pre["command"] = "（命令包含敏感参数，任务开始后显示脱敏版本）"
                else:
                    built = commands.build(tool, params, target, {"settings": settings, "job_id": "preflight"})
                    pre["command"] = commands.display(built["display"])
                    pre["warnings"].extend(built.get("warnings", []))
            except Exception as exc:
                raise ToolError(str(exc))
        if demo_mode:
            pre["warnings"].append("演示模式：输出为内置样例数据，不会向任何真实目标发包，也不会计入正式风险指数。")
        if tool_id == "nmap_vuln":
            pre["warnings"].append("NSE 漏洞脚本会产生较多请求，耗时可能超过 10 分钟。")
        if tool_id == "hydra":
            pre["warnings"].append("口令测试可能触发账号锁定。请确认客户允许，并保持低并发。")
        if tool_id == "sqlmap":
            pre["warnings"].append("SecPilot 已固定低风险参数，不会导出数据或执行系统命令。")
        if tool.get("risk") == "restricted":
            pre["confirm_word"] = "确认"
        return pre

    # ---------- 启动 ----------
    def start(self, eng, tool_id, target, params, mode, demo_mode=False, ack=False, confirm=""):
        pre = self.preflight(eng, tool_id, target, params, mode, demo_mode, ack, confirm)
        if pre.get("import_required"):
            raise ToolError("该工具通过「导入结果」使用，请点击导入按钮。")
        tool = registry.get_tool(tool_id)
        settings = config.load_settings()
        job_id = "job-" + uuid.uuid4().hex[:10]
        job = Job(job_id, tool, pre["target"], demo_mode)
        job.command_display = pre.get("command", "")
        job.warnings = pre.get("warnings", [])
        with self.lock:
            self.jobs[job_id] = job
            self.order.append(job_id)
            self._prune()
        run = {
            "tool_id": tool_id,
            "tool_name": tool["name"],
            "target": pre["target"],
            "mode": mode,
            "demo": bool(demo_mode),
            "status": "running",
            "started_at": model.now_iso(),
            "command": job.command_display,
            "job_id": job_id,
        }
        with self.store.lock:
            self.store.add_run(eng, run)
        job.run_id = run["id"]
        self.store.audit("tool.start", {
            "project": eng["id"], "tool": tool_id, "target": pre["target"],
            "demo": bool(demo_mode), "run": job.run_id,
        })
        t = threading.Thread(target=self._run, args=(job, eng, tool, pre, params, settings, mode),
                             daemon=True, name="job-" + tool_id)
        t.start()
        return job

    def _prune(self):
        while len(self.order) > 60:
            old = self.order.pop(0)
            self.jobs.pop(old, None)

    def get(self, job_id):
        with self.lock:
            return self.jobs.get(job_id)

    # ---------- 执行 ----------
    def _run(self, job, eng, tool, pre, params, settings, mode):
        job.started_at = model.now_iso()
        job.set_status("running")
        job.emit("SecPilot 任务已启动：%s" % tool["name"], "system")
        job.emit("目标：%s" % (job.target or "本地分析"), "system")
        if job.command_display:
            job.emit("命令：%s" % job.command_display, "system")
        if job.demo:
            job.emit("模式：演示（不会向真实目标发包）", "system")
        job.emit("-" * 58, "system")
        result = None
        warnings = list(job.warnings)
        try:
            if job.demo:
                result = demo.run(job, tool, job.target, params)
            else:
                kind = tool.get("mode")
                ctx = {
                    "eng": eng,
                    "job": job,
                    "tool": tool,
                    "target": job.target,
                    "params": params,
                    "settings": settings,
                    "mode": mode,
                    "warnings": warnings,
                }
                if kind == "native":
                    result = native.run(job, tool, job.target, params, settings, eng.get("scope"))
                elif kind == "local":
                    result = analyzers.run(job, tool, params)
                elif kind == "api":
                    result = integrations.run(job, tool, job.target, params, settings)
                elif kind == "cli":
                    result = self._run_cli(job, tool, job.target, params, settings, warnings,
                                           eng.get("scope"))
                elif kind == "import":
                    raise ToolError("该工具通过导入结果使用。")
                else:
                    raise ToolError("暂不支持的工具类型：%s" % kind)
            result = result or {}
            result.setdefault("assets", [])
            result.setdefault("findings", [])
            result.setdefault("summary", {})
            result.setdefault("warnings", warnings)
            result["demo"] = bool(job.demo)
            result["tool_id"] = tool["id"]
            result["target"] = job.target
            result["command"] = job.command_display
            result["run_id"] = job.run_id
            if result.get("parse_error"):
                job.emit("解析提示：" + str(result["parse_error"]), "stderr")
            # 入库
            with self.store.lock:
                for f in result["findings"]:
                    f["demo"] = bool(job.demo)
                self.store.merge_assets(eng, result["assets"], job.run_id)
                self.store.merge_findings(eng, result["findings"], job.run_id)
            counts = {}
            for f in result["findings"]:
                counts[f.get("severity", "info")] = counts.get(f.get("severity", "info"), 0) + 1
            result["counts"] = counts
            evidence_file = self._write_evidence(eng, job, result)
            if evidence_file:
                result["evidence_file"] = str(evidence_file)
            self.store.update_run(eng, job.run_id, **{
                "status": "done",
                "ended_at": model.now_iso(),
                "findings": len(result["findings"]),
                "assets": len(result["assets"]),
                "demo": bool(job.demo),
                "summary": (result.get("summary") or {}).get("headline", ""),
                "evidence_file": str(evidence_file) if evidence_file else "",
            })
            self.store.audit("tool.done", {
                "project": eng["id"], "tool": tool["id"], "run": job.run_id,
                "demo": bool(job.demo), "findings": len(result["findings"]),
            })
            job.emit("-" * 58, "system")
            job.emit("完成：新增 %d 条发现、%d 个资产%s"
                     % (len(result["findings"]), len(result["assets"]),
                        "（演示数据）" if job.demo else ""), "system")
            job.finish("succeeded", result=result)
            job.emit("__DONE__", "system")
        except Exception as exc:
            err = str(exc) or exc.__class__.__name__
            job.emit("任务失败：" + err, "stderr")
            if not isinstance(exc, ToolError):
                job.emit(traceback.format_exc(limit=3), "stderr")
            evidence_file = self._write_evidence(eng, job, None, err)
            try:
                self.store.update_run(eng, job.run_id, **{
                    "status": "cancelled" if job.cancelled else "failed",
                    "ended_at": model.now_iso(),
                    "error": err[:500],
                    "evidence_file": str(evidence_file) if evidence_file else "",
                })
            except Exception:
                pass
            self.store.audit("tool.failed", {"project": eng["id"], "tool": tool["id"],
                                             "run": job.run_id, "error": err[:300]})
            if job.cancelled:
                job.finish("cancelled", error="任务已取消")
            else:
                job.finish("failed", error=err)

    def _run_cli(self, job, tool, target, params, settings, warnings, scope=None):
        built = commands.build(tool, params, target, {"settings": settings, "job_id": job.id,
                                                       "project": job.run_id})
        for s in built.get("secrets", []):
            job.add_secret(s)
        job.command_display = job._redact(commands.display(built["display"]))
        job.emit("命令：" + job.command_display, "system")
        job.warnings.extend(built.get("warnings", []))
        out_dir = built.get("workdir") or config.DATA_DIR / "tmp"
        os.makedirs(str(out_dir), exist_ok=True)
        env = os.environ.copy()
        env.update(built.get("env") or {})
        argv = list(built["argv"])
        timeout = tool.get("timeout", 300)
        output_parts = []

        def cleanup_files():
            for path in built.get("cleanup") or []:
                try:
                    os.remove(path)
                except OSError:
                    pass

        def run_one(cmd, label=""):
            job.emit("▶ 执行 %s" % (label or os.path.basename(cmd[0])), "system")
            creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
            proc = subprocess.Popen(
                cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                cwd=str(out_dir), env=env, bufsize=0, creationflags=creationflags,
            )
            job.proc = proc
            timer = threading.Timer(timeout, self._timeout_job, args=(job,))
            timer.daemon = True
            timer.start()
            try:
                while True:
                    raw = proc.stdout.readline()
                    if not raw:
                        break
                    text = self._decode(raw)
                    output_parts.append(text)
                    job.emit(self._stream_text(tool, text), "stdout")
                    if job.cancelled:
                        job._kill_proc()
                        break
                code = proc.wait()
            finally:
                timer.cancel()
                job.proc = None
            job.emit("↳ 退出码：%d" % code, "system")
            return code

        try:
            code = run_one(argv)
        except Exception:
            cleanup_files()
            raise
        post_output = ""
        for post in built.get("post") or []:
            try:
                job.emit("▶ 读取结果", "system")
                creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
                p = subprocess.run(post, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                   stdin=subprocess.DEVNULL, cwd=str(out_dir), env=env,
                                   timeout=90, creationflags=creationflags)
                text = self._decode(p.stdout or b"")
                post_output += text
                output_parts.append(text)
                job.emit(self._stream_text(tool, text), "stdout")
            except Exception as exc:
                job.emit("读取结果失败：%s" % exc, "stderr")
        output = "".join(output_parts)
        if job.cancelled:
            cleanup_files()
            raise ToolError("任务已取消")
        if job.timed_out:
            cleanup_files()
            raise ToolError("任务超过时限（%d 秒），已停止。可缩小扫描范围后重试。" % timeout)
        try:
            result = parsers.parse(tool, output, {
                "target": target, "params": params, "paths": built.get("outputs", {}),
                "post_output": post_output, "exit_code": code, "warnings": warnings,
                "job": job, "scope": scope,
            })
        except Exception as exc:
            result = {
                "assets": [], "findings": [],
                "summary": {"headline": "工具执行完成，但结果解析失败。", "bullets": [str(exc)], "metrics": []},
                "parse_error": str(exc),
            }
        if code != 0 and not result.get("findings") and not result.get("assets"):
            cleanup_files()
            tail = output.strip().splitlines()[-4:]
            raise ToolError("工具退出码为 %d，未获得可用结果。%s" % (code, " | ".join(tail)[:400]))
        if code != 0:
            warnings.append("工具退出码为 %d，但已解析到部分结果，请复核。" % code)
        cleanup_files()
        result["warnings"] = warnings
        return result

    def _write_evidence(self, eng, job, result=None, error=""):
        try:
            directory = config.EVIDENCE_DIR / eng["id"]
            directory.mkdir(parents=True, exist_ok=True)
            path = directory / (job.run_id + ".log")
            lines = [
                "SecPilot 运行证据",
                "项目：%s (%s)" % (eng.get("name"), eng.get("id")),
                "运行：%s  工具：%s  目标：%s" % (job.run_id, job.tool_name, job.target or "本地"),
                "开始：%s  结束：%s" % (job.started_at, model.now_iso()),
                "演示：%s" % ("是" if job.demo else "否"),
                "命令：%s" % (job.command_display or "-"),
                "状态：%s" % (job.status if result is None else "succeeded"),
                "=" * 72,
            ]
            for line in job.lines[:20000]:
                lines.append("[%s] %s" % (line.get("t", ""), line.get("text", "")))
            if result:
                lines.append("=" * 72)
                lines.append("结果摘要：" + str((result.get("summary") or {}).get("headline", "")))
                for f in result.get("findings", []):
                    lines.append("[%s] %s | %s" % (f.get("severity"), f.get("title"), f.get("target")))
            if error:
                lines.append("错误：" + error)
            path.write_text("\n".join(lines), encoding="utf-8")
            if result is not None:
                jpath = directory / (job.run_id + ".result.json")
                safe = {
                    "run_id": job.run_id, "tool": job.tool_id, "target": job.target,
                    "demo": job.demo, "command": job.command_display,
                    "summary": result.get("summary"), "counts": result.get("counts"),
                    "findings": result.get("findings"), "assets": result.get("assets"),
                    "warnings": result.get("warnings"),
                }
                jpath.write_text(__import__("json").dumps(safe, ensure_ascii=False, indent=2, default=str),
                                 encoding="utf-8")
            return path
        except Exception:
            return None

    def _timeout_job(self, job):
        if job.status == "running" and not job.cancelled:
            job.timed_out = True
            job.emit("任务超时，正在停止……", "stderr")
            job._kill_proc()

    @staticmethod
    def _stream_text(tool, text):
        if tool["id"] in ("john", "hashcat"):
            text = re.sub(r"(?m)^([^\s:]{1,80}):(\S{1,160})$", r"\1:******", text)
        return text

    @staticmethod
    def _decode(raw):
        if isinstance(raw, str):
            return raw
        for enc in ("utf-8", "gb18030"):
            try:
                return raw.decode(enc)
            except UnicodeDecodeError:
                continue
        return raw.decode("utf-8", "replace")


job_manager = None


def init(store):
    global job_manager
    job_manager = JobManager(store)
    return job_manager
