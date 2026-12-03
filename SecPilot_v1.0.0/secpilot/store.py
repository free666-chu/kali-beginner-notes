# -*- coding: utf-8 -*-
"""项目状态、资产、发现和审计日志的持久化。"""
import copy
import json
import os
import threading
import time
import uuid
from pathlib import Path

from . import config, model


class StoreError(Exception):
    pass


class Store:
    def __init__(self):
        config.ensure_dirs()
        self.lock = threading.RLock()
        self._cache = {}
        self.active_path = config.DATA_DIR / "active.json"

    # ---------- 项目 ----------
    def _engagement_path(self, eng_id):
        return config.ENGAGEMENT_DIR / (eng_id + ".json")

    def list_engagements(self):
        out = []
        for p in sorted(config.ENGAGEMENT_DIR.glob("*.json"), key=lambda x: x.stat().st_mtime, reverse=True):
            try:
                e = json.loads(p.read_text(encoding="utf-8"))
                out.append({
                    "id": e.get("id"),
                    "name": e.get("name"),
                    "created_at": e.get("created_at"),
                    "demo": e.get("demo", False),
                    "mode": e.get("mode"),
                    "targets": e.get("targets_raw", [])[:3],
                    "finding_count": len([f for f in e.get("findings", []) if not f.get("demo")]),
                })
            except Exception:
                continue
        return out[:30]

    def active_id(self):
        with self.lock:
            try:
                return json.loads(self.active_path.read_text(encoding="utf-8")).get("id")
            except Exception:
                return None

    def set_active(self, eng_id):
        with self.lock:
            self.active_path.write_text(json.dumps({"id": eng_id}), encoding="utf-8")

    def get(self, eng_id):
        with self.lock:
            if eng_id in self._cache:
                return self._cache[eng_id]
            path = self._engagement_path(eng_id)
            if not path.exists():
                return None
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except Exception as exc:
                raise StoreError("项目文件损坏：%s" % exc)
            self._cache[eng_id] = data
            return data

    def active(self):
        eng_id = self.active_id()
        if not eng_id:
            return None
        return self.get(eng_id)

    def save(self, eng):
        with self.lock:
            eng["updated_at"] = model.now_iso()
            path = self._engagement_path(eng["id"])
            tmp = path.with_suffix(".tmp")
            tmp.write_text(json.dumps(eng, ensure_ascii=False, indent=2), encoding="utf-8")
            tmp.replace(path)
            self._cache[eng["id"]] = eng
            return eng

    def create(self, name, client, raw_targets, scope, mode, operator, authorized_statement, demo=False):
        eng_id = ("demo-" if demo else "eng-") + time.strftime("%Y%m%d-%H%M%S-") + uuid.uuid4().hex[:4]
        eng = {
            "schema": 1,
            "id": eng_id,
            "name": (name or "未命名项目").strip()[:80],
            "client": (client or "").strip()[:80],
            "operator": (operator or "").strip()[:40],
            "created_at": model.now_iso(),
            "updated_at": model.now_iso(),
            "mode": mode if mode in ("quick", "standard", "deep") else "quick",
            "demo": bool(demo),
            "targets_raw": [t for t in (raw_targets or []) if t][:100],
            "scope": scope,
            "authorized": {
                "confirmed": True,
                "statement": authorized_statement,
                "at": model.now_iso(),
            },
            "assets": [],
            "findings": [],
            "runs": [],
            "notes": "",
            "stats": {"requests": 0},
        }
        with self.lock:
            self.save(eng)
            self.set_active(eng_id)
            self.audit("project.create", {"project": eng_id, "name": eng["name"], "demo": bool(demo),
                                          "targets": eng["targets_raw"], "mode": eng["mode"]})
        return eng

    def demo_copy(self):
        """给 API 返回用的深拷贝，避免工作线程修改时读到半截数据。"""
        with self.lock:
            eng = self.active()
            return copy.deepcopy(eng) if eng else None

    # ---------- 运行记录 ----------
    def add_run(self, eng, run):
        with self.lock:
            n = len(eng.get("runs", [])) + 1
            run["id"] = "R-%04d" % n
            run.setdefault("created_at", model.now_iso())
            eng.setdefault("runs", []).append(run)
            self.save(eng)
            return run

    def update_run(self, eng, run_id, **fields):
        with self.lock:
            for r in eng.get("runs", []):
                if r.get("id") == run_id:
                    r.update(fields)
                    self.save(eng)
                    return r
            return None

    # ---------- 资产 ----------
    def merge_assets(self, eng, assets, run_id=""):
        added = []
        with self.lock:
            index = {model.asset_key(a): a for a in eng.get("assets", [])}
            for a in assets or []:
                if not a.get("value"):
                    continue
                k = model.asset_key(a)
                if k in index:
                    old = index[k]
                    for f in ("product", "version", "service", "ip", "host"):
                        if not old.get(f) and a.get(f):
                            old[f] = a[f]
                    old["last_seen"] = model.now_iso()
                    continue
                a["id"] = "A-%04d" % (len(eng.get("assets", [])) + 1)
                a["run_id"] = run_id
                eng.setdefault("assets", []).append(a)
                index[k] = a
                added.append(a)
            self.save(eng)
        return added

    # ---------- 发现 ----------
    def merge_findings(self, eng, findings, run_id=""):
        added = []
        with self.lock:
            index = {model.finding_key(f): f for f in eng.get("findings", [])}
            for f in findings or []:
                if not f.get("title"):
                    continue
                f["run_id"] = run_id or f.get("run_id", "")
                k = model.finding_key(f)
                if k in index:
                    old = index[k]
                    f["id"] = old.get("id")
                    old["occurrences"] = old.get("occurrences", 1) + 1
                    old["last_seen"] = model.now_iso()
                    # 真实数据优先于演示数据
                    if old.get("demo") and not f.get("demo"):
                        f["id"] = old.get("id")
                        f["first_seen"] = old.get("first_seen", f.get("first_seen"))
                        eng["findings"][eng["findings"].index(old)] = f
                        index[k] = f
                        added.append(f)
                    continue
                f["id"] = "F-%03d" % (len(eng.get("findings", [])) + 1)
                eng.setdefault("findings", []).append(f)
                index[k] = f
                added.append(f)
            self.save(eng)
        return added

    def set_finding_status(self, eng, finding_id, status):
        if status not in ("open", "resolved", "false_positive"):
            raise StoreError("无效的状态")
        with self.lock:
            for f in eng.get("findings", []):
                if f.get("id") == finding_id:
                    f["status"] = status
                    f["status_at"] = model.now_iso()
                    self.save(eng)
                    self.audit("finding.status", {"project": eng["id"], "finding": finding_id, "status": status})
                    return f
        raise StoreError("未找到该发现")

    # ---------- 审计 ----------
    def audit(self, action, payload):
        entry = {
            "ts": model.now_iso(),
            "action": action,
            "payload": payload,
        }
        try:
            path = config.LOG_DIR / ("audit-%s.jsonl" % time.strftime("%Y%m"))
            with self.lock:
                with open(path, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
        except Exception:
            pass


store = Store()
