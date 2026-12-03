# -*- coding: utf-8 -*-
"""SecPilot 配置与路径管理（仅使用 Python 标准库）。"""
import copy
import json
import os
import sys
import threading
from pathlib import Path

APP_NAME = "SecPilot"
APP_CN = "SecPilot 安测台"
VERSION = "1.0.0"

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.environ.get("SECPILOT_DATA", str(BASE_DIR / "data")))
WEB_DIR = BASE_DIR / "web"
WORDLIST_DIR = BASE_DIR / "wordlists"
EVIDENCE_DIR = DATA_DIR / "evidence"
REPORT_DIR = DATA_DIR / "reports"
ENGAGEMENT_DIR = DATA_DIR / "engagements"
LOG_DIR = DATA_DIR / "logs"

DEFAULT_SETTINGS = {
    "tool_paths": {},
    "api": {
        "shodan_key": "",
        "nessus_url": "",
        "nessus_access_key": "",
        "nessus_secret_key": "",
        "nessus_policy_id": "",
        "openvas_url": "",
        "openvas_user": "",
        "openvas_password": "",
        "awvs_url": "",
        "awvs_key": "",
        "burp_url": "",
        "burp_key": "",
    },
    "wordlist": "",
    "request_timeout": 10,
    "rate_limit": 8,
    "user_agent": "SecPilot/1.0 (authorized security assessment)",
    "max_evidence_mb": 20,
    "auto_open_browser": True,
}

_lock = threading.RLock()


def ensure_dirs():
    for d in (DATA_DIR, EVIDENCE_DIR, REPORT_DIR, ENGAGEMENT_DIR, LOG_DIR, WORDLIST_DIR):
        d.mkdir(parents=True, exist_ok=True)


def _settings_path():
    return DATA_DIR / "settings.json"


def _deep_merge(base, extra):
    out = copy.deepcopy(base)
    for k, v in (extra or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = v
    return out


def load_settings():
    ensure_dirs()
    with _lock:
        if not _settings_path().exists():
            return copy.deepcopy(DEFAULT_SETTINGS)
        try:
            raw = json.loads(_settings_path().read_text(encoding="utf-8"))
        except Exception:
            raw = {}
        return _deep_merge(DEFAULT_SETTINGS, raw)


def save_settings(settings):
    ensure_dirs()
    data = _deep_merge(DEFAULT_SETTINGS, settings)
    with _lock:
        tmp = _settings_path().with_suffix(".tmp")
        tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        tmp.replace(_settings_path())
    return data


def masked_settings(settings):
    """返回可安全发送到前端的配置（密钥只暴露是否已填写）。"""
    s = copy.deepcopy(settings)
    api = s.get("api", {})
    secret_keys = (
        "shodan_key", "nessus_access_key", "nessus_secret_key",
        "openvas_password", "awvs_key", "burp_key",
    )
    for key in secret_keys:
        value = api.get(key, "")
        api[key] = ""
        api[key + "_set"] = bool(value)
    return s


def apply_setting_updates(current, updates):
    """允许前端提交部分设置；空字符串表示清除，'__KEEP__' 表示保留原值。"""
    s = copy.deepcopy(current)
    if not isinstance(updates, dict):
        return s
    tool_paths = updates.get("tool_paths")
    if isinstance(tool_paths, dict):
        for k, v in tool_paths.items():
            if isinstance(v, str):
                s.setdefault("tool_paths", {})[k] = v.strip()
    api = updates.get("api")
    if isinstance(api, dict):
        for k, v in api.items():
            if not isinstance(v, str):
                continue
            if v == "__KEEP__":
                continue
            s.setdefault("api", {})[k] = v.strip()
    for k in ("wordlist", "user_agent"):
        if isinstance(updates.get(k), str):
            s[k] = updates[k].strip()
    for k in ("request_timeout", "rate_limit"):
        if isinstance(updates.get(k), (int, float)):
            s[k] = max(1, min(120, int(updates[k])))
    return s


def tool_path(settings, binary):
    custom = (settings.get("tool_paths") or {}).get(binary)
    if custom and os.path.exists(custom):
        return custom
    import shutil
    return shutil.which(binary)


def python_version():
    return "%d.%d.%d" % sys.version_info[:3]
