# -*- coding: utf-8 -*-
"""授权范围解析与强制校验。

SecPilot 的所有外发目标都要经过这里；范围外的目标一律拒绝执行。
"""
import ipaddress
import re
from urllib.parse import urlsplit, urlunsplit

DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[a-z0-9\u4e00-\u9fa5_-]{1,63}(?<!-)"
    r"(\.(?!-)[a-z0-9\u4e00-\u9fa5_-]{1,63}(?<!-))+\.?$"
)
HOST_PORT_RE = re.compile(r"^([^:/\s]+):(\d{1,5})$")


class ScopeError(ValueError):
    pass


def _norm_host(host):
    host = (host or "").strip().lower().rstrip(".")
    if not host:
        return ""
    try:
        host = host.encode("idna").decode("ascii")
    except Exception:
        pass
    return host


def _valid_port(port):
    try:
        p = int(port)
    except (TypeError, ValueError):
        return False
    return 1 <= p <= 65535


def parse_targets(raw_text, include_subdomains=True):
    """把用户输入解析为授权范围。

    支持：域名、子域名、IPv4/IPv6、CIDR、http(s) URL、host:port。
    返回 scope dict，同时抛出 ScopeError（带用户可读的中文原因）。
    """
    scope = {
        "domains": [],
        "exact_hosts": [],
        "ips": [],
        "cidrs": [],
        "urls": [],
        "include_subdomains": bool(include_subdomains),
    }
    invalid = []
    lines = []
    for line in re.split(r"[\r\n,;，；]+", raw_text or ""):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        lines.append(line)
    if not lines:
        raise ScopeError("请至少填写一个目标（域名、IP 或 URL）。")
    if len(lines) > 100:
        raise ScopeError("目标数量过多（最多 100 个），请拆分项目后再测。")

    for item in lines:
        if item.startswith(("http://", "https://")):
            try:
                u = urlsplit(item)
                host = _norm_host(u.hostname)
                port = u.port
            except ValueError:
                invalid.append(item + "（URL 格式不正确）")
                continue
            if not host:
                invalid.append(item + "（URL 缺少主机名）")
                continue
            if not (_is_ip(host) or DOMAIN_RE.match(host) or host == "localhost"):
                invalid.append(item + "（主机名格式不正确）")
                continue
            scheme = u.scheme.lower()
            netloc = host if not port else "%s:%d" % (host, port)
            path = u.path or "/"
            clean = urlunsplit((scheme, netloc, path, u.query, ""))
            scope["urls"].append(clean)
            scope["exact_hosts"].append(host)
            continue

        m = HOST_PORT_RE.match(item)
        if m and not item.count(":"):
            pass
        if m:
            host, port = _norm_host(m.group(1)), m.group(2)
            if _valid_port(port) and (_is_ip(host) or DOMAIN_RE.match(host) or host == "localhost"):
                scope["exact_hosts"].append(host)
                if _is_ip(host):
                    scope["ips"].append(host)
                else:
                    scope["domains"].append(host)
                continue

        if "/" in item:
            try:
                net = ipaddress.ip_network(item, strict=False)
            except ValueError:
                invalid.append(item + "（CIDR 网段格式不正确）")
                continue
            scope["cidrs"].append(str(net))
            continue

        host = _norm_host(item)
        if _is_ip(host):
            scope["ips"].append(host)
        elif host == "localhost":
            scope["exact_hosts"].append(host)
            scope["domains"].append(host)
        elif DOMAIN_RE.match(host):
            scope["domains"].append(host)
        else:
            invalid.append(item + "（无法识别为域名/IP/URL）")

    for key in ("domains", "exact_hosts", "ips", "cidrs", "urls"):
        seen = []
        for v in scope[key]:
            if v not in seen:
                seen.append(v)
        scope[key] = seen

    if invalid:
        raise ScopeError("以下目标无法识别：\n" + "\n".join("· " + x for x in invalid[:8]))
    if not any(scope[k] for k in ("domains", "ips", "cidrs", "urls")):
        raise ScopeError("没有解析到有效目标，请检查输入。")
    return scope


def _is_ip(value):
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def host_of(value):
    """从 URL / host:port / 主机名中提取主机名。"""
    value = (value or "").strip()
    if value.startswith(("http://", "https://")):
        try:
            return _norm_host(urlsplit(value).hostname)
        except ValueError:
            return ""
    m = HOST_PORT_RE.match(value)
    if m:
        return _norm_host(m.group(1))
    return _norm_host(value)


def port_of(value, default=None):
    value = (value or "").strip()
    if value.startswith(("http://", "https://")):
        try:
            u = urlsplit(value)
            if u.port:
                return u.port
        except ValueError:
            pass
        return 443 if value.startswith("https://") else 80
    m = HOST_PORT_RE.match(value)
    if m and _valid_port(m.group(2)):
        return int(m.group(2))
    return default


def _domain_matches(host, allowed, include_subdomains):
    host = _norm_host(host)
    allowed = _norm_host(allowed)
    if host == allowed:
        return True
    return bool(include_subdomains and host.endswith("." + allowed))


def is_in_scope(scope, value):
    """检查 URL / 主机名 / IP 是否落在授权范围内。"""
    if not scope:
        return False
    host = host_of(value)
    if not host:
        return False
    if host in (scope.get("exact_hosts") or []):
        return True
    if _is_ip(host):
        ip = ipaddress.ip_address(host)
        if host in (scope.get("ips") or []):
            return True
        for cidr in scope.get("cidrs") or []:
            try:
                if ip in ipaddress.ip_network(cidr):
                    return True
            except ValueError:
                continue
        return False
    include_sub = scope.get("include_subdomains", True)
    if host in (scope.get("exact_hosts") or []):
        return True
    for domain in scope.get("domains") or []:
        if _domain_matches(host, domain, include_sub):
            return True
    return False


def in_scope_urls(scope, limit=50):
    """给前端的目标下拉提供候选值。"""
    values = []
    for u in scope.get("urls") or []:
        values.append(u)
    for d in scope.get("domains") or []:
        if d == "localhost":
            continue
        values.append("https://" + d)
    for ip in scope.get("ips") or []:
        values.append(ip)
    for c in scope.get("cidrs") or []:
        values.append(c)
    out = []
    for v in values:
        if v not in out:
            out.append(v)
    return out[:limit]


def scope_summary(scope):
    parts = []
    if scope.get("domains"):
        parts.append("域名 " + "、".join(scope["domains"][:3]) + (" 等" if len(scope["domains"]) > 3 else ""))
    if scope.get("ips"):
        parts.append("IP " + "、".join(scope["ips"][:3]))
    if scope.get("cidrs"):
        parts.append("网段 " + "、".join(scope["cidrs"][:3]))
    if scope.get("urls"):
        parts.append("URL %d 个" % len(scope["urls"]))
    return "；".join(parts) or "未设置"


def assert_in_scope(scope, target):
    if not is_in_scope(scope, target):
        raise ScopeError("目标 %s 不在本项目的授权范围内，已拒绝执行。" % target)


def scope_for_storage(scope):
    return {k: list(v) if isinstance(v, list) else v for k, v in scope.items()}
