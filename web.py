#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# MiniRecon — 授权安全测试教学工具
# Copyright (C) 2026 Calvin
# SPDX-License-Identifier: GPL-3.0-or-later
#
# 本程序是自由软件：你可以依据 GNU GPL v3（或更新版本）再分发 / 修改；
# 不提供任何担保。详见根目录 LICENSE。

"""
MiniRecon 本地可视化控制台。

只监听 127.0.0.1，不对外暴露；所有动作复用 minirecon.py 的引擎与授权闸门。
浏览器打开 http://127.0.0.1:8764 即可使用。

启动：python3 minirecon.py web
"""

from __future__ import annotations

import argparse
import json
import re
import shlex
import shutil
import socket
import subprocess
import sys
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import i18n as _i18n
import minirecon as mk

HERE = Path(__file__).resolve().parent
STATIC_DIR = HERE / "web"
DOCS_DIR = HERE / "docs"
LAB_PORT = 8765
VERSION = mk.VERSION

_state = {"lab": None, "port": LAB_PORT}


# ---------------------------------------------------------------- 靶场管理

def _port_open(port: int, timeout: float = 0.4) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=timeout):
            return True
    except OSError:
        return False


def lab_status() -> dict:
    running = _port_open(_state["port"])
    return {"running": running, "port": _state["port"],
            "url": f"http://127.0.0.1:{_state['port']}/" if running else ""}


def start_lab(port: int = LAB_PORT) -> dict:
    _state["port"] = port
    if _port_open(port):
        return lab_status()
    proc = subprocess.Popen(
        [sys.executable, str(mk.LAB_APP), "--port", str(port), "--reset"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    _state["lab"] = proc
    deadline = time.time() + 8
    while time.time() < deadline:
        if _port_open(port):
            return lab_status()
        if proc.poll() is not None:
            break
        time.sleep(0.1)
    return {"running": False, "port": port, "error": "靶场没有在 8 秒内启动"}


def stop_lab() -> dict:
    proc = _state.get("lab")
    if proc and proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
    _state["lab"] = None
    return {"running": False, "port": _state["port"], "url": ""}


# ---------------------------------------------------------------- 模块调度

def _scope(url: str, params: dict, action: str):
    target = mk.parse_target(url)
    if mk.is_local_target(target.host):
        return target
    if not params.get("authorized"):
        raise SystemExit(
            f"{target.host} 是公网地址。确认已获得书面授权后，"
            "勾选左下角「我已获得目标授权」再运行。"
        )
    return target


def _cards(findings: list) -> list:
    cards = []
    for finding in findings:
        severity = finding.get("severity")
        if not severity:
            confidence = finding.get("confidence")
            severity = "high" if confidence == "high" else "medium" if confidence == "medium" else "info"
        meta = {
            key: value
            for key, value in finding.items()
            if key not in ("type", "title", "detail", "severity", "evidence")
            and value not in (None, "", [])
        }
        cards.append({
            "severity": severity,
            "title": finding.get("title") or finding.get("type", "发现"),
            "detail": finding.get("detail") or finding.get("evidence") or "",
            "meta": meta,
        })
    return cards


def _scan(params: dict) -> dict:
    target = _scope(params["target"], params, "端口扫描")
    ports = mk.parse_ports(params.get("ports") or None)
    if target.port and target.port not in ports:
        ports.append(target.port)
        ports.sort()
    open_ports = mk.scan_ports(target.host, ports, float(params.get("timeout") or 1.0))
    findings = [
        {"type": "open-port", "severity": "info", "title": f"开放端口 {port}/tcp",
         "detail": f"{mk.COMMON_PORTS.get(port, 'unknown')} {banner}".strip(),
         "port": port, "service": mk.COMMON_PORTS.get(port, "unknown"), "banner": banner}
        for port, banner in open_ports
    ]
    text = ""
    info = {}
    if target.scheme in ("http", "https"):
        info, http_findings = mk.fingerprint(target.url, timeout=max(1.0, float(params.get("timeout") or 5.0)))
        findings.extend(http_findings)
        if "error" not in info:
            text = "\n".join([
                f"URL      {target.url}",
                f"Status   {info['status']}  ({info['elapsed_ms']} ms, {info['bytes']} bytes)",
                f"Title    {info.get('title') or '-'}",
                *[f"{key:<16} {value[:160]}" for key, value in info["headers"].items()],
                *([f"Hints    {', '.join(info['hints'])}"] if info.get("hints") else []),
                *([f"缺失头   {', '.join(info['missing_headers'])}"] if info.get("missing_headers") else []),
            ])
    observations = [
        ("port", str(port), f"{mk.COMMON_PORTS.get(port, 'unknown')} {banner}".strip())
        for port, banner in open_ports
    ]
    if info.get("headers"):
        for key in ("Server", "X-Powered-By"):
            if key in info["headers"]:
                observations.append(("http", key, info["headers"][key]))
        if info.get("title"):
            observations.append(("http", "Title", info["title"]))
    _record(target.host, "scan", observations)
    return {"target": target.url, "summary": f"扫描 {len(ports)} 个端口，{len(open_ports)} 个开放",
            "cards": _cards(findings), "text": text}


def _fingerprint(params: dict) -> dict:
    target = _scope(params["url"], params, "HTTP 指纹")
    info, findings = mk.fingerprint(target.url, timeout=float(params.get("timeout") or 8.0))
    if "error" in info:
        return {"target": target.url, "summary": f"请求失败：{info['error']}", "cards": [], "text": ""}
    text = "\n".join([
        f"Status   {info['status']}  ({info['elapsed_ms']} ms, {info['bytes']} bytes)",
        f"Title    {info.get('title') or '-'}",
        *[f"{key:<16} {value[:160]}" for key, value in info["headers"].items()],
        *([f"Hints    {', '.join(info['hints'])}"] if info.get("hints") else []),
    ])
    return {"target": target.url, "summary": f"HTTP {info['status']} · {info.get('title') or '无标题'}",
            "cards": _cards(findings), "text": text}


def _dirb(params: dict) -> dict:
    target = _scope(params["url"], params, "目录探测")
    words = mk.load_wordlist(params.get("wordlist") or None)
    findings = mk.dir_bruteforce(target.url, timeout=float(params.get("timeout") or 6.0),
                                 words=words)
    return {"target": target.url, "summary": f"发现 {len(findings)} 条路径",
            "cards": _cards(findings), "text": ""}


def _xss(params: dict) -> dict:
    target = _scope(params["url"], params, "XSS 检测")
    findings = mk.xss_scan(target.url, timeout=float(params.get("timeout") or 8.0))
    return {"target": target.url,
            "summary": f"命中 {len(findings)} 个反射点" if findings else "没有发现反射点",
            "cards": _cards(findings), "text": ""}


def _cors(params: dict) -> dict:
    target = _scope(params["url"], params, "CORS 检测")
    findings = mk.cors_check(target.url, timeout=float(params.get("timeout") or 8.0))
    return {"target": target.url, "summary": findings[0]["title"] if findings else "没有结果",
            "cards": _cards(findings), "text": ""}


def _sqli(params: dict) -> dict:
    target = _scope(params["url"], params, "SQL 注入检测")
    findings = mk.sqli_scan(target.url, timeout=float(params.get("timeout") or 8.0),
                            include_forms=not params.get("no_forms"))
    return {"target": target.url,
            "summary": f"命中 {len(findings)} 项注入迹象" if findings else "没有发现明确的注入迹象",
            "cards": _cards(findings), "text": ""}


def _sqlmap(params: dict) -> dict:
    target = _scope(params["url"], params, "sqlmap 检测")
    extra = shlex.split(params.get("args") or "")
    blocked = [token for token in extra if token.split("=", 1)[0] in mk.BLOCKED_SQLMAP_FLAGS]
    if blocked:
        raise SystemExit(f"已拦截高风险参数：{', '.join(blocked)}（MiniRecon 只做检测）")
    sqlmap = mk.find_sqlmap()
    if not sqlmap:
        raise SystemExit("没有找到 sqlmap：先 `brew install sqlmap`，或把仓库克隆到 minirecon/sqlmap")
    command = sqlmap + ["-u", target.url, "--batch", "--flush-session"]
    if params.get("data"):
        command += ["--data", params["data"]]
    if params.get("cookie"):
        command += ["--cookie", params["cookie"]]
    command += extra
    mk.REPORT_DIR.mkdir(parents=True, exist_ok=True)
    try:
        proc = subprocess.run(command, capture_output=True, text=True, timeout=300,
                              cwd=str(mk.REPORT_DIR))
        output = (proc.stdout or "") + (proc.stderr or "")
        output = output.strip()[-6000:]
    except subprocess.TimeoutExpired:
        return {"target": target.url, "summary": "sqlmap 超过 300 秒，已中止",
                "cards": [], "text": "可以缩小 --level/--risk，或只测单个参数。"}
    injected = "is vulnerable" in output or "Parameter:" in output
    return {"target": target.url,
            "summary": "sqlmap 判定存在注入" if injected else "sqlmap 跑完了，未确认注入",
            "cards": [{"severity": "high" if injected else "info",
                       "title": "sqlmap 输出", "detail": "", "meta": {}}] if injected else [],
            "text": output}


def _flow(params: dict) -> dict:
    target = _scope(params["url"], params, "一键工作流")
    ports = mk.parse_ports(params["ports"]) if params.get("ports") else None
    deep = str(params.get("deep", True)).lower() not in ("false", "0", "off", "")
    result = mk.flow_target(
        target.url, timeout=float(params.get("timeout") or 8.0), ports=ports, deep=deep,
        cookie=params.get("cookie") or "", cookie_b=params.get("cookie_b") or "",
        login_url=params.get("login") or "",
        account_a=params.get("account_a") or "", account_b=params.get("account_b") or "",
        template=params.get("template") or "", ids=params.get("ids") or "",
        admin_paths=params.get("admin_paths") or "",
        command="web: flow " + target.url,
    )
    return {"target": target.url, "summary": result["summary"],
            "cards": _cards(result["findings"]), "text": result["text"]}


def _audit(params: dict) -> dict:
    target = _scope(params["url"], params, "一键体检")
    ports = mk.parse_ports(params["ports"]) if params.get("ports") else None
    deep = str(params.get("deep", True)).lower() not in ("false", "0", "off", "")
    result = mk.audit_target(target.url, timeout=float(params.get("timeout") or 8.0),
                             ports=ports, deep=deep)
    return {"target": target.url, "summary": result["summary"],
            "cards": _cards(result["findings"]), "text": result["text"]}


def _codec(params: dict) -> dict:
    findings = mk.codec_transform(params.get("text", ""), params.get("op", "sha256"))
    return {"target": "", "summary": "处理完成", "cards": _cards(findings), "text": ""}


def _jwt(params: dict) -> dict:
    findings = mk.jwt_decode(params.get("token", ""))
    return {"target": "", "summary": "解码完成（未校验签名）", "cards": _cards(findings), "text": ""}


def _payload(params: dict) -> dict:
    findings = mk.reverse_shells(params.get("lhost", "127.0.0.1"), int(params.get("lport") or 4444))
    return {"target": "", "summary": "已生成文本 payload（不执行）", "cards": _cards(findings), "text": ""}


def _net(params: dict) -> dict:
    findings, output = mk.net_diag(params.get("action", "ping"), params.get("host", "127.0.0.1"))
    return {"target": params.get("host", ""), "summary": f"{params.get('action', 'ping')} 完成",
            "cards": _cards(findings), "text": output}


def _subdomain(params: dict) -> dict:
    target = _scope(params["domain"], params, "子域名枚举")
    findings = mk.subdomain_enum(target.host, timeout=float(params.get("timeout") or 2.0),
                                 threads=int(params.get("threads") or 16))
    found = len([finding for finding in findings if finding["type"] == "subdomain"])
    return {"target": target.host, "summary": f"命中 {found} 个子域名",
            "cards": _cards(findings), "text": ""}


def _leak(params: dict) -> dict:
    target = _scope(params["url"], params, "信息泄露扫描")
    findings = mk.leak_scan(target.url, timeout=float(params.get("timeout") or 8.0))
    return {"target": target.url, "summary": f"命中 {len(findings)} 条线索",
            "cards": _cards(findings), "text": ""}


def _redirect(params: dict) -> dict:
    target = _scope(params["url"], params, "开放重定向检测")
    findings = mk.open_redirect_scan(target.url, timeout=float(params.get("timeout") or 8.0))
    return {"target": target.url, "summary": f"命中 {len(findings)} 条",
            "cards": _cards(findings), "text": ""}


def _tlsconf(params: dict) -> dict:
    host = mk._clean_host(params.get("host", ""))
    findings = mk.tls_config(host, int(params.get("port") or 443))
    return {"target": f"{host}:{params.get('port') or 443}",
            "summary": f"完成 {len(findings)} 项检查", "cards": _cards(findings), "text": ""}


def _banner(params: dict) -> dict:
    target = _scope(params["target"], params, "Banner 抓取")
    ports = mk.parse_ports(params["ports"]) if params.get("ports") else None
    findings = mk.banner_grab(target.host, ports, timeout=float(params.get("timeout") or 3.0))
    _record(target.host, "banner", [
        ("banner", str(finding["port"]), finding["detail"])
        for finding in findings if finding.get("type") == "banner" and finding.get("port")
    ])
    return {"target": target.host, "summary": f"命中 {len(findings)} 个端口",
            "cards": _cards(findings), "text": ""}


def _record(host: str, source: str, observations: list) -> None:
    """控制台里跑的扫描同样入库；写库失败不能影响结果展示。"""
    try:
        mk.assets_record(host, source, observations)
    except Exception:  # noqa: BLE001 - 资产库是旁路，坏了也要照常返回结果
        pass


def _assets(params: dict) -> dict:
    action = str(params.get("action") or "diff").strip()
    host = str(params.get("host", "")).strip()
    keyword = str(params.get("keyword", "")).strip()

    if action in ("list", "search", "trend"):
        if action == "list":
            rows = mk.assets_hosts(200)
            cards = [{"severity": "info", "title": f"{row['host']}",
                      "detail": f"{row['snapshots']} 张快照 · 最近一次 {row['latest']} 条观测",
                      "meta": {"最后活动": row["last_seen"]}} for row in rows[:200]]
            return {"target": "资产库", "summary": f"{len(rows)} 个目标有快照", "cards": cards,
                    "text": "\n".join(f"{r['host']}\t{r['snapshots']}\t{r['last_seen']}" for r in rows)}
        if action == "search":
            if not keyword:
                raise SystemExit("先填关键词，比如 443、nginx、Title")
            rows = mk.assets_search(keyword)
            cards = [{"severity": "info", "title": f"{row['host']} · {row['kind']} {row['key']}",
                      "detail": row["value"], "meta": {"快照时间": row["created_at"]}} for row in rows[:200]]
            return {"target": f"搜索 {keyword}", "summary": f"命中 {len(rows)} 条", "cards": cards,
                    "text": "\n".join(f"{r['host']}\t{r['kind']}\t{r['key']}\t{r['value']}" for r in rows)}
        rows = mk.assets_trend(mk._clean_host(host)) if host else []
        cards = [{"severity": "info", "title": row["at"],
                  "detail": f"+{row['added']} 新增 / -{row['removed']} 消失 / ~{row['changed']} 变化 · 来源 {row['source']}",
                  "meta": {}} for row in rows]
        return {"target": host or "资产库", "summary": f"最近 {len(rows)} 次快照",
                "cards": cards, "text": "\n".join(str(row) for row in rows)}

    if not host:
        raise SystemExit("先填一个目标（IP 或域名）")
    host = mk._clean_host(host)
    report = mk.assets_diff(host)
    if report["snapshots"] < 2:
        cards = [{"severity": "info", "title": "还比不了", "detail": report["note"],
                  "meta": {"快照数": report["snapshots"]}}]
        return {"target": host, "summary": f"快照 {report['snapshots']} 张", "cards": cards,
                "text": report["note"]}
    label = mk.ASSETS_KIND_LABEL
    cards = [{"severity": "info", "title": report["summary"],
              "detail": f"#{report['before']['id']} {report['before']['at']} → "
                        f"#{report['after']['id']} {report['after']['at']}",
              "meta": {"上次来源": report["before"]["source"], "本次来源": report["after"]["source"]}}]
    lines = [f"资产变更  {host}", f"  {report['summary']}"]
    for item in report["added"]:
        cards.append({"severity": "medium", "title": f"新增 {label.get(item['kind'], item['kind'])} {item['key']}",
                      "detail": item["value"], "meta": {}})
        lines.append(f"  + {label.get(item['kind'], item['kind'])} {item['key']}  {item['value']}")
    for item in report["removed"]:
        cards.append({"severity": "info", "title": f"消失 {label.get(item['kind'], item['kind'])} {item['key']}",
                      "detail": item["value"], "meta": {}})
        lines.append(f"  - {label.get(item['kind'], item['kind'])} {item['key']}  {item['value']}")
    for item in report["changed"]:
        cards.append({"severity": "low", "title": f"变化 {label.get(item['kind'], item['kind'])} {item['key']}",
                      "detail": f"{item['before'] or '(空)'} → {item['after'] or '(空)'}", "meta": {}})
        lines.append(f"  ~ {label.get(item['kind'], item['kind'])} {item['key']}  "
                     f"{item['before'] or '(空)'} → {item['after'] or '(空)'}")
    if len(cards) == 1:
        lines.append("  两次快照完全一致。")
    return {"target": host, "summary": report["summary"], "cards": cards, "text": "\n".join(lines)}


def _shodan(params: dict) -> dict:
    host = str(params.get("host", "")).strip()
    if host.lower() in ("self", "me", "auto", "我的"):
        resolved = mk.public_ip()
        if not resolved:
            raise SystemExit("没有取到公网出口 IP：检查网络，或直接把公网 IP 填进来")
        host = resolved
    # 被动查询：只读 Shodan 的索引，不向目标发包，所以不需要 authorization 勾选。
    ip, findings = mk.shodan_profile(host, timeout=float(params.get("timeout") or 8.0))
    ports = next((item.get("ports", []) for item in findings
                  if item.get("type") == "shodan-profile"), [])
    return {"target": ip,
            "summary": f"索引到 {len(ports)} 个历史端口（Shodan 周更快照）",
            "cards": _cards(findings),
            "text": "被动查询：没有向目标发包。Shodan 每周更新一次，查不到 ≠ 没有暴露；"
                    "要确认「现在」就用端口扫描 / Banner 自己扫。"}


def _expose(params: dict) -> dict:
    host = str(params.get("host", "")).strip().lower()
    if host in ("self", "me", "auto", "我的"):
        resolved = mk.public_ip()
        if not resolved:
            raise SystemExit("没有取到公网出口 IP：检查网络，或直接把公网 IP 填进来")
        params = dict(params, host=resolved)
    target = _scope(params["host"], params, "暴露面自检")
    ports = mk.parse_ports(params["ports"]) if params.get("ports") else None
    findings = mk.expose_check(target.host, ports, timeout=float(params.get("timeout") or 4.0))
    _record(target.host, "expose", [
        ("port", str(finding["port"]), finding.get("detail") or "")
        for finding in findings if finding.get("type") == "open-port" and finding.get("port")
    ])
    opened = len([finding for finding in findings if finding["type"] == "open-port"])
    return {"target": target.host, "summary": f"开放 {opened} 个端口",
            "cards": _cards(findings), "text": ""}


def _dash(params: dict) -> dict:
    overview = mk.assets_overview(int(params.get("limit") or 40))
    totals = overview["totals"]
    return {
        "ok": True,
        "cards": [],
        "overview": overview,
        "summary": f"主机 {totals['hosts']} · 快照 {totals['snapshots']} · 观测 {totals['observations']}",
    }


def _assess(params: dict) -> dict:
    raw = str(params.get("target") or "")
    targets = [part.strip() for part in re.split(r"[,\n]", raw) if part.strip()]
    if not targets:
        raise SystemExit("至少给一个目标")
    for raw_target in targets:
        _scope(raw_target, params, "一次评估")
    result = mk.assessment_run(
        targets,
        timeout=float(params.get("timeout") or 8),
        deep=bool(params.get("deep", True)),
    )
    path = mk.save_report("assessment", result["target"], result["findings"],
                          meta={"assessment": result["assessment"],
                                "targets": result["targets"]})
    html = Path(path).with_suffix(".html")
    return {
        "target": result["target"],
        "summary": result["summary"],
        "cards": _cards(result["findings"]),
        "text": "",
        "report": f"/report/{html.name}",
    }


MODULES = {
    "scan": _scan,
    "fingerprint": _fingerprint,
    "dirb": _dirb,
    "xss": _xss,
    "cors": _cors,
    "sqli": _sqli,
    "sqlmap": _sqlmap,
    "codec": _codec,
    "jwt": _jwt,
    "payload": _payload,
    "net": _net,
    "subdomain": _subdomain,
    "leak": _leak,
    "redirect": _redirect,
    "tlsconf": _tlsconf,
    "banner": _banner,
    "expose": _expose,
    "shodan": _shodan,
    "assets": _assets,
    "audit": _audit,
    "assess": _assess,
    "dash": _dash,
    "flow": _flow,
}


BATCHABLE_WEB = {"scan", "fingerprint", "dirb", "leak", "xss", "cors"}


def _split_targets(value: str) -> list:
    """控制台批量：换行或英文逗号分隔多个目标。"""
    parts = []
    for chunk in str(value or "").replace("，", ",").splitlines():
        for piece in chunk.split(","):
            piece = piece.strip()
            if piece:
                parts.append(piece)
    return parts


def run_module_batch(module: str, params: dict) -> dict | None:
    """多目标时逐个跑、汇总成一份结果；单目标返回 None 交给普通路径。"""
    if module not in BATCHABLE_WEB:
        return None
    key, raw = None, ""
    for name, value in params.items():
        if isinstance(value, str) and len(_split_targets(value)) > 1:
            key, raw = name, value
            break
    if not key:
        return None
    targets = _split_targets(raw)[:200]
    started = time.time()
    cards, texts, failed = [], [], []
    for index, target in enumerate(targets, 1):
        sub = dict(params)
        sub[key] = target
        try:
            result = run_module(module, sub)
        except SystemExit as exc:
            failed.append(f"{target}: {exc}")
            continue
        except Exception as exc:  # 单个目标失败不拖垮整批
            failed.append(f"{target}: {type(exc).__name__}: {exc}")
            continue
        for card in result.get("cards") or []:
            card = dict(card)
            meta = dict(card.get("meta") or {})
            meta["target"] = target
            card["meta"] = meta
            cards.append(card)
        texts.append(f"=== {target} ===\n{result.get('summary') or ''}\n{result.get('text') or ''}".strip())
    high = sum(1 for card in cards if card.get("severity") == "high")
    summary = f"{len(targets)} 个目标：共 {len(cards)} 条"
    if high:
        summary += f"，高危 {high}"
    if failed:
        summary += f"，{len(failed)} 个目标失败"
    return {"target": f"{len(targets)} 个目标", "summary": summary, "cards": cards[:400],
            "text": "\n\n".join(texts), "ok": True, "module": module,
            "elapsed": round(time.time() - started, 2), "failed": failed}


def run_module(module: str, params: dict) -> dict:
    started = time.time()
    if module == "dns":
        findings = mk.dns_lookup(params.get("host", ""))
        result = {"target": params.get("host", ""),
                  "summary": f"解析到 {len([f for f in findings if f['type'].startswith('dns-a')])} 条 A 记录",
                  "cards": _cards(findings), "text": ""}
    elif module == "ssl":
        host = params.get("host", "")
        findings = mk.ssl_cert_info(host, int(params.get("port") or 443))
        result = {"target": f"{host}:{params.get('port') or 443}",
                  "summary": "证书信息已读取", "cards": _cards(findings), "text": ""}
    elif module in MODULES:
        result = MODULES[module](params)
    else:
        raise SystemExit(f"未知模块：{module}")
    result["ok"] = True
    result["module"] = module
    result["elapsed"] = round(time.time() - started, 2)
    return result


# ---------------------------------------------------------------- HTTP 层

class Handler(BaseHTTPRequestHandler):
    server_version = f"MiniReconWeb/{VERSION}"
    sys_version = ""

    def log_message(self, fmt: str, *args) -> None:
        sys.stderr.write("[web] " + fmt % args + "\n")

    def _json(self, status: int, payload: dict) -> None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        try:
            self.wfile.write(data)
        except BrokenPipeError:
            pass

    def _file(self, path: Path, content_type: str) -> None:
        try:
            data = path.read_bytes()
        except OSError:
            return self._json(404, {"ok": False, "error": "文件不存在"})
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        try:
            self.wfile.write(data)
        except BrokenPipeError:
            pass

    def _redirect(self, location: str) -> None:
        self.send_response(302)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _docs(self, rel: str) -> None:
        """只服务 docs/ 目录下的静态文件；拒绝目录穿越和隐藏文件。"""
        try:
            target = (DOCS_DIR / rel).resolve()
            target.relative_to(DOCS_DIR.resolve())
        except (OSError, ValueError):
            return self._json(404, {"ok": False, "error": "文件不存在"})
        if not target.is_file() or target.name.startswith("."):
            return self._json(404, {"ok": False, "error": "文件不存在"})
        types = {
            ".html": "text/html; charset=utf-8",
            ".css": "text/css; charset=utf-8",
            ".js": "text/javascript; charset=utf-8",
            ".svg": "image/svg+xml",
            ".png": "image/png",
            ".ico": "image/x-icon",
            ".woff2": "font/woff2",
        }
        return self._file(target, types.get(target.suffix.lower(), "application/octet-stream"))

    def _same_origin(self) -> bool:
        if self.headers.get("X-MiniRecon") != "1":
            return False
        origin = self.headers.get("Origin")
        if not origin:
            return True
        port = self.server.server_address[1]
        return origin in (f"http://127.0.0.1:{port}", f"http://localhost:{port}")

    def do_GET(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path in ("/", "/index.html"):
            return self._file(STATIC_DIR / "index.html", "text/html; charset=utf-8")
        if path in ("/docs", "/docs/"):
            return self._redirect("/docs/index.html")
        if path.startswith("/docs/"):
            return self._docs(path[len("/docs/"):])
        if path.startswith("/report/"):
            return self._report(path[len("/report/"):])
        if path == "/api/state":
            return self._json(200, {
                "version": VERSION,
                "python": sys.version.split()[0],
                "sqlmap": shutil.which("sqlmap") or "",
                "lab": lab_status(),
            "i18n": True,
            })
        if path == "/api/lab":
            return self._json(200, lab_status())
        return self._json(404, {"ok": False, "error": "not found"})

    def _report(self, name: str) -> None:
        name = Path(name).name  # 只允许文件名，防目录穿越
        if not name.endswith(".html"):
            return self._json(404, {"ok": False, "error": "not found"})
        target = mk.REPORT_DIR / name
        if not target.is_file():
            return self._json(404, {"ok": False, "error": "report not found"})
        return self._file(target, "text/html; charset=utf-8")

    def do_POST(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        if not self._same_origin():
            return self._json(403, {"ok": False, "error": "拒绝跨站请求"})
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length > 256_000:
            return self._json(413, {"ok": False, "error": "请求体太大"})
        try:
            payload = json.loads(self.rfile.read(length) or b"{}")
        except json.JSONDecodeError:
            return self._json(400, {"ok": False, "error": "JSON 格式不对"})

        if path == "/api/quit":
            self._json(200, {"ok": True, "message": "控制台已停止"})
            threading.Thread(target=_shutdown, args=(self.server,), daemon=True).start()
            return

        if path == "/api/lab":
            action = payload.get("action")
            if action == "stop":
                result = stop_lab()
            elif action == "start":
                result = start_lab(int(payload.get("port") or LAB_PORT))
            else:
                result = lab_status()
            return self._json(200, result)

        if path != "/api/run":
            return self._json(404, {"ok": False, "error": "not found"})
        module = payload.get("module", "")
        params = payload.get("params") or {}
        try:
            result = run_module_batch(module, params) or run_module(module, params)
        except SystemExit as exc:
            return self._json(200, {"ok": False, "module": module, "summary": str(exc),
                                    "cards": [], "text": "", "elapsed": 0})
        except Exception as exc:  # 单次调用失败不应拖垮服务
            return self._json(200, {"ok": False, "module": module,
                                    "summary": f"执行出错：{type(exc).__name__}: {exc}",
                                    "cards": [], "text": "", "elapsed": 0})
        if (payload.get("lang") or "zh") == "en":
            result["summary"] = _i18n.tr(result.get("summary") or "", "en")
            for card in result.get("cards") or []:
                card["title"] = _i18n.tr(card.get("title") or "", "en")
                card["detail"] = _i18n.tr(card.get("detail") or "", "en")
        return self._json(200, result)


def _shutdown(server) -> None:
    """从请求线程里优雅退出：先停靶场，再让 serve_forever 返回。"""
    time.sleep(0.2)
    stop_lab()
    try:
        server.shutdown()
    except Exception:
        pass


def serve(host: str = "127.0.0.1", port: int = 8764, open_browser: bool = True) -> None:
    server = ThreadingHTTPServer((host, port), Handler)
    url = f"http://{host}:{port}"
    print(f"MiniRecon 控制台：{url}")
    print("Ctrl+C 停止（靶场进程会在退出时一并关闭）")
    if open_browser:
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n已停止")
    finally:
        stop_lab()
        server.server_close()


def main() -> int:
    parser = argparse.ArgumentParser(description="MiniRecon 本地可视化控制台")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8764)
    parser.add_argument("--no-open", action="store_true")
    args = parser.parse_args()
    serve(args.host, args.port, not args.no_open)
    return 0


if __name__ == "__main__":
    sys.exit(main())
