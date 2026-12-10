#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# MiniRecon — 授权安全测试教学工具
# Copyright (C) 2026 Calvin
# SPDX-License-Identifier: GPL-3.0-or-later
#
# 本程序是自由软件：你可以依据 GNU GPL v3（或更新版本）再分发 / 修改；
# 不提供任何担保。详见根目录 LICENSE。

"""MiniRecon 端到端自测：起靶场 + 起控制台 → 跑各模块 → 断言 → 停服。

只用标准库；每个检查项打印 PASS / FAIL，最后返回失败数量。
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

BASE = Path(__file__).resolve().parent
PORT = 8799
WEB_PORT = 8798
PY = sys.executable
TEST_ASSETS_DB = BASE / "cache" / "selftest-assets.db"
JWT = (
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
    "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ."
    "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
)


def wait_port(port: int, timeout: float = 45.0) -> bool:
    # macOS CI runner 上首次连本地端口可能卡十几秒（防火墙放行），窗口留宽一些
    timeout = float(os.environ.get("SELFTEST_WAIT", timeout))
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                return True
        except OSError:
            time.sleep(0.15)
    return False


def run(args: list) -> subprocess.CompletedProcess:
    return subprocess.run(
        [PY, str(BASE / "minirecon.py"), *args],
        capture_output=True, text=True, timeout=90,
    )


def parse(proc: subprocess.CompletedProcess):
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError:
        return None


def types_of(data: dict) -> list:
    return [item.get("type", "") for item in (data or {}).get("findings", [])]


def main() -> int:
    # 资产库用独立的测试库，别污染真实的历史快照。
    os.environ["MINIRECON_ASSETS_DB"] = str(TEST_ASSETS_DB)
    for suffix in ("", "-wal", "-shm"):
        Path(str(TEST_ASSETS_DB) + suffix).unlink(missing_ok=True)

    lab_log = BASE / "cache" / "selftest-lab.log"
    lab_log.parent.mkdir(parents=True, exist_ok=True)
    lab_out = open(lab_log, "w", encoding="utf-8")
    server = subprocess.Popen(
        [PY, str(BASE / "lab" / "app.py"), "--port", str(PORT), "--reset"],
        stdout=lab_out, stderr=subprocess.STDOUT,
    )
    failed = 0
    try:
        if not wait_port(PORT):
            lab_out.flush()
            tail = lab_log.read_text(encoding="utf-8", errors="replace")[-800:] if lab_log.exists() else ""
            print(f"FAIL lab: 端口没有起来\n{tail}")
            return 1
        print("PASS lab: 靶场已启动")

        checks = [
            ("scan", ["scan", f"127.0.0.1:{PORT}", "--json"], "open-port"),
            ("sqli-get", ["sqli", f"http://127.0.0.1:{PORT}/search?q=apple", "--json"], "sqli-error"),
            ("sqli-form", ["sqli", f"http://127.0.0.1:{PORT}/", "--json"], "sqli-error"),
            ("sqli-numeric", ["sqli", f"http://127.0.0.1:{PORT}/item?id=1", "--json"], "sqli-error"),
            ("dirb", ["dirb", f"http://127.0.0.1:{PORT}/", "--json"], "dir-found"),
            ("xss", ["xss", f"http://127.0.0.1:{PORT}/reflect?q=hi", "--json"], "xss-reflect"),
            ("cors", ["cors", f"http://127.0.0.1:{PORT}/api/whoami", "--json"], "cors-wildcard-credential"),
            ("dns", ["dns", "127.0.0.1", "--json"], "dns-a"),
            ("codec", ["codec", "MiniRecon", "--op", "sha256", "--json"], "codec-result"),
            ("jwt", ["jwt", JWT, "--json"], "jwt-part"),
            ("payload", ["payload", "--lhost", "10.0.0.5", "--lport", "4444", "--json"], "payload"),
            ("leak", ["leak", f"http://127.0.0.1:{PORT}/leak", "--json"], "leak-aws-key"),
            ("redirect", ["redirect", f"http://127.0.0.1:{PORT}/redirect?to=/", "--json"],
             "open-redirect"),
            ("banner", ["banner", "127.0.0.1", "--ports", str(PORT), "--json"], "banner"),
            ("expose", ["expose", "127.0.0.1", "--ports", str(PORT), "--timeout", "2", "--json"],
             "open-port"),
        ]
        for name, argv, expected in checks:
            proc = run(argv)
            data = parse(proc)
            if proc.returncode != 0 or data is None:
                print(f"FAIL {name}: exit {proc.returncode}\n{(proc.stderr or proc.stdout)[-300:]}")
                failed += 1
                continue
            kinds = types_of(data)
            if expected in kinds:
                print(f"PASS {name}: {kinds}")
            else:
                print(f"FAIL {name}: 期望 {expected}，实际 {kinds}")
                failed += 1

        # 内置词表与 CVE 粗筛
        sys.path.insert(0, str(BASE))
        import minirecon as mk  # noqa: E402  （自测里按需导入，避免顶层耗时）

        if len(mk.DIR_WORDLIST) >= 1000 and len(mk.SUBDOMAIN_WORDS) >= 200:
            print(f"PASS wordlists: dir {len(mk.DIR_WORDLIST)} 条 / sub {len(mk.SUBDOMAIN_WORDS)} 条")
        else:
            print(f"FAIL wordlists: dir {len(mk.DIR_WORDLIST)} / sub {len(mk.SUBDOMAIN_WORDS)}")
            failed += 1

        gen = subprocess.run([PY, str(BASE / "tools" / "gen-wordlists.py"), "--check"],
                             capture_output=True, text=True)
        if gen.returncode == 0:
            print("PASS wordlist-sync: 词表与生成器一致")
        else:
            print(f"FAIL wordlist-sync: {(gen.stdout or gen.stderr)[-200:]}")
            failed += 1

        hit = mk.cve_hints("nginx/1.18.0")
        miss = mk.cve_hints("nginx/1.25.3")
        if hit and not miss:
            print(f"PASS cve-hints: {hit[0]['cve']} 命中，新版本不误报")
        else:
            print(f"FAIL cve-hints: hit={hit} miss={miss}")
            failed += 1

        # 目录爆破必须能找到靶场故意留的 /admin
        data = parse(run(["dirb", f"http://127.0.0.1:{PORT}/", "--json"]))
        found = [item.get("url", "") for item in (data or {}).get("findings", [])]
        if any(url.rstrip("/").endswith("/admin") for url in found):
            print(f"PASS dirb-admin: 找到 /admin")
        else:
            print(f"FAIL dirb-admin: 实际 {found}")
            failed += 1

        # TLS 检查：对纯 HTTP 端口应当给出结论（而不是崩溃）
        proc = run(["tlsconf", "127.0.0.1", "--port", str(PORT), "--json"])
        data = parse(proc)
        if proc.returncode == 0 and data and data.get("findings"):
            print(f"PASS tlsconf: {types_of(data)}")
        else:
            print(f"FAIL tlsconf: exit {proc.returncode} stderr={proc.stderr[-200:]!r}")
            failed += 1

        # 子域名枚举要求域名而不是主机名，参数错误要明确报错
        proc = run(["subdomain", "localhost", "--json"])
        if proc.returncode != 0 and "域名" in (proc.stderr or ""):
            print("PASS subdomain-arg: 参数错误被拒绝")
        else:
            print(f"FAIL subdomain-arg: exit {proc.returncode}")
            failed += 1

        # 连不上时要明确报错，而不是假装“没有发现”
        proc = run(["sqli", "http://127.0.0.1:9/nope", "--json"])
        if proc.returncode != 0 and "无法访问" in (proc.stderr or ""):
            print("PASS unreachable: 连不上时明确报错")
        else:
            print(f"FAIL unreachable: exit {proc.returncode} stderr={proc.stderr[-200:]!r}")
            failed += 1

        # Shodan 模块：域名解析不出 IP 时要明确报错，而不是静默给空结果
        proc = run(["shodan", "nonexistent.invalid", "--json"])
        if proc.returncode != 0 and "无法解析" in (proc.stderr or ""):
            print("PASS shodan-arg: 解析不了就明确报错")
        else:
            print(f"FAIL shodan-arg: exit {proc.returncode} stderr={proc.stderr[-200:]!r}")
            failed += 1

        # HTML 报告：每个报告都该有一份样式内联、无外链的单文件版本
        proc = run(["report", "--all"])
        sample = None
        for path in sorted((BASE / "reports").glob("*.html")):
            text = path.read_text(encoding="utf-8")
            if "<style>" in text and "<link" not in text and "src=" not in text:
                sample = path
                break
        if proc.returncode == 0 and sample is not None:
            print("PASS report-html: 自包含 HTML 报告已生成")
        else:
            print(f"FAIL report-html: exit {proc.returncode} sample={sample}")
            failed += 1

        # 一次评估：多目标合成一份 HTML（带按目标汇总与严重度分布）
        proc = run(["assess", "127.0.0.1:8765", "127.0.0.1:8799", "--timeout", "3"])
        html = None
        for path in sorted((BASE / "reports").glob("*-assessment.html")):
            text = path.read_text(encoding="utf-8")
            if "按目标汇总" in text and "seg-high" in text:
                html = path
        if proc.returncode == 0 and html is not None:
            body = html.read_text(encoding="utf-8")
            rows = body.count("<tr>")
            print(f"PASS assess: 汇总报告含按目标汇总（{rows} 行）")
        else:
            print(f"FAIL assess: exit {proc.returncode} html={html} stderr={proc.stderr[-200:]!r}")
            failed += 1

        # 英文报告：--lang en 生成的文件里外壳和发现项都该是英文
        proc = run(["report", "--all", "--lang", "en"])
        en_ok = False
        for path in sorted((BASE / "reports").glob("*.html")):
            text = path.read_text(encoding="utf-8")
            if "Assessment Report" in text and "检查报告" not in text:
                body = text.split("<main", 1)[-1]
                import re as _re
                if not _re.search(r"[\u4e00-\u9fff]", body):
                    en_ok = True
                    break
        if proc.returncode == 0 and en_ok:
            print("PASS report-en: 英文报告无中文残留")
        else:
            print(f"FAIL report-en: exit {proc.returncode} en_ok={en_ok}")
            failed += 1

        # 批量模式：一份目标文件跑完要产出一份 *-batch 报告
        batch_file = BASE / "cache" / "selftest-targets.txt"
        batch_file.parent.mkdir(parents=True, exist_ok=True)
        batch_file.write_text("127.0.0.1\n", encoding="utf-8")
        proc = run(["scan", "-f", str(batch_file), "--authorized", "--yes"])
        batch_reports = sorted((BASE / "reports").glob("*-batch.json"))
        if proc.returncode == 0 and batch_reports:
            print("PASS batch: 目标文件批量扫描产出汇总报告")
        else:
            print(f"FAIL batch: exit {proc.returncode} reports={len(batch_reports)}")
            failed += 1

        # 修复清单：报告里要给出「怎么修 + 复现命令」
        proc = run(["report", "--all"])
        fix_ok = any("修复清单" in path.read_text(encoding="utf-8")
                     for path in (BASE / "reports").glob("*.html"))
        if proc.returncode == 0 and fix_ok:
            print("PASS report-fix: 报告包含修复清单与复现命令")
        else:
            print(f"FAIL report-fix: fix_ok={fix_ok}")
            failed += 1

        # ---- 资产库：scan 自动入库 → list 能看到 → diff 给出可读结论 ----
        proc = run(["assets", "list"])
        if proc.returncode == 0 and "127.0.0.1" in proc.stdout:
            print("PASS assets-list: 扫描结果已自动入库")
        else:
            print(f"FAIL assets-list: exit {proc.returncode} out={proc.stdout[-200:]!r}")
            failed += 1

        proc = run(["assets", "diff", "127.0.0.1"])
        out = proc.stdout + proc.stderr
        if proc.returncode == 0 and ("快照" in out or "资产变更" in out):
            print("PASS assets-diff: 快照不足时给出可读提示")
        else:
            print(f"FAIL assets-diff: exit {proc.returncode} out={proc.stdout[-200:]!r}")
            failed += 1

        proc = run(["assets", "prune", "--keep", "5"])
        if proc.returncode == 0:
            print("PASS assets-prune: 清理旧快照不报错")
        else:
            print(f"FAIL assets-prune: exit {proc.returncode} err={proc.stderr[-200:]!r}")
            failed += 1

        # ---- 可视化控制台冒烟 ----
        web = subprocess.Popen(
            [PY, str(BASE / "web.py"), "--port", str(WEB_PORT), "--no-open"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        try:
            if not wait_port(WEB_PORT):
                print("FAIL web: 控制台没有起来")
                failed += 1
            else:
                html = urllib.request.urlopen(f"http://127.0.0.1:{WEB_PORT}/", timeout=5).read().decode()
                if "MiniRecon" in html and "api/run" in html:
                    print("PASS web: 控制台页面可访问")
                else:
                    print("FAIL web: 页面内容不完整")
                    failed += 1

                request = urllib.request.Request(
                    f"http://127.0.0.1:{WEB_PORT}/api/run",
                    data=json.dumps({"module": "codec",
                                     "params": {"op": "base64", "text": "MiniRecon"}}).encode(),
                    headers={"Content-Type": "application/json", "X-MiniRecon": "1"},
                )
                result = json.loads(urllib.request.urlopen(request, timeout=30).read())
                if result.get("ok") and result.get("cards"):
                    print("PASS web-api: /api/run 返回结果")
                else:
                    print(f"FAIL web-api: {str(result)[:200]}")
                    failed += 1

                # 控制台批量：逗号分隔多个目标要合并成一份结果
                request = urllib.request.Request(
                    f"http://127.0.0.1:{WEB_PORT}/api/run",
                    data=json.dumps({"module": "scan",
                                     "params": {"target": "127.0.0.1:8765, 127.0.0.1:8799",
                                                "ports": "8765,8799", "timeout": 1}}).encode(),
                    headers={"Content-Type": "application/json", "X-MiniRecon": "1"},
                )
                result = json.loads(urllib.request.urlopen(request, timeout=60).read())
                summary = result.get("summary") or ""
                if result.get("ok") and "个目标" in summary:
                    print(f"PASS web-api-batch: {summary}")
                else:
                    print(f"FAIL web-api-batch: {str(result)[:200]}")
                    failed += 1

                # 控制台的一次评估：返回 report 路径，且 /report/ 能取到那份 HTML
                request = urllib.request.Request(
                    f"http://127.0.0.1:{WEB_PORT}/api/run",
                    data=json.dumps({"module": "assess",
                                     "params": {"target": "127.0.0.1:8765", "timeout": 3,
                                                "deep": False}}).encode(),
                    headers={"Content-Type": "application/json", "X-MiniRecon": "1"},
                )
                result = json.loads(urllib.request.urlopen(request, timeout=60).read())
                report = str(result.get("report") or "")
                served = False
                if report.startswith("/report/"):
                    page = urllib.request.urlopen(
                        f"http://127.0.0.1:{WEB_PORT}{report}", timeout=10).read().decode("utf-8", "replace")
                    served = "按目标汇总" in page
                if result.get("ok") and served:
                    print("PASS web-assess: 控制台可生成并打开汇总报告")
                else:
                    print(f"FAIL web-assess: {str(result)[:200]} report={report} served={served}")
                    failed += 1

                # 插件：列表能读出内置插件，命中规则能产出结论
                listing = run(["plugins"])
                sample = run(["plugin", "spring-actuator", "127.0.0.1:8765", "--json"])
                hits = []
                if sample.returncode == 0:
                    hits = json.loads(sample.stdout).get("findings") or []
                if listing.returncode == 0 and "spring-actuator" in listing.stdout and hits:
                    print(f"PASS plugins: 插件列表可读，spring-actuator 命中 {len(hits)} 条")
                else:
                    print(f"FAIL plugins: list={listing.returncode} run={sample.returncode} hits={len(hits)}")
                    print(f"  listing.out={listing.stdout[:300]!r}")
                    print(f"  listing.err={listing.stderr[:300]!r}")
                    print(f"  sample.out={sample.stdout[:400]!r}")
                    print(f"  sample.err={sample.stderr[:400]!r}")
                    import urllib.request as _ur
                    for path in ("/actuator/env", "/actuator/heapdump"):
                        try:
                            resp = _ur.urlopen(f"http://127.0.0.1:8765{path}", timeout=5)
                            print(f"  probe {path}: HTTP {resp.status}")
                        except Exception as exc:  # noqa: BLE001
                            print(f"  probe {path}: {type(exc).__name__}: {exc}")
                    lab = BASE / "cache" / "selftest-lab.log"
                    if lab.exists():
                        print(f"  lab.log tail={lab.read_text(encoding='utf-8', errors='replace')[-400:]!r}")
                    failed += 1

                # 资产总览：控制台仪表盘接口返回 totals / rows / top_ports
                request = urllib.request.Request(
                    f"http://127.0.0.1:{WEB_PORT}/api/run",
                    data=json.dumps({"module": "dash", "params": {}}).encode(),
                    headers={"Content-Type": "application/json", "X-MiniRecon": "1"},
                )
                result = json.loads(urllib.request.urlopen(request, timeout=30).read())
                overview = result.get("overview") or {}
                if result.get("ok") and overview.get("totals") and overview.get("rows"):
                    ports = len(overview.get("top_ports") or [])
                    print(f"PASS dash: 资产总览返回 {overview['totals']['hosts']} 台主机 / {ports} 个端口")
                else:
                    print(f"FAIL dash: {str(result)[:200]}")
                    failed += 1

                # 公网目标未勾选授权，API 必须拒绝
                request = urllib.request.Request(
                    f"http://127.0.0.1:{WEB_PORT}/api/run",
                    data=json.dumps({"module": "scan",
                                     "params": {"target": "8.8.8.8", "ports": "53"}}).encode(),
                    headers={"Content-Type": "application/json", "X-MiniRecon": "1"},
                )
                result = json.loads(urllib.request.urlopen(request, timeout=30).read())
                if result.get("ok") is False and "授权" in result.get("summary", ""):
                    print("PASS web-api-guard: 公网目标被拦下")
                else:
                    print(f"FAIL web-api-guard: {str(result)[:200]}")
                    failed += 1

                # 没有 CSRF 头的 POST 必须 403
                request = urllib.request.Request(
                    f"http://127.0.0.1:{WEB_PORT}/api/run",
                    data=b"{}", headers={"Content-Type": "application/json"},
                )
                try:
                    urllib.request.urlopen(request, timeout=5)
                    print("FAIL web-csrf: 无 X-MiniRecon 头也通过了")
                    failed += 1
                except urllib.error.HTTPError as exc:
                    print(f"PASS web-csrf: 无自定义头被拒（{exc.code}）")
        finally:
            web.terminate()
            try:
                web.wait(timeout=3)
            except subprocess.TimeoutExpired:
                web.kill()

        proc = run(["scan", "8.8.8.8"])
        if proc.returncode == 2:
            print("PASS guardrail: 公网目标被拒绝")
        else:
            print(f"FAIL guardrail: exit {proc.returncode}")
            failed += 1

        proc = run(["sqlmap", f"http://127.0.0.1:{PORT}/search?q=1", "--args", "--os-shell"])
        if proc.returncode == 2:
            print("PASS guardrail: --os-shell 被拦截")
        else:
            print(f"FAIL guardrail: sqlmap 危险参数 exit {proc.returncode}")
            failed += 1

        return 1 if failed else 0
    finally:
        server.terminate()
        try:
            server.wait(timeout=3)
        except subprocess.TimeoutExpired:
            server.kill()
        for suffix in ("", "-wal", "-shm"):
            Path(str(TEST_ASSETS_DB) + suffix).unlink(missing_ok=True)


if __name__ == "__main__":
    sys.exit(main())
