#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# MiniRecon — 授权安全测试教学工具
# Copyright (C) 2026 Calvin
# SPDX-License-Identifier: GPL-3.0-or-later
#
# 本程序是自由软件：你可以依据 GNU GPL v3（或更新版本）再分发 / 修改；
# 不提供任何担保。详见根目录 LICENSE。

"""
MiniRecon 本地 SQL 注入靶场。

故意不安全：字符串拼接 SQL，同时提供 GET 搜索、POST 登录、数字型查询三个入口。
只监听 127.0.0.1，数据落在同目录 lab.db。不要部署到公网。
"""

from __future__ import annotations

import argparse
import html
import json
import secrets
import sqlite3
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

DB_PATH = Path(__file__).resolve().parent / "lab.db"

# 工作流演示用：会话表与订单表（故意不做归属校验，用来演示水平越权）
SESSIONS: dict = {}
ORDERS = [
    {"id": 1, "owner": "alice", "item": "机械键盘", "amount": 399},
    {"id": 2, "owner": "bob", "item": "人体工学椅", "amount": 1299},
    {"id": 3, "owner": "admin", "item": "服务器托管", "amount": 5000},
]

SCHEMA = """
DROP TABLE IF EXISTS products;
DROP TABLE IF EXISTS users;
CREATE TABLE products (
    id    INTEGER PRIMARY KEY,
    name  TEXT,
    price REAL,
    note  TEXT
);
CREATE TABLE users (
    id       INTEGER PRIMARY KEY,
    username TEXT,
    password TEXT,
    role     TEXT
);
"""

PRODUCTS = [
    (1, "Apple", 3.5, "红富士，脆甜"),
    (2, "Banana", 1.2, "进口香蕉"),
    (3, "Cherry", 28.0, "车厘子，按盒卖"),
    (4, "Laptop", 6999.0, "14 寸轻薄本"),
    (5, "Phone", 3999.0, "6.1 寸手机"),
    (6, "Coffee", 24.0, "手冲单品"),
    (7, "Tea", 18.0, "明前龙井"),
    (8, "Book", 59.0, "《Web 安全入门》"),
]

USERS = [
    (1, "admin", "admin123", "admin"),
    (2, "alice", "wonderland", "user"),
    (3, "bob", "builder", "user"),
]


def init_db(force: bool = False) -> None:
    if DB_PATH.exists() and not force:
        return
    connection = sqlite3.connect(DB_PATH)
    try:
        connection.executescript(SCHEMA)
        connection.executemany(
            "INSERT INTO products (id, name, price, note) VALUES (?, ?, ?, ?)", PRODUCTS
        )
        connection.executemany(
            "INSERT INTO users (id, username, password, role) VALUES (?, ?, ?, ?)", USERS
        )
        connection.commit()
    finally:
        connection.close()


def query_rows(sql: str):
    connection = sqlite3.connect(DB_PATH)
    try:
        return connection.execute(sql).fetchall()
    finally:
        connection.close()


def shell(body: str) -> str:
    return f"""<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>MiniRecon 本地靶场</title>
<style>
  body {{ font-family: -apple-system, "PingFang SC", "Microsoft YaHei", sans-serif;
         max-width: 760px; margin: 40px auto; padding: 0 18px; color: #1f2328; line-height: 1.6; }}
  code, pre {{ background: #f3f4f6; padding: 2px 6px; border-radius: 4px; }}
  pre {{ padding: 12px; overflow-x: auto; }}
  .banner {{ background: #fff7e6; border: 1px solid #ffd591; padding: 10px 14px; border-radius: 8px; }}
  input {{ padding: 6px 8px; margin: 2px 0; }}
  li {{ margin: 6px 0; }}
  small {{ color: #6b7280; }}
</style>
</head>
<body>
<div class="banner">⚠️ 仅用于本地安全练习，页面故意包含 SQL 注入漏洞，请勿部署到公网。</div>
{body}
<hr>
<p><small>MiniRecon Lab · 只监听 127.0.0.1 · <a href="/">首页</a></small></p>
</body>
</html>"""


INDEX_BODY = """
<h1>本地 SQL 注入靶场</h1>

<h2>1. 商品搜索（GET，字符型）</h2>
<form action="/search" method="get">
  <input name="q" value="apple" size="32">
  <button type="submit">搜索</button>
</form>
<p><small>试试 <code>/search?q=apple</code>、<code>/search?q=%27</code></small></p>

<h2>2. 登录（POST，字符型）</h2>
<form action="/login" method="post">
  <input name="username" value="alice" placeholder="用户名">
  <input name="password" type="password" value="wonderland" placeholder="密码">
  <button type="submit">登录</button>
</form>
<p><small>正常账号 alice / wonderland</small></p>

<h2>3. 商品详情（GET，数字型）</h2>
<p><a href="/item?id=1">/item?id=1</a></p>

<h2>4. 反射点（GET，XSS 练习）</h2>
<p><a href="/reflect?q=hello">/reflect?q=hello</a> — 参数原样输出，故意不转义</p>

<h2>5. CORS 错配（GET，JSON）</h2>
<p><a href="/api/whoami">/api/whoami</a> — 会反射请求的 Origin，并允许携带凭证</p>

<h2>6. 信息泄露（GET）</h2>
<p><a href="/leak">/leak</a> — 页面里埋了假 AWS key、注释口令和内网地址</p>

<h2>7. 开放重定向（GET）</h2>
<p><a href="/redirect?to=/">/redirect?to=/</a> — 不校验跳转目标</p>

<h2>8. 订单接口（需要登录，演示水平越权）</h2>
<p>先正常登录（会下发 <code>lab_session</code>），再访问 <code>/api/orders?id=1</code>；
换一个账号访问别人的 id，观察服务端有没有校验归属。</p>
<form action="/login" method="post">
  <input type="hidden" name="price" value="199">
  <input type="hidden" name="role" value="user">
  <label>用户名 <input name="username" value="alice"></label>
  <label>密码 <input name="password" type="password" value="wonderland"></label>
  <button type="submit">登录</button>
</form>
<script src="/js/app.js"></script>
"""


class Handler(BaseHTTPRequestHandler):
    server_version = "MiniLab/0.1"
    sys_version = ""

    def _send(self, status: int, body: str, content_type: str = "text/html; charset=utf-8",
              extra_headers: dict | None = None) -> None:
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        for key, value in (extra_headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        try:
            self.wfile.write(data)
        except BrokenPipeError:
            pass

    def _send_json(self, status: int, payload: dict, extra_headers: dict | None = None) -> None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        for key, value in (extra_headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        try:
            self.wfile.write(data)
        except BrokenPipeError:
            pass

    def _sql_error(self, exc: Exception) -> None:
        message = f"{type(exc).__name__}: {exc}"
        self._send(500, shell(
            "<h1>500 Internal Server Error</h1>"
            f"<pre>SQL error: {html.escape(message)}</pre>"
        ))

    def _session(self) -> str:
        raw = self.headers.get("Cookie", "")
        for part in raw.split(";"):
            if "=" not in part:
                continue
            key, value = part.strip().split("=", 1)
            if key == "lab_session" and value in SESSIONS:
                return value
        return ""

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path in ("/", "/index.html"):
            return self._send(200, shell(INDEX_BODY))

        if parsed.path == "/login":
            return self._send(200, shell(
                "<h1>登录</h1>"
                "<form method='post' action='/login'>"
                "<label>用户名 <input name='username' value='alice'></label> "
                "<label>密码 <input name='password' type='password' value='wonderland'></label> "
                "<button>登录</button></form>"
                "<p><small>演示账号：alice / wonderland、bob / builder、admin / admin123</small></p>"
            ))

        if parsed.path == "/search":
            q = parse_qs(parsed.query, keep_blank_values=True).get("q", [""])[0]
            # 故意：字符串拼接
            sql = f"SELECT id, name, price, note FROM products WHERE name LIKE '%{q}%'"
            try:
                rows = query_rows(sql)
            except Exception as exc:
                return self._sql_error(exc)
            if rows:
                items = "".join(
                    f"<li><b>{html.escape(str(row[1]))}</b> — ¥{row[2]} "
                    f"<small>{html.escape(str(row[3]))}</small></li>"
                    for row in rows
                )
            else:
                items = "<li>没有匹配结果</li>"
            return self._send(200, shell(
                f"<h1>搜索结果</h1><p>关键词：<code>{html.escape(q)}</code>"
                f" · 共 {len(rows)} 条</p><ul>{items}</ul>"
                '<p><a href="/">返回</a></p>'
            ))

        if parsed.path == "/item":
            item_id = parse_qs(parsed.query, keep_blank_values=True).get("id", ["1"])[0]
            # 故意：数字型拼接
            sql = f"SELECT id, name, price, note FROM products WHERE id = {item_id}"
            try:
                row = query_rows(sql)
            except Exception as exc:
                return self._sql_error(exc)
            if not row:
                return self._send(404, shell("<h1>没有这个商品</h1><p><a href='/'>返回</a></p>"))
            return self._send(200, shell(
                f"<h1>{html.escape(str(row[0][1]))}</h1>"
                f"<p>价格：¥{row[0][2]}</p><p>{html.escape(str(row[0][3]))}</p>"
                '<p><a href="/">返回</a></p>'
            ))

        if parsed.path == "/admin":
            # 演示用的“后台入口”，让目录爆破有东西可找；没有真实鉴权
            return self._send(200, shell(
                "<h1>管理后台</h1>"
                "<p>演示入口：这个页面故意没有鉴权，任何人不登录也能看到。</p>"
                "<form method='post' action='/login'>"
                "<label>用户名 <input name='username'></label> "
                "<label>密码 <input name='password' type='password'></label> "
                "<button>登录</button></form>"
                "<p><a href='/login'>普通登录页</a> · <a href='/'>返回</a></p>"
            ))

        if parsed.path == "/reflect":
            q = parse_qs(parsed.query, keep_blank_values=True).get("q", [""])[0]
            # 故意：原样输出，不转义（反射型 XSS 练习点）
            return self._send(200, shell(
                f"<h1>反射测试</h1><p>你输入了：</p><div class=\"reflect\">{q}</div>"
                '<p><a href="/">返回</a></p>'
            ))

        if parsed.path == "/api/whoami":
            # 故意：反射任意 Origin，并允许携带凭证（CORS 错配练习点）
            origin = self.headers.get("Origin", "")
            headers = {}
            if origin:
                headers["Access-Control-Allow-Origin"] = origin
                headers["Access-Control-Allow-Credentials"] = "true"
            return self._send_json(200, {"user": "guest", "role": "user", "secret": "lab-token-123"}, headers)

        if parsed.path == "/leak":
            # 故意：页面里埋了假 key、注释口令和内网地址（信息泄露练习点）
            return self._send(200, shell(
                "<h1>合作伙伴资料</h1>"
                "<p>商务联系：partner@example.com</p>"
                "<div hidden>内网数据库：10.0.12.34:3306</div>"
                "<!-- TODO 上线前处理：测试口令 password=Lab@123 -->"
                "<!-- 临时 AWS key：AKIA7Q4ZX9PLM2NQRT8B，记得轮换 -->"
                "<p><a href='/'>返回</a></p>"
            ))

        if parsed.path == "/redirect":
            to = parse_qs(parsed.query, keep_blank_values=True).get("to", ["/"])[0]
            # 故意：不校验跳转目标，谁给地址就跳去谁那里
            self.send_response(302)
            self.send_header("Location", to)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        if parsed.path == "/api/orders":
            token = self._session()
            if not token:
                return self._send_json(401, {"error": "login required",
                                             "hint": "POST /login username/password"})
            order_id = parse_qs(parsed.query, keep_blank_values=True).get("id", ["1"])[0]
            try:
                wanted = int(order_id)
            except ValueError:
                return self._send_json(400, {"error": "bad id"})
            order = next((item for item in ORDERS if item["id"] == wanted), None)
            if not order:
                return self._send_json(404, {"error": "not found"})
            # 故意：只查订单，不校验订单归属（水平越权练习点）
            return self._send_json(200, {"viewer": SESSIONS.get(token), **order,
                                         "note": "服务端没有校验 owner 与会话用户是否一致"})

        if parsed.path == "/swagger.json":
            return self._send_json(200, {
                "openapi": "3.0.0",
                "paths": {
                    "/api/orders": {"get": {"summary": "订单详情（需要登录）"}},
                    "/api/whoami": {"get": {"summary": "当前用户"}},
                    "/login": {"post": {"summary": "登录"}},
                },
            })

        if parsed.path == "/graphql":
            query = parse_qs(parsed.query, keep_blank_values=True).get("query", [""])[0]
            if "__schema" in query:
                return self._send_json(200, {"data": {"__schema": {"types": [
                    {"name": "Query", "kind": "OBJECT"},
                    {"name": "Mutation", "kind": "OBJECT"},
                    {"name": "User", "kind": "OBJECT"},
                    {"name": "Order", "kind": "OBJECT"},
                ]}}})
            return self._send_json(200, {"data": None,
                                         "errors": [{"message": "demo 只支持 introspection"}]})

        if parsed.path == "/actuator/env":
            return self._send_json(200, {"activeProfiles": ["lab"], "propertySources": [{
                "name": "systemEnvironment",
                "properties": {
                    "DB_PASSWORD": {"value": "lab-db-pass"},
                    "JWT_SECRET": {"value": "lab-jwt-secret"},
                },
            }]})

        if parsed.path == "/actuator/heapdump":
            return self._send(200, "JAVA PROFILE 1.0.8" + "lab-heap-" * 512,
                              content_type="application/octet-stream")

        if parsed.path == "/actuator/mappings":
            return self._send_json(200, {"mappings": [
                {"path": "/api/orders"}, {"path": "/login"}, {"path": "/admin"},
            ]})

        if parsed.path == "/robots.txt":
            return self._send(200, "User-agent: *\nDisallow: /admin\nDisallow: /api/orders\n",
                              content_type="text/plain; charset=utf-8")

        if parsed.path == "/js/app.js":
            return self._send(200, "const API = {\n"
                              "  orders: \"/api/orders?id=1\",\n"
                              "  whoami: \"/api/whoami\",\n"
                              "  graphql: \"/graphql\",\n"
                              "};\n", content_type="application/javascript; charset=utf-8")

        return self._send(404, shell("<h1>404</h1><p><a href='/'>返回</a></p>"))

    def do_OPTIONS(self) -> None:  # noqa: N802
        origin = self.headers.get("Origin", "")
        headers = {
            "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
            "Access-Control-Allow-Headers": "Content-Type",
        }
        if origin:
            headers["Access-Control-Allow-Origin"] = origin
            headers["Access-Control-Allow-Credentials"] = "true"
        self.send_response(204)
        for key, value in headers.items():
            self.send_header(key, value)
        self.end_headers()

    def do_POST(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        raw = self.rfile.read(length).decode("utf-8", "replace")
        form = {key: values[0] for key, values in parse_qs(raw, keep_blank_values=True).items()}

        if parsed.path == "/login":
            username = form.get("username", "")
            password = form.get("password", "")
            # 故意：字符串拼接（经典登录绕过）
            sql = (
                "SELECT id, username, role FROM users "
                f"WHERE username = '{username}' AND password = '{password}'"
            )
            try:
                rows = query_rows(sql)
            except Exception as exc:
                return self._sql_error(exc)
            if rows:
                token = secrets.token_hex(8)
                SESSIONS[token] = str(rows[0][1])
                return self._send(200, shell(
                    f"<h1>欢迎，{html.escape(str(rows[0][1]))}</h1>"
                    f"<p>角色：{rows[0][2]}</p>"
                    f"<p>已下发会话 Cookie：<code>lab_session={token}</code></p>"
                    "<p><a href='/api/orders?id=1'>查看我的订单</a> · <a href='/'>返回</a></p>"
                ), extra_headers={"Set-Cookie": f"lab_session={token}; Path=/; HttpOnly"})
            return self._send(200, shell(
                "<h1>用户名或密码错误</h1><p><a href='/'>返回</a></p>"
            ))

        return self._send(404, shell("<h1>404</h1>"))

    def log_message(self, fmt: str, *args) -> None:
        sys.stderr.write("[lab] " + fmt % args + "\n")


def main() -> int:
    parser = argparse.ArgumentParser(description="MiniRecon 本地 SQL 注入靶场")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--reset", action="store_true")
    parser.add_argument("--reset-only", action="store_true")
    args = parser.parse_args()

    init_db(force=args.reset or args.reset_only)
    if args.reset_only:
        print(f"靶场数据库已重置：{DB_PATH}", flush=True)
        return 0

    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    print(f"靶场已启动：http://127.0.0.1:{args.port}", flush=True)
    print("Ctrl+C 停止", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n已停止")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
