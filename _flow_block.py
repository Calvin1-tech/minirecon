# MiniRecon — 授权安全测试教学工具
# Copyright (C) 2026 Calvin
# SPDX-License-Identifier: GPL-3.0-or-later
#
# 本程序是自由软件：你可以依据 GNU GPL v3（或更新版本）再分发 / 修改；
# 不提供任何担保。详见根目录 LICENSE。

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
        result = http_request(url, cookie=session_cookie, timeout=timeout)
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
    lines += ["", "## 四、覆盖边界", ""]
    for item in AUDIT_COVERAGE:
        lines.append(f"- {item}")
    lines += ["", "## 五、元信息", "", f"- 命令：`{result.get('command', '')}`",
              f"- JSON：同目录同名 .json", ""]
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
    payload = {key: result[key] for key in ("target", "info", "findings", "summary",
                                            "manual", "command") if key in result}
    base.with_suffix(".json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    base.with_suffix(".md").write_text(result["report"], encoding="utf-8")
    return base.with_suffix(".md")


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
            if cookie:
                anon = _anon_request(target.url, timeout)
                if _looks_login(anon) and not _looks_login(page):
                    findings.append(_finding(
                        "auth-session", "info", "登录态有效",
                        "匿名访问被拒（401/302/登录页），带会话访问 200", url=target.url))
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
        findings = sorted(deduped, key=lambda item: SEVERITY_ORDER.get(item.get("severity", "info"), 9))

        counts = {level: len([item for item in findings if item.get("severity") == level])
                  for level in ("high", "medium", "low", "info")}
        summary = (f"高 {counts['high']} · 中 {counts['medium']} · 低 {counts['low']} · 信息 {counts['info']}"
                   f"；自动检出 {len(findings)} 项")
        manual = _flow_manual(info, findings)
        result = {"target": target.url, "info": info, "findings": findings,
                  "summary": summary, "manual": manual, "command": command}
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
