"""中英文案表。

原则：中文是源码里的唯一真源（findings 直接写中文，便于阅读和维护），
英文只在渲染时按「整句 / 带变量的句式」查表替换，查不到就原样返回。
这样不会为了双语把几十处 finding 构造改成 i18n key，也不会出现半句英文。
"""

import re

EXACT = {
    # --- 通用 / 错误 ---
    "缺少安全响应头": "Missing security headers",
    "处理失败": "Processing failed",
    "未知操作": "Unknown action",
    "超时": "Timed out",
    "未知": "Unknown",
    "空值": "empty",
    # --- DNS ---
    "解析失败": "DNS resolution failed",
    "A 记录": "A record",
    "AAAA 记录": "AAAA record",
    "反向解析": "Reverse DNS",
    "没有解析结果": "No DNS results",
    "域名存在但没有 A/AAAA 记录": "Domain exists but has no A/AAAA records",
    "没有解析出子域名": "No subdomains resolved",
    # --- SSL / TLS ---
    "缺少 openssl": "openssl not found",
    "系统里没有 openssl 命令": "The openssl command is not installed",
    "连接超时": "Connection timed out",
    "无法读取证书": "Unable to read certificate",
    "证书主体": "Subject",
    "签发者": "Issuer",
    "生效时间": "Not before",
    "到期时间": "Not after",
    "SHA256 指纹": "SHA256 fingerprint",
    "证书已过期": "Certificate expired",
    "证书即将过期": "Certificate expiring soon",
    "服务端拒绝了握手，建议升级配置": "Handshake refused; consider upgrading the configuration",
    "过时协议，建议从服务端关闭": "Obsolete protocol; disable it on the server",
    "握手成功": "Handshake succeeded",
    "服务端拒绝只带弱套件的握手": "Server rejects handshakes with weak ciphers only",
    "TLS 1.2 下没有接受 RC4/3DES/NULL": "RC4/3DES/NULL not accepted under TLS 1.2",
    "接受弱加密套件": "Weak cipher suite accepted",
    "未协商到弱套件": "No weak suite negotiated",
    "服务端选了较强套件": "Server chose a stronger suite",
    "部分项目本机 openssl 无法检测": "Some checks unavailable (local openssl limits)",
    "（本机已禁用，不代表服务端不支持）": "(disabled locally; the server may still support it)",
    "没有完成 TLS 握手": "TLS handshake did not complete",
    "TLS 握手失败": "TLS handshake failed",
    "可能是 TLS，或需要先发协议数据": "Probably TLS, or a protocol-specific probe is required",
    "弱套件": "Weak suites",
    # --- XSS / CORS / 重定向 ---
    "疑似反射型 XSS": "Possible reflected XSS",
    "注入的 <b> 标签未经转义出现在响应里": "Injected <b> tag reflected without escaping",
    "参数被反射（已转义）": "Parameter reflected (HTML-encoded)",
    "标记出现，但 < > 被转义，暂不可利用": "Marker appears but angle brackets are encoded; not exploitable as-is",
    "CORS 反射 Origin + 允许凭证": "CORS reflects Origin with credentials allowed",
    "CORS 反射任意 Origin": "CORS reflects an arbitrary Origin",
    "CORS 通配符 + 允许凭证": "CORS wildcard with credentials allowed",
    "CORS 允许任意来源": "CORS allows any origin",
    "没有宽松的 CORS 配置": "No permissive CORS configuration",
    "Allow-Origin: * 且 Allow-Credentials: true（浏览器会拒绝，但配置有风险）":
        "Allow-Origin: * with Allow-Credentials: true (browsers reject it, but the config is risky)",
    "Allow-Origin: *；若接口返回敏感数据，任何站点都能读取":
        "Allow-Origin: *; any site can read the response if it carries sensitive data",
    "没有发现开放重定向": "No open redirect found",
    # --- sqli ---
    "SQL 注入（报错型）": "SQL injection (error-based)",
    "SQL 注入（布尔型）": "SQL injection (boolean-based)",
    # --- 编码 / JWT / net ---
    "不是 JWT": "Not a JWT",
    "JWT 应该是三段 base64url，用 . 分隔": "A JWT should be three base64url segments separated by dots",
    "签名段（未校验）": "Signature segment (not verified)",
    "Ping 结果": "Ping result",
    "系统里没有这个命令": "This command is not installed",
    # --- leak ---
    "没有发现明显泄露": "No obvious leaks found",
    "页面里没有命中内置特征": "No built-in signatures matched",
    "注释里疑似口令 / 密钥": "Possible password/key in a comment",
    "开发备注": "Developer note",
    # --- banner ---
    "没有抓到 banner": "No banner captured",
    # --- expose ---
    "PTR 反查": "PTR lookup",
    "没有 PTR 记录": "No PTR record",
    "家宽很常见；自己的 VPS 可在服务商控制台设 rDNS":
        "Common on residential links; set rDNS in your VPS provider console",
    "WHOIS 归属": "WHOIS ownership",
    "没有取到 WHOIS（未装 whois 或查询超时）": "WHOIS unavailable (not installed or timed out)",
    "没有发现开放入口": "No exposed entry points found",
    "常见端口都关着；这是好事": "Common ports are closed; that is good",
    "管理/数据库服务不应直接暴露；用防火墙或隧道收口":
        "Admin/database services should not be exposed; restrict with a firewall or tunnel",
    "可能只接受特定协议，或前面有过滤": "May only accept a specific protocol, or a filter is in front",
    # --- shodan ---
    "Shodan 没有这个 IP 的记录": "No Shodan record for this IP",
    "Shodan 历史档案": "Shodan history",
    "历史开放端口": "Historical open ports",
    "指纹（CPE）": "CPE fingerprints",
    "标签": "Tags",
    "共享主机名（PTR）": "Shared hostnames (PTR)",
    "这是内网 / 保留地址": "This is a private or reserved address",
    "Shodan 偶尔也会索引到内网地址，多来自蜜罐或误报；别把它当成「你内网的真实状态」。":
        "Shodan sometimes indexes private addresses from honeypots or false positives; do not treat this as your real internal state.",
    "Shodan 按服务版本匹配出的 CVE，不代表现在还打得到；先确认版本再判断。":
        "CVEs matched by service version from Shodan do not mean they are still exploitable; confirm the version first.",
    "全网普查里没有它。这不等于没有暴露：可能在内网 / 保留地址、扫描时没回包，":
        "Not in the global census. That does not mean it is not exposed: it may be on a private address or not have replied when scanned.",
    "被动查询，未向目标发包；Shodan 每周更新，非实时":
        "Passive lookup, no packets sent to the target; Shodan refreshes weekly, not real-time",
    # --- audit / web 结果摘要 ---
    "接口未鉴权即可访问": "Endpoint reachable without authentication",
    "疑似水平越权（B 能看到 A 的数据）": "Possible IDOR (B can read A's data)",
    "后台路径无需登录即可访问": "Admin path reachable without login",
    "疑似垂直越权（低权会话可进后台）": "Possible privilege escalation (low-priv session reaches admin)",
    "接口文档暴露（Swagger/OpenAPI）": "API docs exposed (Swagger/OpenAPI)",
    "允许的 HTTP 方法": "Allowed HTTP methods",
    "TRACE 方法开启": "TRACE enabled",
    "服务器回显了 TRACE 请求，考虑关闭": "Server echoes TRACE requests; consider disabling",
    "对外可见的招牌": "visible banner",
    "HTTP Server 头": "HTTP Server header",
    "页面标题": "page title",
    "不回 banner": "returned no banner",
    "有服务但没主动回包": "has a service but sent no banner",
    "开放重定向": "Open redirect",
    "页面隐藏字段": "Hidden fields",
    "本机已禁用": "disabled locally",
    "不代表服务端不支持": "which does not mean the server lacks it",
    "本地缓存": "local cache",
    "刚查到": "live lookup",
    "Shodan 每周更新": "Shodan refreshes weekly",
    "不是实时状态": "not real-time",
    "可能含密钥/连接串": "may contain secrets or connection strings",
    "可能含内存里的凭据": "may contain in-memory credentials",
    "可读 schema": "schema is readable",
    "检查是否有敏感 mutation/未鉴权查询": "check for sensitive mutations or unauthenticated queries",
    "匿名可读": "readable anonymously",
    "返回 propertySources": "returns propertySources",
    "返回": "returned",
    "暴露": "exposed",

    "弱套件": "weak suites",
    "服务端是否校验需在测试环境手工改值验证": "verify server-side validation in a test environment",
    "登录态是否真的有效，要靠受保护接口/越权对比来确认":
        "confirm the session against a protected endpoint or an IDOR check",

    "客户端隐藏字段（价格/角色类）": "Client-side hidden fields (price/role)",
    "重复参数导致状态变化": "Duplicate parameters change the response",
    "过时组件线索：jQuery": "Outdated component: jQuery",
    "过时组件线索：Bootstrap": "Outdated component: Bootstrap",
    "过时组件线索：AngularJS 1.x": "Outdated component: AngularJS 1.x",
    "AngularJS 1.x 已停止维护，需人工核对使用面": "AngularJS 1.x is end-of-life; review where it is used",
    "已登录（会话）": "Signed in (session)",
    "匿名": "Anonymous",
    "匿名（未提供账号/Cookie）": "Anonymous (no account/cookie)",
    # --- 资产库 ---
    "两次快照完全一致。": "The two snapshots are identical.",
    "没有 PTR": "no PTR",
    "邮箱地址": "Email addresses",
    "内网地址": "Internal addresses",
    "HTTP 服务": "HTTP service",
    "本地靶场": "local lab",
    "未返回": "not returned",
    "已建立登录会话": "Session established",
    "SQLite 错误特征": "SQLite error signature",
    "标记原样反射": "marker reflected as-is",
    "内容反射但 HTML 已编码": "reflected but HTML-encoded",
    "测试口令": "test password",
    "TODO 上线前处理": "TODO before launch",
    "核对是否有已知 CVE": "check for known CVEs",
    "Server 版本线索": "Server version hint",
    "robots.txt 可读": "robots.txt is readable",
    "GraphQL introspection 开启": "GraphQL introspection enabled",
    "Actuator env 暴露": "Actuator env exposed",
    "Actuator heapdump 可下载": "Actuator heapdump downloadable",
    "Actuator mappings 暴露": "Actuator mappings exposed",

}

PATTERNS = [
    (re.compile(r"^扫描 (\d+) 个端口，(\d+) 个开放$"), r"scanned \1 ports, \2 open"),
    (re.compile(r"^请求失败：(.+)$"), r"Request failed: \1"),
    (re.compile(r"^发现 (\d+) 条路径$"), r"\1 paths found"),
    (re.compile(r"^命中 (\d+) 个反射点$"), r"\1 reflection points hit"),
    (re.compile(r"^没有发现反射点$"), r"no reflection points found"),
    (re.compile(r"^命中 (\d+) 项注入迹象$"), r"\1 injection signs found"),
    (re.compile(r"^没有发现明确的注入迹象$"), r"no clear injection signs"),
    (re.compile(r"^sqlmap 超过 300 秒，已中止$"), r"sqlmap timed out after 300s"),
    (re.compile(r"^sqlmap 判定存在注入$"), r"sqlmap confirmed an injection"),
    (re.compile(r"^sqlmap 跑完了，未确认注入$"), r"sqlmap finished without confirming injection"),
    (re.compile(r"^处理完成$"), r"done"),
    (re.compile(r"^解码完成（未校验签名）$"), r"decoded (signature not verified)"),
    (re.compile(r"^已生成文本 payload（不执行）$"), r"text payload generated (not executed)"),
    (re.compile(r"^(\w+) 完成$"), r"\1 finished"),
    (re.compile(r"^命中 (\d+) 个子域名$"), r"\1 subdomains found"),
    (re.compile(r"^命中 (\d+) 条线索$"), r"\1 clues found"),
    (re.compile(r"^命中 (\d+) 条$"), r"\1 matches"),
    (re.compile(r"^命中 (\d+) 个端口$"), r"\1 ports found"),
    (re.compile(r"^完成 (\d+) 项检查$"), r"\1 checks done"),
    (re.compile(r"^快照 (\d+) 张$"), r"\1 snapshots"),
    (re.compile(r"^索引到 (\d+) 个历史端口（?Shodan 周更快照）?$"), r"\1 historical ports indexed (Shodan weekly snapshot)"),
    (re.compile(r"^\+(\d+) 新增 / -(\d+) 消失 / ~(\d+) 变化$"),
        r"+\1 new / -\2 gone / ~\3 changed"),
    (re.compile(r"^高 (\d+) · 中 (\d+) · 低 (\d+) · 信息 (\d+)$"),
        r"high \1 · medium \2 · low \3 · info \4"),
    (re.compile(r"^返回 (\S+) 堆转储$"), r"returns \1 heap dump"),
    (re.compile(r"^(\S+) 返回 propertySources$"), r"\1 returns propertySources"),
    (re.compile(r"^(\S+) 暴露 (\d+) 个接口$"), r"\1 exposes \2 endpoints"),
    (re.compile(r"^(\S+) 可读 schema$"), r"\1 schema is readable"),
    (re.compile(r"^(\S+) 堆转储$"), r"\1 heap dump"),
    (re.compile(r"^测试口令 (.+)$"), r"test password \1"),
    (re.compile(r"^JS 中发现 (\d+) 个接口路径$"), r"Found \1 API paths in JS"),
    (re.compile(r"^抓取于 (.+)$"), r"captured at \1"),
    (re.compile(r"^全网普查里没有它.*$"),
        r"Not in the global census. That does not mean it is not exposed: it may be on a private address, "
        r"may not have replied when scanned, or may only be up part of the day. Re-check with scan / banner / expose."),
    (re.compile(r"^暴露 (\d+) 个接口$"), r"exposes \1 endpoints"),
    (re.compile(r"^(GET|POST) 参数 ([\w.\-]+)$"), r"\1 param \2"),
    (re.compile(r"^(\d+) 个端口$"), r"\1 ports"),
    (re.compile(r"^(\d+) 个主机名$"), r"\1 hostnames"),
    (re.compile(r"^(\d+) 个 CPE$"), r"\1 CPEs"),
    (re.compile(r"^(\d+) 个关联 CVE$"), r"\1 related CVEs"),
    (re.compile(r"^(\d+) 个关联 CVE$"), r"\1 related CVEs"),
    (re.compile(r"^(.+) 用 B 会话访问$"), r"\1 accessed with B's session"),
    (re.compile(r"^响应里出现 A 的用户名 (.+)$"), r"A's username \1 appears in the response"),
    (re.compile(r"^(.+) = 未返回$"), r"\1 = not returned"),
    (re.compile(r"^登录 (.+) 成功$"), r"Signed in to \1"),
    (re.compile(r"^Cookie 字段$"), r"cookie field"),
    (re.compile(r"^MiniLab/([\d.]+)$"), r"MiniLab/\1"),
    (re.compile(r"^(\d+)/tcp (.+)$"), r"\1/tcp \2"),
    (re.compile(r"^Actuator (\w+) 暴露$"), r"Actuator \1 exposed"),
    (re.compile(r"^(.+) 返回 propertySources，可能含密钥/连接串$"),
        r"\1 returns propertySources, may contain secrets or connection strings"),
    (re.compile(r"^(.+) 返回 [\d.]+[BKM]? 堆转储（可能含内存里的凭据）$"),
        r"\1 returns a heap dump (may contain in-memory credentials)"),
    (re.compile(r"^(.+) 泄露路由与处理类$"), r"\1 leaks routes and handler classes"),
    (re.compile(r"^(.+) 暴露 (\d+) 个接口，匿名可读$"), r"\1 exposes \2 endpoints readable anonymously"),
    (re.compile(r"^(.+) 可读 schema，检查是否有敏感 mutation/未鉴权查询$"),
        r"\1 schema is readable; check for sensitive mutations or unauthenticated queries"),
    (re.compile(r"^(.+) 匿名返回 200(?:（(\d+)B）)?$"), r"\1 returned 200 anonymously"),
    (re.compile(r"^(.+) 用 B 会话访问，响应里出现 A 的用户名 (\S+) \((\d+)B\)$"),
        r"\1 accessed with B's session; A's username \2 appears in the response (\3B)"),
    (re.compile(r"^页面隐藏字段：(.+)；服务端是否校验需在测试环境手工改值验证$"),
        r"Hidden fields: \1; verify server-side validation manually in a test environment"),
    (re.compile(r"^页面引用 (jQuery|Bootstrap) ([\d.]+)(?:（<([\d.]+)）)?，需人工核对.*$"),
        r"Page references \1 \2; review known CVEs manually"),
    (re.compile(r"^(\S+)  \(核对是否有已知 CVE\)$"), r"\1 (check for known CVEs)"),
    (re.compile(r"^登录 (\S+) 成功，Cookie 字段：(\S+)；登录态是否真的有效，要靠受保护接口/越权对比来确认$"),
        r"Signed in to \1; cookie field \2. Confirm the session against a protected endpoint or an IDOR check."),
    (re.compile(r"^本地缓存，抓取于 ([^；]+)；Shodan 每周更新，不是实时状态$"),
        r"local cache from \1; Shodan refreshes weekly, not real-time"),
    (re.compile(r"^刚查到，([^；]+)；Shodan 每周更新，不是实时状态$"),
        r"live lookup at \1; Shodan refreshes weekly, not real-time"),
    (re.compile(r"^全网普查里没有它。.*$"),
        r"Not in the global census. That does not mean it is not exposed: it may be on a private address, "
        r"may not have replied when scanned, or may only be up part of the day. Re-check with scan / banner / expose."),
    (re.compile(r"^HTTP 服务 — (.+)$"), r"HTTP service — \1"),
    (re.compile(r"^(MiniKali|MiniRecon) 本地靶场$"), r"\1 local lab"),

    (re.compile(r"^开放端口 (\d+)/tcp$"), r"Open port \1/tcp"),
    (re.compile(r"^(\d+)/tcp 有服务但没主动回包$"), r"\1/tcp has a service but sent no banner"),
    (re.compile(r"^不支持 (.+)$"), r"\1 not supported"),
    (re.compile(r"^仍支持 (.+)$"), r"\1 still enabled"),
    (re.compile(r"^支持 (.+)$"), r"\1 supported"),
    (re.compile(r"^已过期 (\d+) 天$"), r"Expired \1 days ago"),
    (re.compile(r"^还有 (\d+) 天$"), r"\1 days left"),
    (re.compile(r"^(?:https?://)?[^ ]* 在 (\d+)s? 内没有完成 TLS 握手$"), r"No TLS handshake within \1s"),
    (re.compile(r"^(.+):(\d+) 可能没开 TLS 或拒绝连接$"), r"\1:\2 may not speak TLS or refused the connection"),
    (re.compile(r"^试了 (\d+) 个常见端口$"), r"Tried \1 common ports"),
    (re.compile(r"^试了 (\d+) 个常见跳转参数$"), r"Tried \1 common redirect parameters"),
    (re.compile(r"^开放重定向：(.+)$"), r"Open redirect: \1"),
    (re.compile(r"^(\d+)/tcp (.+) 曾被索引到$"), r"\1/tcp \2 was indexed"),
    (re.compile(r"^关联漏洞 (CVE-\d+-\d+)$"), r"Related CVE: \1"),
    (re.compile(r"^(\d+)/tcp HTTP Server 头$"), r"\1/tcp HTTP Server header"),
    (re.compile(r"^(\d+)/tcp 页面标题$"), r"\1/tcp page title"),
    (re.compile(r"^(\d+)/tcp 对外可见的招牌$"), r"\1/tcp visible banner"),
    (re.compile(r"^(\d+)/tcp 不回 banner$"), r"\1/tcp returned no banner"),
    (re.compile(r"^(.+) 端口对公网开放（(\d+)）$"), r"\1 port exposed to the internet (\2)"),
    (re.compile(r"^(.+) 完成$"), r"\1 finished"),
    (re.compile(r"^(\d+) 行输出$"), r"\1 lines of output"),
    (re.compile(r"^缺少 (.+)$"), r"Missing \1"),
    (re.compile(r"^(.+) 超过 (\d+) 秒$"), r"\1 exceeded \2s"),
    (re.compile(r"^(.+) 解析失败$"), r"Failed to parse \1"),
    (re.compile(r"^(\d+) 个接口路径$"), r"\1 API paths"),
    (re.compile(r"^发现 (\d+) 个子域名$"), r"Found \1 subdomains"),
    (re.compile(r"^命中 (\d+) 个反射点$"), r"\1 reflection point(s)"),
]

_cache = {}


def tr(text, lang="zh"):
    """把一句中文翻成英文；查不到就原样返回（宁可不翻，也不拼半句英文）。"""
    if lang != "en" or not text:
        return text
    s = str(text)
    hit = _cache.get(s)
    if hit is not None:
        return hit
    out = _translate(s, lang)
    for a, b in (("1 CPEs", "1 CPE"), ("1 hostnames", "1 hostname"), ("1 ports", "1 port")):
        out = out.replace(a, b)
    _cache[s] = out
    return out


def _translate(s, lang):
    if not re.search(r"[\u4e00-\u9fff]", s):
        return s
    if s.endswith("。"):
        return _translate(s[:-1], lang) + "."
    hit = EXACT.get(s)
    if hit is not None:
        return hit
    # 端口/tcp + 后缀
    m = re.match(r"^(\d+)/tcp (.+)$", s)
    if m:
        return f"{m.group(1)}/tcp {_translate(m.group(2), lang)}"
    suffix = "（本机已禁用，不代表服务端不支持）"
    if s.endswith(suffix):
        return _translate(s[:-len(suffix)], lang) + " (disabled locally; the server may still support it)"
    # 整句句式优先（长句的冒号后面是"补充说明"，先整句匹配才不会翻一半）
    for pattern, repl in PATTERNS:
        if pattern.match(s):
            return pattern.sub(repl, s)
    # 全角括号先拆，避免括号里的逗号把句子截断
    m = re.match(r"^(.+)（(.+)）$", s)
    if m:
        return f"{_translate(m.group(1), lang)} ({_translate(m.group(2), lang)})"
    # 冒号 / 分号 / 逗号 / 顿号：两边各翻一次
    for sep, glue in (("：", ": "), ("；", "; "), ("，", ", "), ("、", ", ")):
        if sep in s:
            left, right = s.split(sep, 1)
            if left and right:
                return _translate(left, lang) + glue + _translate(right, lang)
    return s


def localize_findings(findings, lang="zh"):
    if lang != "en":
        return findings
    result = []
    for finding in findings or []:
        item = dict(finding)
        item["title"] = tr(item.get("title", ""), lang)
        item["detail"] = tr(item.get("detail", ""), lang)
        result.append(item)
    return result
