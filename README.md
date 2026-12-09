<div align="center">
<pre>
          ·         ·          ·          ·         ·
      ·        ·         ·  ╲     ╱  ·         ·        ·
   ·        ·       ·        ╲ │ ╱        ·       ·        ·
 ·      ·       ·             ╲│╱             ·       ·      ·
    ──────────────────────────●──────────────────────────
 ·      ·       ·             ╱│╲             ·       ·      ·
   ·        ·       ·        ╱ │ ╲        ·       ·        ·
      ·        ·         ·  ╱     ╲  ·         ·        ·
          ·         ·          ·          ·         ·

                       M I N I R E C O N
</pre>

**把侦察、Web 探测、注入验证和小工具，收进一个本地控制台。**

一个零依赖的 Python 工具层 · 一个只绑 `127.0.0.1` 的 Web 控制台 · 一个故意带洞的靶场

[![selftest](https://github.com/Calvin1-tech/minirecon/actions/workflows/selftest.yml/badge.svg)](https://github.com/Calvin1-tech/minirecon/actions/workflows/selftest.yml)
[![License: GPL v3](https://img.shields.io/badge/license-GPL--3.0-blue.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Dependencies 0](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](#快速开始)
[![Modules 23](https://img.shields.io/badge/modules-23-orange.svg)](#模块一览)
[![Platform macOS · Linux](https://img.shields.io/badge/platform-macOS%20%7C%20Linux-lightgrey.svg)](#安装)

**简体中文** · [English](README.en.md) · [日本語](README.ja.md) · [在线模块手册](https://calvin1-tech.github.io/minirecon/) · [GitHub](https://github.com/Calvin1-tech/minirecon)

</div>

> ⚠️ **仅用于你拥有、或已获得书面授权的目标。** 默认只允许本机 / 内网地址，公网目标必须显式确认授权。未经授权扫描或攻击他人系统是违法的。

<p align="center">
  <img src="web/preview.png" width="49%" alt="控制台">
  <img src="web/preview-expose.png" width="49%" alt="资产库变更对比">
</p>

<p align="center">
  <img src="web/preview-report.png" width="86%" alt="单文件 HTML 报告">
</p>

## 它是什么

不是发行版，不换内核，也不打包一整套 Kali 工具。它是一个**零依赖的 Python 工具层**：命令行和本地 Web 控制台共用同一批检测函数，底层继续用系统 TCP/HTTP 能力和上游 sqlmap。

| | |
| --- | --- |
| 🐍 运行时 | Python 3.9+，只用标准库，`pip install` 一个包都不用 |
| 🧩 模块 | 23 个：侦察 9 · Web 探测 7 · 注入 2 · 工具箱 5 |
| 🧪 自测 | 30 项端到端断言，含控制台、CSRF、授权拦截 |
| 🎯 靶场 | 本地 SQLite 小站，故意带洞，只绑 `127.0.0.1` |
| 📜 许可 | GPL-3.0，可自由使用与二次开发 |
| 🖥️ 平台 | macOS（Linux 理论可用，未做完整测试） |

**架构：一份检测逻辑，两个入口**

```
┌────────────┐  HTTP   ┌────────────┐  calls   ┌───────────────┐
│  browser   │ ──────▶ │  web.py    │ ───────▶ │ minirecon.py  │
│  console   │ ◀────── │ 127.0.0.1  │ ◀─────── │  24 modules   │
└────────────┘  JSON   └────────────┘          └───────────────┘
```

一次检查的输出落到 `reports/*.json` + `.md`；资产库写 `cache/assets.db`；Shodan 查询缓存写 `cache/internetdb/`；靶场独立跑在 `127.0.0.1:8765`。

- **Web 控制台**：选模块 → 填目标 → 运行 → 看分级结果，最近 8 次结果留在会话里
- **命令行**：同样的能力，适合脚本化；`--json` 输出机器可读结果
- **本地靶场**：故意带洞的 SQLite 小站，没有授权目标也能完整练手
- **模块手册**：[在线版](https://calvin1-tech.github.io/minirecon/) 或本地 `docs/index.html`，每个模块一页——字段怎么填、可照抄的命令、结果怎么读、常见坑
- **一键体检**：`audit <URL>` 一次跑完画像 + 常见漏洞 + 攻击面翻译，输出「能复现 / 部分 / 不能」与下一步命令
- **插件**：`plugins/*.json` 描述「请求路径 + 命中规则」，`plugin <id> <目标>` 单跑、`audit --plugins` 并进体检；加检查项不用改 Python
- **资产总览**：控制台「资产总览」或 `assets overview` 跨目标看端口/服务分布；数据来自本地 SQLite，不发包
- **一次评估**：`assess <目标...>` 多目标各跑一轮，合成一份 HTML：严重度分布、按目标汇总、资产变更、修复清单
- **一键工作流**：`flow <URL>` 在体检之上再自动做登录态、双账号越权（模板 ID）、Swagger/GraphQL/Actuator/JS 接口发现，最后落一份报告草稿 + 「你只需要做这些」的清单
- **自检流程**：[工作流页](https://calvin1-tech.github.io/minirecon/workflow.html) 把「授权范围 → 检测 → 人工验证 → 修复 → 回归」写成五步，附 OWASP ZAP / testssl.sh / Nikto 的分工（nuclei 因仓库闸门 BLOCK 暂未纳入）

## 项目全貌

![MiniRecon 全貌：入口层 → 24 个模块 → 报告与资产库](docs/images/overview.png)

四层结构：**入口**（终端命令 / 控制台 / 安装脚本）→ **24 个模块**（侦察 9、Web 探测 7、注入 2、编排 3）→ **共享内核**（HTTP 客户端、授权闸门、报告引擎、资产库、时间线、批量）→ **产物**（JSON/MD/HTML 报告、SQLite 快照、离线手册）。全程零第三方依赖。

## 安装

要求 Python 3.9+，不需要 `pip install` 任何东西。

**Linux / macOS 一键装（装完有 `minirecon` 命令）**

```bash
git clone https://github.com/Calvin1-tech/minirecon.git
cd minirecon && ./install.sh
minirecon            # 起控制台，浏览器自动打开 http://127.0.0.1:8764
```

`install.sh` 会拷到 `~/MiniRecon`，并在 `~/.local/bin`（或 `/usr/local/bin`）建一个 `minirecon` 软链；Linux 还会写一个桌面条目。自定义位置用 `MINIRECON_HOME=/opt/minirecon ./install.sh`，自定义端口用 `MINIRECON_PORT=9000 minirecon`。

**Docker（不想装 Python 时）**

```bash
docker compose up -d          # 构建并在后台起控制台
open http://127.0.0.1:8764    # 报告与资产库落在 minirecon-data 卷里
docker compose down
```

镜像里只跑工具层；端口只映射到 `127.0.0.1`（控制台没有登录鉴权，别暴露到局域网）。报告、资产库、缓存都在 `/data` 卷，容器删了也不丢。

**Homebrew（macOS / Linuxbrew）**

```bash
brew tap Calvin1-tech/minirecon
brew install minirecon
minirecon
```

**升级**

```bash
cd minirecon && git pull && ./install.sh      # 覆盖 ~/MiniRecon 的旧代码
```

第一次装、卡住了？看 **[图文安装教程](docs/安装教程.md)**（逐命令 + 截图 + 常见报错）。

**卸载**：删 `~/MiniRecon`、`~/.local/bin/minirecon`、`~/Library/Application Support/MiniRecon`（或 Linux 的 `~/.local/share/applications/minirecon.desktop`）即可，没有系统级改动。

## 控制台

![资产总览：主机 / 快照 / 观测、端口与服务分布](docs/images/dashboard.png)

## 快速开始

**方式一：桌面图标（macOS，推荐）**

```bash
./deploy.sh      # 同步到 ~/MiniRecon
./build-app.sh   # 生成 ~/Desktop/MiniRecon.app
```

双击 `MiniRecon.app` 就行：会先开一个终端窗口跑服务，浏览器随后打开控制台。停止用 `Ctrl+C` 或页面右上角「停止服务」；下次再双击会直接开页面（不会起第二份）。

**方式二：命令行**

```bash
python3 minirecon.py web        # 打开 http://127.0.0.1:8764
```

页面左下角点「启动」拉起靶场（<http://127.0.0.1:8765>），然后：

1. 左侧选 **SQL 注入**，目标填 `http://127.0.0.1:8765/search?q=apple`，点运行
2. 想深挖，把同一个 URL 交给 **sqlmap** 模块（需先装 sqlmap）
3. 想练 XSS / CORS / 目录爆破，靶场里都有对应练习点

## 30 秒演示

```console
$ python3 minirecon.py sqli "http://127.0.0.1:8765/search?q=apple"

▶ SQL 注入检测 http://127.0.0.1:8765/search?q=apple
[*] 测试 GET 参数 q = 'apple'
[+] 命中 error-based：q → SQLite 错误特征（OperationalError）
[*] 页面里没有发现表单
[+] 报告已保存：reports/20261209-135017-sqli.json

发现 1 项 SQL 注入迹象：
  - [high] sqli-error  参数 q (GET)
      SQLite 错误特征（OperationalError）（HTTP 500）
```

```console
$ python3 minirecon.py scan http://127.0.0.1:8765 --ports 8765

开放端口（1）：
   8765/tcp  open  unknown
  URL      http://127.0.0.1:8765/
  Status   200  (1 ms, 2323 bytes)
  Title    MiniRecon 本地靶场
  Server   MiniLab/0.1
  缺失头   Content-Security-Policy, X-Frame-Options, X-Content-Type-Options
```

每个模块的字段填法和示例，见模块手册：浏览器打开 `docs/index.html`；控制台右上角「模块手册 ↗」和模块标题下的「本模块教程 →」也能直接跳过去。

### 装 sqlmap（可选，但推荐）

```bash
brew install sqlmap
# 或者把仓库克隆到 minirecon/sqlmap/，程序会自动找 minirecon/sqlmap/sqlmap.py
```

没有 sqlmap 时，sqlmap 模块会明确提示安装方式；其余模块不受影响。

## 模块一览

| 分组 | 模块 | 做什么 |
| --- | --- | --- |
| 侦察 | 端口扫描 | TCP connect 扫端口；HTTP 目标顺带抓指纹和缺失安全头 |
| 侦察 | HTTP 指纹 | 状态码、标题、响应头、技术栈线索、安全头缺口 |
| 侦察 | DNS 查询 | A / AAAA / 反向解析 |
| 侦察 | 网络诊断 | ping / traceroute / whois（调用系统命令） |
| 侦察 | 子域名枚举 | 341 个常见前缀查 DNS，自动排除泛解析，敏感子域标低危 |
| 侦察 | Banner 抓取 | 主动读 SSH/FTP/Redis/HTTP 等服务的欢迎语 |
| 侦察 | 暴露面自检 | 站在对方视角：PTR、WHOIS、开放端口、banner、Server 头、证书 |
| 侦察 | Shodan 档案 | 免注册查公开索引：历史端口 / PTR / CPE / CVE；只读别人扫好的结果，不向目标发包 |
| 侦察 | 资产库 | scan / banner / expose 自动存快照，比出新增 / 消失 / 变化的端口与服务（本地 SQLite） |
| Web 探测 | 目录爆破 | 348 条常见路径，软 404 基线过滤，标记敏感路径 |
| Web 探测 | SSL 证书 | 主体、签发者、有效期、SHA256 指纹、过期判断 |
| Web 探测 | XSS 反射 | 查询参数 + 表单字段注入唯一标记，看是否原样反射 |
| Web 探测 | CORS 检测 | 反射 Origin / 允许凭证 / 通配符组合 |
| Web 探测 | 信息泄露 | 页面里的 API key、私钥、邮箱、内网地址、注释口令 |
| Web 探测 | 开放重定向 | 常见跳转参数塞外部域名，看服务端是否照跳 |
| Web 探测 | TLS 配置 | TLS 1.0/1.1、1.2/1.3 支持情况、弱加密套件 |
| 注入 | SQL 注入 | 报错型 + 布尔型；GET 参数和页面表单都测 |
| 注入 | sqlmap | 确认有洞后交给 sqlmap 深挖，拦截接管类参数 |
| 工具箱 | 一键工作流 | 自动跑画像 + 检测 + 登录态 + 双账号越权 + 接口发现，产出报告草稿与人工清单 |
| 工具箱 | 一键体检 | 输入 URL 跑画像 + 常见漏洞，输出攻击面与能否复现、下一步命令 |
| 工具箱 | 编解码 | MD5/SHA/Base64/URL/Hex/ROT13 |
| 工具箱 | JWT 解析 | 解 Header / Payload（不校验签名） |
| 工具箱 | 反向 Shell | 生成 Bash/Netcat/Python/PHP/Perl/PowerShell 文本，不执行 |

## 命令行参考

```bash
python3 minirecon.py doctor                    # 环境自检
python3 minirecon.py web [--port 8764] [--no-open]
python3 minirecon.py scan <目标> [--ports 80,443,8000-8100] [--json]
python3 minirecon.py fingerprint <URL> [--json]
python3 minirecon.py sqli <URL> [--no-forms] [--json]
python3 minirecon.py sqlmap <URL> [--data "..."] [--cookie "..."] [--args "--dbs --tables"] [--level 1-5] [--risk 1-3]
python3 minirecon.py audit <URL> [--ports 80,443] [--timeout 8] [--no-deep] [--json] [--authorized]
python3 minirecon.py assess <目标...> [-f targets.txt] [--timeout 8] [--no-deep] [--json]
python3 minirecon.py assets overview [--limit 40]
python3 minirecon.py flow <URL> [--login URL --account-a user:pass --account-b user:pass]
                        [--template "…/api/orders?id=<built-in function id>" --ids 1-3] [--admin-paths /admin,/manage]
                        [--cookie "k=v" --cookie-b "k=v"] [--ports 80,443] [--timeout 8]
                        [--no-deep] [--json] [--authorized]
python3 minirecon.py dirb <URL> [--timeout 6] [--threads 16] [--json]
python3 minirecon.py xss <URL> [--json]
python3 minirecon.py cors <URL> [--json]
python3 minirecon.py ssl <域名> [--port 443] [--json]
python3 minirecon.py subdomain <域名> [--timeout 2] [--threads 16] [--json]
python3 minirecon.py leak <URL> [--json]
python3 minirecon.py redirect <URL> [--json]
python3 minirecon.py tlsconf <域名或 IP> [--port 443] [--json]
python3 minirecon.py banner <目标> [--ports 22,80,6379] [--json]
python3 minirecon.py expose <自己的域名或公网 IP|self> [--ports ...] [--json]
python3 minirecon.py shodan <IP 或域名|self> [--no-cache] [--json]
python3 minirecon.py assets list | show <目标> | diff <目标> [--source scan] | trend <目标> | search <关键词> | prune [--keep 20]
python3 minirecon.py report [<报告.json>] [--all] [--open] [--lang en]
python3 minirecon.py dns <域名或 IP> [--json]
python3 minirecon.py net <ping|traceroute|whois> <目标> [--json]
python3 minirecon.py codec <文本> --op <md5|sha256|base64|base64-decode|url|url-decode|hex|hex-decode|rot13>
python3 minirecon.py jwt <token> [--json]
python3 minirecon.py payload --lhost <IP> --lport 4444 [--json]
python3 minirecon.py lab start|reset [--port 8765]
```

- `--json`：stdout 只输出 JSON（进度日志走 stderr），方便接脚本。
- `shodan` 是唯一不走授权闸门的查询类命令：它只读 Shodan 的公开索引（免费 InternetDB 接口），不向目标发包；结果缓存在 `cache/internetdb/`，7 天内不重复请求。
- `assets` 是本地旁路：scan / banner / expose 跑完自动存快照到 `cache/assets.db`，`diff` 只比同一来源的最近两张（scan 跟 scan 比），每个目标自动保留最近 200 张。
- 远端类命令（scan/sqli/dirb/xss/cors/sqlmap/subdomain/leak/redirect/banner/expose）都需要过授权闸门：内网自动放行，公网需 `--authorized`，交互终端还要手输主机名，非交互再加 `--yes`。
- 报告：每次远端检查都写 `reports/<时间>-<类型>.json`、`.md`，以及一份**样式内联的单文件 `.html`**（可直接发给别人或打印）；`report` 命令可以把旧报告重新渲染 / 直接打开。加 `--lang en`（或 `MINIRECON_LANG=en`）输出英文报告。
- 双语：控制台右上角 `EN / 中文` 一键切换（记住选择）；报告外壳和发现项文案一起切，术语表在 `i18n.py`。
- **批量**：控制台里目标框直接填多个（逗号或换行分隔，最多 50 个）；命令行 `scan`/`head`/`dirb`/`leak`/`tlsconf`/`expose`/`xss`/`cors` 支持 `-f targets.txt`（一行一个，`#` 注释），跑完产出 `*-batch` 汇总报告（含每个目标一行、总数、高危数）；整批可共用 `--cookie` 和重复的 `--header`。`subdomain` 枚举完会把子域写成 `cache/batch-<域名>.txt`，直接丢给 `scan -f`。
- 报告新增「修复清单」（怎么修 + 复现命令）和「体检时间线」（每个阶段的时间偏移、条数、耗时，跳过的步骤也标出来）。

## 安全设计（有意为之）

1. **默认只打本地**：`localhost`、`127.0.0.0/8`、`10/8`、`172.16/12`、`192.168/16`、`fc00::/7`、`.local` 直接放行；其它地址一律先拦。
2. **公网双确认**：命令行 `--authorized` + 手输主机名；Web 控制台必须勾选「我已获得目标授权」。
3. **只做检测**：sqlmap 封装拦截 `--os-shell`、`--os-pwn`、`--file-read/write`、`--sql-shell`、`--reg-*`，强制 `--batch`；反向 Shell 只生成文本，永不执行。
4. **控制台不暴露到局域网**：只绑 `127.0.0.1`；所有写操作要求 `X-MiniRecon: 1` 请求头 + 同源 Origin，防 CSRF；页面上没有「执行任意命令」的入口。
5. **靶场只绑 127.0.0.1**：`lab/app.py` 不接受外部连接，不要改成 `0.0.0.0` 后部署到公网。

## 自测

```bash
python3 selftest.py
```

起临时靶场（8799）+ 临时控制台（8798），跑 30 项检查：15 个模块的 JSON 断言、目录爆破找到 `/admin`、资产库自动入库与 diff、连不上时明确报错、控制台页面/API/CSRF/公网拦截、sqlmap 危险参数拦截。全部 PASS 才算过。

## 与完整 Kali 的区别

| | MiniRecon | 完整 Kali |
| --- | --- | --- |
| 体积 | 一个目录，约 200 KB 代码 | 数 GB 镜像 |
| 安装 | 双击 app，或 `python3 minirecon.py web` | 装系统 / 虚拟机 / WSL |
| 模块 | 23 个检测模块，缺什么加什么 | 600+ 工具，大多数用不上 |
| 日常用途 | 授权测试、教学、靶场练手 | 全栈渗透、取证、无线审计 |
| 维护 | 单人维护，想改就改 | 发行版团队维护 |

## 常见问题

**要不要 root？** 不要。端口扫描走 TCP connect，不碰 raw socket；唯一需要系统命令的是 ping / traceroute / whois，本机有就能跑。

**支持 Windows / Linux 吗？** 代码只用标准库，理论上都能跑；我主要在 macOS 上测，Linux 没做完整回归，Windows 未测。

**会不会被当成黑客工具？** 它只做检测、不发利用载荷；默认只放行本机与内网，公网要双确认；没有「执行任意命令」的入口。但护栏不是许可证——扫没有授权的目标，责任在使用者。

**为什么不直接扫全端口？** 全端口又慢又吵，日常测试用 `--ports` 指定更实际；真要全量扫描，nmap / naabu 更专业，MiniRecon 不重复造轮子。

**报告存在哪？** `reports/` 下按时间命名，`.json` 给脚本、`.md` 给人读；资产库在 `cache/assets.db`。

## 已知边界

- 布尔型检测靠响应差异，页面带随机 token 时可能误报（标 medium）；报错型更可靠。
- 表单测试不维护登录态、不处理 CSRF token，复杂表单可能测不到。
- 内置引擎不做时间盲注、联合查询、堆叠注入；这些交给 sqlmap。
- 不做系统接管、文件读写、批量拖库。
- 端口扫描是 TCP connect，不做 SYN 扫描或服务版本识别。
- TLS 检测依赖本机 openssl：新版 openssl 默认禁用 TLS 1.0/1.1 和 RC4，这类项目会标「本机无法检测」，不代表目标不支持。
- 子域名枚举用内置 47 个前缀，不做证书透明度 / 被动 DNS 收集。
- 暴露面自检的 WHOIS 依赖系统 `whois` 命令，查不到时只给「未取到」而不会编造归属；PTR 只有 IP 归属方能改，家宽通常没有 PTR。
- 不是 Kali 发行版：没有 Metasploit、Burp、无线审计等重工具，也不改系统内核。

## 路线图

已完成：Shodan 档案、资产库快照 + diff/trend/search、控制台中英切换、批量多目标（CLI + 控制台）、报告修复清单 + 体检时间线、一键安装、v1.0.0、v1.1.0 词表 1340/213 + CVE 粗筛、v1.2.0 Docker / Homebrew。

**v1.x 计划**（1.x 内只加功能、不改命令名 / 参数 / 报告 JSON 字段）：

- [ ] **v1.3 汇总报告**：一次评估（多模块 + 批量）合成一份 HTML——严重度分布、时间线、资产变更、修复清单、复现命令
- [ ] **v1.4 资产仪表盘**：控制台里跨目标看端口/服务分布、变更趋势
- [ ] **v1.4 Windows**：WSL2 安装说明
- [ ] **v2.0 插件化**：模块用外部 YAML 定义，非 Python 也能加检查项

## 更新日志

见 [CHANGELOG.md](CHANGELOG.md)。

## 参与

- 发现工具自身的漏洞：按 [SECURITY.md](SECURITY.md) 私下报告，别开公开 issue。
- 功能建议 / Bug：直接开 issue，附上系统版本、Python 版本、复现命令。
- 提交代码：fork → 改 → `python3 selftest.py` 全绿 → PR。新增模块请顺手加一条 selftest 断言。

## 许可证与使用边界

Copyright (C) 2026 Calvin

- **代码许可：GPL-3.0**（见 [LICENSE](LICENSE)）。你可以自由使用、修改、再分发，包括商用；但**再分发修改版时必须同样以 GPL 开源**，并保留版权声明。软件按「原样」提供，不附带任何担保。
- **为什么是 GPL 而不是 MIT**：这个项目最不想看到的，是有人把它包一层界面、闭源转卖；GPL 恰好把这扇门关死，同时不影响你自己使用、教学和二次开发。想换成 MIT 只需替换 `LICENSE` 与 README 这一节（作者仍是你，随时可换）。
- **使用边界：只对你有权测试的目标使用**。工具内已有护栏（默认只放行本机 / 内网、公网要双确认、不内置利用代码），但护栏不是许可证。细则见 [AUTHORIZED_USE.md](AUTHORIZED_USE.md)。
- **报告安全问题**：见 [SECURITY.md](SECURITY.md)（工具自身的漏洞请私下报告，不要开公开 issue）。

## 目录

```
minirecon/
├── minirecon.py      # 主 CLI + 所有检测函数（单文件，标准库）
├── web.py            # 本地控制台 HTTP 服务（绑定 127.0.0.1）
├── web/
│   ├── index.html    # 单页控制台
│   └── preview.png   # 截图
├── lab/app.py        # 本地 SQLite 靶场（故意不安全，仅 127.0.0.1）
├── selftest.py       # 端到端自测
├── deploy.sh         # 同步到 ~/MiniRecon
├── build-app.sh      # 生成桌面 .app
├── docs/             # 离线模块手册（静态 HTML）
├── LICENSE           # GPL-3.0
├── AUTHORIZED_USE.md # 授权使用与免责
└── SECURITY.md       # 漏洞报告方式
```

## 为什么自己写

GitHub 上最接近的是 `M4cs/BabySploit`（1041★），但最后更新停在 2019 年；`iSafeBlue/TrackRay` 停更 3 年且是重型 Java 框架；`katoolin` 只是批量安装 Kali 工具、停更 951 天；`gori` 活跃但是拦截代理。没有「轻量、在维护、中文、带授权护栏」的现成方案，所以编排层自己写，底层继续用上游 sqlmap（repo-vet PASS 100/100）。
