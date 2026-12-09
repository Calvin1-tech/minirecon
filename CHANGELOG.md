# 更新日志

## 1.0.0 — 2026-12-09

**v1.0 的承诺：命令名、参数、报告 JSON 字段从此向后兼容。**

- **Linux 支持**：新增 `install.sh`（一键装到 `~/MiniRecon` + `~/.local/bin/minirecon`，Linux 额外写桌面条目）和 `launcher.sh`（macOS/Linux 通用；支持 `MINIRECON_HOME` / `MINIRECON_PORT`）；README 增加安装 / 升级 / 卸载三节，平台徽章改为 macOS · Linux。
- **控制台补齐**：目录爆破可填自定义词表；资产库支持 diff / trend / search / list 四种动作；批量上限从 50 提到 200。
- **真实目标验证**：`shodan self` 与 `fingerprint` 在真实公网跑通；修掉 `tlsconf` 在 example.com 上误报「不支持 TLS 1.3」的问题——TLS 1.2/1.3 判拒绝时先复测一次，仍拒才报 high；TLS 1.0/1.1 无响应归入「跳过」而不是「服务端不支持」。
- CI 增加 `bash -n` 与 Linux 安装冒烟（临时 HOME）。
- selftest 35 PASS / 0 FAIL。

## 0.12.0 — 2026-12-09

- **审计报告加时间线**：`audit` 逐阶段记录（DNS、Banner、证书、泄露、重定向、CORS、目录、XSS、SQLi…）起始偏移、条数、耗时；某一步跳过或失败也记一行，报告里一眼看出哪一步慢、哪一步出问题。
- selftest 仍 35 PASS。

## 0.11.0 — 2026-12-09

- **控制台支持批量**：scan / HTTP 指纹 / dirb / leak / xss / cors 的目标框可以填多个（逗号或换行分隔），逐个跑完合并成一份结果；每张卡片带 `target` 行，摘要显示「N 个目标：共 X 条，高危 Y，失败 K」。
- 控制台最多一次 50 个目标；单个目标失败只记入失败列表，不影响其它目标。
- selftest 增加 `web-api-batch`，共 35 PASS。

## 0.10.0 — 2026-12-09

- **批量多目标**：`scan` / `head` / `dirb` / `leak` / `tlsconf` / `expose` / `xss` / `cors` 支持 `-f targets.txt`，整批共用 `--cookie` / `--header`，产出 `*-batch` 汇总报告（每目标一行 + 高危计数 + 修复清单），单个目标失败不中断整批。
- **结论更可信**：`sqli` 命中后自动做时间盲注二次确认（MySQL / PostgreSQL / MSSQL 各两次 SLEEP）；`xss` 按反射上下文分级（文本节点 high、属性 / 脚本块 medium、注释 low）；`leak` 跳过 `EXAMPLE` / `XXXX` / `CHANGEME` 这类占位 key，不再把文档示例当事故。
- **报告加修复清单**：按发现类型给出「怎么修 + 复现命令」，单目标和批量报告都有。
- **资产库联动**：`assets search <关键词>` 跨目标搜端口 / 服务 / banner，`assets trend <目标>` 看逐次变化；`subdomain` 枚举完自动写 `cache/batch-<域名>.txt` 批量队列。
- selftest 增加 `batch` / `report-fix` 两项，共 34 PASS。

## 0.9.0 — 2026-12-09

- **目录爆破词表 60 → 348 条**：补后台、中间件暴露面（actuator / swagger / druid / nacos）、配置与备份、上传目录、CMS 面板、接口路径。
- **子域名词表 47 → 341 条**：补环境、运维栈、认证、容器/制品、云与边缘节点、邮件链路等常见前缀。
- 软 404 基线改为**随机采样两次**，长度容差按页面大小缩放（max 40B / 2%），反射路径长度的站点也能压住假阳性。
- `dirb` / `subdomain` 新增 `--wordlist <file>`：挂 seclists 或自己的字典，不用改代码。
- `dirb` 的文本输出带上「词表 N 条 · 并发 M」，扫了多少一眼看得到。
## 0.8.0 — 2026-12-09

- 新增**中英双语**：控制台右上角 `EN / 中文` 一键切换（localStorage 记住选择），模块名、说明、字段标签、按钮、空状态、确认框全部跟随。
- 新增报告语言参数：`report --lang en` 或环境变量 `MINIRECON_LANG=en`，输出英文的报告外壳 + 发现项（title / detail）。
- 新增 `minikali/i18n.py`：整句词表 + 句式规则 + 递归拆句；查不到就保留中文，不会拼出半句英文。
- selftest 增加 `report-en` 检查（英文报告里不允许残留中文）。

## 0.7.0 — 2026-12-09

- 新增**单文件 HTML 报告**：每份报告同时落 `.json` / `.md` / `.html`，样式内联、无外部资源，双击可看、可打印、可直接发给别人。
- 新增 `report` 命令：`report` 渲染最新一份、`report <json>` 指定文件、`--all` 全部重渲染、`--open` 用默认浏览器打开。
- 报告按严重度分色（高危 / 中危 / 低危 / 信息）并汇总计数；`unknown` 之类的占位 detail 不再展示。

## 0.6.0 — 2026-12-09

- 新增**资产库**：`scan` / `banner` / `expose` 跑完自动存快照，`assets diff` 比出新增、消失、变化的端口与服务（本地 SQLite，每目标保留最近 200 张）。
- 修复同一秒内两次检查互相覆盖报告的问题（自动加 `-2` / `-3` 后缀）。
- 控制台新增「资产库」模块与 `docs/ast.html` 模块手册。

## 0.5.0 — 2026-12-09

- 新增 **Shodan 档案**：免注册查 InternetDB 公开索引（历史端口 / PTR / CPE / CVE），只读不下发，结果缓存 7 天。

## 0.4.0 — 2026-12-09

- 新增**一键工作流** `flow`：体检 + 登录态 + 双账号越权 + 接口发现，产出报告草稿与人工清单。

## 0.3.0

- 本地靶场、30 项端到端自测、控制台 CSRF 与授权闸门加固。
