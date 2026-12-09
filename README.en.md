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

**Recon, web probing, injection checks and small utilities — in one local console.**

A zero-dependency Python toolkit · a web console bound to `127.0.0.1` only · a deliberately vulnerable practice lab

[![selftest](https://github.com/Calvin1-tech/minirecon/actions/workflows/selftest.yml/badge.svg)](https://github.com/Calvin1-tech/minirecon/actions/workflows/selftest.yml)
[![License: GPL v3](https://img.shields.io/badge/license-GPL--3.0-blue.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Dependencies 0](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](#quick-start)
[![Modules 23](https://img.shields.io/badge/modules-23-orange.svg)](#modules)
[![Platform macOS · Linux](https://img.shields.io/badge/platform-macOS%20%7C%20Linux-lightgrey.svg)](#install)

[简体中文](README.md) · **English** · [日本語](README.ja.md) · [Module handbook](https://calvin1-tech.github.io/minirecon/) · [GitHub](https://github.com/Calvin1-tech/minirecon)

</div>

> ⚠️ **Use it only against systems you own or have written authorization to test.** The tool allows loopback / private ranges by default; public targets require an explicit authorization check. Unauthorized scanning or attacking is illegal in most jurisdictions.

<p align="center">
  <img src="web/preview.png" width="49%" alt="Console">
  <img src="web/preview-expose.png" width="49%" alt="Asset library diff">
</p>

<p align="center">
  <img src="web/preview-report.png" width="86%" alt="Single-file HTML report">
</p>

## What it is

Not a distribution, no kernel changes, no bundled Kali toolset. It is a **zero-dependency Python layer**: the CLI and the local web console call the same detection functions, and the heavy lifting still comes from the system's TCP/HTTP stack and upstream sqlmap.

| | |
| --- | --- |
| 🐍 Runtime | Python 3.9+, standard library only — nothing to `pip install` |
| 🧩 Modules | 23: recon 9 · web probing 7 · injection 2 · toolbox 5 |
| 🧪 Self-test | 30 end-to-end assertions, including console, CSRF and authorization gates |
| 🎯 Lab | A deliberately vulnerable SQLite site, bound to `127.0.0.1` |
| 📜 License | GPL-3.0, free to use and extend |
| 🖥️ Platform | macOS (Linux should work, not fully tested) |

**Architecture: one set of detection functions, two entry points**

```
┌────────────┐  HTTP   ┌────────────┐  calls   ┌───────────────┐
│  browser   │ ──────▶ │  web.py    │ ───────▶ │ minirecon.py  │
│  console   │ ◀────── │ 127.0.0.1  │ ◀─────── │  24 modules   │
└────────────┘  JSON   └────────────┘          └───────────────┘
```

Each run writes `reports/*.json` + `.md`; the asset library writes `cache/assets.db`; Shodan lookups cache to `cache/internetdb/`; the lab runs separately on `127.0.0.1:8765`.

- **Web console**: pick a module → enter the target → run → read graded results; the last 8 runs stay in the session
- **CLI**: the same capabilities, scriptable; `--json` prints machine-readable output
- **Local lab**: a deliberately vulnerable SQLite site, so you can practise with no authorized target
- **Module handbook**: [online](https://calvin1-tech.github.io/minirecon/) or `docs/index.html` — one page per module: what each field means, copy-paste commands, how to read the result, common pitfalls
- **One-shot audit**: `audit <URL>` runs fingerprinting + common checks + attack-surface translation, answering "reproducible / partial / not reproducible" and giving next commands
- **One-shot workflow**: `flow <URL>` adds session handling, two-account access-control checks (template ID), Swagger/GraphQL/Actuator/JS endpoint discovery, then writes a report draft and a "what you still need to do" list
- **Methodology page**: the [workflow page](https://calvin1-tech.github.io/minirecon/workflow.html) lays out authorization scope → testing → manual verification → remediation → regression, and how OWASP ZAP / testssl.sh / Nikto fit in

## Install

Requires Python 3.9+. Nothing to `pip install`.

**One command on Linux / macOS** (installs a `minirecon` command)

```bash
git clone https://github.com/Calvin1-tech/minirecon.git
cd minirecon && ./install.sh
minirecon            # starts the console and opens http://127.0.0.1:8764
```

`install.sh` copies the app to `~/MiniRecon` and links `~/.local/bin/minirecon` (or `/usr/local/bin`); on Linux it also writes a desktop entry. Override with `MINIRECON_HOME=/opt/minirecon ./install.sh` and `MINIRECON_PORT=9000 minirecon`.

`install.sh` copies everything to `~/MiniRecon` and links `minirecon` into `~/.local/bin` (or `/usr/local/bin`); Linux also gets a desktop entry. Override with `MINIRECON_HOME=/opt/minirecon ./install.sh`.

**Docker**

```bash
docker compose up -d
open http://127.0.0.1:8764
```

The container runs the tool layer only; reports, the asset DB and cache live in the `minirecon-data` volume. The port is mapped to loopback only — the console has no authentication.

**Homebrew**

```bash
brew tap Calvin1-tech/minirecon
brew install minirecon
```

**Upgrade**: `cd minirecon && git pull && ./install.sh`.

**Uninstall**: delete `~/MiniRecon`, the `minirecon` link, and `~/Library/Application Support/MiniRecon` (or the Linux desktop entry). Nothing is installed system-wide.

## Quick start

**Option 1: desktop icon (macOS, recommended)**

```bash
./deploy.sh      # sync to ~/MiniRecon
./build-app.sh   # create ~/Desktop/MiniRecon.app
```

Double-click `MiniRecon.app`: it opens a terminal running the server, then opens the console in your browser. Stop it with `Ctrl+C` or the "stop service" button in the page; double-clicking again reuses the running instance.

**Option 2: command line**

```bash
python3 minirecon.py web        # open http://127.0.0.1:8764
```

Click "start" in the bottom-left corner to launch the lab on <http://127.0.0.1:8765>, then:

1. Pick **SQL injection**, target `http://127.0.0.1:8765/search?q=apple`, run
2. To go deeper, hand the same URL to the **sqlmap** module (sqlmap must be installed)
3. XSS / CORS / directory brute-force exercises are all in the lab

## 30-second demo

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

### Installing sqlmap (optional, recommended)

```bash
brew install sqlmap
# or clone it to minirecon/sqlmap/ — the tool will find minirecon/sqlmap/sqlmap.py automatically
```

Without sqlmap the module prints install instructions; every other module keeps working.

## Modules

| Group | Module | What it does |
| --- | --- | --- |
| Recon | Port scan | TCP connect scan; HTTP targets also get fingerprinting and missing security headers |
| Recon | HTTP fingerprint | Status code, title, response headers, tech hints, missing security headers |
| Recon | DNS lookup | A / AAAA / reverse lookup |
| Recon | Network tools | ping / traceroute / whois (wraps system commands) |
| Recon | Subdomain enum | 47 common prefixes, wildcard detection, sensitive names flagged |
| Recon | Banner grab | Actively reads service greetings (SSH/FTP/Redis/HTTP…) |
| Recon | Exposure self-check | See yourself as an outsider: PTR, WHOIS, open ports, banners, Server header, certificate |
| Recon | Shodan profile | Keyless public-index lookup: historical ports / PTR / CPE / CVE; reads others' scans, never touches the target |
| Recon | Asset library | scan / banner / expose store snapshots; diffs added / removed / changed ports and services (local SQLite) |
| Web | Directory brute-force | 60 common paths, soft-404 filtering, sensitive paths flagged |
| Web | SSL certificate | Subject, issuer, validity, SHA256 fingerprint, expiry |
| Web | XSS reflection | Unique marker in query params and form fields, checks if it is reflected verbatim |
| Web | CORS check | Reflected Origin / credentials / wildcard combinations |
| Web | Info leak | API keys, private keys, emails, internal addresses, commented-out credentials |
| Web | Open redirect | Common redirect parameters pointed at an external domain |
| Web | TLS config | TLS 1.0/1.1/1.2/1.3 support, weak ciphers |
| Injection | SQL injection | Error-based and boolean-based; GET parameters and form fields |
| Injection | sqlmap | Confirmed findings handed to sqlmap, takeover flags blocked |
| Toolbox | Workflow | Fingerprint + checks + session + two-account access control + endpoint discovery → report draft and manual checklist |
| Toolbox | One-shot audit | Fingerprint + common checks with attack surface and next commands |
| Toolbox | Codec | MD5/SHA/Base64/URL/Hex/ROT13 |
| Toolbox | JWT decode | Decodes header / payload (no signature verification) |
| Toolbox | Reverse shell | Generates Bash/Netcat/Python/PHP/Perl/PowerShell text, never executes it |

## CLI reference

```bash
python3 minirecon.py doctor                    # environment check
python3 minirecon.py web [--port 8764] [--no-open]
python3 minirecon.py scan <target> [--ports 80,443,8000-8100] [--json]
python3 minirecon.py fingerprint <URL> [--json]
python3 minirecon.py sqli <URL> [--no-forms] [--json]
python3 minirecon.py sqlmap <URL> [--data "..."] [--cookie "..."] [--args "--dbs --tables"] [--level 1-5] [--risk 1-3]
python3 minirecon.py audit <URL> [--ports 80,443] [--timeout 8] [--no-deep] [--json] [--authorized]
python3 minirecon.py flow <URL> [--login URL --account-a user:pass --account-b user:pass]
                        [--template "…/api/orders?id={id}" --ids 1-3] [--admin-paths /admin,/manage]
                        [--cookie "k=v" --cookie-b "k=v"] [--ports 80,443] [--timeout 8]
                        [--no-deep] [--json] [--authorized]
python3 minirecon.py dirb <URL> [--timeout 6] [--threads 16] [--json]
python3 minirecon.py xss <URL> [--json]
python3 minirecon.py cors <URL> [--json]
python3 minirecon.py ssl <domain> [--port 443] [--json]
python3 minirecon.py subdomain <domain> [--timeout 2] [--threads 16] [--json]
python3 minirecon.py leak <URL> [--json]
python3 minirecon.py redirect <URL> [--json]
python3 minirecon.py tlsconf <domain-or-IP> [--port 443] [--json]
python3 minirecon.py banner <target> [--ports 22,80,6379] [--json]
python3 minirecon.py expose <your-domain-or-public-IP|self> [--ports ...] [--json]
python3 minirecon.py shodan <IP-or-domain|self> [--no-cache] [--json]
python3 minirecon.py assets list | show <target> | diff <target> [--source scan] | trend <target> | search <keyword> | prune [--keep 20]
python3 minirecon.py report [<report.json>] [--all] [--open]
python3 minirecon.py dns <domain-or-IP> [--json]
python3 minirecon.py net <ping|traceroute|whois> <target> [--json]
python3 minirecon.py codec <text> --op <md5|sha256|base64|base64-decode|url|url-decode|hex|hex-decode|rot13>
python3 minirecon.py jwt <token> [--json]
python3 minirecon.py payload --lhost <IP> --lport 4444 [--json]
python3 minirecon.py lab start|reset [--port 8765]
```

- `--json`: stdout carries only JSON (progress logs go to stderr), easy to script.
- `shodan` is the only lookup command that skips the authorization gate: it reads Shodan's public index (free InternetDB API) and never sends packets to the target; results are cached for 7 days.
- `assets` works locally: scan / banner / expose store snapshots into `cache/assets.db`; `diff` compares the two most recent snapshots **from the same source**, keeping the latest 200 per target.
- Every remote command (scan/sqli/dirb/xss/cors/sqlmap/subdomain/leak/redirect/banner/expose) passes the authorization gate: private ranges pass, public targets need `--authorized`, an interactive terminal also asks you to retype the hostname, and non-interactive runs need `--yes`.
- Reports: every remote check writes `reports/<time>-<kind>.json`, `.md`, and a self-contained single-file `.html` (inline styles, no external assets) you can send or print; `report` re-renders or opens old reports.

## Security design (deliberate)

1. **Local by default**: `localhost`, `127.0.0.0/8`, `10/8`, `172.16/12`, `192.168/16`, `fc00::/7`, `.local` pass; everything else is blocked first.
2. **Two-step confirmation for public targets**: `--authorized` plus typing the hostname; the web console requires ticking the authorization box.
3. **Detection only**: the sqlmap wrapper blocks `--os-shell`, `--os-pwn`, `--file-read/write`, `--sql-shell`, `--reg-*` and forces `--batch`; reverse shells are generated as text and never executed.
4. **The console never listens on the LAN**: bound to `127.0.0.1`; every write requires the `X-MiniRecon: 1` header plus a same-origin `Origin` (CSRF defence); there is no "run arbitrary command" box.
5. **The lab is loopback-only**: `lab/app.py` refuses external connections — do not bind it to `0.0.0.0`.

## Self-test

```bash
python3 selftest.py
```

Starts a temporary lab (8799) and console (8798) and runs 30 checks: JSON assertions for 15 modules, directory brute-force finding `/admin`, asset-library ingest and diff, clear errors when a host is unreachable, console page/API/CSRF/public-target blocking, and sqlmap dangerous-flag blocking. All must pass.

## MiniRecon vs. a full Kali install

| | MiniRecon | Full Kali |
| --- | --- | --- |
| Size | One directory, about 200 KB of code | Multi-GB image |
| Install | Double-click the app, or `python3 minirecon.py web` | Install an OS / VM / WSL |
| Modules | 23 detection modules, add what you need | 600+ tools, most of them unused |
| Daily use | Authorized testing, teaching, lab practice | Full-stack pentesting, forensics, wireless |
| Maintenance | One maintainer, change it at will | A distribution team |

## FAQ

**Does it need root?** No. The port scanner is TCP connect, no raw sockets; only ping / traceroute / whois shell out, and they work as long as the OS has them.

**Windows / Linux?** The code is standard library only, so it should run anywhere; it is tested on macOS, Linux has no full regression pass, Windows is untested.

**Will it look like a hacking tool?** It only detects, it never sends exploit payloads; loopback and private ranges pass by default, public targets need two confirmations, and there is no "run arbitrary command" box. Guardrails are not a license though — scanning systems you have no authorization for is your responsibility.

**Why not scan all 65,535 ports?** Full-port scans are slow and noisy; for day-to-day testing `--ports` is more practical. When you really need a full scan, nmap / naabu do it better and MiniRecon does not reimplement them.

**Where do reports go?** `reports/`, named by timestamp: `.json` for scripts, `.md` for humans. The asset library lives in `cache/assets.db`.

## Known limits

- Boolean-based detection relies on response differences; pages with random tokens can produce false positives (graded medium). Error-based is more reliable.
- Form testing keeps no session state and does not handle CSRF tokens, so complex forms may be missed.
- The built-in engine does no time-based, union-based or stacked injection — hand those to sqlmap.
- No system takeover, file read/write, or bulk dumping.
- The port scanner is TCP connect only — no SYN scan and no service-version detection.
- TLS checks depend on the local openssl: modern builds disable TLS 1.0/1.1 and RC4, so those lines report "not testable here" — that does not mean the target lacks support.
- Subdomain enumeration uses 47 built-in prefixes; no certificate transparency or passive DNS.
- WHOIS depends on the system `whois` command: when it fails the tool says "not available" rather than inventing an owner; PTR records can only be changed by the IP owner, so home connections usually have none.
- It is not a Kali distribution: no Metasploit, Burp or wireless tooling, and it does not touch the kernel.

## Roadmap

- [x] **v0.5** Shodan profile (InternetDB, no API key)
- [x] **v0.6** Asset library: snapshots and change diffs
- [ ] **v0.7** Session report export: one HTML report per run (timeline, evidence, fixes)
- [ ] **v0.8** Docker image: `docker run` and go
- [ ] Console i18n (Chinese / English switch)

## Changelog

See [CHANGELOG.md](CHANGELOG.md).

## Contributing

- Found a vulnerability in the tool itself: report privately per [SECURITY.md](SECURITY.md), not in a public issue.
- Ideas and bugs: open an issue with your OS, Python version and the exact command.
- Code: fork → change → `python3 selftest.py` all green → PR. Please add a self-test assertion for any new module.

## License and authorized use

Copyright (C) 2026 Calvin

- **Code license: GPL-3.0** (see [LICENSE](LICENSE)). You may use, modify and redistribute it, including commercially; but **redistributing a modified version requires releasing it under the GPL as well**, keeping the copyright notice. Provided "as is", without warranty.
- **Why GPL rather than MIT**: the one thing this project does not want is somebody wrapping it in a UI and selling it closed-source; GPL closes that door without affecting your own use, teaching or further development. Switching to MIT later only requires replacing `LICENSE` and this section — you are the sole author.
- **Authorized use only**: use it against targets you own or have written authorization to test. The in-tool guardrails are guardrails, not a license; details in [AUTHORIZED_USE.md](AUTHORIZED_USE.md).
- **Reporting security issues**: see [SECURITY.md](SECURITY.md).

## Layout

```
minirecon/
├── minirecon.py      # CLI + all detection functions (single file, stdlib)
├── web.py            # local console HTTP server (127.0.0.1 only)
├── web/
│   ├── index.html    # single-page console
│   └── preview.png   # screenshot
├── lab/app.py        # deliberately vulnerable SQLite lab (127.0.0.1 only)
├── selftest.py       # end-to-end self-test
├── deploy.sh         # sync to ~/MiniRecon
├── build-app.sh      # build the desktop .app
├── docs/             # offline module handbook (static HTML)
├── LICENSE           # GPL-3.0
├── AUTHORIZED_USE.md # authorized use and disclaimer
└── SECURITY.md       # how to report issues
```

## Why not an existing tool

The closest projects on GitHub are `M4cs/BabySploit` (1041★, last commit 2019), `iSafeBlue/TrackRay` (a heavy Java framework, dormant for 3 years), `katoolin` (a Kali tool installer, dormant for 951 days) and `gori` (active, but an intercepting proxy). None of them is "lightweight, maintained, Chinese-friendly and guarded by an authorization gate", so the orchestration layer is written here while sqlmap stays upstream (repo-vet PASS 100/100).
