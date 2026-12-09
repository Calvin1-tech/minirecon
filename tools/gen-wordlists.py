#!/usr/bin/env python3
"""生成内置词表：data/dir.txt（目录爆破）与 data/subdomains.txt（子域枚举）。

为什么要生成而不是手写：词表要「可控、可复现、可审查」。
手写 1000 行容易漂移；这里用「词干 × 后缀」组合，规则集中在这一处，
改词表就改这里，跑一遍重生成，diff 里看得见每一条的来历。

用法：
    python3 tools/gen-wordlists.py          # 重写 data/*.txt
    python3 tools/gen-wordlists.py --check  # 只校验文件是否与生成结果一致
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"

# ---------------------------------------------------------------- 目录词表

# 入口 / 后台 / 管理
STEMS_ADMIN = """
admin admin/ admin.php admin.html admin/index.php admin/login admin/login.php
administrator administrator/ manage management manager console dashboard
login login.php login.html login.html signin sign-in sign_in auth sso portal
panel cpanel root superadmin webadmin adm sysadmin control controlpanel
user/login users account accounts member members profile settings system
wp-admin wp-login.php wp-admin/ wp-json
""".split()

# 中间件 / 框架 / 运维暴露面
STEMS_INFRA = """
actuator actuator/env actuator/heapdump actuator/mappings actuator/health
actuator/info actuator/metrics actuator/beans actuator/threaddump
swagger swagger-ui swagger-ui.html swagger.json openapi.json v2/api-docs
v3/api-docs api-docs graphql graphiql api/graphql api/health health healthz
status metrics prometheus debug phpinfo.php info.php test.php
server-status server-info nginx_status cgi-bin cgi-bin/status cgi-bin/test
phpmyadmin pma adminer adminer.php dbadmin sqladmin mysql
.env .env.bak .env.local .env.dev .env.prod .env.example .git .git/HEAD
.git/config .git/objects .gitignore .svn .svn/entries .hg .DS_Store
.htaccess .htpasswd web.config app.config config.php config.json config.yml
config.yaml config.js settings.py application.properties application.yml
bootstrap.yml
""".split()

# 备份 / 数据库转储 / 源码包
STEMS_BACKUP = """
backup backups backup.sql backup.zip backup.tar.gz backup.bak db.sql
database.sql dump.sql data.sql www.zip site.zip web.zip src.zip code.zip
source.zip release.zip old old/ old.zip new new.zip test test/ dev dev/
staging prod tmp temp cache cache/ logs log logs/ backup/ db/
""".split()

# 文档 / 爬虫协议 / 安全声明
STEMS_DOCS = """
README README.md README.txt CHANGELOG CHANGELOG.md LICENSE robots.txt
sitemap.xml humans.txt security.txt .well-known/security.txt
.well-known/security.txt .well-known/change-password
""".split()

# API / 服务端点
STEMS_API = """
api api/ api/v1 api/v2 api/v3 api/docs api/swagger api/swagger-ui.html
api/openapi.json api/health api/status api/metrics api/users api/user
api/admin api/login api/token api/auth api/config api/debug api/test
rest rest/ v1 v1/ v2 v2/ v3 v3/ service services
""".split()

# 上传 / 文件 / 静态目录
STEMS_FILES = """
upload uploads upload/ files file download downloads attachments media
images img img/ static static/ assets assets/ public public/ storage
storage/ data data/ docs doc documentation pages page news blog forum
shop store cart checkout payment pay order orders search contact about
help support faq terms privacy
""".split()

# 常见框架 / CMS 特征路径
STEMS_FRAMES = """
wp-content wp-includes wp-content/plugins wp-content/uploads
wp-config.php.bak xmlrpc.php joomla administrator/ drupal sites/default
thinkphp laravel storage/logs/laravel.log vendor composer.json
package.json yarn.lock pom.xml build.gradle Gemfile
""".split()

# 文件扩展名组合（对少量词干生成 index/login/admin/... 变体）
FILE_STEMS = ("index home main default login admin config backup db dump shell cmd "
              "eval upload test tmp temp data settings app server web portal "
              "console manage user member api").split()
FILE_EXTS = ("php html htm jsp jspx asp aspx bak old orig save swp zip tar.gz sql "
             "json yml xml txt conf ini log cgi pl sh do action").split()

# 中间件 / 框架专项（国内常见）
STEMS_TECH = """
tomcat manager/html host-manager host-manager/html manager/status
jolokia jolokia/list druid druid/index.html eureka nacos nacos/ zookeeper
dubbo skywalking sentinel spring spring-boot springboot spring-security
swagger-resources webjars h2-console h2 jmx-console jboss-console
weblogic websphere struts struts2 ognl
""".split()

# 凭据 / 密钥 / 云配置（只读探测）
STEMS_SECRETS = """
.aws .aws/credentials .ssh .ssh/id_rsa .ssh/authorized_keys id_rsa id_dsa
.npmrc .pypirc .dockercfg .docker/config.json .kube/config credentials
secrets secret token tokens password passwords passwd shadow
docker-compose.yml docker-compose.yaml Vagrantfile Makefile
""".split()

# 日志 / 监控 / 运维面板
STEMS_OPS = """
logs/error.log error.log error_log access.log access_log debug.log
app.log application.log catalina.out zabbix nagios cacti munin
grafana prometheus kibana elk portainer rancher
""".split()

# CMS / 电商 / 论坛常见路径
STEMS_CMS = """
wp-content wp-includes wp-json/wp/v2/users xmlrpc.php wp-cron.php
wp-signup.php wp-admin/admin-ajax.php feed rss rss.xml atom.xml
user/login user/register forum.php thread.php home.php
phpsysinfo phpmyadmin/setup pma/ setup install install.php
""".split()

# 直接枚举的完整路径（不适合做组合的）
EXTRA_PATHS = """
1.php x.php a.php webshell.php shell.php cmd.php eval.php upload.php
index.php index.html index.htm index.jsp index.asp index.aspx
default.php main.php home.php
.git/config .git/HEAD .git/index .git/packed-refs .git/logs/HEAD
""".split()

DIR_HEADER = """# MiniRecon 内置目录词表
# 生成器：tools/gen-wordlists.py（不要手改，改生成器再重跑）
# 一行一个路径，不含前导 /；目标会拼成 http://host/<path>
"""


def build_dir_wordlist() -> list[str]:
    words: list[str] = []
    seen: set[str] = set()

    def add(word: str) -> None:
        word = word.strip()
        if not word or word.startswith("#"):
            return
        if word in seen:
            return
        seen.add(word)
        words.append(word)

    for group in (STEMS_ADMIN, STEMS_INFRA, STEMS_BACKUP, STEMS_DOCS,
                  STEMS_API, STEMS_FILES, STEMS_FRAMES, STEMS_TECH,
                  STEMS_SECRETS, STEMS_OPS, STEMS_CMS, EXTRA_PATHS):
        for word in group:
            add(word)

    for stem in FILE_STEMS:
        for ext in FILE_EXTS:
            add(f"{stem}.{ext}")

    # 入口词的常见变体：裸名 / .php / .html / 子路径
    for prefix in ("admin", "manage", "manager", "console", "system", "user",
                   "member", "portal", "service", "config", "api", "test"):
        for suffix in ("", ".php", ".html", ".jsp", "/", "/login", "/login.php",
                       "/index.php", "/home", "/dashboard", "/panel", "/config",
                       "/backup", "/admin"):
            add(prefix + suffix)

    # 敏感文件的同名备份变体
    for stem in ("config", "settings", "web", "app", "database", "db", "admin",
                 "login", "backup", "server", ".env", "wp-config.php"):
        for tail in (".bak", ".old", ".orig", ".save", ".swp", "~", ".txt", ".log",
                     ".zip", ".tar.gz", ".sql", ".json"):
            add(f"{stem}{tail}")

    # 版本化 API 与文档
    for version in ("v1", "v2", "v3", "v4", "v1.0", "v2.0"):
        for tail in ("", "/", "/docs", "/swagger", "/swagger-ui.html", "/openapi.json",
                     "/api-docs", "/health", "/status", "/users", "/admin"):
            add(f"api/{version}{tail}")
            if version in ("v1", "v2"):
                add(f"{version}{tail}")

    return words


# ---------------------------------------------------------------- 子域词表

SUBDOMAIN_PREFIXES = """
www m mobile wap web app apps api api2 apis rest v2 v3 static cdn img images
assets media video download dl file files upload ftp sftp mail smtp pop imap
webmail mx ns1 ns2 dns dev development test testing stage staging pre preprod
uat qa demo sandbox beta alpha rc prod production live old legacy backup bak
archive internal intranet corp office oa erp crm hr finance adm admin manage
manager console dashboard panel portal sso auth login id account my user users
member vip pay payment order shop store mall market blog news wiki docs help
support status monitor monitoring grafana prometheus kibana elastic elk log logs
jenkins ci cd git gitlab github svn repo registry docker k8s kubernetes consul
vault redis mysql db database sql mongo es cache mq kafka rabbitmq zk hbase
hadoop spark flink ai ml gpu data bigdata bi report analytics track stats
touch h5 mini miniapp mp wechat wx alipay sms push notify message im chat
stream rtmp vod play music audio podcast search solr crawler spider proxy
gateway gw lb haproxy nginx apache web1 web2 app1 app2 api3 open openapi
partner supplier vendor b2b b2c ec cms dw etl job task cron schedule queue
worker service svc micro mesh istio linkerd envoy traefik kong apigw
""".split()


def build_subdomain_wordlist() -> list[str]:
    seen: set[str] = set()
    words: list[str] = []
    for word in SUBDOMAIN_PREFIXES:
        if word and word not in seen:
            seen.add(word)
            words.append(word)
    return words


SUB_HEADER = """# MiniRecon 内置子域前缀词表
# 生成器：tools/gen-wordlists.py（不要手改）
# 一行一个前缀，实际查询 <prefix>.<domain>
"""


def render(header: str, words: list[str]) -> str:
    return header + "\n".join(words) + "\n"


def main() -> int:
    check = "--check" in sys.argv
    DATA.mkdir(exist_ok=True)
    outputs = {
        DATA / "dir.txt": render(DIR_HEADER, build_dir_wordlist()),
        DATA / "subdomains.txt": render(SUB_HEADER, build_subdomain_wordlist()),
    }
    stale = []
    for path, content in outputs.items():
        if check:
            if not path.is_file() or path.read_text(encoding="utf-8") != content:
                stale.append(path.name)
            continue
        path.write_text(content, encoding="utf-8")

    if check:
        if stale:
            print(f"词表与生成器不一致：{', '.join(stale)}；跑 python3 tools/gen-wordlists.py")
            return 1
        print("词表与生成器一致")
        return 0

    for path in outputs:
        lines = [line for line in path.read_text(encoding="utf-8").splitlines()
                 if line and not line.startswith("#")]
        print(f"{path.relative_to(ROOT)}：{len(lines)} 条")
    return 0


if __name__ == "__main__":
    sys.exit(main())
