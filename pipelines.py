"""
Дефолтный пайплайн recon'а + сервисные проверки.

Всё, что раньше жило в massscan_scan.sh / web_recon.sh / service_recon.sh,
собрано здесь в декларативном виде: стадии, сервисные модули и правила
разбора вывода (regex -> находки).

Формат можно полностью править из веба (вкладка «Пайплайн»): шаблоны команд,
порты, список проверок, regex'ы. Каждое сохранение = новая версия в SQLite.
"""

import re

TEMPLATES = {"project": "{project}", "tool": "{tool}", "targets": "{targets}",
             "outdir": "{outdir}", "base": "{base}", "threads": "{threads}", "iface": "{iface}"}

# ---------------------------------------------------------------- стадии ----

DEFAULT_STAGES = [
    {
        "key": "responder", "name": "Responder", "kind": "longrun",
        "deps": [], "gate": "manual",
        "hint": "Постоянное окно на всё время CTF: собирает NTLMv2-хэши. "
                "Стартует/останавливается отдельной кнопкой (с автостартом в мастере).",
        "cmd": "responder -I {iface} -v",
        "vars": {"iface": {"value": "auto", "label": "Интерфейс (auto = автодетект по scope)"}},
        "outputs": {},
        "parse": [{"name": "hash", "regex": "(\\S+::\\S+:[0-9a-fA-F]{16}:[0-9a-fA-F]{32}:[0-9a-fA-F]+)",
                   "severity": "high", "title": "NTLMv2 hash"},
                  {"name": "cleartext", "regex": "\\[(?:HTTP|SMB|SQL|FTP|POP3|IMAP|LDAP)\\]\\s+Cleartext\\s*:\\s*(\\S+)\\s+(\\S+)",
                   "severity": "critical", "title": "Cleartext-креды"}],
    },
    {
        "key": "masscan", "name": "Masscan", "kind": "stage",
        "deps": [], "gate": "always",
        "hint": "Широкий быстрый скан заранее заданных портов. Результаты расщепляются "
                "на списки по сервисам (нужны web/service-стадиям).",
        "cmd": "masscan -iL {targets} -p \"{ports}\" --rate {rate} --retries {retries} -e {iface} --wait {wait} --excludefile {exclude} -oL {outdir}/masscan.txt",
        "vars": {
            "ports": {"value": ",".join(["445", "139", "88", "389", "636", "3389", "5985", "5986",
                                         "80", "443", "8080", "8443", "21", "22", "23", "25", "53",
                                         "111", "135", "1433", "3306", "5432", "6379", "27017", "9200",
                                         "8000", "8888", "2049", "5900", "5901", "5902", "5903", "1521",
                                         "11211", "2375", "2376", "6443", "10250", "5601", "9090", "3000",
                                         "5000", "7001", "8081", "8444", "9000", "9443"]),
                     "label": "Порты"},
            "rate": {"value": "", "label": "Rate (пусто = авто по размеру сети)"},
            "retries": {"value": "", "label": "Retries (пусто = авто)"},
            "wait": {"value": "", "label": "Wait (пусто = авто)"},
            "iface": {"value": "auto", "label": "Интерфейс (auto = автодетект)"},
        },
        "outputs": {"live": "{outdir}/live_hosts.txt", "raw": "{outdir}/masscan.txt"},
        "split": {
            "src": "{outdir}/live_hosts.txt",
            "rule": "ipv4",
            "files": {
                "smb_hosts.txt": ["445"], "netbios_hosts.txt": ["139"],
                "kerberos_hosts.txt": ["88"], "ldap_hosts.txt": ["389", "636"],
                "rdp_hosts.txt": ["3389"], "winrm_hosts.txt": ["5985", "5986"],
                "db_hosts.txt": ["1433", "3306", "5432", "6379", "27017"],
                "mssql_hosts.txt": ["1433"], "mysql_hosts.txt": ["3306"],
                "postgres_hosts.txt": ["5432"], "redis_hosts.txt": ["6379"],
                "mongodb_hosts.txt": ["27017"], "ftp_hosts.txt": ["21"],
                "ssh_hosts.txt": ["22"], "telnet_hosts.txt": ["23"],
                "smtp_hosts.txt": ["25"], "dns_hosts.txt": ["53"],
                "rpc_hosts.txt": ["111", "135"], "elastic_hosts.txt": ["9200"],
                "nfs_hosts.txt": ["2049"], "web_hosts.txt": ["80", "443", "8080", "8443", "8000", "8888"],
                "vnc_hosts.txt": ["5900", "5901", "5902", "5903"],
                "vnc5900_hosts.txt": ["5900"], "vnc5901_hosts.txt": ["5901"],
                "vnc5902_hosts.txt": ["5902"], "vnc5903_hosts.txt": ["5903"],
                "oracle_hosts.txt": ["1521"], "memcached_hosts.txt": ["11211"],
                "docker_hosts.txt": ["2375", "2376"], "docker2375_hosts.txt": ["2375"],
                "docker2376_hosts.txt": ["2376"], "k8s_hosts.txt": ["6443", "10250"],
                "k8sapi_hosts.txt": ["6443"], "kubelet_hosts.txt": ["10250"],
                "kibana_hosts.txt": ["5601"],
                "admin_web_hosts.txt": ["9090", "3000", "5000", "7001", "8081", "8444", "9000", "9443"],
            },
            "url_files": {
                "web_hosts_url.txt": {
                    "ports": ["80", "443", "8080", "8443", "8000", "8888"],
                    "https_ports": ["443", "8443", "8444", "9443"],
                },
                "admin_web_hosts_url.txt": {
                    "ports": ["5601", "9090", "3000", "5000", "7001", "8081", "8444", "9000", "9443"],
                    "https_ports": ["443", "8443", "8444", "9443"],
                },
            },
        },
        "parse": [
            {"name": "masscan_open", "regex": "^open\\s+tcp\\s+(\\d+)\\s+(\\S+)",
             "severity": "info", "title": "Порт открыт (masscan)"},
        ],
    },
    {
        "key": "nmap_ping", "name": "Nmap Ping Sweep", "kind": "stage",
        "deps": [], "gate": "auto",
        "hint": "nmap -sn для поиска живых хостов (дополнение к masscan).",
        "cmd": "nmap -sn -n -iL {targets} --excludefile {exclude} -oG {outdir}/nmap_ping.gnmap",
        "vars": {},
        "outputs": {"gnmap": "{outdir}/nmap_ping.gnmap"},
        "parse": [],
    },
    {
        "key": "merge", "name": "Merge живых хостов", "kind": "internal",
        "deps": ["masscan", "nmap_ping"], "gate": "after",
        "hint": "Объединяет masscan/live_hosts.txt + nmap-ping в all_live_hosts.txt.",
        "cmd": "", "vars": {},
        "outputs": {"all": "{outdir}/all_live_hosts.txt"},
        "parse": [],
    },
    {
        "key": "nmap_top", "name": "Nmap top-ports", "kind": "stage",
        "deps": ["merge"], "gate": "after",
        "hint": "Версии и дефолтные скрипты по top-портам (число настраивается).",
        "cmd": "nmap -sC -sV --reason -Pn -T4 --top-ports {top_ports} --excludefile {exclude} -iL {outdir}/all_live_hosts.txt -oA {outdir}/nmap_top",
        "vars": {"top_ports": {"value": "1000", "label": "Количество top-портов"}},
        "outputs": {"xml": "{outdir}/nmap_top.xml", "txt": "{outdir}/nmap_top.nmap"},
        "parse": [],
    },
    {
        "key": "nmap_all", "name": "Nmap all-ports", "kind": "stage",
        "deps": ["merge"], "gate": "after",
        "hint": "Полный диапазон портов + -sC -sV. Самый долгий этап.",
        "cmd": "nmap -p- -sC -sV --reason -Pn -T4 --excludefile {exclude} -iL {outdir}/all_live_hosts.txt -oA {outdir}/nmap_all",
        "vars": {},
        "outputs": {"xml": "{outdir}/nmap_all.xml", "txt": "{outdir}/nmap_all.nmap"},
        "parse": [],
    },
    {
        "key": "web", "name": "Web Recon", "kind": "stage",
        "deps": ["masscan"], "gate": "after",
        "hint": "httpx-живость, legacy-TLS fallback, enrich (title/tech/favicon), "
                "скриншоты — за один прогон для web и admin-списков.",
        "cmd": "bash {outdir}/_web_runner.sh",
        "vars": {
            "screenshots": {"value": "0", "label": "Скриншоты (1/0)"},
            "verbose": {"value": "1", "label": "Показывать команды (1/0)"},
            "threads": {"value": "50", "label": "Потоков httpx"},
            "timeout": {"value": "10", "label": "Таймаут httpx (сек)"},
        },
        "outputs": {"live": "{outdir}/webLive.txt", "jsonl": "{outdir}/webRecon.jsonl"},
        "parse": [],
    },
    {
        "key": "service", "name": "Service Recon", "kind": "stage",
        "deps": ["masscan"], "gate": "after",
        "hint": "Неинтрузивные проверки по сервисам. Набор проверок и их команды "
                "редактируются во вкладке «Сервисные проверки».",
        "cmd": "bash {outdir}/_service_runner.sh",
        "vars": {
            "threads": {"value": "10", "label": "Параллельных проверок на модуль"},
            "verbose": {"value": "1", "label": "Показывать команды (1/0)"},
            "timeout": {"value": "8", "label": "Таймаут на хост (сек)"},
        },
        "outputs": {"results": "{outdir}/service/"},
        "parse": [],
    },
]

# ----------------------------------------------------- сервисные проверки ----

def _mod(key, name, service, ports, cmd, parse, timeout_off=5, severity="medium",
         hint="", windowable=False):
    """Одна проверка = шаблон команды + правила разбора.
    cmd исполняется на каждый хост; плейсхолдеры:
    {ip} {port} {ports} {service} {outdir} {timeout} {cf_ping} {cf_timeout} {cf_https} {cf_get}
    """
    return {
        "key": key, "name": name, "service": service,
        "ports": ports, "cmd": cmd, "timeout_off": timeout_off,
        "parse": parse, "severity_default": severity, "hint": hint,
        "window": windowable,
    }

PING = ("CF_PING='timeout {cf_timeout} bash -c '\\''exec 3<>/dev/tcp/{ip}/{port}; printf \"PING\\r\\n\" >&3; "
        "timeout 2 head -c 512 <&3'\\'''")
PASSWD = ("(printf 'PASS anonymous\\r\\n'; timeout 1 cat) | timeout {cf_timeout} nc {ip} 21")

DEFAULT_SERVICE_CHECKS = [
    _mod("smb_null", "SMB null/guest session", "smb", ["445"],
         "nxc smb {ip} -u \"\" -p \"\" --shares",
         [{"kind": "count", "min": 1, "severity": "high",
           "title": "SMB null session: доступ к шарам"}],
         severity="high", hint="Проверка guest-сессии: nxc smb {ip} -u {guest_user} -p '' --shares"),
    _mod("smb_ms17_010", "MS17-010 (EternalBlue)", "smb", ["445"],
         "nxc smb {ip} -M ms17-010", severity="critical",
         parse=[{"kind": "count", "min": 1, "regex": "VULNERABLE",
                 "severity": "critical", "title": "MS17-010 / EternalBlue (RCE)"}]),
    _mod("smb_smbghost", "SMBGhost CVE-2020-0796", "smb", ["445"],
         "nxc smb {ip} -M smbghost", severity="critical",
         parse=[{"kind": "count", "min": 1, "regex": "VULNERABLE",
                 "severity": "critical", "title": "SMBGhost CVE-2020-0796 (RCE)"}]),
    _mod("smb_coerce", "SMB Coerce (PetitPotam/PrinterBug)", "smb", ["445"],
         "nxc smb {ip} -M coerce_plus", severity="high",
         parse=[{"kind": "count", "min": 1, "regex": "VULNERABLE",
                 "severity": "high", "title": "SMB Coerce: возможен NTLM relay"}]),
    _mod("smb_timeroast", "Timeroast (компьютерные аккаунты)", "smb", ["445"],
         "nxc smb {ip} -M timeroast", severity="high",
         parse=[{"kind": "capture", "regex": "\\$sntp-ms\\$(\\S+)", "group": 1,
                 "severity": "high", "title": "Timeroast hash",
                 "note": "крекинг: hashcat -m 31300"}],
         hint="Хэши вида $sntp-ms$... крошатся hashcat -m 31300."),
    _mod("netbios_names", "NetBIOS имена", "netbios", ["139"],
         "nmblookup -A {ip}", severity="info",
         parse=[{"kind": "capture", "regex": "(?m)^\\s*(\\S+)\\s+<00>\\s+-\\s+\\S*\\s*\\S*", "group": 1,
                 "severity": "info", "title": "NetBIOS имя"}],
         timeout_off=0),
    _mod("ldap_anon", "LDAP анонимный bind", "ldap", ["389", "636"],
         "ldapsearch -x -H ldap://{ip} -b \"\" -s base \"(objectclass=*)\"",
         [{"kind": "count", "min": 1, "regex": "namingContexts",
           "severity": "medium", "title": "LDAP: анонимный bind разрешён"}],
         timeout_off=0),
    _mod("ftp_anon", "FTP анонимный доступ", "ftp", ["21"],
         "nmap -p21 --script ftp-anon -Pn -T4 --host-timeout {timeout}s {ip}",
         [{"kind": "count", "min": 1, "regex": "Anonymous FTP login allowed",
           "severity": "medium", "title": "FTP: анонимный логин"}],
         hint="Без nmap: {tool:" + PASSWD + "}"),
    _mod("ssh_banner", "SSH баннер/алгоритмы", "ssh", ["22"],
         "nmap -p22 -sV --script ssh2-enum-algos,ssh-auth-methods -Pn -T4 --host-timeout {timeout}s {ip}",
         [{"kind": "capture", "regex": "(?m)^22/tcp\\s+open\\s+ssh\\s+(.+)$", "group": 1,
           "severity": "info", "title": "SSH"}],
         hint="Ручной баннер: {tool:" + PING.replace("PING", "SSH-2.0-probe") + "}"),
    _mod("telnet_banner", "Telnet баннер", "telnet", ["23"],
         "bash -c 'nc -w {timeout} -z {ip} 23 && echo TCP_OPEN; "
         "printf \"\\r\\n\" | timeout 3 nc {ip} 23 | head -c 300'",
         [{"kind": "capture", "regex": "(?s)(\\S.{2,})", "group": 1,
           "severity": "high", "title": "Telnet отвечает (открытый текст, часто без пароля)"}],
         timeout_off=0, severity="high"),
    _mod("smtp_relay", "SMTP open relay", "smtp", ["25"],
         "nmap -p25 -sV --script smtp-commands,smtp-open-relay -Pn -T4 --host-timeout {timeout}s {ip}",
         [{"kind": "count", "min": 1, "regex": "Server is an open relay",
           "severity": "medium", "title": "SMTP: open relay"}], timeout_off=10),
    _mod("mssql_empty_sa", "MSSQL пустой sa", "mssql", ["1433"],
         "nmap -p1433 --script ms-sql-info,ms-sql-empty-password -Pn -T4 --host-timeout {timeout}s {ip}",
         [{"kind": "count", "min": 1, "regex": "Login Success",
           "severity": "critical", "title": "MSSQL: пустой пароль sa"}], severity="critical"),
    _mod("mysql_empty_root", "MySQL пустой root", "mysql", ["3306"],
         "nmap -p3306 --script mysql-info,mysql-empty-password -Pn -T4 --host-timeout {timeout}s {ip}",
         [{"kind": "count", "min": 1, "regex": "account has empty password",
           "severity": "critical", "title": "MySQL: аккаунт с пустым паролем"}], severity="critical"),
    _mod("postgres_default_creds", "PostgreSQL дефолтные креды", "postgres", ["5432"],
         "bash -c 'for p in postgres:postgres postgres: postgres:postgres123 postgres:admin admin:admin; "
         "do u=${p%%:*}; pw=${p#*:}; r=$(PGPASSWORD=\"$pw\" psql -h {ip} -U \"$u\" -d postgres "
         "-c \"SELECT version();\" -t 2>&1); if echo \"$r\" | grep -qi PostgreSQL; then "
         "echo \"{ip}  $u:$pw\"; break; fi; done'",
         [{"kind": "capture", "regex": "(?m)^(\\S+\\s+\\S+:\\S*)$", "group": 1,
           "severity": "critical", "title": "PostgreSQL: дефолтные креды работают"}],
         severity="critical", timeout_off=0),
    _mod("redis_unauth", "Redis без авторизации", "redis", ["6379"],
         "redis-cli -h {ip} -p 6379 --no-auth-warning ping",
         [{"kind": "count", "min": 1, "regex": "PONG",
           "severity": "critical", "title": "Redis: unauth (RCE через модули)"}],
         timeout_off=0, severity="critical"),
    _mod("mongo_unauth", "MongoDB unauth", "mongo", ["27017"],
         "bash -c 'if command -v mongosh >/dev/null; then mongosh --quiet \"mongodb://{ip}:27017/admin\" "
         "--eval \"db.runCommand({connectionStatus:1})\"; else nmap -p27017 --script mongodb-info -Pn -T4 "
         "--host-timeout {timeout}s {ip}; fi'",
         [{"kind": "count", "min": 1, "regex": "\"ok\"\\s*:\\s*1|authentication: *\"?disabled",
           "severity": "critical", "title": "MongoDB: unauth"}], timeout_off=5, severity="critical"),
    _mod("elastic_unauth", "Elasticsearch unauth", "elastic", ["9200"],
         "curl -s -m {timeout} http://{ip}:9200/",
         [{"kind": "count", "min": 1, "regex": "cluster_name",
           "severity": "high", "title": "Elasticsearch: unauth"}],
         timeout_off=0, severity="high"),
    _mod("nfs_exports", "NFS открытые экспорты", "nfs", ["2049"],
         "showmount -e {ip}",
         [{"kind": "count", "min": 1, "regex": "Export list",
           "severity": "high", "title": "NFS: открытые экспорты"}],
         timeout_off=0, severity="high"),
    _mod("vnc_noauth", "VNC без авторизации", "vnc", ["5900", "5901", "5902", "5903"],
         "nmap -p5900,5901,5902,5903 --script vnc-info -Pn -T4 --host-timeout {timeout}s {ip}",
         [{"kind": "count", "min": 1, "regex": "No Authentication",
           "severity": "critical", "title": "VNC: без авторизации"}], severity="critical"),
    _mod("oracle_info", "Oracle TNS info", "oracle", ["1521"],
         "bash -c 'if command -v tnscmd10g >/dev/null; then tnscmd10g status -h {ip}; "
         "else nmap -p1521 -sV --script oracle-tns-version -Pn -T4 --host-timeout {timeout}s {ip}; fi'",
         [{"kind": "count", "min": 1, "regex": "SERVICE_NAME|VERSION|DESCRIPTION|TNS Listener",
           "severity": "info", "title": "Oracle TNS — см. детали"}], severity="info"),
    _mod("memcached_unauth", "Memcached unauth", "memcached", ["11211"],
         "bash -c 'printf \"stats\\r\\n\" | timeout {timeout} nc {ip} 11211'",
         [{"kind": "count", "min": 1, "regex": "STAT ",
           "severity": "high", "title": "Memcached: unauth stats"}],
         timeout_off=0, severity="high"),
    _mod("docker_unauth", "Docker API unauth", "docker", ["2375", "2376"],
         "bash -c 'case \"{port}\" in 2376) curl -sk -m {timeout} https://{ip}:2376/version;; "
         "*) curl -s -m {timeout} http://{ip}:2375/version;; esac'",
         [{"kind": "count", "min": 1, "regex": "\"ApiVersion\"",
           "severity": "critical", "title": "Docker API: unauth (RCE)"}],
         timeout_off=0, severity="critical"),
    _mod("k8s_anon", "Kubernetes anon API/kubelet", "k8s", ["6443", "10250"],
         "bash -c 'case \"{port}\" in 6443) curl -sk -m {timeout} "
         "https://{ip}:6443/api/v1/namespaces/kube-system/pods;; "
         "*) curl -sk -m {timeout} https://{ip}:10250/pods;; esac'",
         [{"kind": "count", "min": 1, "regex": "\"kind\"\\s*:\\s*\"PodList\"",
           "severity": "critical", "title": "Kubernetes: анонимный доступ"}],
         timeout_off=0, severity="critical"),
    _mod("rdp_nla", "RDP NLA/шифрование", "rdp", ["3389"],
         "nmap -p3389 --script rdp-enum-encryption -Pn -T4 --host-timeout {timeout}s {ip}",
         # раньше скрипт клеил NO_NLA на пустом выводе — теперь только если RDP реально ответил
         [{"kind": "count", "min": 1, "regex": "(?s)(?!CredSSP)3389/tcp\\s+open",
           "severity": "medium", "title": "RDP: NLA/CredSSP не обнаружен (проверь encryption)"}],
         hint="В выводе ищи строку «CredSSP»: если её нет при живом 3389 — NLA, скорее всего, отключён."),
    _mod("winrm_unauth", "WinRM unauth/guest", "winrm", ["5985", "5986"],
         "nxc winrm {ip} -u \"\" -p \"\"",
         [{"kind": "count", "min": 1, "regex": "\\[\\+\\]",
           "severity": "high", "title": "WinRM: unauth/guest"}],
         timeout_off=0, severity="high"),
    _mod("rpc_portmap", "RPC portmapper/msrpc", "rpc", ["111", "135"],
         "bash -c 'if [ \"{port}\" = 111 ]; then rpcinfo -p {ip}; else nmap -p135 --script msrpc-enum -Pn -T4 "
         "--host-timeout {timeout}s {ip}; fi'",
         [{"kind": "count", "min": 1, "regex": "program vers proto|uuid",
           "severity": "info", "title": "RPC: энумерация доступна"}], severity="info"),
    _mod("kerberos_banner", "Kerberos баннер", "kerberos", ["88"],
         "nmap -p88 -sV -Pn -T4 --host-timeout {timeout}s {ip}",
         [{"kind": "capture", "regex": "(?m)^88/tcp\\s+open\\s+kerberos-sec\\s+(.+)$", "group": 1,
           "severity": "info", "title": "Kerberos"}], severity="info"),
]

# --------------------------------------------------------------- хинты ----

DEFAULT_HINTS = [
    {"key": "hint_nmap_default_acc", "name": "nmap http-default-accounts",
     "note": "Дефолтные веб-креды через nmap. Прогнать по каждому хосту из webLive.txt."},
    {"key": "hint_nuclei_default_login", "name": "nuclei default-login",
     "note": "Дефолтные креды и панели через шаблоны nuclei (-tags default-login)."},
    {"key": "hint_kerbrute", "name": "kerbrute userenum",
     "note": "User enumeration через Kerberos (вручную, по найденному DC)."},
    {"key": "hint_hashcat_timeroast", "name": "hashcat -m 31300",
     "note": "Крекинг Timeroast-хэшей (MS-SNTP)."},
    {"key": "hint_hashcat_ntlmv2", "name": "hashcat -m 5600",
     "note": "Крекинг NTLMv2 из лога Responder."},
]

# ---------------------------------------------- вспомогательное ----------

IPV4_RE = re.compile(r"^(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$")
IPV4_ANY_RE = re.compile(r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})")

SEVERITIES = ["critical", "high", "medium", "low", "info"]
SEV_ORDER = {s: i for i, s in enumerate(SEVERITIES)}


# ------------------------------------------------------------- сборка ----

def default_pipeline():
    """Полный дефолтный пайплайн в том виде, как он хранится в БД."""
    stages = []
    for st in DEFAULT_STAGES:
        st = dict(st)
        st.setdefault("enabled", True)
        stages.append(st)
    checks = []
    for chk in DEFAULT_SERVICE_CHECKS:
        chk = dict(chk)
        chk.setdefault("enabled", True)
        checks.append(chk)
    return {
        "format": 1,
        "vars": {
            "threads": {"value": "10", "label": "Потоков (общий дефолт)"},
        },
        "stages": stages,
        "service_checks": checks,
        "hints": [dict(h) for h in DEFAULT_HINTS],
    }


# ------------------------------------------------------- профили ----

# Идея взята из второго проекта (pipelines/*.json): набор шагов с {{ПЕРЕМЕННЫМИ}}.
# У нас это конвертируется в версию пайплайна проекта.

PROFILES = {
    "full": {
        "name": "Полный recon",
        "description": "Responder → masscan → nmap-ping → merge → nmap top/all → web → service",
        "params": [
            {"key": "IFACE", "label": "Интерфейс", "default": "auto"},
            {"key": "TOP_PORTS", "label": "Top-ports", "default": "1000"},
            {"key": "MASS_CAN_RATE", "label": "Masscan rate", "default": ""},
        ],
        "steps": [
            {"id": "responder", "name": "Responder", "command": "responder -I {{IFACE}} -v", "enabled": True},
            {"id": "masscan", "name": "Masscan", "command": "masscan -iL {targets} -p \"{ports}\" --rate {rate} --retries {retries} -e {iface} --wait {wait} --excludefile {exclude} -oL {outdir}/masscan.txt", "enabled": True, "parallel": True},
            {"id": "nmap_ping", "name": "Nmap ping", "command": "nmap -sn -n -iL {targets} --excludefile {exclude} -oG {outdir}/nmap_ping.gnmap", "enabled": True, "parallel": True},
            {"id": "nmap_top", "name": "Nmap top-ports", "command": "nmap -sC -sV --reason -Pn -T4 --top-ports {top_ports} --excludefile {exclude} -iL {outdir}/all_live_hosts.txt -oA {outdir}/nmap_top", "enabled": True},
            {"id": "nmap_all", "name": "Nmap all-ports", "command": "nmap -p- -sC -sV --reason -Pn -T4 --excludefile {exclude} -iL {outdir}/all_live_hosts.txt -oA {outdir}/nmap_all", "enabled": False},
            {"id": "web", "name": "Web recon", "command": "bash {outdir}/_web_runner.sh", "enabled": True},
            {"id": "service", "name": "Service recon", "command": "bash {outdir}/_service_runner.sh", "enabled": True},
        ],
    },
    "web_only": {
        "name": "Только web",
        "description": "Без masscan: httpx по текущим web-спискам + nuclei CVE (включить вручную)",
        "params": [],
        "steps": [
            {"id": "web", "name": "Web recon", "command": "bash {outdir}/_web_runner.sh", "enabled": True},
            {"id": "nuclei_cve", "name": "Nuclei CVE (не запускается автоматически)", "command": "echo 'nuclei -l {outdir}/webLive.txt -severity critical,high -o {outdir}/nuclei_cve.txt'", "enabled": False},
        ],
    },
    "service_v2": {
        "name": "Service recon v2 (внешний)",
        "description": "Запускает service_recon_v2.py (thread-pool версия) вместо встроенного раннера",
        "params": [{"key": "THREADS", "label": "Потоков", "default": "10"},
                   {"key": "TIMEOUT", "label": "Таймаут, сек", "default": "8"}],
        "keep_enabled": ["masscan"],
        "steps": [
            {"id": "service", "name": "Service recon v2",
             "command": "python3 {base}/scripts/service_recon_v2.py {outdir} -t {threads} -T {timeout} -v",
             "enabled": True},
        ],
    },
    "smb_only": {
        "name": "Только SMB",
        "description": "Bulk-модули nxc по текущему smb_hosts.txt: ms17-010, smbghost, coerce, timeroast",
        "params": [],
        "steps": [
            {"id": "smb_bulk", "name": "SMB bulk", "command": "bash {outdir}/run/check_smb_ms17_010.sh && bash {outdir}/run/check_smb_smbghost.sh && bash {outdir}/run/check_smb_coerce.sh && bash {outdir}/run/check_smb_timeroast.sh", "enabled": True},
        ],
    },
}


def profile_names():
    return [{"key": k, "name": v["name"], "description": v.get("description", ""),
             "steps": len(v.get("steps", [])), "params": len(v.get("params", []))}
            for k, v in PROFILES.items()]


def profile_command(profile, stage_id):
    for s in profile.get("steps", []):
        if s["id"] == stage_id:
            return s["command"]
    return None
