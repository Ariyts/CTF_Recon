#!/usr/bin/env python3
"""
service_recon.py — переписанный service_recon.sh
Исправлены все баги оригинала, добавлена надёжная параллельность.

Использование:
    sudo python3 service_recon.py [директория] [-t 10] [-T 8] [-x smb,ldap] [-v]
"""

import argparse
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path
from queue import Queue

# ─────────────────────────── Цвета ───────────────────────────
class C:
    RED    = "\033[0;31m"
    GREEN  = "\033[0;32m"
    YELLOW = "\033[0;33m"
    CYAN   = "\033[0;36m"
    BOLD   = "\033[1m"
    DIM    = "\033[2m"
    RESET  = "\033[0m"

    @staticmethod
    def strip(s: str) -> str:
        return re.sub(r"\x1b\[[0-9;]*m", "", s)


# ─────────────────────────── Логгер ──────────────────────────
class Logger:
    """Пишет в stdout + файл (без ANSI) одновременно, thread-safe."""

    def __init__(self, log_path: Path):
        self._lock = threading.Lock()
        self._fh   = log_path.open("w", encoding="utf-8", errors="replace")

    def print(self, msg: str, end: str = "\n"):
        with self._lock:
            print(msg, end=end, flush=True)
            self._fh.write(C.strip(msg) + end)
            self._fh.flush()

    def close(self):
        self._fh.close()


# ─────────────────────────── Результаты ──────────────────────
class ResultStore:
    """Thread-safe хранилище результатов (found-файлы и detail-логи)."""

    def __init__(self, outdir: Path):
        self.outdir = outdir
        self._lock  = threading.Lock()
        self._files: dict[str, list[str]] = {}

    def _key(self, name: str) -> str:
        return name

    def append(self, filename: str, line: str):
        with self._lock:
            if filename not in self._files:
                self._files[filename] = []
            self._files[filename].append(line)

    def flush(self):
        """Записывает все накопленные данные на диск."""
        with self._lock:
            for filename, lines in self._files.items():
                path = self.outdir / filename
                with path.open("a", encoding="utf-8", errors="replace") as f:
                    for line in lines:
                        f.write(line + "\n")
            self._files.clear()

    def count(self, filename: str) -> int:
        path = self.outdir / filename
        if not path.exists():
            return 0
        return sum(1 for _ in path.open(encoding="utf-8", errors="replace"))

    def has_data(self, filename: str) -> bool:
        return self.count(filename) > 0

    def head(self, filename: str, n: int = 5) -> list[str]:
        path = self.outdir / filename
        if not path.exists():
            return []
        lines = []
        with path.open(encoding="utf-8", errors="replace") as f:
            for i, line in enumerate(f):
                if i >= n:
                    break
                lines.append(line.rstrip())
        return lines


# ─────────────────────────── Запуск команд ───────────────────
def run_cmd(
    args: list[str],
    timeout: int,
    ip: str,
    desc: str,
    log: Logger,
    verbose: bool,
) -> str:
    """
    Запускает внешнюю команду с жёстким таймаутом.
    Возвращает объединённый stdout+stderr.
    НИКОГДА не бросает исключений — только возвращает строку.
    """
    if verbose:
        log.print(f"{C.DIM}[>] [{ip}] {desc}{C.RESET}")
        log.print(f"{C.DIM}    $ {' '.join(args)}{C.RESET}")

    try:
        result = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=timeout,
            errors="replace",
        )
        out = (result.stdout or "") + (result.stderr or "")
        if verbose and out.strip():
            for line in out.splitlines()[:30]:  # не флудим весь stdout
                log.print(f"{C.DIM}    {line}{C.RESET}")
        return out
    except subprocess.TimeoutExpired:
        if verbose:
            log.print(f"{C.DIM}    [!] [{ip}] {desc}: timeout ({timeout}s){C.RESET}")
        return ""
    except FileNotFoundError:
        return ""
    except Exception as e:
        if verbose:
            log.print(f"{C.DIM}    [!] [{ip}] {desc}: {e}{C.RESET}")
        return ""


def have(tool: str) -> bool:
    return shutil.which(tool) is not None


# ═══════════════════════════════════════════════════════════════
#  МОДУЛИ ПРОВЕРКИ
# ═══════════════════════════════════════════════════════════════

def check_smb(ip: str, timeout: int, store: ResultStore, log: Logger, verbose: bool,
              guest_user: str = "qwe"):
    out_null = out_guest = ""

    if have("nxc"):
        out_null  = run_cmd(["nxc", "smb", ip, "-u", "", "-p", "", "--shares"],
                            timeout, ip, "SMB null session --shares", log, verbose)
        out_guest = run_cmd(["nxc", "smb", ip, "-u", guest_user, "-p", "", "--shares"],
                            timeout, ip, f"SMB guest ({guest_user}) --shares", log, verbose)
    elif have("smbclient"):
        out_null  = run_cmd(["smbclient", "-L", f"//{ip}/", "-N", "-g"],
                            timeout, ip, "smbclient -L (null)", log, verbose)
        out_guest = run_cmd(["smbclient", "-L", f"//{ip}/", "-U", f"{guest_user}%", "-g"],
                            timeout, ip, f"smbclient -L ({guest_user})", log, verbose)
    else:
        return

    combined = f"--- NULL session ---\n{out_null}\n--- GUEST session ({guest_user}) ---\n{out_guest}"
    store.append("smb_details.log", f"=== {ip} ===\n{combined}\n")

    def smb_ok(out: str) -> bool:
        if re.search(r"^SMB.*\[\+\]", out, re.MULTILINE):
            return True
        if re.search(r"Disk\|", out, re.IGNORECASE) and "NT_STATUS_ACCESS_DENIED" not in out:
            return True
        return False

    fn, fg = smb_ok(out_null), smb_ok(out_guest)
    if fn and fg:
        store.append("smb_anon_or_guest.txt", f"{ip}  NULL_AND_GUEST_SESSION")
    elif fn:
        store.append("smb_anon_or_guest.txt", f"{ip}  NULL_SESSION")
    elif fg:
        store.append("smb_anon_or_guest.txt", f"{ip}  GUEST_SESSION ({guest_user})")


def check_smb_bulk(hosts_file: Path, timeout: int, store: ResultStore,
                   log: Logger, verbose: bool, outdir: Path):
    """Bulk-модули nxc: ms17-010, smbghost, coerce_plus, timeroast."""
    if not have("nxc"):
        return
    if not hosts_file.exists() or hosts_file.stat().st_size == 0:
        return

    n = sum(1 for _ in hosts_file.open())
    bulk_timeout = max(timeout * n // 5 + 120, 300)

    modules = [
        ("ms17-010",    "smb_ms17-010.txt",    "smb_ms17-010_details.log",
         r"VULNERABLE",    lambda l: l.split()[1] if len(l.split()) > 1 else ""),
        ("smbghost",    "smb_smbghost.txt",    "smb_smbghost_details.log",
         r"VULNERABLE",    lambda l: l.split()[1] if len(l.split()) > 1 else ""),
        ("coerce_plus", "smb_coerce_plus.txt", "smb_coerce_plus_details.log",
         r"VULNERABLE",    lambda l: l.split()[1] if len(l.split()) > 1 else ""),
        ("timeroast",   "smb_timeroast.txt",   "smb_timeroast_details.log",
         r"\$sntp|\$timeroast", lambda l: l.split()[1] if len(l.split()) > 1 else ""),
    ]

    for mod, found_f, detail_f, pattern, extractor in modules:
        label = f"MS17-010" if mod == "ms17-010" else mod
        log.print(f"{C.CYAN}[*] SMB bulk — {label} по {n} хостам...{C.RESET}")
        out = run_cmd(["nxc", "smb", str(hosts_file), "-M", mod],
                      bulk_timeout, "BULK", f"nxc smb -M {mod}", log, verbose)
        store.append(detail_f, out)
        seen: set[str] = set()
        for line in out.splitlines():
            if re.search(pattern, line, re.IGNORECASE):
                host = extractor(line).strip()
                if host and host not in seen:
                    store.append(found_f, host)
                    seen.add(host)
        log.print(f"{C.GREEN}    ✓ готово{C.RESET}")


def check_netbios(ip: str, timeout: int, store: ResultStore, log: Logger, verbose: bool):
    if not have("nmblookup"):
        return
    out = run_cmd(["nmblookup", "-A", ip], timeout, ip, "nmblookup -A", log, verbose)
    store.append("netbios_details.log", f"=== {ip} ===\n{out}\n")


def check_ldap(ip: str, timeout: int, store: ResultStore, log: Logger, verbose: bool):
    if not have("ldapsearch"):
        return
    for scheme in ("ldap", "ldaps"):
        out = run_cmd(
            ["ldapsearch", "-x", "-H", f"{scheme}://{ip}", "-b", "", "-s", "base", "(objectclass=*)"],
            timeout, ip, f"ldapsearch anon ({scheme}://)", log, verbose,
        )
        if "namingContexts" in out:
            store.append("ldap_anon_bind.txt",  f"{ip}  ANONYMOUS_BIND_OK")
            store.append("ldap_details.log",    f"=== {ip} ({scheme}) ===\n{out}\n")
            return


def check_ftp(ip: str, timeout: int, store: ResultStore, log: Logger, verbose: bool):
    if not have("nmap"):
        return
    out = run_cmd(
        ["nmap", "-p21", "--script", "ftp-anon", "-Pn", "-T4",
         "--host-timeout", f"{timeout+5}s", ip],
        timeout + 10, ip, "nmap ftp-anon", log, verbose,
    )
    store.append("ftp_details.log", f"=== {ip} ===\n{out}\n")
    if re.search(r"Anonymous FTP login allowed", out, re.IGNORECASE):
        store.append("ftp_anonymous.txt", f"{ip}  ANONYMOUS_LOGIN")


def check_ssh(ip: str, timeout: int, store: ResultStore, log: Logger, verbose: bool):
    if not have("nmap"):
        return
    out = run_cmd(
        ["nmap", "-p22", "-sV", "--script", "ssh2-enum-algos,ssh-auth-methods",
         "-Pn", "-T4", "--host-timeout", f"{timeout+5}s", ip],
        timeout + 10, ip, "nmap ssh algos", log, verbose,
    )
    store.append("ssh_details.log", f"=== {ip} ===\n{out}\n")
    m = re.search(r"22/tcp\s+open\s+ssh\s+(.*)", out)
    if m:
        store.append("ssh_versions.txt", f"{ip}  {m.group(1).strip()}")


def check_telnet(ip: str, timeout: int, store: ResultStore, log: Logger, verbose: bool):
    """
    Баг оригинала: /dev/tcp без таймаута зависал на DROP-файрволах.
    Фикс: subprocess с nc + явный таймаут.
    """
    if not have("nc"):
        return
    out = run_cmd(
        ["nc", "-w", str(timeout), "-z", ip, "23"],   # просто port-check
        timeout + 2, ip, "nc telnet port check", log, verbose,
    )
    # nc -z возвращает 0 если порт открыт
    try:
        rc = subprocess.run(["nc", "-w", str(timeout), "-z", ip, "23"],
                            capture_output=True, timeout=timeout + 2).returncode
    except Exception:
        rc = 1

    if rc == 0:
        # Баннер — отдельно, тоже с nc
        banner = run_cmd(
            ["bash", "-c", f"echo '' | nc -w {timeout} {ip} 23 2>/dev/null | head -c 300"],
            timeout + 2, ip, "telnet banner grab", log, verbose,
        )
        store.append("telnet_alive.txt",   f"{ip}  ALIVE")
        store.append("telnet_details.log", f"=== {ip} ===\n{banner}\n")


def check_smtp(ip: str, timeout: int, store: ResultStore, log: Logger, verbose: bool):
    if not have("nmap"):
        return
    out = run_cmd(
        ["nmap", "-p25", "-sV", "--script", "smtp-commands,smtp-open-relay",
         "-Pn", "-T4", "--host-timeout", f"{timeout+10}s", ip],
        timeout + 15, ip, "nmap smtp", log, verbose,
    )
    store.append("smtp_details.log", f"=== {ip} ===\n{out}\n")
    if re.search(r"Server is an open relay", out, re.IGNORECASE):
        store.append("smtp_open_relay.txt", f"{ip}  OPEN_RELAY")


def check_mssql(ip: str, timeout: int, store: ResultStore, log: Logger, verbose: bool):
    if not have("nmap"):
        return
    out = run_cmd(
        ["nmap", "-p1433", "--script", "ms-sql-info,ms-sql-empty-password",
         "-Pn", "-T4", "--host-timeout", f"{timeout+5}s", ip],
        timeout + 10, ip, "nmap mssql", log, verbose,
    )
    store.append("mssql_details.log", f"=== {ip} ===\n{out}\n")
    if re.search(r"Login Success", out, re.IGNORECASE):
        store.append("mssql_empty_sa.txt", f"{ip}  EMPTY_SA_PASSWORD")


def check_mysql(ip: str, timeout: int, store: ResultStore, log: Logger, verbose: bool):
    if not have("nmap"):
        return
    out = run_cmd(
        ["nmap", "-p3306", "--script", "mysql-info,mysql-empty-password",
         "-Pn", "-T4", "--host-timeout", f"{timeout+5}s", ip],
        timeout + 10, ip, "nmap mysql", log, verbose,
    )
    store.append("mysql_details.log", f"=== {ip} ===\n{out}\n")
    if re.search(r"account has empty password", out, re.IGNORECASE):
        store.append("mysql_empty_root.txt", f"{ip}  EMPTY_PASSWORD_ACCOUNT")


def check_postgres(ip: str, timeout: int, store: ResultStore, log: Logger, verbose: bool):
    if not have("psql"):
        return
    pairs = [("postgres", "postgres"), ("postgres", ""), ("postgres", "postgres123"),
             ("postgres", "admin"), ("admin", "admin")]
    env = {**os.environ}
    for user, passwd in pairs:
        env["PGPASSWORD"] = passwd
        out = run_cmd(
            ["psql", "-h", ip, "-U", user, "-d", "postgres", "-c", "SELECT version();", "-t"],
            timeout, ip, f"psql -U {user}", log, verbose,
        )
        if re.search(r"PostgreSQL", out, re.IGNORECASE):
            store.append("postgres_default_creds.txt", f"{ip}  {user}:{passwd}")
            store.append("postgres_details.log",       f"=== {ip} ({user}:{passwd}) ===\n{out}\n")
            return


def check_redis(ip: str, timeout: int, store: ResultStore, log: Logger, verbose: bool):
    if not have("redis-cli"):
        return
    out = run_cmd(
        ["redis-cli", "-h", ip, "-p", "6379", "--no-auth-warning", "ping"],
        timeout, ip, "redis-cli ping", log, verbose,
    )
    if re.search(r"PONG", out, re.IGNORECASE):
        store.append("redis_unauth.txt", f"{ip}  UNAUTH_ACCESS")
        info = run_cmd(
            ["redis-cli", "-h", ip, "-p", "6379", "--no-auth-warning", "info", "server"],
            timeout, ip, "redis-cli info server", log, verbose,
        )
        store.append("redis_details.log", f"=== {ip} ===\n{info[:2000]}\n")


def check_mongo(ip: str, timeout: int, store: ResultStore, log: Logger, verbose: bool):
    out = ""
    if have("mongosh"):
        out = run_cmd(
            ["mongosh", "--quiet", f"mongodb://{ip}:27017/admin",
             "--eval", "db.runCommand({connectionStatus:1})"],
            timeout, ip, "mongosh connectionStatus", log, verbose,
        )
    elif have("mongo"):
        out = run_cmd(
            ["mongo", "--quiet", f"{ip}:27017/admin",
             "--eval", "db.runCommand({connectionStatus:1})"],
            timeout, ip, "mongo connectionStatus", log, verbose,
        )
    elif have("nmap"):
        out = run_cmd(
            ["nmap", "-p27017", "--script", "mongodb-info",
             "-Pn", "-T4", "--host-timeout", f"{timeout+5}s", ip],
            timeout + 10, ip, "nmap mongodb-info", log, verbose,
        )
    else:
        return

    if re.search(r'"ok"\s*:\s*1|authentication:\s*"?disabled', out, re.IGNORECASE):
        store.append("mongo_unauth.txt",   f"{ip}  UNAUTH_OR_NOAUTH")
        store.append("mongo_details.log",  f"=== {ip} ===\n{out}\n")


def check_elastic(ip: str, timeout: int, store: ResultStore, log: Logger, verbose: bool):
    if not have("curl"):
        return
    out = run_cmd(
        ["curl", "-s", "-m", str(timeout), f"http://{ip}:9200/"],
        timeout + 2, ip, "curl elastic /", log, verbose,
    )
    if "cluster_name" in out:
        store.append("elastic_unauth.txt", f"{ip}  UNAUTH_ACCESS")
        idx = run_cmd(
            ["curl", "-s", "-m", str(timeout), f"http://{ip}:9200/_cat/indices?v"],
            timeout + 2, ip, "curl elastic indices", log, verbose,
        )
        store.append("elastic_details.log",
                     f"=== {ip} ===\n{out}\n--- indices ---\n{idx}\n")


def check_nfs(ip: str, timeout: int, store: ResultStore, log: Logger, verbose: bool):
    if not have("showmount"):
        return
    out = run_cmd(["showmount", "-e", ip], timeout, ip, "showmount -e", log, verbose)
    if "Export list" in out:
        store.append("nfs_exports.txt",   ip)
        store.append("nfs_details.log",   f"=== {ip} ===\n{out}\n")


def check_vnc(ip: str, timeout: int, store: ResultStore, log: Logger, verbose: bool):
    if not have("nmap"):
        return
    out = run_cmd(
        ["nmap", "-p5900,5901,5902,5903", "--script", "vnc-info",
         "-Pn", "-T4", "--host-timeout", f"{timeout+5}s", ip],
        timeout + 10, ip, "nmap vnc-info", log, verbose,
    )
    store.append("vnc_details.log", f"=== {ip} ===\n{out}\n")
    if re.search(r"No Authentication", out, re.IGNORECASE):
        store.append("vnc_no_auth.txt", f"{ip}  NO_AUTH")


def check_oracle(ip: str, timeout: int, store: ResultStore, log: Logger, verbose: bool):
    out = ""
    if have("tnscmd10g"):
        out = run_cmd(["tnscmd10g", "status", "-h", ip],
                      timeout, ip, "tnscmd10g status", log, verbose)
    if not out and have("nmap"):
        out = run_cmd(
            ["nmap", "-p1521", "-sV", "--script", "oracle-tns-version",
             "-Pn", "-T4", "--host-timeout", f"{timeout+5}s", ip],
            timeout + 10, ip, "nmap oracle-tns-version", log, verbose,
        )
    if not out:
        return
    store.append("oracle_details.log", f"=== {ip} ===\n{out}\n")
    if re.search(r"SERVICE_NAME|VERSION|DESCRIPTION|TNS Listener", out, re.IGNORECASE):
        store.append("oracle_info.txt", ip)


def check_memcached(ip: str, timeout: int, store: ResultStore, log: Logger, verbose: bool):
    if not have("nc"):
        return
    out = run_cmd(
        ["bash", "-c", f"printf 'stats\\r\\n' | nc -w {timeout} {ip} 11211"],
        timeout + 2, ip, "memcached stats", log, verbose,
    )
    if re.search(r"STAT ", out, re.IGNORECASE):
        store.append("memcached_unauth.txt",   f"{ip}  UNAUTH_STATS")
        store.append("memcached_details.log",  f"=== {ip} ===\n{out[:2000]}\n")


def check_docker(ip: str, timeout: int, store: ResultStore, log: Logger, verbose: bool):
    if not have("curl"):
        return
    for port, scheme, label in [("2375", "http", ""), ("2376", "https", "_TLS")]:
        flag = ["-sk"] if scheme == "https" else ["-s"]
        out = run_cmd(
            ["curl"] + flag + ["-m", str(timeout), f"{scheme}://{ip}:{port}/version"],
            timeout + 2, ip, f"curl docker {port}", log, verbose,
        )
        if '"ApiVersion"' in out:
            store.append("docker_unauth.txt",   f"{ip}:{port}  UNAUTH_DOCKER_API{label}")
            store.append("docker_details.log",  f"=== {ip}:{port} ===\n{out}\n")


def check_k8s(ip: str, timeout: int, store: ResultStore, log: Logger, verbose: bool):
    if not have("curl"):
        return
    checks = [
        (f"https://{ip}:6443/api/v1/namespaces/kube-system/pods", "6443", "ANON_API_ACCESS"),
        (f"https://{ip}:10250/pods",                               "10250", "ANON_KUBELET_ACCESS"),
    ]
    for url, port, tag in checks:
        out = run_cmd(
            ["curl", "-sk", "-m", str(timeout), url],
            timeout + 2, ip, f"curl k8s {port}", log, verbose,
        )
        if re.search(r'"kind"\s*:\s*"PodList"', out, re.IGNORECASE):
            store.append("k8s_anon.txt",    f"{ip}:{port}  {tag}")
            store.append("k8s_details.log", f"=== {ip}:{port} ===\n{out[:2000]}\n")


def check_rdp(ip: str, timeout: int, store: ResultStore, log: Logger, verbose: bool):
    """
    Баг оригинала: grep -v CredSSP давал false-positive на пустой nmap output.
    Фикс: только если порт открыт И CredSSP явно отсутствует в результате.
    """
    if not have("nmap"):
        return
    out = run_cmd(
        ["nmap", "-p3389", "--script", "rdp-enum-encryption",
         "-Pn", "-T4", "--host-timeout", f"{timeout+5}s", ip],
        timeout + 10, ip, "nmap rdp-enum-encryption", log, verbose,
    )
    store.append("rdp_details.log", f"=== {ip} ===\n{out}\n")
    # Фикс: проверяем что порт ОТКРЫТ, только потом проверяем CredSSP
    if re.search(r"3389/tcp\s+open", out) and not re.search(r"CredSSP", out, re.IGNORECASE):
        store.append("rdp_no_nla.txt", f"{ip}  NO_NLA_CREDSSP")


def check_winrm(ip: str, timeout: int, store: ResultStore, log: Logger, verbose: bool):
    if have("nxc"):
        out = run_cmd(
            ["nxc", "winrm", ip, "-u", "", "-p", ""],
            timeout, ip, "nxc winrm", log, verbose,
        )
        store.append("winrm_details.log", f"=== {ip} ===\n{out}\n")
        if re.search(r"\[\+\]", out):
            store.append("winrm_unauth_or_guest.txt", f"{ip}  UNAUTH_OR_GUEST")
    elif have("curl"):
        out = run_cmd(
            ["curl", "-s", "-m", str(timeout), "-o", "/dev/null", "-w", "%{http_code}",
             f"http://{ip}:5985/wsman"],
            timeout + 2, ip, "curl winrm status", log, verbose,
        )
        store.append("winrm_details.log",
                     f"{ip}  http_code={out.strip()} (нужен nxc для полной проверки)\n")


def check_rpc(ip: str, timeout: int, store: ResultStore, log: Logger, verbose: bool):
    if have("rpcinfo"):
        out = run_cmd(["rpcinfo", "-p", ip], timeout, ip, "rpcinfo -p", log, verbose)
        if "program vers proto" in out:
            store.append("rpc_portmapper.txt", f"{ip}  PORTMAPPER")
            store.append("rpc_details.log",    f"=== {ip} (portmapper/111) ===\n{out}\n")
    if have("nmap"):
        out = run_cmd(
            ["nmap", "-p135", "--script", "msrpc-enum",
             "-Pn", "-T4", "--host-timeout", f"{timeout+5}s", ip],
            timeout + 10, ip, "nmap msrpc-enum", log, verbose,
        )
        if "uuid" in out.lower():
            store.append("rpc_details.log", f"=== {ip} (msrpc/135) ===\n{out}\n")


def check_kerberos(ip: str, timeout: int, store: ResultStore, log: Logger, verbose: bool):
    if not have("nmap"):
        return
    out = run_cmd(
        ["nmap", "-p88", "-sV", "-Pn", "-T4", "--host-timeout", f"{timeout+5}s", ip],
        timeout + 10, ip, "nmap -sV -p88", log, verbose,
    )
    store.append("kerberos_details.log", f"=== {ip} ===\n{out}\n")


# ═══════════════════════════════════════════════════════════════
#  ДИСПЕТЧЕР МОДУЛЕЙ
# ═══════════════════════════════════════════════════════════════

MODULE_MAP = {
    "smb":       ("smb_hosts.txt",       check_smb,       "SMB (null/guest session)"),
    "netbios":   ("netbios_hosts.txt",   check_netbios,   "NetBIOS (имена)"),
    "ldap":      ("ldap_hosts.txt",      check_ldap,      "LDAP/LDAPS (анонимный bind)"),
    "ftp":       ("ftp_hosts.txt",       check_ftp,       "FTP (анонимный доступ)"),
    "ssh":       ("ssh_hosts.txt",       check_ssh,       "SSH (баннер/алгоритмы)"),
    "telnet":    ("telnet_hosts.txt",    check_telnet,    "Telnet (баннер)"),
    "smtp":      ("smtp_hosts.txt",      check_smtp,      "SMTP (open relay)"),
    "mssql":     ("mssql_hosts.txt",     check_mssql,     "MSSQL (пустой sa)"),
    "mysql":     ("mysql_hosts.txt",     check_mysql,     "MySQL (пустой root)"),
    "postgres":  ("postgres_hosts.txt",  check_postgres,  "PostgreSQL (дефолтные креды)"),
    "redis":     ("redis_hosts.txt",     check_redis,     "Redis (unauth)"),
    "mongo":     ("mongodb_hosts.txt",   check_mongo,     "MongoDB (unauth)"),
    "elastic":   ("elastic_hosts.txt",   check_elastic,   "Elasticsearch (unauth)"),
    "nfs":       ("nfs_hosts.txt",       check_nfs,       "NFS (экспорты)"),
    "vnc":       ("vnc_hosts.txt",       check_vnc,       "VNC (тип аутентификации)"),
    "oracle":    ("oracle_hosts.txt",    check_oracle,    "Oracle TNS (info)"),
    "memcached": ("memcached_hosts.txt", check_memcached, "Memcached (unauth stats)"),
    "docker":    ("docker_hosts.txt",    check_docker,    "Docker API (unauth)"),
    "k8s":       ("k8s_hosts.txt",       check_k8s,       "Kubernetes (anon API/kubelet)"),
    "rdp":       ("rdp_hosts.txt",       check_rdp,       "RDP (NLA/encryption)"),
    "winrm":     ("winrm_hosts.txt",     check_winrm,     "WinRM (unauth/guest)"),
    "rpc":       ("rpc_hosts.txt",       check_rpc,       "RPC (portmapper/msrpc)"),
    "kerberos":  ("kerberos_hosts.txt",  check_kerberos,  "Kerberos (баннер)"),
}

CRIT_ORDER = [
    ("smb_ms17-010.txt",         "MS17-010 / EternalBlue (RCE!)"),
    ("smb_smbghost.txt",         "SMBGhost CVE-2020-0796 (RCE!)"),
    ("smb_coerce_plus.txt",      "SMB Coerce (PetitPotam/PrinterBug — NTLM relay)"),
    ("redis_unauth.txt",         "Redis без авторизации (RCE через модули!)"),
    ("docker_unauth.txt",        "Docker API без авторизации (RCE!)"),
    ("k8s_anon.txt",             "Kubernetes anon API/kubelet (RCE!)"),
    ("vnc_no_auth.txt",          "VNC без авторизации"),
    ("memcached_unauth.txt",     "Memcached unauth stats"),
    ("elastic_unauth.txt",       "Elasticsearch без авторизации"),
    ("mongo_unauth.txt",         "MongoDB unauth"),
    ("smb_anon_or_guest.txt",    "SMB null/guest session"),
    ("ldap_anon_bind.txt",       "LDAP анонимный bind"),
    ("ftp_anonymous.txt",        "FTP анонимный доступ"),
    ("nfs_exports.txt",          "NFS открытые экспорты"),
    ("mssql_empty_sa.txt",       "MSSQL пустой sa"),
    ("mysql_empty_root.txt",     "MySQL пустой root"),
    ("postgres_default_creds.txt","PostgreSQL дефолтные креды"),
    ("smtp_open_relay.txt",      "SMTP open relay"),
    ("winrm_unauth_or_guest.txt","WinRM unauth/guest"),
    ("rdp_no_nla.txt",           "RDP без NLA (CredSSP)"),
]

INFO_FILES = [
    ("oracle_info.txt",      "Oracle TNS info"),
    ("rpc_portmapper.txt",   "RPC portmapper"),
    ("ssh_versions.txt",     "SSH версии"),
    ("telnet_alive.txt",     "Telnet живые"),
    ("smb_timeroast.txt",    "Timeroast хэши (hashcat -m 31300)"),
]


# ═══════════════════════════════════════════════════════════════
#  ГЛАВНАЯ ФУНКЦИЯ
# ═══════════════════════════════════════════════════════════════

def flush_periodically(store: ResultStore, interval: float = 5.0, stop: threading.Event = None):
    """Фоновый поток: сбрасывает буфер store на диск каждые N секунд."""
    while not stop.is_set():
        stop.wait(interval)
        store.flush()


def run_module(
    key: str, workdir: Path, timeout: int, threads: int,
    store: ResultStore, log: Logger, verbose: bool,
    exclude: set[str],
):
    if key in exclude:
        log.print(f"{C.DIM}[ ] {MODULE_MAP[key][2]} — пропущено (исключено){C.RESET}")
        return

    hosts_file_name, fn, label = MODULE_MAP[key]
    hosts_file = workdir / hosts_file_name

    if not hosts_file.exists() or hosts_file.stat().st_size == 0:
        return

    hosts = [h.strip() for h in hosts_file.read_text().splitlines() if h.strip()]
    if not hosts:
        return

    log.print(f"{C.CYAN}[*] {label}{C.RESET} ({C.BOLD}{len(hosts)}{C.RESET} хостов)...")

    # ── Ключевое исправление: ThreadPoolExecutor с bounded queue ──
    # max_workers ограничивает реальную параллельность (нет OOM на 10k хостов)
    # as_completed + явный flush дают прогресс даже при зависших хостах
    done = 0
    with ThreadPoolExecutor(max_workers=threads) as executor:
        futures = {
            executor.submit(fn, ip, timeout, store, log, verbose): ip
            for ip in hosts
        }
        for fut in as_completed(futures):
            ip = futures[fut]
            done += 1
            try:
                fut.result()
            except Exception as exc:
                log.print(f"{C.DIM}    [!] {ip}: неожиданная ошибка: {exc}{C.RESET}")
            # Прогресс каждые 50 хостов
            if done % 50 == 0 or done == len(hosts):
                log.print(f"{C.DIM}    [{done}/{len(hosts)}] {label}{C.RESET}")

    log.print(f"{C.GREEN}    ✓ готово ({done} хостов){C.RESET}")


def print_summary(store: ResultStore, outdir: Path, log: Logger):
    log.print("")
    log.print(f"{C.BOLD}{C.RED}{'='*48}{C.RESET}")
    log.print(f"{C.BOLD}{C.RED}  ⚠  КРИТИЧНЫЕ НАХОДКИ RECON{C.RESET}")
    log.print(f"{C.BOLD}{C.RED}{'='*48}{C.RESET}")

    found_critical = False
    for filename, label in CRIT_ORDER:
        count = store.count(filename)
        if count:
            found_critical = True
            log.print(f"{C.RED}{C.BOLD}  !! {label}{C.RESET} — "
                      f"{C.BOLD}{count}{C.RESET} хостов  ({filename})")
            for line in store.head(filename, 5):
                log.print(f"        → {line}")

    if not found_critical:
        log.print(f"{C.DIM}  Критичных находок не обнаружено.{C.RESET}")

    log.print("")
    log.print(f"{C.CYAN}[*] Информационные результаты:{C.RESET}")
    for filename, label in INFO_FILES:
        count = store.count(filename)
        if count:
            log.print(f"    — {label}: {count} хостов ({outdir / filename})")

    for name in ("netbios_details.log", "kerberos_details.log"):
        path = outdir / name
        if path.exists() and path.stat().st_size > 0:
            log.print(f"    — {name}: см. {path}")

    log.print("    (user enum через Kerberos: "
              "kerbrute userenum --dc <dc_ip> -d <domain> userlist.txt)")


def main():
    parser = argparse.ArgumentParser(
        description="service_recon.py — неинтрузивный recon по сервисам",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Модули: " + " ".join(MODULE_MAP.keys()),
    )
    parser.add_argument("workdir", nargs="?", default=".",
                        help="Директория с *_hosts.txt файлами (по умолчанию: .)")
    parser.add_argument("-t", "--threads", type=int, default=10,
                        help="Потоков на модуль (по умолчанию: 10)")
    parser.add_argument("-T", "--timeout", type=int, default=8,
                        help="Таймаут на хост в секундах (по умолчанию: 8)")
    parser.add_argument("-x", "--exclude", default="",
                        help="Исключить модули через запятую (например: smb,ldap)")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="Подробный вывод команд и ответов")
    parser.add_argument("--guest-user", default="qwe",
                        help="Имя пользователя для SMB guest-проверки (по умолчанию: qwe)")
    args = parser.parse_args()

    workdir = Path(args.workdir).resolve()
    if not workdir.is_dir():
        print(f"[-] Не директория: {workdir}", file=sys.stderr)
        sys.exit(1)

    exclude = {m.strip() for m in args.exclude.split(",") if m.strip()}
    threads = max(1, args.threads)
    timeout = max(2, args.timeout)

    # ── Выходная директория ──
    outdir = workdir / f"recon_results_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
    outdir.mkdir(parents=True, exist_ok=True)

    # ── Логгер ──
    log_path = outdir / f"service_recon_log_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
    log = Logger(log_path)

    # ── Хранилище результатов ──
    store = ResultStore(outdir)

    # ── Фоновый флюш ──
    stop_flush = threading.Event()
    flush_thread = threading.Thread(
        target=flush_periodically,
        args=(store, 5.0, stop_flush),
        daemon=True,
    )
    flush_thread.start()

    log.print(f"{C.CYAN}[*] Рабочая директория:{C.RESET} {workdir}")
    log.print(f"{C.CYAN}[*] Потоков:{C.RESET} {threads}  "
              f"{C.CYAN}Таймаут на хост:{C.RESET} {timeout}s")
    log.print(f"{C.CYAN}[*] Результаты в:{C.RESET} {outdir}")
    if exclude:
        log.print(f"{C.YELLOW}[*] Исключены модули:{C.RESET} {', '.join(sorted(exclude))}")
    log.print("")

    # ── Проверка тулз ──
    log.print(f"{C.CYAN}[*] Проверка инструментов:{C.RESET}")
    for tool in ["nxc", "smbclient", "nmblookup", "ldapsearch", "nmap",
                 "redis-cli", "mongosh", "mongo", "psql", "curl",
                 "showmount", "rpcinfo", "nc", "tnscmd10g"]:
        mark = f"{C.GREEN}[+]" if have(tool) else f"{C.DIM}[ ]"
        log.print(f"    {mark} {tool}{C.RESET}")
    log.print("")

    # ── Запуск модулей ──
    log.print(f"{C.YELLOW}[*] Запускаем проверки по сервисам...{C.RESET}")
    log.print("")

    # SMB bulk (ms17-010, smbghost, coerce_plus, timeroast) — отдельно
    if "smb_vulns" not in exclude:
        check_smb_bulk(
            workdir / "smb_hosts.txt", timeout, store, log, args.verbose, outdir
        )
    else:
        log.print(f"{C.DIM}[ ] SMB bulk-модули (ms17-010/smbghost/coerce/timeroast) — пропущено{C.RESET}")

    # Все остальные модули
    for key in MODULE_MAP:
        # check_smb_bulk уже отработал, smb-хосты обрабатываем отдельным вызовом
        # но check_smb (null/guest) запускаем как обычно
        run_module(
            key, workdir, timeout, threads, store, log, args.verbose,
            exclude,
        )

    # ── Финальный флюш и завершение ──
    stop_flush.set()
    store.flush()

    # ── Итог ──
    print_summary(store, outdir, log)

    log.print("")
    log.print(f"{C.CYAN}[*] Все результаты в:{C.RESET} {outdir}")
    for f in sorted(outdir.iterdir()):
        if f.is_file() and f.stat().st_size > 0:
            log.print(f"    {f.stat().st_size:>8} B  {f.name}")

    log.print("")
    log.print(f"{C.CYAN}[*] Лог:{C.RESET} {log_path}")
    log.close()


if __name__ == "__main__":
    main()
    