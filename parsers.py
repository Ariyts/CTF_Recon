"""Парсеры артефактов: nmap XML, masscan -oL, gnmap, httpx JSON, выводы проверок."""

import base64
import json
import os
import re
import xml.etree.ElementTree as ET

IPV4_RE = re.compile(r"^(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$")


def _read(path):
    try:
        with open(path, "r", errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def _write(path, lines):
    with open(path, "w") as f:
        f.write("\n".join(lines) + ("\n" if lines else ""))


# ------------------------------------------------------- masscan ----

def parse_masscan_live(raw_path, outdir):
    """masscan -oL: `open tcp 445 10.0.0.5 1650...` -> live hosts + per-service + url-файлы.

    Возвращает список IP и (обновив/создав) файлы в outdir по правилам split.
    """
    pairs = []  # (ip, port)
    for line in _read(raw_path).splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[0] == "open" and parts[2].isdigit():
            ip = parts[3]
            if IPV4_RE.match(ip):
                pairs.append((ip, int(parts[2])))
    ips = sorted({ip for ip, _ in pairs})
    os.makedirs(outdir, exist_ok=True)
    return ips, pairs


def split_masscan(outdir, pairs, split_spec):
    """Разложить пары (ip, port) по файлам согласно спецификации стадии masscan."""
    ips = sorted({ip for ip, _ in pairs})
    _write(os.path.join(outdir, "live_hosts.txt"), ips)

    files = split_spec.get("files") or {}
    for fname, ports in files.items():
        ports = {int(p) for p in ports}
        sel = sorted({ip for ip, p in pairs if p in ports})
        _write(os.path.join(outdir, fname), sel)

    for fname, spec in (split_spec.get("url_files") or {}).items():
        ports = {int(p) for p in spec.get("ports", [])}
        https_ports = {int(p) for p in spec.get("https_ports", [])}
        urls = set()
        for ip, p in pairs:
            if p not in ports:
                continue
            proto = "https" if p in https_ports else "http"
            urls.add(f"{proto}://{ip}:{p}")
        _write(os.path.join(outdir, fname), sorted(urls))

    # пустые файлы убираем, как в оригинальном скрипте
    for fname in list(files.keys()) + list((split_spec.get("url_files") or {}).keys()):
        p = os.path.join(outdir, fname)
        if os.path.exists(p) and os.path.getsize(p) == 0:
            os.remove(p)
    return ips


def parse_gnmap_up(path):
    ips = []
    for line in _read(path).splitlines():
        if "Status: Up" in line:
            m = re.search(r"Host:\s+(\S+)", line)
            if m:
                ips.append(m.group(1))
    return sorted(set(ips))


def merge_live(outdir, sources):
    all_ips = set()
    for name in sources:
        for line in _read(os.path.join(outdir, name)).splitlines():
            ip = line.strip()
            if IPV4_RE.match(ip):
                all_ips.add(ip)
    dest = os.path.join(outdir, "all_live_hosts.txt")
    _write(dest, sorted(all_ips))
    return sorted(all_ips)


# --------------------------------------------------------- nmap ----

def parse_nmap_xml(path, source):
    """Плоский dict по хостам из -oX."""
    hosts = {}
    if not os.path.exists(path):
        return hosts
    try:
        tree = ET.parse(path)
    except ET.ParseError:
        return hosts
    root = tree.getroot()
    for h in root.findall("host"):
        addr = None
        for a in h.findall("address"):
            if a.get("addrtype") in ("ipv4", "ipv6"):
                addr = a.get("addr")
                break
        if not addr:
            continue
        rec = hosts.setdefault(addr, {"ip": addr, "ports": {}, "scripts": [], "sources": []})
        if source not in rec["sources"]:
            rec["sources"].append(source)
        for p in h.findall("./ports/port"):
            portid = p.get("portid")
            state = p.find("state")
            if state is None or state.get("state") != "open":
                continue
            svc = p.find("service")
            rec["ports"][portid] = {
                "port": int(portid),
                "proto": p.get("protocol"),
                "service": svc.get("name", "") if svc is not None else "",
                "product": svc.get("product", "") if svc is not None else "",
                "version": svc.get("version", "") if svc is not None else "",
                "source": source,
            }
            for sc in p.findall("script"):
                rec["scripts"].append({
                    "id": sc.get("id"), "port": int(portid),
                    "output": (sc.get("output") or "")[:4000], "source": source})
        for sc in h.findall("hostscript/script"):
            rec["scripts"].append({
                "id": sc.get("id"), "port": None,
                "output": (sc.get("output") or "")[:4000], "source": source})
    return hosts


def update_hosts_json(outdir, new_hosts):
    path = os.path.join(outdir, "hosts.json")
    data = {}
    if os.path.exists(path):
        try:
            with open(path) as f:
                data = json.load(f)
        except (json.JSONDecodeError, OSError):
            data = {}
    for ip, rec in new_hosts.items():
        cur = data.setdefault(ip, {"ip": ip, "ports": {}, "scripts": [], "sources": [], "web": []})
        cur["ports"].update(rec.get("ports", {}))
        cur["scripts"].extend(rec.get("scripts", []))
        for s in rec.get("sources", []):
            if s not in cur["sources"]:
                cur["sources"].append(s)
    with open(path, "w") as f:
        json.dump(data, f, ensure_ascii=False, indent=1)
    return data


def add_masscan_hosts_json(outdir, ips, pairs):
    path = os.path.join(outdir, "hosts.json")
    data = {}
    if os.path.exists(path):
        try:
            with open(path) as f:
                data = json.load(f)
        except (json.JSONDecodeError, OSError):
            data = {}
    by_ip = {}
    for ip, p in pairs:
        by_ip.setdefault(ip, set()).add(p)
    for ip in ips:
        rec = data.setdefault(ip, {"ip": ip, "ports": {}, "scripts": [], "sources": [], "web": []})
        if "masscan" not in rec["sources"]:
            rec["sources"].append("masscan")
        for p in by_ip.get(ip, ()):
            rec["ports"].setdefault(str(p), {"port": p, "proto": "tcp", "service": "",
                                             "product": "", "version": "", "source": "masscan"})
    with open(path, "w") as f:
        json.dump(data, f, ensure_ascii=False, indent=1)
    return data


# ---------------------------------------------------------- web ----

def parse_web(outdir):
    """httpx jsonl + webLive.txt -> web_results.json."""
    entries = {}
    for source in ("webRecon.jsonl",):
        p = os.path.join(outdir, source)
        for line in _read(p).splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            url = obj.get("url") or obj.get("input")
            if not url:
                continue
            rec = entries.setdefault(url, {"url": url, "tags": set()})
            rec["status"] = obj.get("status_code")
            rec["title"] = obj.get("title") or ""
            tech = obj.get("tech") or []
            rec["tech"] = tech if isinstance(tech, list) else [tech]
            rec["webserver"] = obj.get("webserver") or ""
            rec["favicon"] = obj.get("favicon") or obj.get("favicon_md5") or ""
            rec["cname"] = obj.get("cname") or ""
            if obj.get("host"):
                rec["host"] = obj["host"]
                rec["port"] = obj.get("port")
        # теги из webLive.txt (web/admin)
        live = os.path.join(outdir, "webLive.txt")
        for line in _read(live).splitlines():
            parts = line.split("\t")
            if not parts:
                continue
            url = parts[0].strip()
            if not url:
                continue
            rec = entries.setdefault(url, {"url": url, "tags": set()})
            if len(parts) > 1 and parts[1].strip():
                rec["tags"].add(parts[1].strip())
    # httpx на входе получает https://x (без :443), а в _live.txt пишется https://x:443 —
    # склеиваем такие пары в одну запись
    merged = {}
    for url, rec in entries.items():
        key = re.sub(r":(443|80)$", "", url)
        if key in merged:
            tgt = merged[key]
            tgt["tags"].update(rec.get("tags") or set())
            for f in ("status", "title", "tech", "webserver", "favicon", "cname", "host", "port"):
                if rec.get(f) and not tgt.get(f):
                    tgt[f] = rec[f]
        else:
            merged[key] = dict(rec)
            merged[key]["url"] = key
            merged[key]["tags"] = set(rec.get("tags") or [])
    out = []
    for url, rec in merged.items():
        rec = dict(rec)
        rec["tags"] = sorted(rec.get("tags") or [])
        rec["url"] = url
        if "host" not in rec:
            m = re.match(r"https?://([^/:]+)", url)
            rec["host"] = m.group(1) if m else ""
        out.append(rec)
    with open(os.path.join(outdir, "web_results.json"), "w") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)
    return out


# ----------------------------------------------- сервисные проверки ----

def _rule_match(rule, text):
    """Вернуть (matched, detail) для правила разбора."""
    kind = rule.get("kind", "count")
    regex = rule.get("regex")
    if kind == "capture":
        if not regex:
            return False, ""
        m = re.search(regex, text, re.MULTILINE if "(?m)" not in regex else 0)
        if not m:
            return False, ""
        try:
            val = m.group(int(rule.get("group", 1) or 1))
        except (IndexError, ValueError):
            val = m.group(0)
        return True, (val or "").strip()[:300]
    # count
    if regex:
        hits = [ln for ln in text.splitlines() if re.search(regex, ln)]
        if len(hits) >= int(rule.get("min", 1)):
            return True, "\n".join(hits[:5])[:600]
        return False, ""
    # без regex: непустой вывод
    stripped = text.strip()
    if len(stripped) >= int(rule.get("min_chars", 3)):
        return True, stripped.splitlines()[0][:300] if stripped else ""
    return False, ""


def parse_service_results(outdir, pipeline):
    """Разобрать результаты всех проверок по правилам из pipeline.

    Возвращает список находок (dict) для записи в БД.
    """
    findings = []
    checks = [c for c in (pipeline.get("service_checks") or []) if c.get("enabled", True)]
    base = os.path.join(outdir, "service")
    for chk in checks:
        d = os.path.join(base, chk["key"])
        if not os.path.isdir(d):
            continue
        for fname in sorted(os.listdir(d)):
            if not fname.endswith(".out"):
                continue
            m = re.match(r"(.+)_(\d+)\.out$", fname)
            if not m:
                continue
            ip, port = m.group(1), int(m.group(2))
            text = _read(os.path.join(d, fname))
            for rule in (chk.get("parse") or []):
                ok, detail = _rule_match(rule, text)
                if not ok:
                    continue
                title = rule.get("title") or chk.get("name", chk["key"])
                findings.append({
                    "severity": rule.get("severity") or chk.get("severity_default", "medium"),
                    "source": "service",
                    "host": ip, "port": port,
                    "service": chk.get("service", ""),
                    "title": title,
                    "detail": detail,
                    "cmd": chk.get("cmd", ""),
                    "evidence": text[:1500],
                    "dedup": f"service|{chk['key']}|{ip}|{port}|{title}",
                })
                break  # одно правило на файл — достаточно
    return findings


def parse_responder_log(log_text):
    """Хэши и cleartext-креды из лога responder."""
    out = []
    seen = set()
    for m in re.finditer(r"(\S+::[^:\s]*:[0-9a-fA-F]{16}:[0-9a-fA-F]{32}:[0-9a-fA-F]+)", log_text):
        h = m.group(1)
        if h not in seen:
            seen.add(h)
            out.append({"kind": "hash", "value": h, "severity": "high",
                        "title": "NTLMv2 hash", "note": "hashcat -m 5600"})
    for m in re.finditer(r"\[(HTTP|SMB|SQL|FTP|POP3|IMAP|LDAP)\]\s+Cleartext\s*:\s*(\S+)\s+(\S+)", log_text):
        out.append({"kind": "cleartext", "value": f"{m.group(2)}:{m.group(3)}",
                    "host": m.group(2), "severity": "critical",
                    "title": "Cleartext-креды", "note": ""})
    return out


def parse_window_check(outdir, chk_key, check_spec):
    """Разбор результата проверки, запущенной в своём окне."""
    d = os.path.join(outdir, "service", chk_key)
    if not os.path.isdir(d):
        return []
    findings = []
    for fname in sorted(os.listdir(d)):
        if not fname.endswith(".out"):
            continue
        m = re.match(r"(.+)_(\d+)\.out$", fname)
        if not m:
            continue
        ip, port = m.group(1), int(m.group(2))
        text = _read(os.path.join(d, fname))
        for rule in (check_spec.get("parse") or []):
            ok, detail = _rule_match(rule, text)
            if ok:
                title = rule.get("title") or check_spec.get("name", chk_key)
                findings.append({
                    "severity": rule.get("severity") or check_spec.get("severity_default", "medium"),
                    "source": f"check:{chk_key}", "host": ip, "port": port,
                    "service": check_spec.get("service", ""), "title": title,
                    "detail": detail, "cmd": check_spec.get("cmd", ""),
                    "evidence": text[:1500],
                    "dedup": f"check:{chk_key}|{ip}|{port}|{title}",
                })
                break
    return findings


def parse_service_results_jsonl(outdir):
    """Разбор results.jsonl (для проверок в отдельных окнах не нужен, но полезен для отладки)."""
    rows = []
    p = os.path.join(outdir, "service_results.jsonl")
    for line in _read(p).splitlines():
        if not line.startswith("@@RECON|"):
            continue
        parts = line[len("@@RECON|"):].rstrip("@").split("|")
        if len(parts) < 6:
            continue
        chk, ip, port, svc, rc, b64 = parts[:6]
        try:
            out = base64.b64decode(b64).decode("utf-8", errors="replace")
        except Exception:
            out = ""
        rows.append({"check": chk, "ip": ip, "port": port, "service": svc, "rc": rc, "output": out})
    return rows
