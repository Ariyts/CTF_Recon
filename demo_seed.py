#!/usr/bin/env python3
"""Демо-данные: проект demo с фейковыми артефактами (для показа UI без root/тулзов)."""
import json, os
import orchestrator, pipelines, runner, store, parsers

store.init()
if store.get_project_by_name("demo"):
    p = store.get_project_by_name("demo")
    store.delete_project(p["id"])
    runner.kill_session("demo")

pl = pipelines.default_pipeline()
pid = store.create_project("demo", "10.10.10.0/24\n10.10.20.0/24", "10.10.10.1", "auto", True, pl)
p = store.get_project(pid)
outdir = orchestrator.project_dir(p)
runner.prepare_project_files(p, pl, outdir)
os.makedirs(os.path.join(outdir, "screenshots"), exist_ok=True)

open(os.path.join(outdir, "masscan.txt"), "w").write("""open tcp 22 10.10.10.5 1650000
open tcp 80 10.10.10.5 1650001
open tcp 445 10.10.10.5 1650002
open tcp 3389 10.10.10.7 1650003
open tcp 443 10.10.10.7 1650004
open tcp 8443 10.10.10.7 1650005
open tcp 6379 10.10.10.9 1650006
open tcp 8080 10.10.20.12 1650007
open tcp 21 10.10.20.12 1650008
open tcp 9200 10.10.20.14 1650009
open tcp 5900 10.10.20.14 1650010
""")
open(os.path.join(outdir, "nmap_ping.gnmap"), "w").write(
 "Host: 10.10.10.5 ()\tStatus: Up\nHost: 10.10.20.12 ()\tStatus: Up\n")
open(os.path.join(outdir, "nmap_top.xml"), "w").write("""<?xml version="1.0"?><nmaprun>
<host><address addr="10.10.10.5" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="7.2p2"/></port>
<port protocol="tcp" portid="80"><state state="open"/><service name="http" product="Apache httpd" version="2.4.49"/></port>
<port protocol="tcp" portid="445"><state state="open"/><service name="microsoft-ds" product="Samba"/></port>
</ports><hostscript><script id="smb-os-discovery" output="OS: Windows Server 2008 R2"/></hostscript></host>
<host><address addr="10.10.10.7" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="3389"><state state="open"/><service name="ms-wbt-server" product="Microsoft Terminal Services"/></port>
<port protocol="tcp" portid="8443"><state state="open"/><service name="https-alt"/></port>
</ports></host></nmaprun>""")
open(os.path.join(outdir, "webRecon.jsonl"), "w").write("\n".join(json.dumps(x) for x in [
 {"url":"http://10.10.10.5","status_code":200,"title":"ACME Corp — Intranet","tech":["Apache","PHP","jQuery"],
  "webserver":"Apache/2.4.49","host":"10.10.10.5","port":80,"favicon":"f8a1c2d3"},
 {"url":"https://10.10.10.7:8443","status_code":401,"title":"vCenter Login","tech":["VMware","nginx"],
  "webserver":"nginx","host":"10.10.10.7","port":8443},
 {"url":"http://10.10.20.12:8080","status_code":403,"title":"Jenkins","tech":["Jenkins","Java"],
  "webserver":"Jetty","host":"10.10.20.12","port":8080},
 {"url":"http://10.10.20.14:9200","status_code":200,"title":"You Know, for Search","tech":["Elasticsearch"],
  "webserver":"","host":"10.10.20.14","port":9200},
]))
open(os.path.join(outdir, "webLive.txt"), "w").write(
 "http://10.10.10.5\tweb\nhttps://10.10.10.7:8443\tadmin\nhttp://10.10.20.12:8080\tweb\nhttp://10.10.20.14:9200\tadmin\n")

# сервисные результаты
svc = {"redis_unauth/10.10.10.9_6379.out":"PONG\n# Server\nredis_version:5.0.7\n",
       "smb_ms17_010/10.10.10.5_445.out":"[+] 10.10.10.5    MS17-010     VULNERABLE\n",
       "smb_null/10.10.10.5_445.out":"[+] WORKGROUP\\10.10.10.5\\qwe\n  Disk\\n",
       "ftp_anon/10.10.20.12_21.out":"|_ftp-anon: Anonymous FTP login allowed (FTP code 230)\n",
       "elastic_unauth/10.10.20.14_9200.out":'{"name":"node-1","cluster_name":"prod-logs","version":{"number":"7.10.2"}}',
       "vnc_noauth/10.10.20.14_5900.out":"5900/tcp open vnc\n| vnc-info: Security types: None (2)\n|_  Authentication: No Authentication\n",
       "rdp_nla/10.10.10.7_3389.out":"3389/tcp open ms-wbt-server\n| rdp-enum-encryption:\n|   Security layer: RDP (0)\n"}
for rel, txt in svc.items():
    d = os.path.join(outdir, "service", os.path.dirname(rel))
    os.makedirs(d, exist_ok=True)
    open(os.path.join(d, os.path.basename(rel)), "w").write(txt)

# responder
open(runner.stage_paths(outdir, "responder")[0], "w").write("""
[+] Listening for events...
[HTTP] NTLMv2 Hash     : FRONTIER\\svc_backup::FRONTIER:a1b2c3d4e5f60718:0A1B2C3D4E5F60718293A4B5C6D7E8F9:0101000000000000abcd
[SMB] Cleartext        : administrator      Summer2024!
[LDAP] NTLMv1 Hash     : CORP\\helpdesk::CORP:1122334455667788:99887766554433221100AABBCCDDEEFF:1122334455667788
""")

store.stage_set(pid, "masscan", status="running"); open(runner.stage_paths(outdir,"masscan")[1],"w").write("0")
store.stage_set(pid, "nmap_ping", status="running"); open(runner.stage_paths(outdir,"nmap_ping")[1],"w").write("0")
orchestrator.check_rc_files(p)
orchestrator.run_stage(p, "merge")
store.stage_set(pid, "nmap_top", status="running"); open(runner.stage_paths(outdir,"nmap_top")[1],"w").write("0")
orchestrator.check_rc_files(p)
store.stage_set(pid, "web", status="running"); open(runner.stage_paths(outdir,"web")[1],"w").write("0")
orchestrator.check_rc_files(p)
store.stage_set(pid, "service", status="running"); open(runner.stage_paths(outdir,"service")[1],"w").write("0")
orchestrator.check_rc_files(p)
store.stage_set(pid, "nmap_all", status="running"); pobj = store.get_project(pid)
open(runner.stage_paths(outdir,"nmap_all")[1],"w").write("0")   # якобы упал -> не создаём rc
os.remove(runner.stage_paths(outdir,"nmap_all")[1])
store.stage_set(pid, "responder", status="running")
orchestrator.collect_responder(p)
open(runner.stage_paths(outdir,"masscan")[0], "w").write(
 "[*] masscan: 10 адресов в scope, rate 1500\n[+] найдено 12 открытых портов на 5 хостах\n[+] live_hosts.txt: 5 хостов\n")
open(runner.stage_paths(outdir,"nmap_all")[0], "w").write("[*] Nmap all-ports: 65535 портов x 5 хостов...\n")
print(f"[+] демо готов: project id={pid}, находок: {sum(store.finding_counts(pid).values())}")
