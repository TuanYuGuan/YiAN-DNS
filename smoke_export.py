# -*- coding: utf-8 -*-
"""打包实跑冒烟（同版本覆盖 Beta.3）：真实部署 dns-proxy jar，隔离 dataDir/端口，逐断言。"""
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import zipfile

ROOT = r"G:\Development\YiANDNS\DNS Program"
JAR = os.path.join(ROOT, "dns-proxy", "target", "dns-proxy-1.2.0-Beta.3.jar")
WORK = tempfile.mkdtemp(prefix="yiandns-smoke-export-")
DATA = os.path.join(WORK, "data")
os.makedirs(os.path.join(DATA, "zones", "default"), exist_ok=True)  # watcher 前置目录，避免“目录不存在不启动”

CONFIG = os.path.join(WORK, "config.yaml")
with io.open(CONFIG, "w", encoding="utf-8") as f:
    f.write(
        "server:\n"
        "  bindAddress: 127.0.0.1\n"
        "  udpEnabled: true\n"
        "  udpPort: 15353\n"
        "  tcpPort: 15353\n"
        "  threads: 2\n"
        "  dot:\n    enabled: false\n"
        "  doh:\n    enabled: false\n"
        "  doq:\n    enabled: false\n"
        "yianlink:\n  enabled: false\n"
        "upstreams:\n"
        "  - address: 223.5.5.5\n    protocol: UDP\n"
        "storage:\n  dataDir: " + DATA.replace("\\", "/") + "\n"
        "logging:\n  storageType: MEMORY\n  level: INFO\n"
        "web:\n  enabled: true\n  bindAddress: 127.0.0.1\n  port: 18080\n"
        "  adminUsername: admin\n  adminPassword: admin\n"
    )

BASE = "http://127.0.0.1:18080"
TOKEN = None
results = []


def check(name, cond, detail=""):
    results.append((name, bool(cond), detail))
    print(("PASS " if cond else "FAIL ") + name + ((" | " + str(detail)[:200]) if detail else ""))


def http(method, path, body=None, raw=False, token="USE"):
    req = urllib.request.Request(BASE + path, method=method)
    if token == "USE":
        req.add_header("Authorization", "Bearer " + TOKEN)
    data = None
    if body is not None:
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        if not isinstance(body, bytes):
            req.add_header("Content-Type", "application/json")
    try:
        resp = urllib.request.urlopen(req, data=data, timeout=15)
        payload = resp.read()
        try:
            parsed = None if raw else json.loads(payload.decode("utf-8"))
        except Exception:
            parsed = None
        return resp.status, dict(resp.headers), payload, parsed
    except urllib.error.HTTPError as e:
        payload = e.read()
        try:
            parsed = None if raw else json.loads(payload.decode("utf-8"))
        except Exception:
            parsed = None
        return e.code, dict(e.headers), payload, parsed


def multipart(view, filename, content):
    boundary = "----smokeBoundary123"
    head = ("--" + boundary + "\r\n"
            "Content-Disposition: form-data; name=\"file\"; filename=\"" + filename + "\"\r\n"
            "Content-Type: application/octet-stream\r\n\r\n").encode("ascii")
    tail = ("\r\n--" + boundary + "--\r\n").encode("ascii")
    return {"content_type": "multipart/form-data; boundary=" + boundary,
            "body": head + content + tail, "url": BASE + "/api/v1/zones/upload?view=" + view}


def zip_entries(b):
    with zipfile.ZipFile(io.BytesIO(b)) as zf:
        return {i.filename.replace("\\", "/"): zf.read(i.filename) for i in zf.infolist()}


def hdr(headers_dict, name):
    """urllib dict(resp.headers) 丢失大小写不敏感——统一 lower 匹配（本地图训坑，勿用直取）。"""
    for k, v in headers_dict.items():
        if k.lower() == name.lower():
            return v
    return ""


def read_stderr(pipe, buf, lock):
    for line in iter(pipe.readline, ""):
        with lock:
            buf.append(line)
    pipe.close()


proc = subprocess.Popen(
    ["java", "-jar", JAR, CONFIG],
    cwd=WORK, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    text=True, encoding="utf-8", errors="replace")
out_lines = []
lk = threading.Lock()
reader = threading.Thread(target=read_stderr, args=(proc.stdout, out_lines, lk), daemon=True)
reader.start()

ready = False
deadline = time.time() + 40
while time.time() < deadline:
    if proc.poll() is not None:
        break
    with lk:
        blob = "".join(out_lines)
    if "1.2.0-Beta.3" in blob and ("管理" in blob or "Web" in blob or "8080" in blob or "18080" in blob):
        ready = True
        break
    time.sleep(0.3)

with lk:
    banner_blob = "".join(out_lines)
print("---- 启动横幅（证据） ----")
for line in banner_blob.splitlines():
    if line.strip():
        print("  " + line)
print("--------------------------")
check("A1 横幅含版本 1.2.0-Beta.3", "1.2.0-Beta.3" in banner_blob)
check("A2 横幅代号 Marhaba", "Marhaba" in banner_blob)
check("A3 服务已就绪(进程存活+web 端口)", ready and proc.poll() is None, "ready=" + str(ready))

if ready and proc.poll() is None:
    st, h, b, j = http("POST", "/api/auth/login",
                       {"username": "admin", "password": "admin"}, token=None)
    TOKEN = (j or {}).get("token")
    check("B1 admin/admin 登录取 token", st == 200 and TOKEN, str(st))

    # Beta.2 起首登强制改密闸门（PASSWORD_CHANGE_REQUIRED）：change-password 在豁免名单，
    # 改密后当前会话旗标清除（clearPasswordChangeRequired），token 继续可用。
    st_cp, _, _, j_cp = http("POST", "/api/auth/change-password", {
        "oldPassword": "admin",
        "newPassword": "Smoke!2026pwStr",
        "confirmNewPassword": "Smoke!2026pwStr",
        "invalidateOthers": False,
    })
    check("B1b 自助改密解除强制改密闸门", st_cp == 200, str((st_cp, j_cp)))

    # 空 data/zones 时 status 依赖建区落盘，先建 default 目录并重启无需——upload/createZone 自建
    st, h, b, j = http("GET", "/api/v1/zones/status")
    check("B2 status 接口 200", st == 200)

    st, h, b, j = http("POST", "/api/v1/zones",
                       {"zoneName": "smoke.example", "view": "default", "type": "FORWARD"})
    check("C1 新建 Zone", st == 200 and (j or {}).get("ok") is True, str(j))
    st, h, b, j = http("POST", "/api/v1/zones/default/smoke.example/records",
                       {"name": "@", "type": "A", "ttl": 60, "value": "192.0.2.77"})
    check("C2 添加 apex A 记录", st == 200, str(st))

    # —— 导出 1：全量 ——
    st, h, b, j = http("GET", "/api/v1/zones/export", raw=True)
    cd = hdr(h, "Content-Disposition")
    ct = hdr(h, "Content-Type")
    entries = zip_entries(b) if st == 200 else {}
    names = sorted(entries)
    check("D1 全量导出 200 zip", st == 200 and ct == "application/zip", str(st) + "/" + ct)
    check("D2 disposition zones-all-<ts>.zip",
          re.search(r'filename="zones-all-\d{14}\.zip"', cd), cd)
    check("D3 条目含 default/smoke.example.zone 且无顶层杂项",
          "default/smoke.example.zone" in names and all("/" in n for n in names), str(names))

    # —— 导出 2：双形式一致（审核②③）——
    st2, h2, b2, _ = http("GET", "/api/v1/zones/export?view=default", raw=True)
    st3, h3, b3, _ = http("GET", "/api/v1/zones/export/default", raw=True)
    e2, e3 = zip_entries(b2) if st2 == 200 else {}, zip_entries(b3) if st3 == 200 else {}
    check("D4 query 形式与模板形式双 200", st2 == 200 and st3 == 200, str((st2, st3)))
    check("D5 双形式条目集合一致且只含 default",
          sorted(e2) == sorted(e3) and all(n.startswith("default/") for n in e2),
          str((sorted(e2), sorted(e3))))
    check("D6 双形式条目字节一致",
          all(e2[k] == e3[k] for k in e2) and e2.get("default/smoke.example.zone") ==
          entries.get("default/smoke.example.zone"))

    # —— 导出 3：单区 + 无损往返（upload 到新视图 records 全等）——
    st4, h4, b4, _ = http("GET", "/api/v1/zones/export/default/smoke.example", raw=True)
    d4 = hdr(h4, "Content-Disposition")
    check("E1 单区导出 200+attachment+文件名",
          st4 == 200 and "attachment" in d4 and 'filename="smoke.example.zone"' in d4, d4)
    exported = b4
    st5, h5, b5, j5 = http("POST", "/api/v1/zones/views", {"cidr": "10.66.0.0/16"})
    netview = "v4_10.66.0.0_16"
    check("E2 新建网段视图", st5 == 200, str(st5))
    mp = multipart(netview, "smoke.example.zone", exported)
    req = urllib.request.Request(mp["url"], data=mp["body"], method="POST")
    req.add_header("Content-Type", mp["content_type"])
    req.add_header("Authorization", "Bearer " + TOKEN)
    resp = urllib.request.urlopen(req, timeout=15)
    up_json = json.loads(resp.read().decode())
    check("E3 导出文件可直接导入新视图", resp.status == 200 and up_json.get("ok") is True, str(up_json.get("file")))
    _, _, _, ra = http("GET", "/api/v1/zones/default/smoke.example/records")
    _, _, _, rb = http("GET", "/api/v1/zones/" + netview + "/smoke.example/records")
    check("E4 往返 records 全等（含 SOA/NS 骨架）",
          ra.get("records") == rb.get("records") and len(ra.get("records")) >= 3,
          str(len(ra.get("records")) if ra else None) + "/" + str(len(rb.get("records")) if rb else None))

    # —— 非法参数/越权（后端独立校验）——
    st6, h6, b6, j6 = http("GET", "/api/v1/zones/export?v4_999.999.999.999_33&view=v4_999.999.999.999_33")
    check("F1 非法 view → 400", st6 == 400 and (j6 or {}).get("code") == "INVALID_VIEW", str((st6, (j6 or {}).get("code"))))
    st7, h7, b7, j7 = http("GET", "/api/v1/zones/export?view=%2e%2e%2f%2e%2e%2fetc")
    check("F2 query 目录穿越 → 400", st7 == 400 and (j7 or {}).get("code") == "INVALID_VIEW", str((st7, (j7 or {}).get("code"))))
    st8, h8, b8, j8 = http("GET", "/api/v1/zones/export/default/evil$zone")
    check("F3 非法 zoneName → 400", st8 == 400 and (j8 or {}).get("code") == "INVALID_ZONE", str((st8, (j8 or {}).get("code"))))
    st9, h9, b9, j9 = http("GET", "/api/v1/zones/export/default/no.such")
    check("F4 不存在区 → 404", st9 == 404 and (j9 or {}).get("code") == "ZONE_NOT_FOUND", str(st9))
    st10, h10, b10, j10 = http("GET", "/api/v1/zones/export", raw=True, token=None)
    check("F5 无 token → 401", st10 == 401, str(st10))
    leak = temp_leak = DATA in "".join([str(x) for x in (b6, b7, b8, b9)])
    check("F6 拒绝类响应不泄露 dataDir 绝对路径", not leak, "")

    # —— 只读红线：导出前后 smoke 区文件 mtime+size 不变 ——
    p_smoke = os.path.join(DATA, "zones", "default", "smoke.example.zone")
    m0 = (os.path.getmtime(p_smoke), os.path.getsize(p_smoke))
    for _ in range(3):
        http("GET", "/api/v1/zones/export", raw=True)
        http("GET", "/api/v1/zones/export/default/smoke.example", raw=True)
    m1 = (os.path.getmtime(p_smoke), os.path.getsize(p_smoke))
    check("G1 导出 3 轮后磁盘 mtime+size 不变", m0 == m1, str((m0, m1)))

    # —— DNS 热路径回归：裸 DNS 报文实测（probe_dns2 已验证口径；nslookup 本机环境怪癖弃用）——
    import socket as _sock
    import struct as _struct

    def dns_query_udp(name, qtype=1, port=15353, timeout=5.0):
        q = b"".join(bytes([len(p)]) + p.encode("ascii") for p in name.split(".")) + b"\x00"
        pkt = _struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + q + _struct.pack(">HH", qtype, 1)
        s = _sock.socket(_sock.AF_INET, _sock.SOCK_DGRAM)
        s.settimeout(timeout)
        try:
            s.sendto(pkt, ("127.0.0.1", port))
            return s.recvfrom(4096)[0]
        finally:
            s.close()

    try:
        data = dns_query_udp("smoke.example")
        rcode = data[3] & 0x0F
        anc = int.from_bytes(data[6:8], "big")
        qend = data.index(b"\x00", 12) + 5           # 0x00 + QTYPE(2) + QCLASS(2)
        ip = ".".join(str(x) for x in data[qend + 12: qend + 16])  # NAME(2)+TYPE+CLASS+TTL(4)+RDLEN(2)+RDATA
        check("H1 本地 Zone 权威应答 192.0.2.77（不经上游热路径）",
              rcode == 0 and anc >= 1 and ip == "192.0.2.77",
              "rcode=" + str(rcode) + " ancount=" + str(anc) + " ip=" + ip)
    except Exception as e:
        check("H1 本地 Zone 权威应答 192.0.2.77（不经上游热路径）", False,
              type(e).__name__ + ": " + str(e))

proc.terminate()
try:
    proc.wait(timeout=10)
except Exception:
    proc.kill()

fails = [r for r in results if not r[1]]
print("=== 冒烟结论: {}/{} PASS ===".format(len(results) - len(fails), len(results)))
sys.exit(1 if fails else 0)