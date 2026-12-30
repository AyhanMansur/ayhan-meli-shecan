#!/usr/bin/env python3
"""Xray config liveness tester.

For each config line it builds a minimal xray client, launches `xray` on a
local loopback SOCKS port, then tries to fetch a test URL through it with a
short timeout. A config is "working" if that outbound test succeeds.

Designed to run on a GitHub Actions runner (off Railway). It dials the real
proxy servers, which is why it must NOT run on a shared host.

Usage:
    python3 xray_test.py configs.txt working_configs.txt [concurrency] [timeout_s]
"""
import json
import base64
import os
import shutil
import signal
import socket
import html
import subprocess
import sys
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor

XRAY = os.environ.get("XRAY_BIN", "xray")
TEST_URL = "https://www.gstatic.com/generate_204"  # tiny, fast


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def parse_q(q):
    return dict(urllib.parse.parse_qsl(q, keep_blank_values=True))


def _tls_settings(sec, q):
    if sec == "tls":
        return {"serverName": q.get("sni") or q.get("host") or ""}
    if sec == "reality":
        ts = {
            "serverName": q.get("sni", ""),
            "realitySettings": {
                "publicKey": q.get("pbk", ""),
                "shortId": q.get("sid", "00"),
                "fingerprint": q.get("fp", "chrome"),
            },
        }
        if "spx" in q:
            ts["realitySettings"]["spiderX"] = q["spx"]
        return ts
    return {}


def build_outbound(link):
    scheme = link.split("://", 1)[0].lower()
    body = link.split("://", 1)[1]
    if "#" in body:
        body = body.split("#", 1)[0]
    hostport, _, q = body.partition("?")
    host, _, port = hostport.rpartition(":")
    qd = parse_q(q)
    port = int(port) if port.isdigit() else 443

    if scheme == "ss":
        userinfo = urllib.parse.unquote(body.split("@", 1)[0])
        method, _, password = userinfo.partition(":")
        return {"tag": "out", "protocol": "shadowsocks", "server": host,
                "port": port, "method": method, "password": password, "network": "tcp"}

    if scheme == "ssr":
        raw = base64.urlsafe_b64decode(body + "===")
        parts = raw.decode().split("&")
        m, pw, sh, sp, proto = parts[0], parts[1], parts[2], int(parts[3]), parts[4]
        return {"tag": "out", "protocol": "shadowsocks", "server": sh, "port": sp,
                "method": m, "password": pw, "network": proto}

    if scheme == "vless":
        uuid = body.split("@", 1)[0]
        enc = qd.get("encryption", "none")
        flow = qd.get("flow", "")
        net = qd.get("type", "tcp")
        sec = qd.get("security", "none")
        users = [{"id": uuid, "encryption": enc}]
        if flow:
            users[0]["flow"] = flow
        out = {"tag": "out", "protocol": "vless", "server": host, "port": port,
               "settings": {"vnext": [{"address": host, "port": port, "users": users}]},
               "streamSettings": {"network": net, "security": sec}}
        if sec in ("tls", "reality"):
            out["streamSettings"]["tlsSettings"] = _tls_settings(sec, qd)
        return out

    if scheme == "trojan":
        pwd = body.split("@", 1)[0]
        sec = qd.get("security", "tls")
        out = {"tag": "out", "protocol": "trojan", "server": host, "port": port,
               "settings": {"server": host, "password": pwd},
               "streamSettings": {"network": qd.get("type", "tcp"), "security": sec}}
        if sec in ("tls", "reality"):
            out["streamSettings"]["tlsSettings"] = _tls_settings(sec, qd)
        return out

    if scheme == "vmess":
        d = json.loads(base64.urlsafe_b64decode(body + "==="))
        out = {"tag": "out", "protocol": "vmess", "server": host, "port": port,
               "settings": {"vnext": [{"address": host, "port": port,
                                        "users": [{"id": d["id"],
                                                   "alterId": int(d.get("aid", 0)),
                                                   "security": "auto", "level": 0}]}]},
               "streamSettings": {"network": d.get("net", "tcp"), "security": d.get("type", "none")}}
        if d.get("type") in ("tls", "reality"):
            out["streamSettings"]["tlsSettings"] = {"serverName": d.get("ps", host)}
        return out

    if scheme in ("hysteria", "hysteria2"):
        out = {"tag": "out", "protocol": scheme, "server": host, "port": port,
               "settings": {"password": qd.get("password", "")},
               "streamSettings": {"network": "udp", "security": qd.get("security", "tls"),
                                   "tlsSettings": {"serverName": qd.get("sni") or host}}}
        return out

    if scheme == "tuic":
        tok = body.split("@", 1)[0]
        out = {"tag": "out", "protocol": "tuic", "server": host, "port": port,
               "settings": {"uuid": tok, "password": qd.get("password", "")},
               "streamSettings": {"network": "udp"}}
        return out

    if scheme in ("socks", "socks5", "socks4"):
        return {"tag": "out", "protocol": "freedom"}

    raise ValueError(f"unsupported scheme: {scheme}")


def test_one(link, timeout):
    link = html.unescape(link).strip()
    try:
        outbound = build_outbound(link)
    except Exception:
        return False
    port = free_port()
    cfg = {
        "log": {"loglevel": "error"},
        "inbound": [{"tag": "in", "protocol": "socks", "listen": "127.0.0.1", "port": port}],
        "outbound": outbound,
    }
    cfg_path = f"/tmp/xray_{os.getpid()}_{int(time.time() * 1000)}.json"
    with open(cfg_path, "w") as f:
        json.dump(cfg, f)
    proc = None
    try:
        proc = subprocess.Popen([XRAY, "run", "-c", cfg_path],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(0.6)
        if proc.poll() is not None:
            return False
        ok = subprocess.run(
            ["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}",
             "--connect-timeout", "3", "-m", str(timeout),
             "-x", f"socks5h://127.0.0.1:{port}", TEST_URL],
            capture_output=True, text=True, timeout=timeout + 5,
        )
        return ok.returncode == 0 and ok.stdout.strip() in ("204", "301", "302")
    except Exception:
        return False
    finally:
        if proc:
            try:
                proc.send_signal(signal.SIGINT)
                proc.wait(timeout=2)
            except Exception:
                proc.kill()
        try:
            os.remove(cfg_path)
        except Exception:
            pass


def main():
    src = sys.argv[1]
    dst = sys.argv[2] if len(sys.argv) > 2 else "working_configs.txt"
    concurrency = int(sys.argv[3]) if len(sys.argv) > 3 else 5
    timeout = float(sys.argv[4]) if len(sys.argv) > 4 else 6.0

    with open(src, encoding="utf-8") as f:
        lines = [html.unescape(l).strip() for l in f if l.strip() and "://" in l]
        # strip trailing #name tag before testing
        lines = [l.split("#", 1)[0] for l in lines]

    results = {}

    def work(link):
        ok = test_one(link, timeout)
        results[link] = ok
        print(f"  [{'OK ' if ok else 'bad'}] {link[:70]}")
        return link, ok

    print(f"Testing {len(lines)} configs (concurrency={concurrency}) ...")
    with ThreadPoolExecutor(max_workers=concurrency) as pool:
        list(pool.map(work, lines))

    working = [l for l, ok in results.items() if ok]
    with open(dst, "w", encoding="utf-8") as f:
        f.write("\n".join(working) + ("\n" if working else ""))
    print(f"\nWorking: {len(working)} / {len(lines)} -> {dst}")


if __name__ == "__main__":
    main()
