import base64, json, os, re, subprocess, tempfile, time, urllib.request
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse, parse_qs, unquote

TEST_URL = "http://cp.cloudflare.com/generate_204"
WORKERS = 20
BASE_PORT = 20000

def fetch(url):
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        data = urllib.request.urlopen(req, timeout=30).read().decode("utf-8", "ignore")
    except Exception as e:
        print("fetch failed", url, e)
        return []
    if "://" not in data:  # base64 subscription
        try:
            data = base64.b64decode(data + "=" * (-len(data) % 4)).decode("utf-8", "ignore")
        except Exception:
            return []
    return re.findall(r"(?:vless|vmess)://[^\s\"'<>]+", data)

def b64json(s):
    return json.loads(base64.b64decode(s + "=" * (-len(s) % 4)))

def stream(net, sec, host, sni, path, fp, alpn=None, reality=None, service=""):
    s = {"network": net, "security": sec}
    if sec == "tls":
        s["tlsSettings"] = {"serverName": sni or host, "fingerprint": fp or "chrome",
                            "allowInsecure": True}
        if alpn:
            s["tlsSettings"]["alpn"] = alpn.split(",")
    elif sec == "reality":
        s["realitySettings"] = reality
    if net == "ws":
        s["wsSettings"] = {"path": path or "/", "headers": {"Host": host or sni or ""}}
    elif net == "grpc":
        s["grpcSettings"] = {"serviceName": service}
    elif net in ("httpupgrade",):
        s["httpupgradeSettings"] = {"path": path or "/", "host": host or ""}
    return s

def to_outbound(link):
    if link.startswith("vless://"):
        u = urlparse(link)
        q = {k: unquote(v[0]) for k, v in parse_qs(u.query).items()}
        sec = q.get("security", "none")
        reality = {"serverName": q.get("sni", ""), "fingerprint": q.get("fp", "chrome"),
                   "publicKey": q.get("pbk", ""), "shortId": q.get("sid", ""),
                   "spiderX": q.get("spx", "")} if sec == "reality" else None
        st = stream(q.get("type", "tcp"), sec, q.get("host"), q.get("sni"), q.get("path"),
                    q.get("fp"), q.get("alpn"), reality, q.get("serviceName", ""))
        return {"protocol": "vless", "settings": {"vnext": [{
            "address": u.hostname, "port": u.port,
            "users": [{"id": u.username, "encryption": q.get("encryption", "none"),
                       "flow": q.get("flow", "")}]}]}, "streamSettings": st}
    if link.startswith("vmess://"):
        j = b64json(link[8:])
        sec = "tls" if j.get("tls") == "tls" else "none"
        st = stream(j.get("net", "tcp"), sec, j.get("host"), j.get("sni"), j.get("path"),
                    j.get("fp"), j.get("alpn"), None, j.get("path", ""))
        return {"protocol": "vmess", "settings": {"vnext": [{
            "address": j["add"], "port": int(j["port"]),
            "users": [{"id": j["id"], "alterId": int(j.get("aid", 0)),
                       "security": j.get("scy", "auto")}]}]}, "streamSettings": st}
    raise ValueError("unsupported")

def test(args):
    idx, link = args
    port = BASE_PORT + idx
    try:
        cfg = {"log": {"loglevel": "none"},
               "inbounds": [{"listen": "127.0.0.1", "port": port, "protocol": "socks",
                             "settings": {"udp": False}}],
               "outbounds": [to_outbound(link)]}
    except Exception:
        return None
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        json.dump(cfg, f)
        path = f.name
    p = subprocess.Popen(["./xray", "run", "-c", path],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(1.5)
        r = subprocess.run(["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}",
                            "--max-time", "10", "-x", f"socks5h://127.0.0.1:{port}", TEST_URL],
                           capture_output=True, text=True)
        return link if r.stdout.strip() == "204" else None
    finally:
        p.terminate()
        try: p.wait(5)
        except Exception: p.kill()
        os.unlink(path)

def main():
    links = set()
    for url in open("sources.txt").read().split():
        links.update(fetch(url))
    links = sorted(links)
    print("candidates:", len(links))

    with ThreadPoolExecutor(WORKERS) as ex:
        results = list(ex.map(test, enumerate(links)))
    working = [r for r in results if r]
    print("working:", len(working))

    if working:  # don't wipe the file if everything failed (e.g. network issue)
        open("working.txt", "w").write("\n".join(working) + "\n")
        open("working_sub.txt", "w").write(
            base64.b64encode("\n".join(working).encode()).decode())

if __name__ == "__main__":
    main()
