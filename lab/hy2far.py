#!/usr/bin/env python3
"""Two builds of the core in turns over a far Hysteria2 line (two network namespaces, netem). Prints medians. Synthetic keys only."""
import json, os, socket, statistics, subprocess, sys, threading, time, hashlib, ssl

BUILDS, ROUNDS = {}, 3
SRV, CLI = "10.77.0.1", "10.77.0.2"
WORK = "/tmp/hy2far"
os.makedirs(WORK, exist_ok=True)


def sh(line, check=True):
    return subprocess.run(line, shell=True, check=check, capture_output=True, text=True).stdout


def web():
    """In the far namespace: /small answers 1 KiB, /big never ends."""
    s = socket.create_server(("0.0.0.0", 8080), backlog=256)

    def one(c):
        with c:
            try:
                data = b""
                while b"\r\n\r\n" not in data:
                    got = c.recv(4096)
                    if not got:
                        return
                    data += got
                if data.startswith(b"GET /big"):
                    c.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n")
                    block = b"\0" * 65536
                    while True:
                        c.sendall(block)
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 1024\r\nConnection: close\r\n\r\n" + b"x" * 1024)
            except OSError:
                pass
    while True:
        c, _ = s.accept()
        threading.Thread(target=one, args=(c,), daemon=True).start()


def dial(path):
    c = socket.create_connection(("127.0.0.1", 10808), timeout=15)
    c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    c.sendall(b"\x05\x01\x00")
    c.recv(2)
    c.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(SRV) + (8080).to_bytes(2, "big"))
    if c.recv(10)[1] != 0:
        raise OSError("refused")
    c.sendall(b"GET /" + path + b" HTTP/1.1\r\nHost: far\r\n\r\n")
    return c


def first_bytes(count, gap=0.05):
    out = []
    for _ in range(count):
        t = time.monotonic()
        with dial(b"small") as c:
            c.recv(1)
            out.append((time.monotonic() - t) * 1000)
        time.sleep(gap)
    return out


class Downloads:
    def __init__(self, n):
        self.bytes, self.stop = 0, False
        self.threads = [threading.Thread(target=self.one, daemon=True) for _ in range(n)]
        for t in self.threads:
            t.start()

    def one(self):
        with dial(b"big") as c:
            while not self.stop:
                got = c.recv(262144)
                if not got:
                    return
                self.bytes += len(got)

    def end(self):
        self.stop = True
        for t in self.threads:
            t.join(5)


def client(binary):
    with open(WORK + "/cert.pem") as f:
        pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(f.read())).hexdigest()
    conf = {"log": {"loglevel": "error"},
            "inbounds": [{"listen": "127.0.0.1", "port": 10808, "protocol": "socks", "settings": {"udp": False}}],
            "outbounds": [{"protocol": "hysteria", "settings": {"version": 2, "address": SRV, "port": 4433},
                           "streamSettings": {"network": "hysteria", "security": "tls",
                                              "tlsSettings": {"serverName": "far.example", "pinnedPeerCertSha256": pin},
                                              "hysteriaSettings": {"version": 2, "auth": "lab"}}}]}
    with open(WORK + "/client.json", "w") as f:
        json.dump(conf, f)
    log = open(WORK + "/client.log", "ab")
    p = subprocess.Popen([binary, "run", "-config", WORK + "/client.json"], stdout=log, stderr=log)
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", 10808), timeout=1).close()
            break
        except OSError:
            time.sleep(0.1)
    first_bytes(3)
    return p


def peak(p):
    for row in open("/proc/%d/status" % p.pid):
        if row.startswith("VmHWM"):
            return int(row.split()[1]) / 1024


def line(rtt, rate, loss):
    for ns, dev in (("far", "f0"), ("near", "n0")):
        sh("ip netns exec %s tc qdisc replace dev %s root netem delay %gms rate %dmbit loss %g%% limit 4000" % (ns, dev, rtt / 2, rate, loss))


def main():
    sh("ip netns del far; ip netns del near", check=False)
    sh("ip netns add far && ip netns add near && ip link add f0 netns far type veth peer name n0 netns near")
    for ns, dev, ip in (("far", "f0", SRV), ("near", "n0", CLI)):
        sh("ip -n %s addr add %s/24 dev %s && ip -n %s link set %s up && ip -n %s link set lo up" % (ns, ip, dev, ns, dev, ns))
        sh("ip netns exec %s ethtool -K %s gso off gro off tso off" % (ns, dev), check=False)
    sh("openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=far.example -addext subjectAltName=DNS:far.example -keyout %s/key.pem -out %s/cert.pem" % (WORK, WORK))
    with open(WORK + "/server.json", "w") as f:
        json.dump({"listen": SRV + ":4433", "tls": {"cert": WORK + "/cert.pem", "key": WORK + "/key.pem"},
                   "auth": {"type": "password", "password": "lab"}}, f)
    far = [subprocess.Popen(["ip", "netns", "exec", "far", sys.argv[3], "server", "-c", WORK + "/server.json"], stdout=open(WORK + "/server.log", "w"), stderr=subprocess.STDOUT),
           subprocess.Popen(["ip", "netns", "exec", "far", sys.executable, "-I", os.path.abspath(__file__), "web"])]
    time.sleep(2)
    try:
        subprocess.run(["ip", "netns", "exec", "near", sys.executable, "-I", os.path.abspath(__file__), "near"] + sys.argv[1:], check=True)
    finally:
        for p in far:
            p.terminate()


def near():
    names = list(BUILDS)
    for title, rtt, rate, loss in (("40 ms, 200 Mbit/s", 40, 200, 0), ("80 ms, 100 Mbit/s", 80, 100, 0), ("120 ms, 100 Mbit/s, 0.5% loss", 120, 100, 0.5), ("80 ms again", 80, 100, 0)):
        line(rtt, rate, loss)
        seen = {n: {"new": [], "busy": [], "mbit": [], "peak": []} for n in names}
        for r in range(ROUNDS):
            for n in names if r % 2 == 0 else names[::-1]:
                p = client(BUILDS[n])
                try:
                    seen[n]["new"].append(statistics.median(first_bytes(40)))
                    d = Downloads(6)
                    time.sleep(3)
                    at, t = d.bytes, time.monotonic()
                    time.sleep(12)
                    seen[n]["mbit"].append((d.bytes - at) * 8 / 1e6 / (time.monotonic() - t))
                    seen[n]["busy"].append(statistics.median(first_bytes(20, 0.2)))
                    d.end()
                    seen[n]["peak"].append(peak(p))
                finally:
                    p.terminate()
                    p.wait()
                time.sleep(0.5)
        print("RESULT", title)
        for what, unit in (("new", "a new connection to its first byte, ms"), ("busy", "the same beside six downloads, ms"), ("mbit", "those downloads, Mbit/s"), ("peak", "peak memory, MB")):
            print("RESULT   %-44s %s" % (unit, "   ".join("%s %.1f (%s)" % (n, statistics.median(seen[n][what]), " ".join("%.1f" % x for x in seen[n][what])) for n in names)), flush=True)


if sys.argv[1] == "web":
    web()
elif sys.argv[1] == "near":
    BUILDS = {"before": sys.argv[2], "after": sys.argv[3]}
    ROUNDS = int(sys.argv[5]) if len(sys.argv) > 5 else 3
    near()
else:
    main()
