#!/usr/bin/env python3
"""netns_tunnel.py <ghostlane-engine binary>

The engine serves the system's tunnel on Linux: what the programs of the
machine send into an interface goes through its core. Needs root (it makes
network namespaces and the interface); the engine runs as the user who called
sudo (SUDO_UID), or as nobody, and has no right of its own.

Two namespaces joined by a veth pair:

  client  out0 10.231.0.2/24 and fd31::2/64, the way out;
          tun0, a tun left to the engine's user: every socket that is not
          bound goes into it (`ip rule pref 1000 lookup 51820`).
  world   w0 10.231.0.1/24 and fd31::1/64, and on its loopback 10.232.0.30
          and fd32::30: an HTTP server that gives and takes, and a server
          that sends datagrams back.

The engine is given a `freedom` outbound, `bind` to out0 and `tunnel` tun0:

  1. it is ready before there is an interface, and takes it when it comes;
  2. programs that know of no proxy fetch, send and talk in datagrams, over
     IPv4 and IPv6, with the interface's MTU and larger; the world sees out0;
  3. an interface somebody else has is waited for, and that is said once;
  4. an interface that goes is given up at once, its connections end, and the
     next of the name is taken;
  5. when the engine ends, the interface stays, and nothing leaves past it;
  6. a core half with no `tun` inbound is refused.

Leaves with 0 when every case passes. Needs iproute2 and Python 3.9.
"""

import hashlib
import json
import os
import queue
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

WORLD, WORLD6 = "10.232.0.30", "fd32::30"
OUT, OUT6 = "10.231.0.2", "fd31::2"
HTTP, ECHO = 80, 5353
LARGE = 48 << 20
SOON = 20


def pattern(size):
    block = hashlib.sha512(b"tunnel").digest() * 1024
    return (block * (size // len(block) + 1))[:size]


# In the world.

def exact(conn, size):
    data = bytearray()
    while len(data) < size:
        more = conn.recv(min(1 << 20, size - len(data)))
        if not more:
            raise EOFError
        data += more
    return bytes(data)


def answer(conn, peer, seen):
    """GET n: n bytes. PUT n: takes n bytes and says their hash. HOLD: silence."""
    with conn:
        line = bytearray()
        while not line.endswith(b"\n"):
            line += exact(conn, 1)
        verb, size = line.split()
        with open(seen, "a") as log:
            log.write("%s %s\n" % (peer, verb.decode()))
        if verb == b"GET":
            conn.sendall(pattern(int(size)))
        elif verb == b"PUT":
            conn.sendall(hashlib.sha256(exact(conn, int(size))).hexdigest().encode())
        else:
            conn.sendall(b"held")
            try:
                conn.recv(1)
            except ConnectionError:
                pass
            with open(seen, "a") as log:
                log.write("%s LEFT\n" % peer)


def world(seen):
    def listen(family, address):
        server = socket.create_server((address, HTTP), family=family, backlog=64)
        while True:
            conn, peer = server.accept()
            threading.Thread(target=answer, args=(conn, peer[0], seen), daemon=True).start()

    def echo(family, address):
        server = socket.socket(family, socket.SOCK_DGRAM)
        server.bind((address, ECHO))
        while True:
            data, peer = server.recvfrom(65536)
            server.sendto(data, peer)

    for run in (listen, echo):
        for family, address in ((socket.AF_INET, WORLD), (socket.AF_INET6, WORLD6)):
            threading.Thread(target=run, args=(family, address), daemon=True).start()
    print("ready", flush=True)
    sys.stdin.read()


# A program of the client's, which knows of no proxy.

def ask(address, line, timeout=30):
    conn = socket.create_connection((address, HTTP), timeout=timeout)
    conn.sendall(line)
    return conn


def fetch(address, size):
    with ask(address, b"GET %d\n" % size) as conn:
        return exact(conn, size) == pattern(size) and conn.recv(1) == b""


def send(address, size):
    data = pattern(size)
    with ask(address, b"PUT %d\n" % size) as conn:
        conn.sendall(data)
        return exact(conn, 64).decode() == hashlib.sha256(data).hexdigest()


def program(what):
    if what == "all":
        for address in (WORLD, WORLD6):
            assert fetch(address, 1), "one byte from " + address
            assert fetch(address, LARGE), "a download from " + address
            assert send(address, LARGE), "an upload to " + address
            many = [threading.Thread(target=lambda: done.append(fetch(address, 1 << 20))) for _ in range(40)]
            done = []
            for one in many:
                one.start()
            for one in many:
                one.join()
            assert done == [True] * 40, "forty at once from %s: %s" % (address, done)
            family = socket.AF_INET6 if ":" in address else socket.AF_INET
            with socket.socket(family, socket.SOCK_DGRAM) as conn:
                conn.settimeout(5)
                for size in (1, 1200, 1472, 5000):
                    data = pattern(size)
                    # A datagram may be lost, also here.
                    for _ in range(5):
                        conn.sendto(data, (address, ECHO))
                        try:
                            back, sender = conn.recvfrom(65536)
                        except socket.timeout:
                            continue
                        assert back == data and sender[:2] == (address, ECHO), "a datagram of %d" % size
                        break
                    else:
                        raise AssertionError("no answer to a datagram of %d to %s" % (size, address))
    elif what == "one":
        assert fetch(WORLD, 100000), "a fetch"
    elif what == "held":
        with ask(WORLD, b"HOLD 0\n") as conn:
            assert exact(conn, 4) == b"held"
            print("held", flush=True)
            sys.stdin.read()
    elif what == "nobody":
        try:
            ask(WORLD, b"GET 1\n", timeout=3).close()
        except OSError:
            return
        raise AssertionError("something answered")
    elif what == "take":
        # Has the interface as another program would.
        import fcntl
        import struct
        tun = os.open("/dev/net/tun", os.O_RDWR)
        fcntl.ioctl(tun, 0x400454CA, struct.pack("16sH22x", b"tun0", 0x1001))
        print("taken", flush=True)
        sys.stdin.read()


# The two namespaces and the engine.

class Engine:
    def __init__(self, stage, session):
        path = os.path.join(stage.scratch, "session.json")
        with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as out:
            json.dump(session, out)
        os.chown(path, stage.uid, stage.gid)
        self.child = stage.start(stage.client, [stage.engine, "run", "--session", path], user=True)
        self.lines, self.seen = queue.Queue(), []
        stage.engines.append(self)
        threading.Thread(target=self.read, daemon=True).start()

    def read(self):
        for line in self.child.stdout:
            self.lines.put(json.loads(line))
        self.lines.put(None)

    def until(self, within=SOON, **wanted):
        end = time.monotonic() + within
        while True:
            try:
                event = self.lines.get(timeout=max(0.01, end - time.monotonic()))
            except queue.Empty:
                raise AssertionError("no %s in %s s; so far: %s" % (wanted, within, self.seen)) from None
            assert event is not None, "the engine is gone; it said %s" % self.seen
            self.seen.append(event)
            if all(event.get(name) == value for name, value in wanted.items()):
                return event

    def end(self):
        self.child.stdin.close()
        self.until(within=5, event="ended", reason="stdin_closed")
        assert self.child.wait(5) == 0


class Stage:
    def __init__(self, engine):
        self.uid = int(os.environ.get("SUDO_UID", "65534")) or 65534
        self.gid = int(os.environ.get("SUDO_GID", "65534")) or 65534
        self.client, self.world = "glt-client-%d" % os.getpid(), "glt-world-%d" % os.getpid()
        self.scratch = tempfile.mkdtemp(prefix="gle-tunnel.")
        os.chmod(self.scratch, 0o711)
        self.engine = os.path.join(self.scratch, "ghostlane-engine")
        shutil.copy(engine, self.engine)
        os.chmod(self.engine, 0o755)
        self.script = os.path.join(self.scratch, "netns_tunnel.py")
        shutil.copy(__file__, self.script)
        os.chmod(self.script, 0o644)
        self.seen = os.path.join(self.scratch, "seen")
        open(self.seen, "w").close()
        self.children, self.engines = [], []

    def start(self, namespace, command, user=False):
        # setpriv is not everywhere: Python gives the rights up itself.
        rights = [sys.executable, "-I", "-c", USER, str(self.uid), str(self.gid)] if user else []
        child = subprocess.Popen(["ip", "netns", "exec", namespace] + rights + command,
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.children.append(child)
        return child

    def ip(self, *words, namespace=None):
        subprocess.run(["ip"] + (["-n", namespace] if namespace else []) + list(words), check=True)

    def interface(self):
        """The tunnel's interface, as whoever has the right to makes it."""
        self.ip("tuntap", "add", "dev", "tun0", "mode", "tun", "user", str(self.uid), namespace=self.client)
        self.ip("addr", "add", "10.0.88.88/32", "dev", "tun0", namespace=self.client)
        self.ip("addr", "add", "fd88::88/128", "dev", "tun0", "nodad", namespace=self.client)
        self.ip("link", "set", "tun0", "mtu", "1500", "up", namespace=self.client)
        for family in ("-4", "-6"):
            self.ip(family, "route", "add", "default", "dev", "tun0", "table", "51820", namespace=self.client)

    def lay(self):
        for name in (self.client, self.world):
            self.ip("netns", "add", name)
            # The way back to the world's addresses is the tunnel, and its
            # answers come by out0: a strict look at that would drop them.
            subprocess.run(["ip", "netns", "exec", name, "sysctl", "-qw", "net.ipv4.conf.all.rp_filter=0",
                            "net.ipv4.conf.default.rp_filter=0"], check=True)
            self.ip("link", "set", "lo", "up", namespace=name)
        self.ip("link", "add", "out0", "netns", self.client, "type", "veth", "peer", "name", "w0", "netns", self.world)
        for name, device, address, address6 in (
            (self.client, "out0", OUT + "/24", OUT6 + "/64"),
            (self.world, "w0", "10.231.0.1/24", "fd31::1/64"),
        ):
            self.ip("addr", "add", address, "dev", device, namespace=name)
            self.ip("addr", "add", address6, "dev", device, "nodad", namespace=name)
            self.ip("link", "set", device, "up", namespace=name)
        self.ip("addr", "add", WORLD + "/32", "dev", "lo", namespace=self.world)
        self.ip("addr", "add", WORLD6 + "/128", "dev", "lo", "nodad", namespace=self.world)
        self.ip("route", "add", "default", "via", "10.231.0.1", "dev", "out0", namespace=self.client)
        self.ip("-6", "route", "add", "default", "via", "fd31::1", "dev", "out0", namespace=self.client)
        for family in ("-4", "-6"):
            self.ip(family, "rule", "add", "pref", "1000", "lookup", "51820", namespace=self.client)
        child = self.start(self.world, [sys.executable, "-I", self.script, "--world", self.seen])
        assert child.stdout.readline() == "ready\n"

    def program(self, what):
        return self.start(self.client, [sys.executable, "-I", self.script, "--program", what])

    def works(self, what):
        child = self.program(what)
        assert child.wait(120) == 0, "a program of the client's failed: " + what

    def came(self, what=("GET", "PUT", "HOLD")):
        """Whom the world saw, one for each thing that was asked of it."""
        with open(self.seen) as log:
            return [line.split()[0] for line in log if line.split()[1] in what]

    def clear(self):
        for child in self.children:
            if child.poll() is None:
                child.kill()
                child.wait()
        for name in (self.client, self.world):
            subprocess.run(["ip", "netns", "del", name], stderr=subprocess.DEVNULL)
        shutil.rmtree(self.scratch, ignore_errors=True)


USER = (
    "import os, sys; os.setgroups([]); os.setgid(int(sys.argv[2])); os.setuid(int(sys.argv[1])); "
    "os.execv(sys.argv[3], sys.argv[3:])"
)


def session(inbounds):
    return {
        "version": 1,
        "core": {"log": {"loglevel": "warning"}, "inbounds": inbounds, "outbounds": [{"protocol": "freedom", "tag": "direct"}]},
        "bind": {"interface": "out0"},
        "tunnel": {"interface": "tun0"},
    }


def cases(stage):
    stage.lay()
    engine = Engine(stage, session([{"tag": "in", "protocol": "tun"}]))
    engine.until(event="ready")
    yield "1. ready before there is an interface"
    stage.interface()
    engine.until(event="tunnel", interface="tun0", taken=True)
    yield "1. the interface is taken when it comes"

    stage.works("all")
    came = stage.came()
    assert set(came) == {OUT, OUT6}, "the world saw %s" % set(came)
    yield "2. programs talk through it: %d connections, IPv4 and IPv6, datagrams" % len(came)

    held = stage.program("held")
    assert held.stdout.readline() == "held\n"
    began = time.monotonic()
    stage.ip("link", "del", "tun0", namespace=stage.client)
    engine.until(within=5, event="tunnel", taken=False)
    given_up = time.monotonic() - began
    while not stage.came(["LEFT"]):
        assert time.monotonic() - began < SOON, "a connection outlived its interface"
        time.sleep(0.02)
    held.stdin.close()
    yield "4. an interface that goes is given up after %.2f s, its connections with it" % given_up

    stage.interface()
    engine.until(event="tunnel", taken=True)
    stage.works("one")
    yield "4. the next of the name is taken and carries"

    engine.end()
    before = len(stage.came())
    stage.ip("link", "show", "tun0", namespace=stage.client)
    stage.works("nobody")
    assert len(stage.came()) == before, "something left past the interface"
    yield "5. the interface outlives the engine, and nothing leaves past it"

    other = stage.start(stage.client, [sys.executable, "-I", stage.script, "--program", "take"], user=True)
    assert other.stdout.readline() == "taken\n"
    engine = Engine(stage, session([{"tag": "in", "protocol": "tun"}]))
    line = engine.until(event="log", source="engine", level="warning")["line"]
    assert "tun0 cannot be taken" in line, line
    time.sleep(1)
    other.stdin.close()
    engine.until(event="tunnel", taken=True)
    said = [event for event in engine.seen if event["event"] == "log" and event["source"] == "engine" and "cannot be taken" in event["line"]]
    assert len(said) == 1, said
    stage.works("one")
    engine.end()
    yield "3. an interface somebody has is waited for: " + line

    engine = Engine(stage, session([{"tag": "in", "protocol": "socks", "listen": "127.0.0.1", "port": 0}]))
    last = engine.until(event="ended", code="config")
    assert "`tun` inbound" in last["message"], last
    yield "6. " + last["message"]


def main():
    if len(sys.argv) == 3 and sys.argv[1] == "--world":
        return world(sys.argv[2])
    if len(sys.argv) == 3 and sys.argv[1] == "--program":
        return program(sys.argv[2])
    if len(sys.argv) != 2 or not os.access(sys.argv[1], os.X_OK):
        sys.exit("usage: netns_tunnel.py <ghostlane-engine binary>")
    if os.geteuid() != 0:
        sys.exit("netns_tunnel.py needs root: it makes network namespaces")
    stage = Stage(sys.argv[1])
    try:
        for case in cases(stage):
            print("ok: " + case, flush=True)
    except AssertionError:
        for engine in stage.engines:
            while not engine.lines.empty():
                engine.seen.append(engine.lines.get())
            print("the engine said:", *engine.seen, sep="\n  ", flush=True)
        raise
    finally:
        stage.clear()
    print("the engine serves the system's tunnel")


if __name__ == "__main__":
    main()
