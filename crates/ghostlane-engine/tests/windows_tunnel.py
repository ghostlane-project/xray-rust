#!/usr/bin/env python3
"""windows_tunnel.py <ghostlane-engine.exe, with wintun.dll beside it>

The engine serves the system's tunnel on Windows: what the programs of the
machine send into an interface goes through its core. Needs an administrator.

One run of the program makes the interface GhostlaneTest and keeps it, and the
script lays routes for 203.0.113.0/24 and 2001:db8:113::/48 into it. Another
run serves it with a `freedom` outbound that sends everything to the script's
own servers on the loopback:

  1. it is ready before there is an interface, and takes it when it comes;
  2. programs that know of no proxy fetch, send and talk in datagrams, over
     IPv4 and IPv6, at each of two MTUs;
  3. when the engine ends, the interface and its routes stay, nothing gets
     through, and the next engine takes the interface;
  4. an interface that goes is given up.

Prints how fast a download and an upload went and what the engine's processor
time was: a look and not a measurement, as the script itself is most of the
work. Leaves with 0 when every case passes.
"""

import ctypes
import hashlib
import json
import os
import queue
import socket
import subprocess
import sys
import tempfile
import threading
import time

NAME = "GhostlaneTest"
OUTSIDE, OUTSIDE6 = "203.0.113.7", "2001:db8:113::7"
OWN, OWN6 = "10.99.0.1", "fd99::1"
LARGE = 256 << 20
PIECE = 1 << 20
SOON = 30


def exact(conn, size):
    data = bytearray()
    while len(data) < size:
        more = conn.recv(min(PIECE, size - len(data)))
        if not more:
            raise EOFError
        data += more
    return bytes(data)


def pattern(size):
    block = hashlib.sha512(b"tunnel").digest() * 1024
    return (block * (size // len(block) + 1))[:size]


def answer(conn):
    """GET n: n bytes. PUT n: takes n bytes and says their hash."""
    try:
        with conn:
            line = bytearray()
            while not line.endswith(b"\n"):
                line += exact(conn, 1)
            verb, size = line.split()
            if verb == b"GET":
                data = memoryview(pattern(int(size)))
                for at in range(0, len(data), PIECE):
                    conn.sendall(data[at:at + PIECE])
            else:
                conn.sendall(hashlib.sha256(exact(conn, int(size))).hexdigest().encode())
    except (EOFError, OSError):
        pass


def servers():
    """A server for connections and one for datagrams, on one port."""
    for _ in range(50):
        taker = socket.create_server(("127.0.0.1", 0), backlog=128)
        port = taker.getsockname()[1]
        echo = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            echo.bind(("127.0.0.1", port))
        except OSError:
            taker.close()
            echo.close()
            continue
        break

    def take():
        while True:
            conn, _ = taker.accept()
            threading.Thread(target=answer, args=(conn,), daemon=True).start()

    def back():
        while True:
            try:
                data, peer = echo.recvfrom(65536)
                echo.sendto(data, peer)
            except ConnectionResetError:  # An earlier answer met a closed port.
                pass

    for run in (take, back):
        threading.Thread(target=run, daemon=True).start()
    return port


class Program:
    """A run of the engine's program."""

    def __init__(self, engine, command, given, scratch):
        path = os.path.join(scratch, command + ".json")
        with open(path, "w") as out:
            json.dump(dict(given, version=1), out)
        self.child = subprocess.Popen([engine, command, "--session", path], stdin=subprocess.PIPE,
                                      stdout=subprocess.PIPE, text=True)
        self.lines, self.seen = queue.Queue(), []
        ALL.append(self)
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
            assert event is not None, "the program is gone; it said %s" % self.seen
            self.seen.append(event)
            if all(event.get(name) == value for name, value in wanted.items()):
                return event

    def worked(self):
        """Its processor time so far, in seconds."""
        times = [ctypes.c_uint64() for _ in range(4)]
        ctypes.windll.kernel32.GetProcessTimes(ctypes.c_void_p(int(self.child._handle)), *map(ctypes.byref, times))
        return (times[2].value + times[3].value) / 1e7

    def end(self):
        self.child.stdin.close()
        self.until(within=5, event="ended", reason="stdin_closed")
        assert self.child.wait(5) == 0


ALL = []


def netsh(*words):
    done = subprocess.run(["netsh", "interface"] + list(words), capture_output=True, text=True)
    assert done.returncode == 0, "netsh %s: %s" % (" ".join(words), done.stdout + done.stderr)


def interface(engine, mtu, scratch):
    made = Program(engine, "interface", {"interface": NAME, "mtu": mtu, "addresses": [OWN, OWN6]}, scratch)
    made.until(event="ready")
    netsh("ipv4", "add", "route", "203.0.113.0/24", NAME, "store=active")
    netsh("ipv6", "add", "route", "2001:db8:113::/48", NAME, "store=active")
    return made


def connect(address, timeout=SOON):
    conn = socket.create_connection((address, 443), timeout=timeout)
    conn.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
    return conn


def fetch(address, size):
    with connect(address) as conn:
        conn.sendall(b"GET %d\n" % size)
        return exact(conn, size) == pattern(size)


def send(address, size):
    data = pattern(size)
    with connect(address) as conn:
        conn.sendall(b"PUT %d\n" % size)
        conn.sendall(data)
        return exact(conn, 64).decode() == hashlib.sha256(data).hexdigest()


def timed(engine, what, address, size):
    began, before = time.monotonic(), engine.worked()
    assert what(address, size), "%s %d with %s" % (what.__name__, size, address)
    took, cost = time.monotonic() - began, engine.worked() - before
    return "%s %.2f Gbit/s, the engine %.2f s/GB" % (what.__name__, size * 8 / took / 1e9, cost / size * 1e9)


def programs(engine):
    for address in (OUTSIDE, OUTSIDE6):
        assert fetch(address, 1), "one byte from " + address
        done = []
        many = [threading.Thread(target=lambda: done.append(fetch(address, 1 << 20))) for _ in range(40)]
        for one in many:
            one.start()
        for one in many:
            one.join()
        assert done == [True] * 40, "forty at once with %s: %s" % (address, done)
        with socket.socket(socket.AF_INET6 if ":" in address else socket.AF_INET, socket.SOCK_DGRAM) as conn:
            conn.settimeout(3)
            for size in (1, 1200, 1472, 5000):
                data = pattern(size)
                for _ in range(5):  # A datagram may be lost.
                    conn.sendto(data, (address, 53))
                    try:
                        back, sender = conn.recvfrom(65536)
                    except socket.timeout:
                        continue
                    assert back == data and sender[:2] == (address, 53), "a datagram of %d" % size
                    break
                else:
                    raise AssertionError("no answer to a datagram of %d to %s" % (size, address))
    return ", ".join(timed(engine, what, OUTSIDE, LARGE) for what in (fetch, send))


def cases(program, scratch):
    port = servers()
    session = {
        "core": {
            "log": {"loglevel": "warning"},
            "inbounds": [{"tag": "in", "protocol": "tun"}],
            "outbounds": [{"protocol": "freedom", "settings": {"redirect": "127.0.0.1:%d" % port}}],
        },
        "tunnel": {"interface": NAME},
    }
    engine = Program(program, "run", session, scratch)
    engine.until(event="ready")
    for mtu in (65535, 1500):
        made = interface(program, mtu, scratch)
        engine.until(event="tunnel", interface=NAME, taken=True)
        yield "1. the interface is taken when it comes, MTU %d" % mtu
        yield "2. programs talk through it, MTU %d: %s" % (mtu, programs(engine))
        if mtu == 1500:
            engine.end()
            try:
                connect(OUTSIDE, timeout=3).close()
            except OSError:
                pass
            else:
                raise AssertionError("something answered with no engine there")
            engine = Program(program, "run", session, scratch)
            engine.until(event="tunnel", taken=True)
            assert fetch(OUTSIDE, 1 << 20)
            yield "3. the interface outlives an engine, and the next one takes it"
        began = time.monotonic()
        made.end()
        engine.until(event="tunnel", taken=False)
        yield "4. an interface that goes is given up after %.2f s" % (time.monotonic() - began)
    engine.end()


def main():
    if len(sys.argv) != 2 or not os.path.isfile(sys.argv[1]):
        sys.exit(__doc__)
    try:
        for case in cases(os.path.abspath(sys.argv[1]), tempfile.mkdtemp(prefix="gle-tunnel.")):
            print("ok: " + case, flush=True)
    except AssertionError:
        for one in ALL:
            while not one.lines.empty():
                one.seen.append(one.lines.get())
            print("a program said:", *one.seen, sep="\n  ", flush=True)
        raise
    finally:
        for one in ALL:
            if one.child.poll() is None:
                one.child.kill()
    print("the engine serves the system's tunnel")


if __name__ == "__main__":
    main()
