#!/usr/bin/python3
# SPDX-License-Identifier: LGPL-2.1-or-later
# Copyright (C) 2026 Dénes Tornyi
"""An NBD server that behaves like a disk with a volatile write cache.

Writes are acknowledged at once but only become durable on FLUSH (or with FUA).
On a simulated power cut (the CRASH control command) every not-yet-durable atom
(a physical sector, normally the encryption sector size) independently ends up with
one of the versions written to it since the last flush, or keeps its durable content.
That is any outcome a real disk with a volatile cache may legally produce. Reads see
the newest data, as on a real disk.

So data that the guest wrote but never flushed is really lost, unlike with a plain
QEMU reset, and a missing or misordered flush in the stack under test shows up as
corruption after the "power cut".

Usage: nbd_cache_server.py <image> <nbd.sock> <control.sock> [--atom 4096]

Control socket (one line per command, one line reply):
  STATS                 -> JSON counters
  CRASH <seed> [<p>] [<max_writes>]
                        -> the power goes out: apply each pending atom with probability p
                           (default 0.5), choosing a random version; drop the rest. From then
                           on every request fails with EIO (the disk is off) until POWERON.
                           The cut happens just before the k-th write request that arrives
                           after the command (k random in 1..max_writes, default 1000), so it
                           lands in the middle of a write burst, not in the quiet moment after
                           a flush when the control command happens to be served; if no write
                           comes for 5 s, it happens then. Reply: JSON summary (with "k").
  POWERON               -> the disk works again
  FLUSH                 -> make everything pending durable (like a flush)
  IMAGE <path>          -> switch the backing image (only when no client is connected)
  QUIT
"""

import json
import os
import random
import socket
import struct
import sys
import threading

NBD_MAGIC = b"NBDMAGIC"
IHAVEOPT = 0x49484156454F5054
OPT_REPLY_MAGIC = 0x3e889045565a9
REQ_MAGIC = 0x25609513
SIMPLE_REPLY_MAGIC = 0x67446698

OPT_EXPORT_NAME, OPT_ABORT, OPT_LIST, OPT_GO, OPT_INFO = 1, 2, 3, 7, 6
REP_ACK, REP_SERVER, REP_INFO = 1, 2, 3
REP_ERR_UNSUP, REP_ERR_INVALID = (1 << 31) + 1, (1 << 31) + 3
INFO_EXPORT, INFO_BLOCK_SIZE = 0, 3

CMD_READ, CMD_WRITE, CMD_DISC, CMD_FLUSH, CMD_TRIM, CMD_WRITE_ZEROES = 0, 1, 2, 3, 4, 6
CMD_FLAG_FUA = 1
TFLAGS = 1 | 4 | 8 | 0x20 | 0x40   # HAS_FLAGS, SEND_FLUSH, SEND_FUA, SEND_TRIM, SEND_WRITE_ZEROES

EIO, EINVAL, ENOSPC = 5, 22, 28


def recv_exact(s, n):
    buf = bytearray()
    while len(buf) < n:
        b = s.recv(n - len(buf))
        if not b:
            raise ConnectionError("client closed")
        buf += b
    return bytes(buf)


class Disk:
    def __init__(self, path, atom):
        self.lock = threading.Lock()
        self.atom = atom
        self.open(path)

    def open(self, path):
        self.path = path
        self.f = open(path, "r+b", buffering=0)
        self.size = os.fstat(self.f.fileno()).st_size
        self.pending = {}      # atom index -> list of versions (bytes), oldest first
        self.off = False       # powered off by CRASH
        self.armed = None      # (seed, p, writes_left, event, result) while a CRASH waits for its write
        self.stats = {"reads": 0, "writes": 0, "fua_writes": 0, "flushes": 0, "trims": 0, "write_zeroes": 0,
                      "bytes_written": 0, "crashes": 0}

    def _durable(self, off, n):
        self.f.seek(off)
        return self.f.read(n)

    def _view_atom(self, a):
        v = self.pending.get(a)
        return v[-1] if v else self._durable(a * self.atom, self.atom)

    def read(self, off, n):
        out = bytearray(self._durable(off, n))
        first, last = off // self.atom, (off + n - 1) // self.atom
        if self.pending:
            for a in range(first, last + 1):
                v = self.pending.get(a)
                if v:
                    s = a * self.atom
                    lo, hi = max(s, off), min(s + self.atom, off + n)
                    out[lo - off:hi - off] = v[-1][lo - s:hi - s]
        return bytes(out)

    def write(self, off, data, fua):
        n = len(data)
        first, last = off // self.atom, (off + n - 1) // self.atom
        for a in range(first, last + 1):
            s = a * self.atom
            lo, hi = max(s, off), min(s + self.atom, off + n)
            if lo == s and hi == s + self.atom:
                new = data[lo - off:hi - off]
            else:
                cur = bytearray(self._view_atom(a))
                cur[lo - s:hi - s] = data[lo - off:hi - off]
                new = bytes(cur)
            if fua:
                self.f.seek(s)
                self.f.write(new)
                self.pending.pop(a, None)
            else:
                self.pending.setdefault(a, []).append(new)

    def flush(self):
        for a in sorted(self.pending):
            self.f.seek(a * self.atom)
            self.f.write(self.pending[a][-1])
        self.pending.clear()
        # No os.fsync: the image file's content *is* the durable state of the simulated disk
        # (host crashes aren't simulated), and an fsync on a busy host can block every guest
        # request for many seconds.

    def crash(self, seed, p):
        r = random.Random(seed)
        applied = dropped = older = 0
        for a in sorted(self.pending):
            versions = self.pending[a]
            if r.random() < p:
                k = r.randrange(len(versions))
                older += k != len(versions) - 1
                self.f.seek(a * self.atom)
                self.f.write(versions[k])
                applied += 1
            else:
                dropped += 1
        self.pending.clear()
        self.stats["crashes"] += 1
        self.off = True
        return {"applied": applied, "dropped": dropped, "older_version": older}


class Server:
    def __init__(self, image, sock_path, ctl_path, atom):
        self.disk = Disk(image, atom)
        self.sock_path, self.ctl_path = sock_path, ctl_path
        self.clients = 0
        self.quit = threading.Event()

    # ---- NBD ----

    def handshake(self, c):
        c.sendall(NBD_MAGIC + struct.pack(">QH", IHAVEOPT, 1 | 2))
        cflags = struct.unpack(">I", recv_exact(c, 4))[0]
        no_zeroes = bool(cflags & 2)

        def reply(opt, typ, data=b""):
            c.sendall(struct.pack(">QIII", OPT_REPLY_MAGIC, opt, typ, len(data)) + data)

        while True:
            magic, opt, ln = struct.unpack(">QII", recv_exact(c, 16))
            if magic != IHAVEOPT:
                raise ConnectionError("bad option magic")
            data = recv_exact(c, ln) if ln else b""
            if opt == OPT_EXPORT_NAME:
                c.sendall(struct.pack(">QH", self.disk.size, TFLAGS) + (b"" if no_zeroes else b"\0" * 124))
                return
            if opt in (OPT_GO, OPT_INFO):
                reply(opt, REP_INFO, struct.pack(">HQH", INFO_EXPORT, self.disk.size, TFLAGS))
                reply(opt, REP_INFO, struct.pack(">HIII", INFO_BLOCK_SIZE, 1, 4096, 32 * 1024 * 1024))
                reply(opt, REP_ACK)
                if opt == OPT_GO:
                    return
            elif opt == OPT_ABORT:
                reply(opt, REP_ACK)
                raise ConnectionError("client aborted")
            elif opt == OPT_LIST:
                name = b"disk"
                reply(opt, REP_SERVER, struct.pack(">I", len(name)) + name)
                reply(opt, REP_ACK)
            else:
                reply(opt, REP_ERR_UNSUP)

    def serve_client(self, c):
        d = self.disk
        try:
            self.handshake(c)
            while True:
                magic, flags, typ, handle, off, ln = struct.unpack(">IHHQQI", recv_exact(c, 28))
                if magic != REQ_MAGIC:
                    raise ConnectionError("bad request magic")
                payload = recv_exact(c, ln) if typ == CMD_WRITE else b""
                err, data = 0, b""
                with d.lock:
                    if d.armed and typ in (CMD_WRITE, CMD_WRITE_ZEROES, CMD_TRIM):
                        d.armed[2] -= 1
                        if d.armed[2] <= 0:
                            seed, p, _, ev, result = d.armed
                            d.armed = None
                            result.update(d.crash(seed, p))
                            ev.set()
                    if d.off and typ != CMD_DISC:
                        err = EIO
                        d.stats["failed_while_off"] = d.stats.get("failed_while_off", 0) + 1
                    elif typ in (CMD_READ, CMD_WRITE, CMD_TRIM, CMD_WRITE_ZEROES) and off + ln > d.size:
                        err = ENOSPC if typ == CMD_WRITE else EINVAL
                    elif typ == CMD_READ:
                        data = d.read(off, ln)
                        d.stats["reads"] += 1
                    elif typ == CMD_WRITE:
                        d.write(off, payload, bool(flags & CMD_FLAG_FUA))
                        d.stats["writes"] += 1
                        d.stats["bytes_written"] += ln
                        d.stats["fua_writes"] += bool(flags & CMD_FLAG_FUA)
                    elif typ == CMD_WRITE_ZEROES:
                        d.write(off, b"\0" * ln, bool(flags & CMD_FLAG_FUA))
                        d.stats["write_zeroes"] += 1
                    elif typ == CMD_TRIM:
                        # a trimmed range may read back as anything: model it as zeroes, volatile
                        d.write(off, b"\0" * ln, False)
                        d.stats["trims"] += 1
                    elif typ == CMD_FLUSH:
                        d.flush()
                        d.stats["flushes"] += 1
                    elif typ == CMD_DISC:
                        return
                    else:
                        err = EINVAL
                c.sendall(struct.pack(">IIQ", SIMPLE_REPLY_MAGIC, err, handle) + data)
        except (ConnectionError, OSError):
            pass
        finally:
            c.close()
            with d.lock:
                self.clients -= 1

    def nbd_loop(self):
        if os.path.exists(self.sock_path):
            os.unlink(self.sock_path)
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.bind(self.sock_path)
        s.listen(4)
        while not self.quit.is_set():
            c, _ = s.accept()
            with self.disk.lock:
                self.clients += 1
            threading.Thread(target=self.serve_client, args=(c,), daemon=True).start()

    # ---- control ----

    def control(self, line):
        p = line.split()
        d = self.disk
        if not p:
            return "ERR empty"
        cmd = p[0].upper()
        with d.lock:
            if cmd == "CRASH":
                seed, prob = int(p[1]), float(p[2]) if len(p) > 2 else 0.5
                k = random.Random(seed ^ 0x5eed).randint(1, int(p[3]) if len(p) > 3 else 1000)
                ev, result = threading.Event(), {"k": k}
                d.armed = [seed, prob, k, ev, result]
        if cmd == "CRASH":
            if not ev.wait(5):
                with d.lock:
                    if d.armed is not None:          # no write came: cut now
                        d.armed = None
                        result.update(d.crash(seed, prob))
                        result["k"] = "idle"
                        ev.set()
            ev.wait()
            return json.dumps(result)
        with d.lock:
            if cmd == "STATS":
                st = dict(d.stats)
                st["pending_atoms"] = len(d.pending)
                st["clients"] = self.clients
                st["image"] = d.path
                return json.dumps(st)
            if cmd == "POWERON":
                d.off = False
                return "OK"
            if cmd == "FLUSH":
                d.flush()
                return "OK"
            if cmd == "IMAGE":
                if self.clients:
                    return "ERR client connected"
                d.f.close()
                d.open(p[1])
                return "OK"
            if cmd == "QUIT":
                self.quit.set()
                return "OK"
        return "ERR unknown command"

    def ctl_loop(self):
        if os.path.exists(self.ctl_path):
            os.unlink(self.ctl_path)
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.bind(self.ctl_path)
        s.listen(4)
        while not self.quit.is_set():
            c, _ = s.accept()
            try:
                f = c.makefile("rw")
                line = f.readline()
                try:
                    resp = self.control(line)
                except Exception as e:  # report, keep serving
                    resp = f"ERR {e!r}"
                f.write(resp + "\n")
                f.flush()
            finally:
                c.close()
            if self.quit.is_set():
                os._exit(0)


def main():
    args = sys.argv[1:]
    atom = 4096
    if "--atom" in args:
        i = args.index("--atom")
        atom = int(args[i + 1])
        del args[i:i + 2]
    if len(args) != 3:
        print(__doc__)
        sys.exit(64)
    srv = Server(args[0], args[1], args[2], atom)
    threading.Thread(target=srv.nbd_loop, daemon=True).start()
    srv.ctl_loop()


if __name__ == "__main__":
    main()
