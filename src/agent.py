import ctypes as c
import glob
import hashlib
import ipaddress
import os
import os.path as path
import re
import secrets
import struct
import time

import common
from common import NODE, clean, env, get, lock, post, put, queue, sendloop, start

URL = env["VG_HUB"].rstrip("/")
KEY = env["VG_KEY"]
TRUST = set(x.strip() for x in env.get("VG_TRUST", "").split(",") if x.strip())
if (
    not (
        URL == "http://hub:9187"
        and NODE == "oracle-main"
        or re.fullmatch("https://[a-zA-Z0-9.-]+", URL)
    )
    or len(KEY) < 32
):
    raise RuntimeError("Invalid Hub or key")


def deliver(event):
    if post(URL + "/ingest", event, {"Authorization": "Bearer " + KEY}) != b"OK":
        raise ValueError("wrong endpoint")


def event(k, ip="", info="", t=None):
    t = t or int(time.time())
    with lock, common.db:
        clean()
        if k == "fail":
            if common.db.execute(
                "select 1 from cooldown where k=? and t>?", ("scan" + ip, t - 21600)
            ).fetchone():
                return
            common.db.execute("insert into fail values(?,?)", (ip, t))
            if (
                common.db.execute(
                    "select count(*) from fail where ip=? and t between ? and ?",
                    (ip, t - 21600, t),
                ).fetchone()[0]
                < 5
            ):
                return
            common.db.execute("delete from fail where ip=?", (ip,))
            k = "scan"
            info = "5 dòng lỗi trong 6 giờ"
        if k in ("scan", "ban", "health", "file"):
            tag = k + ip + ("" if ip else info)
            ttl = 21600 if k == "scan" else (60 if k == "file" else 3600)
            if common.db.execute(
                "select 1 from cooldown where k=? and t>?", (tag, t - ttl)
            ).fetchone():
                return
            common.db.execute("insert or replace into cooldown values(?,?)", (tag, t))
        queue(dict(id=secrets.token_hex(16), n=NODE, t=t, k=k, ip=ip, info=info[:240]))


def ssh(s, t):
    m = re.match(
        r"^(Accepted|Failed) (\S+) for (?:invalid user )?(\S+) from (\S+) port ", s
    )
    if m:
        status, method, user, ip = m.groups()
    else:
        q = re.match(r"^Invalid user .* from (\S+) port ", s)
        if not q:
            return
        ip = q[1]
        status = "Failed"
    try:
        ip = str(ipaddress.ip_address(ip))
    except ValueError:
        return
    if status == "Failed":
        event("fail", ip, t=t)
        return
    match = re.search(r"SHA256:[A-Za-z0-9+/]{43}=?", s[m.end() :])
    fp = match[0] if match else ""
    if method == "publickey" and fp and user + "@" + ip + "@" + fp in TRUST:
        return
    event("login", ip, user + " · " + method + " " + fp, t)


def journal(folder):
    lib = c.CDLL("libsystemd.so.0")
    j = c.c_void_p()

    def ck(x):
        if x < 0:
            raise OSError(-x, os.strerror(-x))
        return x

    ck(lib.sd_journal_open_directory(c.byref(j), os.fsencode(folder), 0))
    try:
        for name in (b"sshd", b"sshd-session", b"sshd-auth"):
            ck(lib.sd_journal_add_match(j, b"_COMM=" + name, c.c_size_t(0)))
        with lock:
            prev = get("cur")
        if prev and lib.sd_journal_seek_cursor(j, prev.encode()) >= 0:
            if (
                ck(lib.sd_journal_next(j))
                and lib.sd_journal_test_cursor(j, prev.encode()) <= 0
            ):
                lib.sd_journal_previous(j)
        else:
            ck(lib.sd_journal_seek_tail(j))
            ck(lib.sd_journal_previous(j))
        print("SSH journal OK", NODE, flush=True)
        while True:
            while ck(lib.sd_journal_next(j)):
                data = c.c_void_p()
                size = c.c_size_t()
                ts = c.c_uint64()
                if (
                    lib.sd_journal_get_data(j, b"MESSAGE", c.byref(data), c.byref(size))
                    >= 0
                ):
                    ck(lib.sd_journal_get_realtime_usec(j, c.byref(ts)))
                    ssh(
                        c.string_at(data, size.value)[8:].decode("utf8", "replace"),
                        ts.value // 1000000,
                    )
                cur = c.c_void_p()
                ck(lib.sd_journal_get_cursor(j, c.byref(cur)))
                with lock, common.db:
                    put("cur", c.string_at(cur).decode())
                c.CDLL(None).free(cur)
            ck(lib.sd_journal_wait(j, c.c_uint64(2**64 - 1)))
    finally:
        lib.sd_journal_close(j)


def watch(folder, fn, only=""):
    libc = c.CDLL(None, use_errno=True)
    fd = libc.inotify_init1(os.O_CLOEXEC)
    if fd < 0 or libc.inotify_add_watch(fd, os.fsencode(folder), 0xFCE) < 0:
        event("health", info="Không theo dõi được " + folder)
        return
    fn()
    while True:
        data = os.read(fd, 65536)
        pos = 0
        changed = False
        while pos < len(data):
            wd, mask, cookie, length = struct.unpack_from("iIII", data, pos)
            pos += 16
            name = data[pos : pos + length].split(b"\0")[0].decode(errors="ignore")
            pos += length
            if mask & 0x8000:
                event("health", info="Mất theo dõi " + folder)
                return
            if not only or name == only or mask & 0x4000:
                changed = True
        if changed:
            fn()


def bans(logdir="/logs"):
    p = logdir + "/fail2ban.log"
    first = True
    offset = 0
    ino = None

    def check():
        nonlocal first, offset, ino
        try:
            f = open(p, "rb")
        except OSError:
            if first or path.exists(p):
                event("health", info="Không đọc được fail2ban.log")
            first = False
            return
        with f:
            st = os.fstat(f.fileno())
            if first:
                offset = st.st_size
                first = False
                print("Fail2ban log OK", flush=True)
            elif st.st_ino != ino or st.st_size < offset:
                offset = 0
            ino = st.st_ino
            f.seek(offset)
            while True:
                line = f.readline(65536)
                if not line or not line.endswith(b"\n") and len(line) < 65536:
                    break
                offset = f.tell()
                m = re.search(rb"\[sshd\]\s+Ban\s+([a-fA-F0-9:.]+)", line)
                if m:
                    try:
                        ip = str(ipaddress.ip_address(m[1].decode()))
                    except ValueError:
                        continue
                    event("ban", ip, "sshd")

    watch(logdir, check, "fail2ban.log")


def filewatch(p):
    def check():
        try:
            with open(p, "rb") as f:
                h = hashlib.sha256(f.read(1048576)).hexdigest()
        except OSError:
            h = "missing"
        with lock, common.db:
            old = get(p)
            put(p, h)
            if old and old != h:
                event("file", info=path.basename(p) + " thay đổi")

    watch(p, check)


def run():
    start(lambda: sendloop(deliver))
    start(bans)
    for p in ["/host-passwd"] + glob.glob("/keys/*"):
        if path.isfile(p):
            start(lambda p=p: filewatch(p))
    folder = "/logs/journal/" + open("/machine").read().strip()
    if not any(os.access(p, os.R_OK) for p in glob.glob(folder + "/*.journal")):
        event("health", info="Không đọc được SSH journal, kiểm tra GID và volume")
        raise RuntimeError(
            "Journal missing or unreadable. Check /var/log/journal & journal group"
        )
    journal(folder)
