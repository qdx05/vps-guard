import ctypes as c
import glob
import hashlib
import ipaddress
import os
import re
import secrets
import struct
import time
from os import path

import common
from common import NODE, clean, env, get, lock, post, put, queue, sendloop, start

URL = env["VG_HUB"].rstrip("/")
KEY = env["VG_KEY"]
LIMIT = int(env.get("VG_SCAN_LIMIT") or "5")
WINDOW = int(env.get("VG_SCAN_HOURS") or "6")
if not (2 <= LIMIT <= 100 and 1 <= WINDOW <= 6):
    raise ValueError("VG_SCAN_LIMIT 2..100, VG_SCAN_HOURS 1..6")
SPAN = WINDOW * 3600
TRUST = {x.strip() for x in env.get("VG_TRUST", "").split(",") if x.strip()}
if (
    not (
        URL == "http://hub:9187"
        and NODE == "oracle-main"
        or re.fullmatch("https://[a-zA-Z0-9.-]+", URL)
    )
    or NODE not in ("oracle-main", "dev-vm", "quynhdx")
    or not common.valid_key(KEY)
):
    raise RuntimeError("Invalid Hub or key")


def deliver(event):
    if post(URL + "/ingest", event, {"Authorization": "Bearer " + KEY}) != b"OK":
        raise ValueError("wrong endpoint")


def event(k, ip="", info="", t=None):
    with lock, common.db:
        record(k, ip, info, t)


def record(k, ip="", info="", t=None):
    t = t or int(time.time())
    clean()
    if k == "fail":
        if common.db.execute(
            "select 1 from cooldown where k=? and t>?", ("scan" + ip, t - SPAN)
        ).fetchone():
            return
        common.db.execute("insert into fail values(?,?)", (ip, t))
        if (
            common.db.execute(
                "select count(*) from fail where ip=? and t between ? and ?",
                (ip, t - SPAN, t),
            ).fetchone()[0]
            < LIMIT
        ):
            return
        common.db.execute("delete from fail where ip=?", (ip,))
        k = "scan"
        info = f"{LIMIT} dòng lỗi trong {WINDOW} giờ"
    if k in ("scan", "ban", "health", "file"):
        tag = k + ip + ("" if ip else info)
        ttl = SPAN if k == "scan" else (60 if k == "file" else 3600)
        if common.db.execute(
            "select 1 from cooldown where k=? and t>?", (tag, t - ttl)
        ).fetchone():
            return
        common.db.execute("insert or replace into cooldown values(?,?)", (tag, t))
    queue(dict(id=secrets.token_hex(16), n=NODE, t=t, k=k, ip=ip, info=info[:240]))


def ssh(s, t, emit=event):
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
        emit("fail", ip, t=t)
        return
    match = re.search(r"(?<!\S)SHA256:[A-Za-z0-9+/]{43}=?(?!\S)", s[m.end() :])
    fp = match[0] if match else ""
    if method == "publickey" and fp and user + "@" + ip + "@" + fp in TRUST:
        with lock:
            local = emit is event and not common.db.in_transaction
            clean()
            common.db.execute(
                "insert into local_log values(?,?)", (t, user + "@" + ip + "@" + fp)
            )
            common.db.execute(
                "delete from local_log where rowid <= (select max(rowid)-1000 from local_log)"
            )
            if local:
                common.db.commit()
        return
    emit("login", ip, user + " · " + method + " " + fp, t)


def journal(folder):
    lib = c.CDLL("libsystemd.so.0")
    libc = c.CDLL(None)
    libc.free.restype = None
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
        if prev:
            # If vacuum removed the record, resume at the closest available entry.
            ck(lib.sd_journal_seek_cursor(j, prev.encode()))
            if ck(lib.sd_journal_next(j)) and not ck(
                lib.sd_journal_test_cursor(j, prev.encode())
            ):
                ck(lib.sd_journal_previous(j))
                event("health", info="Không còn mốc SSH đã lưu, kiểm tra journal")
        else:
            ck(lib.sd_journal_seek_tail(j))
            if ck(lib.sd_journal_previous(j)):
                cur = c.c_void_p()
                ck(lib.sd_journal_get_cursor(j, c.byref(cur)))
                try:
                    with lock, common.db:
                        put("cur", c.string_at(cur).decode())
                finally:
                    libc.free(cur)
        print("SSH journal OK", NODE, flush=True)
        while True:
            while ck(lib.sd_journal_next(j)):
                data = c.c_void_p()
                size = c.c_size_t()
                ts = c.c_uint64()
                message = None
                if (
                    lib.sd_journal_get_data(j, b"MESSAGE", c.byref(data), c.byref(size))
                    >= 0
                ):
                    ck(lib.sd_journal_get_realtime_usec(j, c.byref(ts)))
                    message = c.string_at(data, size.value)[8:].decode(
                        "utf8", "replace"
                    )
                cur = c.c_void_p()
                ck(lib.sd_journal_get_cursor(j, c.byref(cur)))
                try:
                    # Commit the cursor and the event together, including on replay.
                    with lock, common.db:
                        if message:
                            ssh(message, ts.value // 1000000, record)
                        put("cur", c.string_at(cur).decode())
                finally:
                    libc.free(cur)
            ck(lib.sd_journal_wait(j, c.c_uint64(2**64 - 1)))
    finally:
        lib.sd_journal_close(j)


def watch(folder, fn, only=""):
    libc = c.CDLL(None, use_errno=True)
    fd = libc.inotify_init1(os.O_CLOEXEC)
    if fd < 0 or libc.inotify_add_watch(fd, os.fsencode(folder), 0xFCE) < 0:
        if fd >= 0:
            os.close(fd)
        event("health", info="Không theo dõi được " + folder)
        return
    fn()
    while True:
        data = os.read(fd, 65536)
        pos = 0
        changed = False
        while pos < len(data):
            _, mask, _, length = struct.unpack_from("iIII", data, pos)
            pos += 16
            name = data[pos : pos + length].split(b"\0")[0].decode(errors="ignore")
            pos += length
            if mask & 0x8000:
                os.close(fd)
                event("health", info="Mất theo dõi " + folder)
                return
            if mask & 0x4000:
                event("health", info="Tràn hàng chờ inotify: " + folder)
            if not only or name == only or mask & 0x4000:
                changed = True
        if changed:
            fn()


def read_bans(f, ino, offset):
    f.seek(offset)
    while True:
        line = f.readline(65536)
        if not line or (not line.endswith(b"\n") and len(line) < 65536):
            break
        offset = f.tell()
        match = re.search(rb"\[sshd\]\s+Ban\s+([a-fA-F0-9:.]+)", line)
        if not match:
            continue
        try:
            ip = str(ipaddress.ip_address(match[1].decode()))
        except ValueError:
            continue
        with lock, common.db:
            record("ban", ip, "sshd")
            put("ban_cursor", f"{ino}:{offset}")
    with lock, common.db:
        cursor = f"{ino}:{offset}"
        if get("ban_cursor") != cursor:
            put("ban_cursor", cursor)
    return offset


def bans(logdir="/logs"):
    p = logdir + "/fail2ban.log"
    with lock:
        saved = get("ban_cursor")
    ino, offset = map(int, saved.split(":")) if saved else (None, 0)
    first = True

    def check():
        nonlocal first, offset, ino
        try:
            with open(p, "rb") as current:
                st = os.fstat(current.fileno())
                if first and not saved:
                    offset = st.st_size
                elif ino is not None and ino != st.st_ino:
                    # Recover a tail written while the agent was stopped.
                    try:
                        with open(p + ".1", "rb") as old:
                            previous = os.fstat(old.fileno())
                            if previous.st_ino == ino and previous.st_size >= offset:
                                read_bans(old, ino, offset)
                            else:
                                event(
                                    "health",
                                    info="Không xác nhận được log Fail2ban trước khi xoay",
                                )
                    except OSError:
                        event("health", info="Thiếu log Fail2ban trước khi xoay")
                    offset = 0
                if st.st_size < offset:
                    offset = 0
                ino = st.st_ino
                offset = read_bans(current, ino, offset)
                if first:
                    print("Fail2ban log OK", flush=True)
        except OSError:
            if first or path.exists(p):
                event("health", info="Không đọc được fail2ban.log")
        first = False

    watch(logdir, check, "fail2ban.log")


def filewatch(p):
    def check():
        try:
            with open(p, "rb") as f:
                if not os.fstat(f.fileno()).st_nlink:
                    event(
                        "health",
                        info="Tệp được mount đã bị thay thế, cần tạo lại Agent: "
                        + path.basename(p),
                    )
                    return
                h = hashlib.sha256(f.read(1048576)).hexdigest()
        except OSError:
            event("health", info="Không đọc được " + path.basename(p))
            h = "missing"
        with lock, common.db:
            old = get(p)
            put(p, h)
            if old and old != h:
                record("file", info=path.basename(p) + " thay đổi")

    watch(p, check)


def run():
    start(lambda: sendloop(deliver))
    start(bans)
    for p in ["/host-passwd"] + glob.glob("/keys/*"):
        if path.isfile(p):
            start(lambda p=p: filewatch(p))
    with open("/machine") as machine:
        folder = "/logs/journal/" + machine.read().strip()
    if not any(os.access(p, os.R_OK) for p in glob.glob(folder + "/*.journal")):
        event("health", info="Không đọc được SSH journal, kiểm tra GID và volume")
        raise RuntimeError(
            "Journal missing or unreadable. Check /var/log/journal & journal group"
        )
    journal(folder)
