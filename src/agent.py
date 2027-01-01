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
LIMIT = int(env.get("VG_SCAN_LIMIT") or "5")
WINDOW = int(env.get("VG_SCAN_HOURS") or "6")
if not (2 <= LIMIT <= 100 and 1 <= WINDOW <= 6):
    raise ValueError("VG_SCAN_LIMIT 2..100, VG_SCAN_HOURS 1..6")
SPAN = WINDOW * 3600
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


USER_AGENT = f"VPS-Guard-Agent/{common.VERSION} (+https://github.com/qdx05/vps-guard)"


def features():
    # Only advertise active watchers alongside an existing request.
    with lock:
        return ",".join(sorted(active))


active = set()


def ingest(payload):
    return post(
        URL + "/ingest", payload,
        {"Authorization": "Bearer " + KEY, "User-Agent": USER_AGENT, "X-VG-Features": features()},
    )


def deliver(event):
    if ingest(event) != b"OK":
        raise ValueError("wrong endpoint")


def deliver_batch(events):
    reply = ingest({"n": NODE, "events": events})
    if reply != b"BATCH-OK":
        raise ValueError("missing batch acknowledgement")


def event(k, ip="", info="", t=None):
    with lock, common.db:
        clean()
        record(k, ip, info, t)


def record(k, ip="", info="", t=None):
    t = t or int(time.time())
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
    if k in ("scan", "ban", "health", "file", "system"):
        tag = k + ip + ("" if ip else info)
        ttl = SPAN if k == "scan" else (60 if k == "file" else 3600)
        if common.db.execute(
            "select 1 from cooldown where k=? and t>?", (tag, t - ttl)
        ).fetchone():
            return
        common.db.execute("insert or replace into cooldown values(?,?)", (tag, t))
    alert = dict(id=secrets.token_hex(16), n=NODE, t=t, k=k, ip=ip, info=info[:240])
    if k == "login":
        scanned = common.db.execute("select 1 from cooldown where k=? and t between ? and ?",
                                    ("scan"+ip, t-SPAN, t)).fetchone()
        attempts = common.db.execute("select count(*) from fail where ip=? and t between ? and ?",
                                     (ip, t-600, t)).fetchone()[0]
        if scanned or attempts >= 3:
            alert["recent_fail"] = True
    queue(alert)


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
    match = re.search(r"SHA256:[A-Za-z0-9+/]{43}=?", s[m.end() :])
    fp = match[0] if match else ""
    if method == "publickey" and fp and user + "@" + ip + "@" + fp in TRUST:
        with lock:
            local = not common.db.in_transaction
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


def process_batch(rows):
    """Commit events and the last cursor together, never wait for a full batch."""
    if not rows:
        return
    with lock, common.db:
        clean()
        for message, timestamp, _ in rows:
            if message:
                ssh(message, timestamp, record)
        put("cur", rows[-1][2])


def system_message(message):
    # Keep raw journal lines, arguments and paths off the network.
    if re.search(r"Out of memory: Killed process|oom-kill:|Memory cgroup out of memory", message, re.I):
        return "Linux dừng tiến trình vì thiếu bộ nhớ (OOM)"
    if re.search(r"(?:Buffer )?I/O error, dev |EXT4-fs error|XFS .*Corruption detected", message, re.I):
        return "Lỗi I/O hoặc hệ thống tệp"
    m = re.match(r"([A-Za-z0-9_.@-]{1,100}\.service): (?:Failed with result|Start request repeated too quickly|Main process exited, code=(?:killed|dumped))", message)
    if m:
        return "Dịch vụ gặp lỗi · " + m[1]


def loop_event(name, action, timestamp):
    db = common.db
    label = "loop:" + name
    if db.execute("select 1 from cooldown where k=? and t>?", (label,timestamp-300)).fetchone():
        return True
    db.execute("delete from burst where name=? and kind=? and t<?", (name,action,timestamp-300))
    db.execute("insert into burst values(?,?,?)",(name,action,timestamp))
    if db.execute("select count(*) from burst where name=? and kind=?",(name,action)).fetchone()[0] >= 3:
        db.execute("delete from burst where name=?", (name,))
        db.execute("insert or replace into cooldown values(?,?)", (label,timestamp))
        record("container", info=name+" · "+("exit-loop" if action=="die" else "restart-loop"), t=timestamp)
        return True
    return False


def container_event(message, timestamp):
    parts = message.split("|")
    if len(parts) != 5 or parts[0] != "VGDOCKER":
        return
    _, action, name, ident, code = parts
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,119}", name) or not re.fullmatch("[a-f0-9]{64}", ident):
        return
    active.add("docker")
    if action in ("start", "snapshot"):
        if path.isdir("/host-cgroups"):
            import checks
            checks.remember(ident, name)
        return
    key = "container:" + name
    failed = action == "die" and re.fullmatch("[1-9][0-9]{0,2}", code) and int(code) < 256
    if action == "restart" or failed:
        if loop_event(name,action,timestamp):
            return
    old = common.db.execute("select t from cooldown where k=?", (key,)).fetchone()
    if action == "health_status: healthy":
        loop = common.db.execute("delete from cooldown where k=?", ("loop:"+name,)).rowcount
        if not old and not loop:
            return
        common.db.execute("delete from cooldown where k=?", (key,))
        reason = "healthy"
    elif action == "restart":
        if common.db.execute("select 1 from cooldown where k=? and t>?", ("restart:"+name,timestamp-300)).fetchone():
            return
        common.db.execute("insert or replace into cooldown values(?,?)", ("restart:"+name,timestamp))
        reason = "restart"
    elif action in ("health_status: unhealthy", "oom") or failed:
        if old and old[0] >= timestamp - 60:
            return
        common.db.execute("insert or replace into cooldown values(?,?)", (key,timestamp))
        reason = ("exit-" + code) if action == "die" else action.split()[-1]
    else:
        return
    record("container", info=name + " · " + reason, t=timestamp)


def consume_app_logs(lib,j,libc,ck,ready=None):
    import app_logs
    batches = app_logs.Batches(record)
    data, size, ts, cur = c.c_void_p(), c.c_size_t(), c.c_uint64(), c.c_void_p()

    def field(k,limit):
        if lib.sd_journal_get_data(j,k,c.byref(data),c.byref(size)) < 0:
            return ""
        offset = len(k)+1
        return c.string_at(data.value+offset,min(limit,size.value-offset)).decode("utf8","replace")

    print("Application journal ready · tag vps-guard-app",flush=True)
    if ready:
        ready()
    while True:
        while ck(lib.sd_journal_next(j)):
            # Use Docker metadata for identity, never take it from a message.
            code = app_logs.classify(field(b"MESSAGE",4096))
            if not code:
                continue
            name = field(b"CONTAINER_NAME",121)
            if not app_logs.NAME.fullmatch(name) or not re.fullmatch("[a-f0-9]{64}",field(b"CONTAINER_ID_FULL",65)):
                continue
            ck(lib.sd_journal_get_realtime_usec(j,c.byref(ts)))
            ck(lib.sd_journal_get_cursor(j,c.byref(cur)))
            try:
                cursor = c.string_at(cur).decode()
            finally:
                libc.free(cur)
            with lock:
                active.add("applogs")
            batches.add(name,code,ts.value//1000000,cursor)
        batches.flush(int(time.time()))
        timeout = 2**64-1 if batches.due is None else max(0,int((batches.due-time.time())*1000000))
        ck(lib.sd_journal_wait(j,c.c_uint64(timeout)))


def application_watcher(folder):
    # A failure of the optional reader must not restart SSH monitoring.
    try:
        journal(folder,apps=True)
    except (OSError,ValueError) as exc:
        print("Application journal unavailable",type(exc).__name__,flush=True)
        with lock:
            active.discard("applogs")
        event("health",info="Không đọc được journal ứng dụng. Kiểm tra quyền và khởi động lại Agent.")


def journal(folder, system=False, apps=False, ready=None):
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
        if apps:
            import app_logs
            ck(lib.sd_journal_add_match(j,app_logs.TAG,c.c_size_t(0)))
        elif system:
            ck(lib.sd_journal_add_match(j, b"_TRANSPORT=kernel", c.c_size_t(0)))
            ck(lib.sd_journal_add_disjunction(j))
            ck(lib.sd_journal_add_match(j, b"_PID=1", c.c_size_t(0)))
            ck(lib.sd_journal_add_disjunction(j))
            ck(lib.sd_journal_add_match(j, b"_SYSTEMD_UNIT=vps-guard-events.service", c.c_size_t(0)))
        else:
            for name in (b"sshd", b"sshd-session", b"sshd-auth"):
                ck(lib.sd_journal_add_match(j, b"_COMM=" + name, c.c_size_t(0)))
        with lock:
            prev = get("app_cur" if apps else "system_cur" if system else "cur")
        if prev and lib.sd_journal_seek_cursor(j, prev.encode()) >= 0:
            if (
                ck(lib.sd_journal_next(j))
                and lib.sd_journal_test_cursor(j, prev.encode()) <= 0
            ):
                lib.sd_journal_previous(j)
        else:
            ck(lib.sd_journal_seek_tail(j))
            ck(lib.sd_journal_previous(j))
        if apps:
            return consume_app_logs(lib,j,libc,ck,ready)
        def commit(rows):
            if not system:
                return process_batch(rows)
            if rows:
                with lock, common.db:
                    clean()
                    for msg, timestamp, _ in rows:
                        if msg and msg.startswith("VGDOCKER|"):
                            container_event(msg,timestamp)
                            continue
                        detail = system_message(msg or "")
                        if detail:
                            record("system", info=detail, t=timestamp)
                    put("system_cur", rows[-1][2])
        with lock:
            active.add("system" if system else "ssh")
        print("System journal OK" if system else "SSH journal OK", NODE, flush=True)
        while True:
            rows = []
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
                    rows.append((message, ts.value // 1000000, c.string_at(cur).decode()))
                finally:
                    libc.free(cur)
                if len(rows) >= 64:
                    commit(rows)
                    rows.clear()
            commit(rows)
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
    flag = "ban" if only else "units" if folder == "/units" else "keys" if folder.startswith("/keys/") else "passwd"
    with lock:
        active.add(flag)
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
                os.close(fd)
                with lock:
                    active.discard(flag)
                event("health", info="Mất theo dõi " + folder)
                return
            if mask & 0x4000:
                event("health", info="Tràn hàng chờ inotify: " + folder)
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
                # On first install do not replay all historical bans. Resume a
                # known file across restarts, with a reset on rotation/truncate.
                with lock:
                    prev = get("ban_cursor")
                offset = st.st_size
                if prev:
                    old_ino, old_offset = map(int, prev.split(":"))
                    offset = (
                        old_offset
                        if old_ino == st.st_ino and old_offset <= st.st_size
                        else 0
                    )
                first = False
                print("Fail2ban log OK", flush=True)
            elif st.st_ino != ino or st.st_size < offset:
                offset = 0
            ino = st.st_ino
            f.seek(offset)
            with lock, common.db:
                cursor = f"{ino}:{offset}"
                if get("ban_cursor") != cursor:
                    put("ban_cursor", cursor)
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
                    with lock, common.db:
                        clean()
                        record("ban", ip, "sshd")
                        put("ban_cursor", f"{ino}:{offset}")
            with lock, common.db:
                cursor = f"{ino}:{offset}"
                if get("ban_cursor") != cursor:
                    put("ban_cursor", cursor)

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
                h = hashlib.file_digest(f, "sha256").hexdigest()
        except OSError:
            event("health", info="Không đọc được " + path.basename(p))
            h = "missing"
        with lock, common.db:
            old = get(p)
            put(p, h)
            if old and old != h:
                clean()
                record("file", info=path.basename(p) + " thay đổi")

    watch(p, check)


def units(folder="/units"):
    def check():
        try:
            names = sorted(n for n in os.listdir(folder) if re.fullmatch(r"[a-zA-Z0-9_.@-]{1,128}\.service", n))
        except OSError:
            event("health", info="Không đọc được thư mục systemd")
            return
        with lock, common.db:
            previous = get("unit_names", None)
            if previous is not None:
                new = sorted(set(names) - set(previous.splitlines()))
                if new:
                    record("file", info=f"{len(new)} unit systemd mới · " + ", ".join(new[:5]))
            put("unit_names", "\n".join(names))
    watch(folder, check)


def run():
    start(lambda: sendloop(deliver, deliver_batch))
    start(bans)
    if path.isdir("/units"):
        start(units)
    if env.get("VG_LIMITS"):
        import checks
        start(lambda: checks.monitor(env["VG_LIMITS"], record, active))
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
    start(lambda: journal(folder, True))
    start(lambda: application_watcher(folder))
    journal(folder)
