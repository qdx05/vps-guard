"""Local resource checks with optional read-only cgroup monitoring."""
import os
import re
import time

import common


# Docker cgroup v2 monitoring is enabled only with an explicit read-only mount.
from collections import OrderedDict, deque
from pathlib import Path

names = OrderedDict()


def remember(ident, name):
    with common.lock:
        names[ident] = name
        names.move_to_end(ident)
        if len(names) > 1024:
            names.popitem(last=False)


def containers(root, total):
    values = {}
    for entry in os.scandir(root):
        m = re.fullmatch(r"docker-([a-f0-9]{64})\.scope", entry.name)
        if not m or not entry.is_dir(follow_symlinks=False):
            continue
        p = Path(entry.path)
        try:
            ceiling = (p / "memory.max").read_text().strip()
            limit = total if ceiling == "max" else min(total, int(ceiling))
            used = int((p / "memory.current").read_text())
            with (p / "memory.stat").open() as f:
                cache = next((int(line.split()[1]) for line in f if line.startswith("inactive_file ")), 0)
        except FileNotFoundError:
            continue  # container stopped
        if limit > 0:
            values["App "+m[1]] = 100 * max(0, used-cache) / limit
    return values


def growth(history, now, values, record):
    for key, value in values.items():
        if not key.startswith("Disk "):
            continue
        past = history.setdefault(key, deque(maxlen=12))
        while past and now-past[0][0] > 610:
            past.popleft()
        if past:
            delta = value-min(v for _,v in past)
            if delta >= 5:
                with common.lock, common.db:
                    tag = "growth:" + key
                    db = common.db
                    t = int(time.time())
                    if not db.execute("select 1 from cooldown where k=? and t>?",(tag,t-3600)).fetchone():
                        db.execute("insert or replace into cooldown values(?,?)",(tag,t))
                        record("resource", info=key+f" tăng {delta:.1f} điểm % trong 10 phút")
                past.clear()
        past.append((now,value))


def cpu():
    with open("/proc/stat") as f:
        v = list(map(int, f.readline().split()[1:9]))
    return sum(v), v[3]+v[4]


def resources(prev, cur):
    with open("/proc/meminfo") as f:
        mem = {line.split(":")[0]: int(line.split()[1]) for line in f}
    values = {"RAM": 100 * (1 - mem["MemAvailable"] / mem["MemTotal"])}
    if mem.get("SwapTotal"):
        values["Swap"] = 100 * (1 - mem["SwapFree"] / mem["SwapTotal"])
    if cur[0] > prev[0]:
        values["CPU"] = 100 * (1 - (cur[1]-prev[1]) / (cur[0]-prev[0]))
    devices = set()
    for path in ("/logs", "/state"):
        dev = os.stat(path).st_dev
        if dev not in devices:
            devices.add(dev)
            fs = os.statvfs(path)
            if fs.f_files:
                values["Inode " + path] = 100 * (1 - fs.f_favail / fs.f_files)
            if fs.f_blocks:
                values["Disk " + path] = 100 * (1 - fs.f_bavail / fs.f_blocks)
    return values


def sample(values, limits, streak, record):
    with common.lock, common.db:
        previous = {k for k, in common.db.execute("select k from kv where k glob 'high:*' and v='1'")}
        if any(metric.startswith("App ") for metric in values):
            common.db.executemany("delete from kv where k=?", ((k,) for k in previous
                                  if k.startswith("high:App ") and k[5:] not in values))
        for key in list(streak):
            if key[5:] not in values:
                streak.pop(key)
        for metric, value in values.items():
            key = "high:" + metric
            high = key in previous
            kind = metric.split()[0]
            limit = limits[{"App":"RAM", "Swap":"RAM", "Inode":"Disk"}.get(kind,kind)]
            change = value <= limit-5 if high else value >= limit
            streak[key] = streak.get(key, 0)+1 if change else 0
            if streak[key] >= 2:
                label = metric
                if kind == "App":
                    ident = metric.split()[1]
                    label = "RAM container " + names.get(ident,ident[:12])
                record("normal" if high else "resource", info=f"{label} {value:.1f}% · ngưỡng {limit}%")
                common.put(key, "0" if high else "1")
                streak[key] = 0


def monitor(config, record, active=None):
    try:
        limits = dict(zip(("CPU", "RAM", "Disk"), map(int, config.split(",")), strict=True))
        if not all(10 <= n <= 100 for n in limits.values()):
            raise ValueError()
    except ValueError:
        msg = "Tạm tắt đo tài nguyên. VG_LIMITS cần 3 số từ 10 đến 100, ví dụ 90,90,85."
        print(msg, flush=True)
        with common.lock, common.db:
            record("health", info=msg)
        return
    streak = {}
    previous = None
    history = {}
    if active is None:
        active = set()
    root = "/host-cgroups"
    per_app = os.path.isdir(root)
    while True:
        try:
            current = cpu()
            values = resources(previous, current) if previous else {}
        except (OSError, KeyError, ValueError, IndexError, ZeroDivisionError):
            previous = None
            streak.clear()
            with common.lock:
                active.difference_update({"limits", "apps"})
            with common.lock, common.db:
                record("health", info="Không đọc được tài nguyên. Kiểm tra /proc, /logs và /state.")
        else:
            if values:
                growth(history, time.monotonic(), values, record)
                with common.lock:
                    active.add("limits")
                if per_app:
                    try:
                        total = os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE")
                        apps = containers(root, total)
                        values.update(apps)
                        with common.lock:
                            if apps:
                                active.add("apps")
                            else:
                                active.discard("apps")
                    except (OSError, ValueError, IndexError):
                        with common.lock, common.db:
                            active.discard("apps")
                            record("health", info="Không đọc được RAM cgroup Docker")
                sample(values, limits, streak, record)
            previous = current
        time.sleep(60)


def probe(host):
    import http.client
    import ipaddress
    import socket
    import ssl

    addresses = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    for family, _, _, _, address in addresses:
        ip = ipaddress.ip_address(address[0])
        if not ip.is_global or ip.is_multicast or getattr(ip, "ipv4_mapped", None):
            raise ValueError()
    if not addresses:
        raise ValueError()
    family, _, _, _, address = addresses[0]
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.settimeout(6)
        sock.connect(address)
        with common.tls_context().wrap_socket(sock, server_hostname=host) as tls:
            remaining = ssl.cert_time_to_seconds(tls.getpeercert()["notAfter"]) - time.time()
            tls.sendall(("HEAD / HTTP/1.1\r\nHost: " + host +
                         "\r\nUser-Agent: VPS-Guard/" + common.VERSION + "\r\nConnection: close\r\n\r\n").encode())
            with http.client.HTTPResponse(tls) as response:
                response.begin()
                return response.status, int(remaining // 86400)


def site(host, note):
    import fleet
    import http.client

    try:
        status, days = probe(host)
        reason = "HTTP " + str(status)
    except (OSError, ValueError, http.client.HTTPException) as exc:
        status, days, reason = 0, None, type(exc).__name__
    with common.lock, common.db:
        for kind, fail, detail in (
            ("https", not 200 <= status < 400, reason),
            ("tls", days is not None and days < 15, f"Còn {days} ngày"),
        ):
            if kind == "tls" and days is None:
                continue
            ref = kind + ":" + host
            active = common.db.execute("select 1 from incidents where ref=? and ended is null",
                                       (ref,)).fetchone()
            if bool(active) != fail:
                fleet.signal(ref, fleet.GROUPS[kind] + " · " + host, detail,
                             "bad" if fail else "good", note)


def websites(config, note):
    hosts = list(dict.fromkeys(x.strip().lower() for x in config.split(",")))
    if len(hosts) > 10 or not all(len(h) <= 253 and re.fullmatch(
            r"(?:[a-z0-9][a-z0-9-]{0,62}\.)+[a-z]{2,63}", h) for h in hosts):
        msg = "Tạm tắt kiểm tra website. VG_SITES cần 1–10 tên miền, không kèm https:// hoặc đường dẫn."
        print(msg, flush=True)
        with common.lock, common.db:
            note(msg)
        return
    while True:
        for host in hosts:
            site(host, note)
        time.sleep(900)
