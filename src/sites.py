"""Hub-only website inventory. No timer for Coolify and no HTTP while holding the DB lock."""
import http.client
import json
import re
import secrets
import threading
import time
from urllib.parse import urlsplit

import admin
import checks
import common
import passkeys

ACTIONS = {"siteSave", "siteRemove", "siteSync", "siteAuto"}
MINUTES = (5, 15, 30, 60, 180, 360, 720, 1440)
LIMIT = 256
wake = threading.Event()
sync = threading.Event()
manual = threading.Event()


def hostname(raw):
    if not isinstance(raw, str):
        raise ValueError()
    host = raw.strip().lower().rstrip(".")
    if len(host) > 253 or not re.fullmatch(
        r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", host
    ):
        raise ValueError()
    return host


def domains(raw):
    hosts = set()
    for value in raw if isinstance(raw,list) else [raw]:
        if not isinstance(value,str):
            continue
        for part in value.split(","):
            part = part.strip()
            try:
                u = urlsplit(part if "://" in part else "//"+part)
                if (u.scheme not in ("","https","http") or u.username is not None
                        or u.path not in ("","/") or u.query or u.fragment or u.port == 0):
                    continue
                hosts.add(hostname(u.hostname))
            except ValueError:
                continue
    return hosts


def revision():
    return secrets.token_hex(8)


def close(host):
    common.db.execute("update incidents set ended=?, manual=1 where ended is null and ref in (?,?)",
                      (int(time.time()),"https:"+host,"tls:"+host))


def init(note):
    db = common.db
    with common.lock, db:
        raw = common.env.get("VG_SITES","").strip()
        try:
            hosts = {hostname(h) for h in raw.split(",")} if raw else set()
            if len(hosts)>10:
                raise ValueError()
        except ValueError:
            note("VG_SITES không hợp lệ. Giữ nguyên danh sách website đã lưu.")
            return
        previous = set(json.loads(common.get("siteEnv","[]")))
        for h in previous-hosts:
            if db.execute("delete from sites where host=? and source='env'",(h,)).rowcount:
                close(h)
        for h in hosts-previous:
            db.execute("insert into sites(host,source,enabled,rev) values(?,'env',1,?) "
                       "on conflict(host) do update set source='env',enabled=1,rev=excluded.rev",(h,revision()))
        if hosts != previous:
            common.put("siteEnv",json.dumps(sorted(hosts)))
        if common.get("siteSync") == "Đang đồng bộ":
            common.put("siteSync","Đồng bộ bị gián đoạn")


def configured():
    return bool(common.env.get("VG_COOLIFY_URL") and common.env.get("VG_COOLIFY_TOKEN"))


def summary():
    return dict(rows=common.db.execute("select host,source,enabled,minutes,last,code,days,missing,rev "
                "from sites order by enabled desc,host").fetchall(),
                intervals=MINUTES, api=configured(), auto=common.get("siteAuto")=="1",
                message=common.get("siteSync"), synced=int(common.get("siteTime","0")))


def change(data,sid,password):
    passkeys.check_password(data,password,sid)
    action = data["action"]
    db = common.db
    if action=="siteSync":
        if not configured():
            raise ValueError()
        request_sync(True)
        return {}
    if action=="siteAuto":
        if not configured() or type(data.get("enabled")) is not bool:
            raise ValueError()
        common.put("siteAuto",str(int(data["enabled"])))
        admin.audit("Tự bật website mới từ API " + ("bật" if data["enabled"] else "tắt"))
        return {}
    h = hostname(data["host"])
    existing = db.execute("select rev from sites where host=?", (h,)).fetchone()
    if (existing[0] if existing else "") != data.get("rev",""):
        raise ValueError()
    if action=="siteRemove" and existing:
        db.execute("delete from sites where host=?", (h,))
        close(h)
        admin.audit("Gỡ website "+h)
    elif action=="siteSave":
        enabled,minutes = data["enabled"],data["minutes"]
        if type(enabled) is not bool or type(minutes) is not int or minutes not in MINUTES:
            raise ValueError()
        if not existing and db.execute("select count(*) from sites").fetchone()[0]>=LIMIT:
            raise ValueError()
        db.execute("""insert into sites(host,source,enabled,minutes,rev) values(?,'manual',?,?,?)
            on conflict(host) do update set enabled=excluded.enabled,minutes=excluded.minutes,
            rev=excluded.rev,last=case when excluded.enabled and not sites.enabled then 0 else sites.last end""",
            (h,enabled,minutes,revision()))
        if not enabled:
            close(h)
        admin.audit(("Bật " if enabled else "Tắt ")+h+f" · {minutes} phút")
    else:
        raise ValueError()
    wake.set()
    return {}


def discover(hosts, source):
    db = common.db
    known = dict(db.execute("select host,source from sites"))
    auto = source=="api" and common.get("siteAuto")=="1"
    if source=="api" and len(set(known)|hosts)>LIMIT:
        raise ValueError()
    for h in sorted(hosts):
        if h not in known and len(known)<LIMIT:
            db.execute("insert into sites(host,source,enabled,rev) values(?,?,?,?)",
                       (h,source,auto,revision()))
            known[h]=source
        elif source=="api" and known.get(h) in ("api","hook"):
            db.execute("update sites set source='api',missing=0 where host=?",(h,))
    if source=="api":
        for h,kind in known.items():
            if kind=="api" and h not in hosts:
                if db.execute("delete from sites where host=? and missing=1",(h,)).rowcount:
                    close(h)
                    admin.audit("Gỡ tên miền không còn trên Coolify "+h)
                else:
                    db.execute("update sites set missing=1 where host=?",(h,))
    wake.set()


def request_sync(now=False):
    if now:
        manual.set()
    common.put("siteSync","Đang đồng bộ")
    sync.set()


def webhook(data):
    if data.get("event") not in ("deployment_success","status_changed","test"):
        return
    if data.get("event")=="deployment_success" and not data.get("pull_request_id"):
        hosts = domains(data.get("fqdn"))
        if hosts and not configured():
            discover(hosts,"hook")
    if configured():
        request_sync()


def fetch(path):
    u = urlsplit(common.env["VG_COOLIFY_URL"].strip())
    if (u.scheme!="https" or not u.hostname or u.username is not None or
            u.path not in ("","/") or u.query or u.fragment):
        raise ValueError()
    conn = http.client.HTTPSConnection(u.hostname,u.port or 443,timeout=8,context=common.tls_context())
    try:
        conn.request("GET","/api/v1/"+path,headers={
            "Authorization":"Bearer "+common.env["VG_COOLIFY_TOKEN"],
            "Accept":"application/json","User-Agent":"VPS-Guard/"+common.VERSION})
        res = conn.getresponse()
        if res.status!=200:
            raise ValueError()
        raw = res.read(2097153)
        if len(raw)>2097152:
            raise ValueError()
        data = json.loads(raw)
        if not isinstance(data,list):
            raise ValueError()
        return data
    finally:
        conn.close()


def inventory():
    servers = fetch("servers")
    if not 1<=len(servers)<=256:
        raise ValueError()
    hosts = set()
    for server in servers:
        uid = server["uuid"]
        if not re.fullmatch("[A-Za-z0-9_-]{1,100}",uid):
            raise ValueError()
        for entry in fetch("servers/"+uid+"/domains"):
            values = entry["domains"]
            if not isinstance(values,list) or not all(isinstance(v,str) for v in values):
                raise ValueError()
            hosts.update(domains(values))
    return hosts


def refresh():
    try:
        hosts = inventory()
        with common.lock,common.db:
            discover(hosts,"api")
            common.put("siteSync",f"Coolify trả về {len(hosts)} tên miền")
            common.put("siteTime",str(int(time.time())))
    except Exception as exc:
        print("Coolify sync failed",type(exc).__name__,flush=True)
        with common.lock,common.db:
            common.put("siteSync","Đồng bộ lỗi. Kiểm tra URL, quyền read và API Coolify. Giữ danh sách cũ.")


def sync_loop():
    after = 0
    while True:
        sync.wait()
        manual.wait(max(0,after-time.monotonic()))
        with common.lock:
            sync.clear()
            manual.clear()
        refresh()
        after = time.monotonic()+120


def monitor(note):
    while True:
        with common.lock:
            wake.clear()
            row = common.db.execute("select host,rev,last+minutes*60 from sites where enabled=1 "
                                    "order by last+minutes*60,host limit 1").fetchone()
        if not row:
            wake.wait()
        elif row[2]>time.time():
            wake.wait(max(0,row[2]-time.time()))
        else:
            checks.site(row[0],note,row[1])
