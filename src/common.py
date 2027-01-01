import json
import os
import sqlite3
import re
import ssl
from functools import lru_cache
import threading
import time
from urllib.error import HTTPError
import urllib.request as req
from datetime import datetime, timedelta, timezone

VERSION = "3.7.0"
BATCH_LIMIT = 32
MAX_BODY = 32768
env = os.environ
NODE = env.get("VG_NODE", "")
state = "/state"


def bootstrap():
    os.umask(0o077)
    with open("/proc/self/mountinfo") as mounts:
        if not any(line.split()[4] == state for line in mounts):
            raise RuntimeError("Missing /state bind mount")
    if os.geteuid() == 0:
        # Only the private bind directory; no recursive changes.
        if os.stat(state).st_uid == 0:
            os.chmod(state, 0o700)
            os.chown(state, 65532, 65532)
        os.setgroups([4, int(env["VG_JOURNAL_GID"])] if NODE else [])
        os.setgid(65532)
        os.setuid(65532)
    if os.stat(state).st_uid != os.getuid():
        raise RuntimeError("Check owner of dedicated /state")
    os.chdir(state)


def init():
    global db
    db = sqlite3.connect("alerts.sqlite", check_same_thread=False)
    db.executescript("""
    PRAGMA journal_mode=WAL;
    PRAGMA synchronous=NORMAL;
    PRAGMA busy_timeout=3000;
    PRAGMA journal_size_limit=4194304;
    PRAGMA cache_size=-1024;
    CREATE TABLE IF NOT EXISTS kv(k TEXT PRIMARY KEY,v TEXT);
    CREATE TABLE IF NOT EXISTS alerts(id TEXT PRIMARY KEY,t INTEGER,n TEXT,k TEXT,ip TEXT,info TEXT);
    CREATE INDEX IF NOT EXISTS recent ON alerts(t);
    CREATE INDEX IF NOT EXISTS by_node ON alerts(n,t);
    CREATE INDEX IF NOT EXISTS by_kind ON alerts(k,t);
    CREATE INDEX IF NOT EXISTS node_kind_time ON alerts(n,k,t);
    CREATE TABLE IF NOT EXISTS geo_cache(ip TEXT PRIMARY KEY,cc TEXT,asn TEXT) WITHOUT ROWID;
    CREATE INDEX IF NOT EXISTS cache_country ON geo_cache(cc,ip);
    CREATE TABLE IF NOT EXISTS signals(id TEXT PRIMARY KEY,detail TEXT);
    CREATE TABLE IF NOT EXISTS seen_source(n TEXT,feature TEXT,value TEXT,last INTEGER,PRIMARY KEY(n,feature,value));
    CREATE TABLE IF NOT EXISTS login_country(n TEXT,cc TEXT,last INTEGER,PRIMARY KEY(n,cc));
    CREATE TABLE IF NOT EXISTS sites(host TEXT PRIMARY KEY,source TEXT,enabled INTEGER,
        minutes INTEGER DEFAULT 15,last INTEGER DEFAULT 0,code INTEGER,days INTEGER,
        missing INTEGER DEFAULT 0,rev TEXT);
    CREATE TABLE IF NOT EXISTS versions(n TEXT PRIMARY KEY,v TEXT);
    CREATE TABLE IF NOT EXISTS agents(name TEXT PRIMARY KEY,description TEXT,hash TEXT UNIQUE);
    CREATE TABLE IF NOT EXISTS hook_seen(ref TEXT PRIMARY KEY,hash TEXT,t INTEGER);
    CREATE INDEX IF NOT EXISTS hook_time ON hook_seen(t);
    CREATE TABLE IF NOT EXISTS history(id INTEGER PRIMARY KEY,t INTEGER,label TEXT,event TEXT);
    CREATE TABLE IF NOT EXISTS incidents(id INTEGER PRIMARY KEY AUTOINCREMENT,ref TEXT,label TEXT,
        started INTEGER,ended INTEGER,hits INTEGER DEFAULT 1,manual INTEGER DEFAULT 0);
    CREATE UNIQUE INDEX IF NOT EXISTS ongoing ON incidents(ref) WHERE ended IS NULL;
    CREATE TABLE IF NOT EXISTS passkeys(
        id INTEGER PRIMARY KEY AUTOINCREMENT, ident BLOB UNIQUE NOT NULL,
        data BLOB NOT NULL, name TEXT NOT NULL, created INTEGER NOT NULL,
        counter INTEGER NOT NULL, used INTEGER
    );
    CREATE TABLE IF NOT EXISTS trust(id INTEGER PRIMARY KEY AUTOINCREMENT,node TEXT,identity TEXT,name TEXT,created INTEGER,expires INTEGER, UNIQUE(node,identity));
    CREATE INDEX IF NOT EXISTS history_time ON history(t);
    CREATE INDEX IF NOT EXISTS end_time ON incidents(ended);
    CREATE INDEX IF NOT EXISTS incident_status ON incidents((ended is null) desc,id desc);
    CREATE TABLE IF NOT EXISTS reviewed(id TEXT PRIMARY KEY,t INTEGER);
    CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT,t INTEGER,info TEXT);
    CREATE INDEX IF NOT EXISTS audit_time ON audit(t);
    CREATE TABLE IF NOT EXISTS local_log(t INTEGER,identity TEXT);
    CREATE TABLE IF NOT EXISTS queue(id INTEGER PRIMARY KEY AUTOINCREMENT,body TEXT);
    CREATE TABLE IF NOT EXISTS quarantine(
        id INTEGER PRIMARY KEY, body TEXT NOT NULL, reason TEXT, created INTEGER
    );
    CREATE TABLE IF NOT EXISTS fail(ip TEXT,t INTEGER);
    CREATE INDEX IF NOT EXISTS failed ON fail(ip,t);
    CREATE INDEX IF NOT EXISTS fail_time ON fail(t);
    CREATE TABLE IF NOT EXISTS burst(name TEXT,kind TEXT,t INTEGER);
    CREATE INDEX IF NOT EXISTS burst_window ON burst(name,kind,t);
    CREATE TABLE IF NOT EXISTS cooldown(k TEXT PRIMARY KEY,t INTEGER);
    """)

    with db:
        db.execute("BEGIN IMMEDIATE")
        if "priority" not in {r[1] for r in db.execute("pragma table_info(queue)")}:
            db.execute("alter table queue add column priority integer not null default 1")
            for ident, raw in db.execute("select id,body from queue").fetchall():
                try:
                    data = json.loads(raw)
                    if isinstance(data, dict):
                        db.execute("update queue set priority=? where id=?", (priority(data), ident))
                except (TypeError, ValueError, RecursionError):
                    pass
        db.execute("create index if not exists dispatch on queue(priority desc,id)")
        db.execute("create index if not exists overflow on queue(priority,id)")


lock = threading.RLock()
wake = threading.Event()
urgent_wake = threading.Event()


def start(fn):
    def run():
        try:
            fn()
        except BaseException as e:
            print("Worker stopped:", fn.__name__, type(e).__name__, flush=True)
            os._exit(1)

    threading.Thread(target=run, daemon=True).start()


def get(k, default=""):
    x = db.execute("select v from kv where k=?", (k,)).fetchone()
    return x[0] if x else default


def put(k, v):
    db.execute("insert or replace into kv values(?,?)", (k, v))


def priority(data):
    kind = data.get("k")
    if kind in ("login", "file", "system", "container") or data.get("urgent") or (
        data.get("chat") and "SSH ngoài danh sách tin cậy" in str(data.get("text",""))):
        return 2
    if kind in ("scan", "ban") or data.get("noise"):
        return 0
    return 1


def queue(data):
    db.execute("insert into queue(body,priority) values(?,?)",
               (json.dumps(data, separators=(",", ":")), priority(data)))
    removed = 0
    if db.execute("select count(*) from queue").fetchone()[0] > 5000:
        removed = db.execute("delete from queue where id=(select id from queue "
                             "order by priority,id limit 1)").rowcount
    if removed:
        put("dropped", str(int(get("dropped", "0")) + removed))
    wake.set()
    if priority(data) == 2:
        urgent_wake.set()


def describe_error(exc):
    # Never log the URL, response body, credentials, or arbitrary header values.
    code = getattr(exc, "code", None)
    if not isinstance(code, int):
        return type(exc).__name__
    headers = getattr(exc, "headers", None) or {}
    result = f"HTTP {code}"
    marker = headers.get("X-VPS-Guard-Error", "")
    if marker in ("auth", "node"):
        result += " Hub:" + marker
    elif code == 403:
        result += " source unconfirmed"
    ray = headers.get("CF-Ray", "")
    if re.fullmatch(r"[0-9a-fA-F]{8,32}(?:-[A-Za-z0-9]{3,8})?", ray):
        result += " CF-Ray=" + ray
    if headers.get("CF-Mitigated") == "challenge":
        result += " Cloudflare challenge"
    return result


def next_delivery(validate=False):
    # Release the shared DB lock at least every 64 rejects during recovery.
    while True:
        held = 0
        item = None
        with lock, db:
            for _ in range(64):
                row = db.execute(
                    "select id,body from queue order by priority desc,id limit 1"
                ).fetchone()
                if not row:
                    wake.clear()
                    break
                try:
                    data = json.loads(row[1])
                    if not isinstance(data, dict):
                        raise ValueError()
                except (ValueError, TypeError, RecursionError):
                    reason = "bad-json"
                else:
                    if NODE and data.get("n") != NODE:
                        reason = "wrong-node"
                    elif validate and not valid_alert(data):
                        reason = "bad-event"
                    else:
                        item = (row[0], data)
                        break
                db.execute("insert into quarantine(id,body,reason,created) values(?,?,?,?)",
                           (*row, reason, int(time.time())))
                db.execute("delete from queue where id=?", (row[0],))
                held += 1
        if held:
            print("Quarantined", held, "records. Check run.py queue", flush=True)
        if item or not row:
            return item


def valid_alert(e):
    return (
        isinstance(e, dict)
        and e.get("k") in ("app_log", "system", "container", "login", "scan", "ban", "file", "health", "docker", "resource", "normal")
        and type(e.get("t")) is int
        and all(isinstance(e.get(k), str) and len(e[k]) <= 260
                for k in ("id", "ip", "info"))
        and bool(re.fullmatch("[0-9a-f]{32}", e["id"]))
    )


def pending_batch(first):
    # Read only what is already queued. Never hold the lock during network I/O.
    items = [first]
    size = 128 + len(json.dumps(first[1], separators=(",", ":")))
    with lock:
        rows = db.execute(
            "select id,body from queue where priority=? and id>? order by id limit ?",
            (priority(first[1]), first[0], BATCH_LIMIT - 1),
        ).fetchall()
    for ident, body in rows:
        try:
            data = json.loads(body)
        except (ValueError, TypeError, RecursionError):
            break
        if not valid_alert(data) or data.get("n") != NODE or priority(data) != priority(first[1]):
            break
        size += 1 + len(json.dumps(data, separators=(",", ":")))
        if size > MAX_BODY:
            break
        items.append((ident, data))
    return items


def grouped_messages(item):
    # Only already pending scan/ban notices for the same chat. Never delay a login.
    items = [item]
    first = item[1]
    if not first.get("noise"):
        return items
    length = len(first["text"])
    with lock:
        rows = db.execute("select id,body from queue where priority=0 and id>? order by id limit 9",
                          (item[0],)).fetchall()
    for ident, body in rows:
        try:
            msg = json.loads(body)
            if not msg.get("noise") or msg["chat"] != first["chat"]:
                break
            length += len(msg["text"]) + 2
            if length > 3500:
                break
        except (TypeError, ValueError, KeyError, AttributeError, RecursionError):
            break
        items.append((ident, msg))
    return items


def flush_item(item, deliver, batch=None):
    items = pending_batch(item) if batch else [item]
    if not NODE and not batch and item[1].get("noise"):
        items = grouped_messages(item)
        deliver(dict(chat=item[1]["chat"], text="\n\n".join(m["text"] for _, m in items)))
    elif len(items) == 1:
        deliver(item[1])
    else:
        try:
            batch([row[1] for row in items])
        except HTTPError as exc:
            if exc.code not in (400, 413):
                raise
            # Older Hub or a reverse proxy with a smaller body limit.
            exc.close()
            deliver(item[1])
            items = [item]
            batch = None
    with lock, db:
        if get("failure"):
            put("failure", "")
        db.executemany("delete from queue where id=?", ((i,) for i, _ in items))
    return batch


def sendloop(deliver, batch=None):
    delay = 5
    while True:
        item = next_delivery(validate=bool(NODE))
        if not item:
            wake.wait()
            continue
        try:
            batch = flush_item(item, deliver, batch)
        except Exception as exc:
            reason = describe_error(exc)
            if isinstance(exc, HTTPError):
                exc.close()
            print("Delivery failed", reason, "retry in", delay, flush=True)
            with lock, db:
                put("failure", stamp(time.time()) + " · " + reason)
            if priority(item[1]) < 2:
                with lock:
                    urgent_wake.clear()
                    pending = db.execute("select 1 from queue where priority=2 limit 1").fetchone()
                if not pending:
                    urgent_wake.wait(delay)
            else:
                time.sleep(delay)
            delay = min(1800, delay * 2)
            continue
        delay = 5
        if not NODE:
            time.sleep(1.1)


class NoRedirect(req.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


@lru_cache(maxsize=1)
def tls_context():
    # Load the system trust store once per process, only on the first HTTPS send.
    return ssl.create_default_context()


def post(url, data, headers=None):
    r = req.Request(
        url,
        json.dumps(data, separators=(",", ":")).encode(),
        {"Content-Type": "application/json", **(headers or {})},
    )
    handlers = [req.ProxyHandler({}), NoRedirect]
    if r.type == "https":
        handlers.append(req.HTTPSHandler(context=tls_context()))
    with req.build_opener(*handlers).open(r, timeout=18) as response:
        return response.read(1048576)


def retention():
    try:
        return min(30, max(1, int(env.get("VG_RETENTION_DAYS") or 30))) * 86400
    except ValueError:
        return 2592000


RECOMMENDED = dict(scan=7,ban=14,trusted=7,login=90,system=30,apps=30,audit=90)
LOG_TYPES = {"app_log":"apps","scan":"scan","ban":"ban","trusted":"trusted","login":"login","container":"apps",
             "docker":"apps","system":"system","file":"system","health":"system",
             "normal":"system","resource":"system"}


def policy():
    raw = get("logPolicy")
    if raw:
        return json.loads(raw)
    return dict.fromkeys(RECOMMENDED,retention()//86400)


def expire(days,now,preview=False):
    op = "select count(*)" if preview else "delete"
    def run(sql,args):
        cur = db.execute(op+sql,args)
        return cur.fetchone()[0] if preview else cur.rowcount
    counts = {name:0 for name in RECOMMENDED}
    for kind,group in LOG_TYPES.items():
        counts[group] += run(" from alerts where k=? and t<?",(kind,now-days[group]*86400))
    counts["audit"] += run(" from audit where t<?",(now-days["audit"]*86400,))
    cutoff = now-days["apps"]*86400
    counts["apps"] += run(" from history where t<?",(cutoff,))
    counts["apps"] += run(" from incidents where ended is not null and ended<?",(cutoff,))
    return counts


def clean():
    now = int(time.time())
    if now - int(get("clean", "0")) > 3600:
        if get("logPolicy"):
            expire(policy(),now)
        else:
            db.execute("delete from alerts where t<?", (now - retention(),))
        db.execute("delete from signals where id not in (select id from alerts)")
        db.execute("delete from seen_source where last<?", (now-2592000,))
        db.execute("delete from login_country where last<?", (now-2592000,))
        if db.execute("select 1 from geo_cache limit 1").fetchone():
            db.execute("delete from geo_cache where ip not in (select ip from alerts)")
        db.execute("delete from fail where t<?", (now - 21600,))
        db.execute("delete from kv where k glob 'high:App *' and v='0'")
        db.execute("delete from burst where t<?",(now-300,))
        db.execute("delete from cooldown where t<? and (k not like 'container:%' or t<?)",
                   (now - 86400,now - 2592000))
        db.execute("delete from reviewed where id not in (select id from alerts)")
        db.execute("delete from local_log where t<?", (now - 2592000,))
        put("clean", str(now))


def stamp(t):
    return datetime.fromtimestamp(t, timezone(timedelta(hours=7))).strftime(
        "%d/%m %H:%M:%S"
    )
