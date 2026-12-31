import json
import os
import sqlite3
import threading
import time
import urllib.request as req
from datetime import datetime, timedelta, timezone

env = os.environ
NODE = env.get("VG_NODE", "")
state = "/state"


def valid_key(value):
    return (
        32 <= len(value) <= 256
        and value.isascii()
        and value.isprintable()
        and not any(ch.isspace() for ch in value)
    )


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
    if os.stat(state).st_mode & 0o077:
        os.chmod(state, 0o700)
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
    PRAGMA temp_store=MEMORY;
    CREATE TABLE IF NOT EXISTS kv(k TEXT PRIMARY KEY,v TEXT);
    CREATE TABLE IF NOT EXISTS alerts(id TEXT PRIMARY KEY,t INTEGER,n TEXT,k TEXT,ip TEXT,info TEXT);
    CREATE INDEX IF NOT EXISTS recent ON alerts(t);
    CREATE INDEX IF NOT EXISTS by_node ON alerts(n,t);
    CREATE INDEX IF NOT EXISTS by_kind ON alerts(k,t);
    CREATE INDEX IF NOT EXISTS by_node_kind ON alerts(n,k,t);
    CREATE TABLE IF NOT EXISTS trust(id INTEGER PRIMARY KEY AUTOINCREMENT,node TEXT,identity TEXT,name TEXT,created INTEGER,expires INTEGER, UNIQUE(node,identity));
    CREATE TABLE IF NOT EXISTS reviewed(id TEXT PRIMARY KEY,t INTEGER);
    CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT,t INTEGER,info TEXT);
    CREATE TABLE IF NOT EXISTS local_log(t INTEGER,identity TEXT);
    CREATE TABLE IF NOT EXISTS queue(id INTEGER PRIMARY KEY AUTOINCREMENT,body TEXT);
    CREATE TABLE IF NOT EXISTS fail(ip TEXT,t INTEGER);
    CREATE INDEX IF NOT EXISTS failed ON fail(ip,t);
    CREATE INDEX IF NOT EXISTS fail_time ON fail(t);
    CREATE TABLE IF NOT EXISTS cooldown(k TEXT PRIMARY KEY,t INTEGER);
    CREATE INDEX IF NOT EXISTS cooldown_time ON cooldown(t);
    """)


lock = threading.RLock()
wake = threading.Event()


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


def queue(data):
    db.execute("insert into queue(body) values(?)", (json.dumps(data),))
    removed = db.execute(
        "delete from queue where id<=(select max(id)-5000 from queue)"
    ).rowcount
    if removed:
        put("dropped", str(int(get("dropped", "0")) + removed))
    wake.set()


def sendloop(deliver):
    delay = 5
    while True:
        with lock:
            item = db.execute(
                "select id,body from queue order by id limit 1"
            ).fetchone()
            if not item:
                wake.clear()
        if not item:
            wake.wait()
            continue
        try:
            deliver(json.loads(item[1]))
        except Exception as exc:
            print(
                "Delivery failed",
                type(exc).__name__,
                getattr(exc, "code", ""),
                "retry in",
                delay,
                flush=True,
            )
            with lock, db:
                put(
                    "failure",
                    stamp(time.time())
                    + " · "
                    + type(exc).__name__
                    + " "
                    + str(getattr(exc, "code", "")),
                )
            time.sleep(delay)
            delay = min(1800, delay * 2)
            continue
        delay = 5
        with lock, db:
            if get("failure"):
                put("failure", "")
            db.execute("delete from queue where id=?", (item[0],))
        if not NODE:
            time.sleep(1.1)


class NoRedirect(req.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def post(url, data, headers=None):
    r = req.Request(
        url,
        json.dumps(data).encode(),
        {"Content-Type": "application/json", **(headers or {})},
    )
    with req.build_opener(req.ProxyHandler({}), NoRedirect).open(
        r, timeout=18
    ) as response:
        return response.read(1048576)


def clean():
    now = int(time.time())
    if now - int(get("clean", "0")) > 3600:
        db.execute("delete from alerts where t<?", (now - 2592000,))
        db.execute("delete from fail where t<?", (now - 21600,))
        db.execute("delete from cooldown where t<?", (now - 86400,))
        db.execute("delete from reviewed where id not in (select id from alerts)")
        db.execute("delete from local_log where t<?", (now - 2592000,))
        db.execute("delete from trust where expires<=?", (now,))
        put("clean", str(now))


def stamp(t):
    return datetime.fromtimestamp(t, timezone(timedelta(hours=7))).strftime(
        "%d/%m %H:%M:%S"
    )
