import location
import fleet
import sites
import logbook
import app_logs
import admin
import passkeys
import sqlite3
import base64
import hashlib
import threading
import http.cookies
import gzip
import hmac
import ipaddress
import json
import re
import secrets
import time
from pathlib import Path

import common
from common import clean, env, get, lock, post, put, queue, sendloop, stamp, start

PAGE = Path(__file__).with_name("dash.html").read_bytes()
ICONS = {
    "/world.json": ("application/json", Path(__file__).with_name("world.json").read_bytes()),
    "/manifest.webmanifest": ("application/manifest+json", json.dumps({
        "name": "VPS Guard", "short_name": "VPS Guard", "start_url": "/", "display": "standalone",
        "theme_color": "#101d30", "background_color": "#0b1019",
        "icons": [{"src": "/favicon.svg", "sizes": "any", "type": "image/svg+xml"},
                  {"src": "/apple-touch-icon.png", "sizes": "180x180", "type": "image/png"}]
    }).encode()),
    "/favicon.svg": ("image/svg+xml", Path(__file__).with_name("favicon.svg").read_bytes()),
    "/apple-touch-icon.png": ("image/png", Path(__file__).with_name("apple-touch-icon.png").read_bytes()),
}
SCRIPT_HASH = base64.b64encode(
    hashlib.sha256(
        PAGE.split(b"<script>")[1].split(b"</script>")[0].replace(b"\r\n", b"\n")
    ).digest()
).decode()
COMPRESSED = gzip.compress(PAGE, compresslevel=6)
import http.server
import urllib.parse

PASSWORD = env["VG_PASSWORD"]
TOKEN = env["VG_TOKEN"]
DOMAIN = env["VG_DOMAIN"]
keys = {
    "oracle-main": env["VG_LOCAL"],
    "quynhdx": env["VG_QDX"],
    "dev-vm": env["VG_DEV"],
}


def validate(password, agents):
    if len(password) < 24:
        raise RuntimeError("VG_PASSWORD needs at least 24 characters")
    for name, key in agents.items():
        if len(key) < 32:
            raise RuntimeError("Agent key needs at least 32 characters: " + name)
    if password in agents.values():
        raise RuntimeError("Use a separate VG_PASSWORD")
    if len(set(agents.values())) != len(agents):
        raise RuntimeError("VG_LOCAL, VG_QDX and VG_DEV must be distinct")


validate(PASSWORD, keys)
if not re.fullmatch("[a-z0-9.-]+", DOMAIN):
    raise RuntimeError("Check domain")
LABEL = {
    "scan": "Nghi dò SSH",
    "login": "SSH ngoài danh sách tin cậy",
    "ban": "Fail2ban chặn",
    "file": "Thay đổi tệp",
    "health": "Lỗi giám sát",
    "system": "Sự cố hệ thống",
    "container": "Sự kiện Docker",
    "app_log": "Lỗi ứng dụng",
    "docker": "Container mới",
    "resource": "Tài nguyên vượt ngưỡng",
    "normal": "Tài nguyên phục hồi",
    "trusted": "SSH tin cậy",
}


def tg(method, body):
    if not re.fullmatch(r"\d+:[A-Za-z0-9_-]{25,}", TOKEN):
        raise ValueError("token")
    res = json.loads(post("https://api.telegram.org/bot" + TOKEN + "/" + method, body))
    if not res.get("ok"):
        raise RuntimeError("telegram")
    return res["result"]


def private_login(ip, info):
    try:
        addr = ipaddress.ip_address(ip)
        addr = getattr(addr, "ipv4_mapped", None) or addr
        ip = str(
            ipaddress.ip_network((addr, 24 if addr.version == 4 else 48), strict=False)
        )
    except ValueError:
        ip = "—"
    return ip, re.sub(r"SHA256:([A-Za-z0-9+/]{6})[A-Za-z0-9+/=]+", r"SHA256:\1…", info)


def message_source(kind, ip, info):
    area = location.region(ip)
    if kind == "login":
        ip, info = private_login(ip, info)
    return " ".join(filter(None, [ip, "· ≈ " + area if area else "", info]))


def deliver(msg):
    with lock:
        if msg["chat"] != get("chat"):
            return
    tg(
        "sendMessage",
        {"chat_id": msg["chat"], "text": msg["text"][:3800], "protect_content": True},
    )


def note(s, noise=False, urgent=False):
    chat = get("chat")
    if chat:
        queue(dict(chat=chat, text=s, noise=noise, urgent=urgent or s.startswith("🔴")))


def new_country(node, ip, timestamp):
    cc = location.lookup(ip)[1]
    if not cc:
        return False
    db = common.db
    cutoff = int(time.time()) - 30 * 86400
    known = dict(db.execute("select cc,last from login_country where n=? and last>?", (node, cutoff)))
    db.execute("insert into login_country values(?,?,?) on conflict(n,cc) do update "
               "set last=max(excluded.last,login_country.last)", (node, cc, timestamp))
    return bool(known) and cc not in known


LEVELS = {"critical": ("login", "system"), "high": ("app_log", "container", "health", "file", "resource"),
          "medium": ("scan", "ban"), "low": ("trusted", "normal", "docker")}
LEVEL = {k: name for name, keys in LEVELS.items() for k in keys}


def login_signals(e):
    n, ip, t = e["n"], e["ip"], e["t"]
    labels = []
    if e.get("recent_fail") is True:
        labels.append("Đăng nhập sau nhiều lỗi SSH")
    if new_country(n, ip, t):
        labels.append("Quốc gia mới trong 30 ngày")
    identity = admin.identity(ip, e["info"])
    addr = location.lookup(ip)[2]
    network = location.network(addr).split(" ")[0]
    for feature, raw in (("IP", addr), ("ASN", network),
                         ("Fingerprint", identity.split("@")[-1] if identity else "")):
        if not raw:
            continue
        value = hashlib.sha256(raw.encode()).hexdigest()
        cutoff = int(time.time()) - 2592000
        db = common.db
        known = db.execute("select 1 from seen_source where n=? and feature=? and last>? limit 1",
                           (n,feature,cutoff)).fetchone()
        previous = db.execute("select last from seen_source where n=? and feature=? and value=?",
                              (n,feature,value)).fetchone()
        if known and (not previous or previous[0] <= cutoff):
            labels.append(feature + " mới")
        db.execute("insert into seen_source values(?,?,?,?) on conflict(n,feature,value) do update "
                   "set last=max(last,excluded.last)", (n,feature,value,t))
    return labels


def remember_version(node, headers):
    match = re.match(r"VPS-Guard-Agent/(\d{1,3}\.\d{1,3}(?:\.\d{1,3})?)(?: |$)",
                     headers.get("User-Agent", ""))
    if match:
        raw = headers.get("X-VG-Features","")
        if len(raw) <= 120 and re.fullmatch("[a-z,]*",raw):
            key = "watch:" + node
            if get(key) != raw:
                put(key,raw)
        common.db.execute("insert into versions values(?,?) on conflict(n) do update "
                          "set v=excluded.v where v<>excluded.v", (node, match[1]))


def save(e):
    if not common.valid_alert(e):
        return 400
    kind = e["k"]
    if kind == "login" and admin.trusted(e["n"], e["ip"], e["info"], e["t"]):
        kind = "trusted"
    lifetime = common.policy()[common.LOG_TYPES[kind]] * 86400
    if e["t"] < time.time() - lifetime or e["t"] > time.time() + 300:
        print("Ignored alert outside time window", e["n"], flush=True)
        return 200
    clean()
    repeats = 0
    if kind == "app_log":
        try:
            name,category,repeats = app_logs.decode(e["info"])
        except ValueError:
            return 400
        # Persist only fixed, local labels and Docker metadata, even for CSV.
        e = dict(e,ip="",info=f"{name} · {repeats or 1} dòng · {app_logs.LABELS[category]}"+
                 (" · lặp lại" if repeats else ""))
    r = common.db.execute(
        "insert or ignore into alerts values(?,?,?,?,?,?)",
        (e["n"] + e["id"], e["t"], e["n"], kind, e["ip"], e["info"]),
    )
    if r.rowcount:
        muted = e["n"] + ":" + kind in json.loads(get("muted", "[]"))
        if kind == "container":
            found = re.fullmatch(r"([a-zA-Z0-9][a-zA-Z0-9_.-]{0,119}) · (oom|unhealthy|healthy|restart|restart-loop|exit-loop|exit-\d{1,3})", e["info"])
            if found:
                name, reason = found.groups()
                state = {"healthy":"good", "restart":"notice"}.get(reason, "bad")
                ref = "docker:" + e["n"] + ":" + name
                looping = reason.endswith("-loop")
                reason = {"exit-loop":"Thoát lỗi ≥3 lần trong 5 phút", "restart-loop":"Khởi động lại ≥3 lần trong 5 phút"}.get(reason,reason)
                sent = []
                fleet.signal(ref, e["n"]+" · "+name, reason, state, sent.append)
                if not muted:
                    if looping and not sent:
                        sent.append("🔴 "+e["n"]+" · "+name+" · "+reason)
                    for msg in sent:
                        note(msg, urgent=True)
                return 200
        if repeats or not get("chat") or kind == "trusted" or muted:
            return 200
        signals = login_signals(e) if kind == "login" else []
        if signals:
            common.db.execute("insert or replace into signals values(?,?)",
                              (e["n"] + e["id"], " · ".join(signals)))
        print("Alert", e["n"], e["k"], flush=True)
        note(
            "🛡 "
            + e["n"]
            + " · "
            + LABEL[e["k"]]
            + ("\n⚠️ " + " · ".join(signals) if signals else "")
            + "\n"
            + message_source(kind, e["ip"], e["info"])
            + "\n"
            + stamp(e["t"])
            + " VN", noise=kind in ("scan", "ban"), urgent=LEVEL[kind] == "critical"
        )
    return 200


def last_seen():
    return {
        node: common.db.execute(
            "select max(t) from alerts where n=?", (node,)
        ).fetchone()[0]
        for node in fleet.names(keys)
    }


def totals(sql, args):
    # Bounded range per type on (k,t) or (n,k,t), including sparse windows.
    return {
        kind: common.db.execute(
            "select count(*)" + sql + " and k=?", [*args, kind]
        ).fetchone()[0]
        for kind in LABEL
    }


def filters(sql, params, kind, search, status, level=""):
    args = list(params)
    if level:
        kinds = LEVELS[level]
        sql += " and k in (" + ",".join("?" for _ in kinds) + ")"
        args.extend(kinds)
    if kind:
        sql += " and k=?"
        args.append(kind)
    if kind=="app_log" and search.startswith("app:"):
        sql += " and substr(info,1,instr(info,' · ')-1)=?"
        args.append(search[4:])
    elif search:
        sql += " and (instr(ip,?) or instr(lower(info),lower(?)) or instr(n,lower(?)))"
        args.extend([search] * 3)
    if status in ("open", "done"):
        sql += " and id " + ("not " if status == "open" else "") + "in (select id from reviewed)"
    return sql, args


geo_lock = threading.Lock()


def geo_fill(db):
    # Compute only missing IPs. Never hold a write transaction during MMDB reads.
    with geo_lock:
        signature = location.signature()
        with lock, common.db:
            if get("geo_signature") != signature:
                common.db.execute("delete from geo_cache")
                put("geo_signature", signature)
        missing = db.execute("select ip from hits where ip not in (select ip from geo_cache)")
        while batch := missing.fetchmany(256):
            rows = []
            for ip, in batch:
                _, code, addr = location.lookup(ip)
                rows.append((ip,code,location.network(addr) if addr else ""))
            with lock, common.db:
                common.db.executemany("insert or ignore into geo_cache values(?,?,?)",rows)


def geography(data, n, h, kind, search, page, status, export, country, level=""):
    """Explicit analysis uses a separate connection outside the ingest lock."""
    from contextlib import closing
    if country and not re.fullmatch("[A-Z]{2}", country):
        raise ValueError()
    sql = " from alerts where t>? and t<=?"
    args = [data["end"] - h * 3600, data["end"]]
    if n:
        sql += " and n=?"
        args.append(n)
    sql, args = filters(sql, args, kind, search, status, level)
    with closing(sqlite3.connect("file:alerts.sqlite?mode=ro",uri=True)) as db:
        db.execute("pragma temp_store=memory")
        db.execute("create temp table hits as select ip,count(*) as total" + sql +
                   " and ip<>'' group by ip", args)
        geo_fill(db)
        db.execute("begin")
        grouped = " from hits cross join geo_cache using(ip) where "
        data["countries"] = [[cc,location.country_name(cc),hits] for cc,hits in db.execute(
            "select cc,sum(total)" + grouped + "cc<>'' group by cc order by 2 desc,1")]
        extra, binds = (" and cc=?", [country]) if country else ("", [])
        data["topIps"] = db.execute("select ip,total" + grouped + "1" + extra +
                                    " order by 2 desc,1 limit 5", binds).fetchall()
        data["topAsn"] = db.execute("select asn,sum(total)" + grouped + "asn<>''" + extra +
                                    " group by asn order by 2 desc,1 limit 5", binds).fetchall()
        if country:
            sql += " and ip in (select ip from geo_cache where cc=?)"
            args.append(country)
        if not country:
            return
        size = 1000 if export else 25
        rows = db.execute("select t,n,k,ip,info,id,id in (select id from reviewed)" + sql
                          + " order by t desc,rowid desc limit ? offset ?",
                          [*args,size+1,page*size]).fetchall()
        data.update(ids=[r[5] for r in rows[:size]], reviewed=[bool(r[6]) for r in rows[:size]],
                    items=[r[:5] for r in rows[:size]], more=len(rows)>size)


def snapshot(
    n="", h=24, kind="", search="", page=0, until=None, status="", export=False, level=""
):
    now = int(time.time())
    end = min(now, until or now)
    sql = " from alerts where t>? and t<=?"
    args = [end - h * 3600, end]
    if n:
        sql += " and n=?"
        args.append(n)
    counts = totals(sql, args)
    bins = [0] * 24
    for i, total in common.db.execute(
        "select (? - t)/?,count(*)" + sql + " and k='scan' group by 1",
        [end, h * 150, *args],
    ):
        bins[23 - i] = total
    sql, args = filters(sql, args, kind, search, status, level)
    size = 1000 if export else 25
    rows = common.db.execute(
        "select t,n,k,ip,info,id,id in (select id from reviewed)"
        + sql
        + " order by t desc,rowid desc limit ? offset ?",
        [*args, size + 1, page * size],
    ).fetchall()
    return dict(
        ids=[r[5] for r in rows[:size]],
        reviewed=[bool(r[6]) for r in rows[:size]],
        mfa=bool(get("otp")),
        failure=get("failure"),
        bins=bins,
        items=[r[:5] for r in rows[:size]],
        more=len(rows) > size,
        end=end,
        labels=LABEL, levels=LEVEL, dropped=int(get("dropped","0")),
        delivery=dict(common.db.execute("select priority,count(*) from queue group by priority")),
        stats={LABEL[k]: counts.get(k, 0) for k in LABEL},
        nodes=last_seen(),
        openApps=fleet.open_count(),
        pending=common.db.execute("select count(*) from queue").fetchone()[0],
        chat=bool(get("chat")),
    )


def botupdate(u):
    m = u.get("message", {})
    chat = m.get("chat", {})
    cid = str(chat.get("id", ""))
    if (
        chat.get("type") != "private"
        or str(m.get("from", {}).get("id")) != cid
        or not cid.isdigit()
    ):
        return
    text = m.get("text", "")
    uid = str(u.get("update_id", ""))
    if get("last_update") == uid:
        return
    if (
        get("pair")
        and int(get("expiry", "0")) > time.time()
        and hmac.compare_digest(text.encode(), ("/start " + get("pair")).encode())
    ):
        if get("chat") != cid:
            # Never deliver queued private messages to a previously paired account.
            common.db.execute("delete from queue")
        admin.audit("Đã ghép Telegram")
        put("chat", cid)
        put("pair", "")
        note("✅ VPS Guard đã kết nối. /nodes · /apps · /status · /ssh · /attack · /banned")
        put("last_update", uid)
        return
    if get("chat") != cid or not text.startswith("/"):
        return
    put("last_update", uid)
    if text == "/nodes":
        rows = [a + " · " + (stamp(t) if t else "Chưa có cảnh báo")
                for a, t in last_seen().items()]
        for offset in range(0, len(rows), 50):
            note("Cảnh báo gần nhất • VN\n" + "\n".join(rows[offset:offset+50]))
    elif text == "/apps":
        rows = common.db.execute("select label,started from incidents where ended is null "
                                 "order by id desc limit 8").fetchall()
        note("Sự cố đang mở • tối đa 8\n" +
             ("\n".join(stamp(t)+" · "+label[:300] for label,t in rows) or "Chưa ghi nhận"))
    elif text in ("/status", "/security"):
        now = int(time.time())
        counts = totals(" from alerts where t>? and t<=?", [now - 86400, now])
        note(
            "Trong 24 giờ\n"
            + "\n".join(v + " · " + str(counts.get(k, 0)) for k, v in LABEL.items())
        )
    elif text in ("/ssh", "/attack", "/banned"):
        k = {"/ssh": "login", "/attack": "scan", "/banned": "ban"}[text]
        note(
            "\n".join(
                " ".join(
                    [stamp(t), a, message_source(k, ip, s)]
                )
                for t, a, ip, s in common.db.execute(
                    "select t,n,ip,info from alerts where k=? order by t desc,rowid desc limit 8",
                    (k,),
                )
            )
            or "Chưa có cảnh báo"
        )
    else:
        note("/nodes /apps /status /ssh /attack /banned")


def pair(sid):
    bot = tg("getMe", {})["username"]
    nonce = secrets.token_urlsafe(24)
    with lock, common.db:
        if not admin.valid(sid):
            raise PermissionError()
        secret = get("hook") or secrets.token_hex(32)
        put("hook", secret)
    tg(
        "setWebhook",
        {
            "url": "https://" + DOMAIN + "/telegram",
            "secret_token": secret,
            "allowed_updates": ["message"],
            "max_connections": 1,
        },
    )
    with lock, common.db:
        if not admin.valid(sid) or get("hook") != secret:
            raise PermissionError()
        put("pair", nonce)
        put("expiry", str(int(time.time()) + 300))
    return {"url": "https://t.me/" + bot + "?start=" + nonce}


def accepts_gzip(header):
    for item in header.lower().split(","):
        encoding, *params = item.strip().split(";")
        if encoding.strip() == "gzip":
            for param in params:
                key, _, val = param.strip().partition("=")
                if key.strip() == "q":
                    try:
                        return 0 < float(val) <= 1
                    except ValueError:
                        return False
            return True
    return False


def ready():
    if not lock.acquire(timeout=0.25):
        return False
    try:
        common.db.execute("select id from queue limit 1").fetchone()
        common.db.execute("select rowid from alerts limit 1").fetchone()
        return True
    except sqlite3.Error:
        return False
    finally:
        lock.release()


class Web(http.server.BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(12)

    def log_message(self, *a):
        pass

    def reply(self, obj, status=200, cookie=None, ingest_error=None, challenge=None):
        html = obj is PAGE
        data = obj if isinstance(obj, bytes) else json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode()
        self.send_response(status)
        if challenge is not None:
            self.send_header("Set-Cookie", f"__Host-vg-flow={challenge}; Path=/; "
                             f"Max-Age={passkeys.TTL if challenge else 0}; HttpOnly; Secure; SameSite=Strict")
        if ingest_error:
            self.send_header("X-VPS-Guard-Error", ingest_error)
        if cookie is not None:
            self.send_header(
                "Set-Cookie",
                f"__Host-vg={cookie}; Path=/; Max-Age={admin.SESSION if cookie else 0}; HttpOnly; Secure; SameSite=Strict",
            )
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header(
            "Permissions-Policy", "camera=(), microphone=(), geolocation=()"
        )
        self.send_header("Vary", "Accept-Encoding")
        if (
            len(data) > 1200
            and accepts_gzip(self.headers.get("Accept-Encoding", ""))
            and (html or len(data) >= 2048)
        ):
            data = COMPRESSED if html else gzip.compress(data, compresslevel=1)
            self.send_header("Content-Encoding", "gzip")
        self.send_header(
            "Content-Type", "text/html; charset=utf-8" if html else "application/json"
        )
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            f"default-src 'none'; connect-src 'self'; img-src 'self'; manifest-src 'self'; script-src 'sha256-{SCRIPT_HASH}'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
        )
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def do_HEAD(self):
        if self.path.split("?", 1)[0] in ("/health", "/ready", *ICONS):
            self.handle_one(False)
        else:
            self.reply({}, 404)

    def do_GET(self):
        self.handle_one(False)

    def do_POST(self):
        self.handle_one(True)

    def handle_one(self, postmethod):
        try:
            path = urllib.parse.urlsplit(self.path)
            p = path.path
            if not postmethod and p in ICONS:
                mime, icon = ICONS[p]
                self.send_response(200)
                self.send_header("Content-Type", mime)
                self.send_header("Cache-Control", "public, max-age=86400")
                self.send_header("X-Content-Type-Options", "nosniff")
                if p == "/world.json":
                    self.send_header("Vary","Accept-Encoding")
                    if accepts_gzip(self.headers.get("Accept-Encoding","")):
                        icon = gzip.compress(icon, compresslevel=1)
                        self.send_header("Content-Encoding","gzip")
                self.send_header("Content-Length", str(len(icon)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(icon)
                return
            if not postmethod and p in ("/health", "/ready"):
                if p == "/ready" and not ready():
                    return self.reply({"status": "unavailable"}, 503)
                return self.reply({"status": "ok"})
            auth = self.headers.get("Authorization", "").encode()
            if postmethod and p.startswith("/coolify/"):
                token = p[9:]
                with lock:
                    allowed = fleet.hook_ok(token)
                if not allowed:
                    return self.reply({}, 403)
                data = self.body(65536)
                with lock, common.db:
                    if not fleet.hook_ok(token):
                        raise PermissionError()
                    accepted = fleet.receive(data, note)
                    if accepted:
                        sites.webhook(data)
                return self.reply({"accepted": accepted})
            if postmethod and p == "/ingest":
                n = fleet.authenticate(auth, keys)
                if not n:
                    return self.reply({}, 403, ingest_error="auth")
                e = self.body(common.MAX_BODY)
                if e["n"] != n:
                    return self.reply({}, 403, ingest_error="node")
                if e == {"n": n, "probe": True}:
                    if not ready():
                        return self.reply({}, 503)
                    return self.reply({"ready": True})
                if "events" in e:
                    events = e["events"]
                    if (set(e) != {"n", "events"} or not isinstance(events, list)
                            or not 1 <= len(events) <= common.BATCH_LIMIT
                            or not all(common.valid_alert(x) for x in events)):
                        return self.reply({}, 400)
                    if any(x.get("n") != n for x in events):
                        return self.reply({}, 403, ingest_error="node")
                    with lock, common.db:
                        if fleet.authenticate(auth, keys) != n:
                            raise PermissionError()
                        remember_version(n, self.headers)
                        for event in events:
                            if save(event) != 200:
                                raise ValueError("batch rejected")
                    return self.reply(b"BATCH-OK")
                with lock, common.db:
                    if fleet.authenticate(auth, keys) != n:
                        raise PermissionError()
                    code = save(e)
                    if code == 200:
                        remember_version(n, self.headers)
                return self.reply(b"OK", code)
            if postmethod and p == "/telegram":
                with lock:
                    secret = get("hook")
                if not secret or not hmac.compare_digest(
                    secret.encode(),
                    self.headers.get("X-Telegram-Bot-Api-Secret-Token", "").encode(),
                ):
                    return self.reply({}, 403)
                u = self.body(65536)
                with lock, common.db:
                    botupdate(u)
                return self.reply({})
            if not postmethod and p == "/":
                return self.reply(PAGE)
            if (
                not postmethod
                or self.headers.get("X-Guard") != "1"
                or self.headers.get("Origin") != "https://" + DOMAIN
            ):
                return self.reply({}, 403)
            jar = http.cookies.SimpleCookie(self.headers.get("Cookie", ""))
            sid = jar["__Host-vg"].value if "__Host-vg" in jar else ""
            if p in ("/passkey/login", "/passkey/register"):
                data = self.body(32768)
                register = p == "/passkey/register"
                if data.get("step") == "begin":
                    with lock, common.db:
                        if register:
                            passkeys.check_password(data, PASSWORD, sid)
                        options, token = passkeys.begin(DOMAIN, register, sid)
                    return self.reply(options, challenge=token)
                if data.get("step") != "finish":
                    return self.reply({}, 400)
                token = jar["__Host-vg-flow"].value if "__Host-vg-flow" in jar else ""
                with lock, common.db:
                    new = passkeys.finish(DOMAIN, register, sid, token, data)
                    if new:
                        admin.sessions.pop(sid, None)
                        admin.recovered.discard(sid)
                return self.reply({"ok": True}, cookie=new, challenge="")
            if p == "/login":
                data = self.body(2048)
                with lock, common.db:
                    new = admin.authenticate(data, PASSWORD)
                    if new:
                        admin.sessions.pop(sid, None)
                        admin.recovered.discard(sid)
                    elif (
                        len(admin.attempts) >= 5
                        and time.time() - int(get("login_warning", "0")) >= 900
                    ):
                        put("login_warning", str(int(time.time())))
                        admin.audit("Nhiều lần đăng nhập Dashboard thất bại")
                if not new:
                    return self.reply(
                        {"error": "Mật khẩu hoặc mã xác thực chưa đúng."}, 401
                    )
                return self.reply({"ok": True}, cookie=new)
            with lock:
                authorized = admin.valid(sid)
            if not authorized:
                return self.reply({}, 401, cookie="")
            if p == "/logout":
                with lock:
                    admin.sessions.pop(sid, None)
                    admin.recovered.discard(sid)
                return self.reply({}, cookie="")
            if p == "/manage":
                data = self.body(32768)
                with lock, common.db:
                    if not admin.valid(sid):
                        raise PermissionError()
                    if data["action"] == "fleet":
                        result = fleet.summary(last_seen(), data.get("apps", True))
                        result["watch"] = {k[6:]:v.split(",") for k,v in common.db.execute("select k,v from kv where k glob 'watch:*'")}
                        result["versions"] = dict(common.db.execute("select n,v from versions"))
                        result["hubVersion"] = common.VERSION
                        result["geoVersion"] = location.signature()
                        result["options"] = {"sites": bool(common.db.execute("select 1 from sites where enabled=1").fetchone()), "backup":env.get("VG_AUTO_BACKUP")=="1"}
                        result["queue"] = dict(common.db.execute("select priority,count(*) from queue group by priority"))
                        result["lost"] = int(get("dropped","0"))
                        if data.get("apps",True):
                            result["sites"] = sites.summary()
                            result["logApps"] = app_logs.summary()
                    elif data["action"] in logbook.ACTIONS:
                        result = logbook.change(data,sid,PASSWORD,filters)
                    elif data["action"] in sites.ACTIONS:
                        result = sites.change(data,sid,PASSWORD)
                    elif data["action"] in fleet.ACTIONS:
                        result = fleet.change(data, sid, PASSWORD, keys, note)
                    elif data["action"] == "revokePasskey":
                        passkeys.revoke(data, PASSWORD, sid)
                        result = {}
                    else:
                        result = admin.change(data, sid, PASSWORD, fleet.names(keys))
                    if data["action"] == "settings":
                        result["recoverySession"] = sid in admin.recovered
                        result["hosts"] = fleet.names(keys)
                return self.reply(result)
            if p == "/api":
                query = path.query
                if postmethod:
                    length = int(self.headers.get("Content-Length", "0"))
                    if not 0 <= length <= 4096:
                        return self.reply({}, 400)
                    query = self.rfile.read(length).decode()
                q = urllib.parse.parse_qs(query)
                n = q.get("node", [""])[0]
                h = int(q.get("h", ["24"])[0])
                kind = q.get("kind", [""])[0]
                search = q.get("q", [""])[0].strip()[:128]
                page = max(0, min(100000, int(q.get("page", ["0"])[0])))
                until = int(q.get("until", ["0"])[0])
                level = q.get("level", [""])[0]
                if level and level not in LEVELS:
                    return self.reply({}, 400)
                if (n and n not in fleet.names(keys)) or (kind and kind not in LABEL):
                    return self.reply({}, 400)
                h = h if h in (24,168,720,2160) else 24
                group = q.get("group",[""])[0]=="1" and q.get("export",[""])[0]!="1"
                country = q.get("country",[""])[0] if q.get("geo",[""])[0]=="1" else ""
                with lock:
                    d = snapshot(
                        n,
                        h,
                        kind,
                        search,
                        page,
                        until,
                        q.get("status", [""])[0],
                        q.get("export", [""])[0] == "1", level,
                    )
                    anchor,d["unread"] = logbook.snapshot_id()
                    d["scope"] = dict(anchor=anchor,end=d["end"],node=n,h=h,kind=kind,search=search,
                                      status=q.get("status",[""])[0],level=level,country=country,group=group)
                if q.get("geo", [""])[0] == "1":
                    geography(d, n, h, kind, search, page,
                              q.get("status", [""])[0], q.get("export", [""])[0] == "1",
                              q.get("country", [""])[0], level)
                if group and anchor:
                    with lock:
                        sql,args = logbook.scope_sql(d["scope"],filters)
                    logbook.grouped(d,sql,args,page)
                with lock:
                    d["signals"] = dict(common.db.execute(
                        "select id,detail from signals where id in (select value from json_each(?))",
                        (json.dumps(d["ids"]),)))
                # Resolve only the returned page, outside the SQLite critical section.
                d["regions"] = {ip: location.region(ip) for ip in {r[3] for r in d["items"]} if ip}
                return self.reply(d)
            elif self.headers.get("X-Guard") == "1":
                if p == "/pair":
                    data = self.body(2048)
                    with lock:
                        admin.limit()
                        if not hmac.compare_digest(
                            data.get("password", "").encode(), PASSWORD.encode()
                        ):
                            raise PermissionError()
                        admin.attempts.pop()
                    return self.reply(pair(sid))
                if p == "/test":
                    with lock:
                        cid = get("chat")
                    if not cid:
                        return self.reply({"error": "Hãy kết nối bot trước."}, 409)
                    deliver(
                        {
                            "chat": cid,
                            "text": "✅ VPS Guard • Hub gửi Telegram thành công",
                        }
                    )
                    return self.reply({"ok": True})
            self.reply({}, 404)
        except TimeoutError:
            self.reply({"error": "Quá nhiều lần thử. Đợi 60 giây rồi thử lại."}, 429)
        except PermissionError:
            self.reply({"error": "Kiểm tra mật khẩu và mã xác thực."}, 403)
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as e:
            print("HTTP error", type(e).__name__, flush=True)
            self.reply(
                {
                    "error": "Không xử lý được yêu cầu. Kiểm tra cấu hình hoặc dữ liệu đã nhập."
                },
                400,
            )

    def body(self, limit):
        size = int(self.headers.get("Content-Length", 0))
        if not 0 < size <= limit:
            raise ValueError()
        return json.loads(self.rfile.read(size))


class BoundedServer(http.server.ThreadingHTTPServer):
    slots = threading.BoundedSemaphore(20)

    def process_request(self, request, client_address):
        if not self.slots.acquire(False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()


def run():
    if env.get("VG_AUTO_BACKUP") == "1":
        import archive_db
        start(lambda: archive_db.periodic(note))
    start(logbook.maintenance)
    sites.init(note)
    start(lambda: sites.monitor(note))
    if sites.configured():
        start(sites.sync_loop)
        with lock, common.db:
            sites.request_sync(True)
    start(lambda: sendloop(deliver))
    print("Hub listening on 9187", flush=True)
    BoundedServer(("0.0.0.0", 9187), Web).serve_forever()
