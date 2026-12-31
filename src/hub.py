import asyncio
import base64
import gzip
import hashlib
import hmac
import http.cookies
import ipaddress
import json
import re
import secrets
import sqlite3
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from email.message import Message
from pathlib import Path

import admin
import common
from common import clean, env, get, lock, post, put, queue, sendloop, stamp, start

PAGE = Path(__file__).with_name("dash.html").read_bytes()
SCRIPT_HASH = base64.b64encode(
    hashlib.sha256(
        PAGE.split(b"<script>")[1].split(b"</script>")[0].replace(b"\r\n", b"\n")
    ).digest()
).decode()
COMPRESSED = gzip.compress(PAGE, compresslevel=6)

PASSWORD = env["VG_PASSWORD"]
TOKEN = env["VG_TOKEN"]
DOMAIN = env["VG_DOMAIN"]
keys = {
    "oracle-main": env["VG_LOCAL"],
    "quynhdx": env["VG_QDX"],
    "dev-vm": env["VG_DEV"],
}


def validate(password, agents):
    if len(password.strip()) < 24 or len(password.encode()) > 512:
        raise RuntimeError("VG_PASSWORD needs at least 24 characters")
    for name, key in agents.items():
        if not common.valid_key(key):
            raise RuntimeError(
                "Agent key needs 32–256 visible ASCII characters without spaces: "
                + name
            )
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
    "docker": "Container mới",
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
        ip = str(
            ipaddress.ip_network((addr, 24 if addr.version == 4 else 48), strict=False)
        )
    except ValueError:
        ip = "—"
    return ip, re.sub(r"SHA256:([A-Za-z0-9+/]{6})[A-Za-z0-9+/=]+", r"SHA256:\1…", info)


def deliver(msg):
    with lock:
        if not get("chat") or msg["chat"] != get("chat"):
            return
    tg(
        "sendMessage",
        {"chat_id": msg["chat"], "text": msg["text"][:3800], "protect_content": True},
    )


def note(s):
    if get("chat"):
        queue(dict(chat=get("chat"), text=s))


def save(e):
    if (
        e["n"] not in keys
        or e["k"] not in LABEL
        or e["k"] == "trusted"
        or type(e["t"]) is not int
        or not all(
            isinstance(e[k], str) and len(e[k]) <= 260 for k in ["id", "ip", "info"]
        )
    ):
        return 400
    # Normalize log text before storing or rendering it in notifications.
    e = dict(e, info="".join(c if c.isprintable() else " " for c in e["info"]))
    if not re.fullmatch("[0-9a-f]{32}", e["id"]):
        return 400
    if e["t"] < time.time() - 2592000 or e["t"] > time.time() + 300:
        print("Ignored alert outside time window", e["n"], flush=True)
        return 200
    clean()
    kind = e["k"]
    if kind == "login" and admin.trusted(e["n"], e["ip"], e["info"], e["t"]):
        kind = "trusted"
    r = common.db.execute(
        "insert or ignore into alerts values(?,?,?,?,?,?)",
        (e["n"] + e["id"], e["t"], e["n"], kind, e["ip"], e["info"]),
    )
    if r.rowcount:
        if kind == "trusted" or e["n"] + ":" + kind in json.loads(get("muted", "[]")):
            return 200
        print("Alert", e["n"], e["k"], flush=True)
        ip, info = e["ip"], e["info"]
        if e["k"] == "login":
            ip, info = private_login(ip, info)
        note(
            "🛡 "
            + e["n"]
            + " · "
            + LABEL[e["k"]]
            + "\n"
            + ip
            + " "
            + info
            + "\n"
            + stamp(e["t"])
            + " VN"
        )
    return 200


def last_seen(reader=None):
    reader = reader or common.db
    return {
        node: reader.execute("select max(t) from alerts where n=?", (node,)).fetchone()[
            0
        ]
        for node in keys
    }


def snapshot(
    n="",
    h=24,
    kind="",
    search="",
    page=0,
    until=None,
    status="",
    export=False,
    watermark=None,
    reader=None,
):
    reader = reader or common.db
    newest = reader.execute("select coalesce(max(rowid),0) from alerts").fetchone()[0]
    cutoff = newest if watermark is None else min(newest, max(0, watermark))
    now = int(time.time())
    end = min(now, until or now)
    scope = " from alerts where 1=1"
    scope_args = []
    if n:
        scope += " and n=?"
        scope_args.append(n)
    # Range counts use (kind,time) or (node,kind,time). No aggregate sort.
    if cutoff < newest:
        scope += " and rowid<=?"
        scope_args.append(cutoff)
    sql = scope + " and t>? and t<=?"
    args = [*scope_args, end - h * 3600, end]
    counts = {
        k: reader.execute("select count(*)" + sql + " and k=?", [*args, k]).fetchone()[
            0
        ]
        for k in LABEL
    }
    bins = [0] * 24
    if counts["scan"]:
        span_sql = scope + " and k='scan'"
        step = h * 150
        for i in range(24):
            stop = end - i * step
            bins[23 - i] = reader.execute(
                "select count(*)" + span_sql + " and t>? and t<=?",
                [*scope_args, stop - step, stop],
            ).fetchone()[0]
    if kind:
        sql += " and k=?"
        args.append(kind)
    if search:
        sql += " and (instr(ip,?) or instr(lower(info),lower(?)) or instr(n,lower(?)))"
        args.extend([search] * 3)
    if status in ("open", "done"):
        sql += (
            " and id "
            + ("not " if status == "open" else "")
            + "in (select id from reviewed)"
        )
    size = 1000 if export else 25
    rows = reader.execute(
        "select t,n,k,ip,info,id,id in (select id from reviewed)"
        + sql
        + " order by t desc,rowid desc limit ? offset ?",
        [*args, size + 1, page * size],
    ).fetchall()

    def setting(name):
        row = reader.execute("select v from kv where k=?", (name,)).fetchone()
        return row[0] if row else ""

    return dict(
        watermark=cutoff,
        ids=[r[5] for r in rows[:size]],
        reviewed=[bool(r[6]) for r in rows[:size]],
        mfa=bool(setting("otp")),
        failure=setting("failure"),
        bins=bins,
        items=[r[:5] for r in rows[:size]],
        more=len(rows) > size,
        end=end,
        labels=LABEL,
        stats={LABEL[k]: counts.get(k, 0) for k in LABEL},
        nodes=last_seen(reader),
        pending=reader.execute("select count(*) from queue").fetchone()[0],
        chat=bool(setting("chat")),
    )


def read_snapshot(*args, **kwargs):
    # A separate WAL snapshot keeps slow searches off the ingest connection.
    with closing(
        sqlite3.connect("file:alerts.sqlite?mode=ro", uri=True, timeout=3)
    ) as reader:
        reader.execute("pragma cache_size=-1024")
        reader.execute("begin")
        return snapshot(*args, reader=reader, **kwargs)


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
            put("failure", "")
            # Never deliver queued private messages to a previously paired account.
            common.db.execute("delete from queue")
        admin.audit("Đã ghép Telegram")
        put("chat", cid)
        put("pair", "")
        note("✅ VPS Guard đã kết nối. /nodes · /status · /ssh · /attack · /banned")
        put("last_update", uid)
        return
    if get("chat") != cid or not text.startswith("/"):
        return
    put("last_update", uid)
    if text == "/nodes":
        note(
            "Cảnh báo gần nhất • VN\n"
            + "\n".join(
                a + " · " + (stamp(t) if t else "Chưa có cảnh báo")
                for a, t in last_seen().items()
            )
        )
    elif text in ("/status", "/security"):
        counts = dict(
            common.db.execute(
                "select k,count(*) from alerts where t>? group by k",
                (int(time.time()) - 86400,),
            )
        )
        note(
            "Trong 24 giờ\n"
            + "\n".join(v + " · " + str(counts.get(k, 0)) for k, v in LABEL.items())
        )
    elif text in ("/ssh", "/attack", "/banned"):
        k = {"/ssh": "login", "/attack": "scan", "/banned": "ban"}[text]
        note(
            "\n".join(
                " ".join(
                    [stamp(t), a, *(private_login(ip, s) if k == "login" else (ip, s))]
                )
                for t, a, ip, s in common.db.execute(
                    "select t,n,ip,info from alerts where k=? order by t desc,rowid desc limit 8",
                    (k,),
                )
            )
            or "Chưa có cảnh báo"
        )
    else:
        note("/nodes /status /ssh /attack /banned")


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


class Web:
    """One complete request. The ASGI server handles HTTP framing."""

    def __init__(self, path, headers, payload):
        self.path = path
        self.headers = headers
        self.payload = payload

    def reply(self, obj, status=200, cookie=None):
        html = obj is PAGE
        data = (
            obj
            if isinstance(obj, bytes)
            else json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode()
        )
        headers = {
            "content-type": "text/html; charset=utf-8" if html else "application/json",
            "cache-control": "no-store",
            "referrer-policy": "no-referrer",
            "permissions-policy": "camera=(), microphone=(), geolocation=()",
            "x-content-type-options": "nosniff",
            "x-frame-options": "DENY",
            "vary": "Accept-Encoding",
            "content-security-policy": f"default-src 'none'; connect-src 'self'; script-src 'sha256-{SCRIPT_HASH}'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
        }
        if cookie is not None:
            headers["set-cookie"] = (
                f"__Host-vg={cookie}; Path=/; Max-Age={admin.SESSION if cookie else 0}; HttpOnly; Secure; SameSite=Strict"
            )
        if html and "gzip" in self.headers.get("Accept-Encoding", "").lower().split(
            ", "
        ):
            data = COMPRESSED
            headers["content-encoding"] = "gzip"
        headers["content-length"] = str(len(data))
        return status, [(k.encode(), v.encode()) for k, v in headers.items()], data

    def body(self, limit):
        if not 0 < len(self.payload) <= limit:
            raise ValueError()
        data = json.loads(self.payload)
        if not isinstance(data, dict):
            raise ValueError()
        return data

    def handle_one(self):
        try:
            p = self.path
            auth = self.headers.get("Authorization", "").encode()
            if p == "/ingest":
                n = next(
                    (
                        a
                        for a, k in keys.items()
                        if hmac.compare_digest(auth, ("Bearer " + k).encode())
                    ),
                    None,
                )
                if not n:
                    return self.reply({}, 403)
                e = self.body(4096)
                if e["n"] != n:
                    return self.reply({}, 403)
                with lock, common.db:
                    code = save(e)
                return self.reply(b"OK", code)
            if p == "/telegram":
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
            if (
                self.headers.get("X-Guard") != "1"
                or self.headers.get("Origin") != "https://" + DOMAIN
            ):
                return self.reply({}, 403)
            jar = http.cookies.SimpleCookie(self.headers.get("Cookie", ""))
            sid = jar["__Host-vg"].value if "__Host-vg" in jar else ""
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
                data = self.body(4096)
                with lock, common.db:
                    if not admin.valid(sid):
                        raise PermissionError()
                    result = admin.change(data, sid, PASSWORD, keys)
                    if data["action"] == "settings":
                        result["recoverySession"] = sid in admin.recovered
                return self.reply(
                    result,
                    cookie="" if data["action"] in ("enable", "disable") else None,
                )
            if p == "/api":
                q = urllib.parse.parse_qs(self.payload.decode(), max_num_fields=12)
                n = q.get("node", [""])[0]
                h = int(q.get("h", ["24"])[0])
                kind = q.get("kind", [""])[0]
                search = q.get("q", [""])[0].strip()[:100]
                page = max(0, min(100000, int(q.get("page", ["0"])[0])))
                until = int(q.get("until", ["0"])[0])
                if (n and n not in keys) or (kind and kind not in LABEL):
                    return self.reply({}, 400)
                mark = q.get("watermark", [""])[0]
                d = read_snapshot(
                    n,
                    h if h in (24, 168, 720) else 24,
                    kind,
                    search,
                    page,
                    until,
                    q.get("status", [""])[0],
                    q.get("export", [""])[0] == "1",
                    int(mark) if mark else None,
                )
                with lock:
                    if not admin.valid(sid):
                        return self.reply({}, 401)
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
            return self.reply({}, 404)
        except TimeoutError:
            return self.reply(
                {"error": "Quá nhiều lần thử. Đợi 60 giây rồi thử lại."}, 429
            )
        except PermissionError:
            return self.reply({"error": "Kiểm tra mật khẩu và mã xác thực."}, 403)
        except (ConnectionError, sqlite3.Error) as exc:
            print("Service error", type(exc).__name__, flush=True)
            return self.reply({"error": "Dịch vụ tạm thời chưa sẵn sàng."}, 503)
        except Exception as e:
            print("HTTP error", type(e).__name__, flush=True)
            return self.reply(
                {
                    "error": "Không xử lý được yêu cầu. Kiểm tra cấu hình hoặc dữ liệu đã nhập."
                },
                400,
            )


# Keep memory bounded on the 128 MiB Hub. Do not run additional processes:
# the admin sessions and outbound worker belong to this single instance.
pool = ThreadPoolExecutor(max_workers=6, thread_name_prefix="guard")
limits = {
    "/ingest": 4096,
    "/telegram": 65536,
    "/manage": 4096,
    "/api": 4096,
    "/login": 2048,
    "/pair": 2048,
    "/logout": 128,
    "/test": 128,
}


async def application(scope, receive, send):
    if scope["type"] != "http":
        raise RuntimeError("Only HTTP is supported")
    method = scope["method"]
    path = scope["path"]
    headers = Message()
    for k, v in scope["headers"]:
        headers[k.decode("ascii")] = v.decode("latin-1")
    web = Web(path, headers, b"")
    limit = limits.get(path, 0)
    result = None
    if method == "GET" and path == "/":
        result = web.reply(PAGE)
    elif method != "POST" or not limit:
        result = web.reply({}, 404)
    elif any(
        len(headers.get_all(k, [])) > 1
        for k in (
            "authorization",
            "origin",
            "x-guard",
            "cookie",
            "x-telegram-bot-api-secret-token",
        )
    ):
        result = web.reply({}, 400)
    else:
        data = bytearray()
        try:
            async with asyncio.timeout(12):
                while True:
                    packet = await receive()
                    if packet["type"] == "http.disconnect":
                        return
                    chunk = packet.get("body", b"")
                    if len(data) + len(chunk) > limit:
                        result = web.reply({}, 413)
                        break
                    data.extend(chunk)
                    if not packet.get("more_body", False):
                        web.payload = bytes(data)
                        break
        except TimeoutError:
            result = web.reply({}, 408)
        else:
            if result is None:
                result = await asyncio.get_running_loop().run_in_executor(
                    pool, web.handle_one
                )
    status, out, body = result
    await send({"type": "http.response.start", "status": status, "headers": out})
    await send({"type": "http.response.body", "body": body})


def run():
    import uvicorn

    start(lambda: sendloop(deliver))
    print("Hub listening on 9187", flush=True)
    uvicorn.run(
        application,
        host="0.0.0.0",
        port=9187,
        workers=1,
        loop="asyncio",
        http="h11",
        ws="none",
        lifespan="off",
        access_log=False,
        server_header=False,
        proxy_headers=False,
        limit_concurrency=20,
        timeout_keep_alive=4,
        timeout_graceful_shutdown=15,
        h11_max_incomplete_event_size=16384,
    )
