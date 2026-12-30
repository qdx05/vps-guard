import base64
import hmac
import json
import re
import secrets
import time
from pathlib import Path

import common
from common import clean, env, get, lock, post, put, queue, sendloop, stamp, start

PAGE = Path(__file__).with_name("dash.html").read_bytes()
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
if min(map(len, [PASSWORD, *keys.values()])) < 24 or len(set(keys.values())) != 3:
    raise RuntimeError("Use different generated keys")
if not re.fullmatch("[a-z0-9.-]+", DOMAIN):
    raise RuntimeError("Check domain")
LABEL = {
    "scan": "Nghi dò SSH",
    "login": "SSH ngoài danh sách tin cậy",
    "ban": "Fail2ban chặn",
    "file": "Thay đổi tệp",
    "health": "Lỗi giám sát",
    "docker": "Container mới",
}


def tg(method, body):
    if not re.fullmatch(r"\d+:[A-Za-z0-9_-]{25,}", TOKEN):
        raise ValueError("token")
    res = json.loads(post("https://api.telegram.org/bot" + TOKEN + "/" + method, body))
    if not res.get("ok"):
        raise RuntimeError("telegram")
    return res["result"]


def deliver(msg):
    tg(
        "sendMessage",
        {"chat_id": msg["chat"], "text": msg["text"][:3800], "protect_content": True},
    )


def note(s):
    if get("chat"):
        queue(dict(chat=get("chat"), text=s))


def save(e):
    if (
        e["k"] not in LABEL
        or not isinstance(e["t"], int)
        or not all(
            isinstance(e[k], str) and len(e[k]) <= 260 for k in ["id", "ip", "info"]
        )
    ):
        return 400
    if not re.fullmatch("[0-9a-f]{32}", e["id"]):
        return 400
    if abs(time.time() - e["t"]) > 2592000:
        return 200
    clean()
    r = common.db.execute(
        "insert or ignore into alerts values(?,?,?,?,?,?)",
        (e["n"] + e["id"], e["t"], e["n"], e["k"], e["ip"], e["info"]),
    )
    if r.rowcount:
        print("Alert", e["n"], e["k"], flush=True)
        note(
            "🛡 "
            + e["n"]
            + " · "
            + LABEL[e["k"]]
            + "\n"
            + e["ip"]
            + " "
            + e["info"]
            + "\n"
            + stamp(e["t"])
            + " VN"
        )
    return 200


def snapshot(n="", h=24):
    q = " where t>=? and (?='' or n=?)"
    args = (time.time() - h * 3600, n, n)
    totals = dict(
        common.db.execute("select k,count(*) from alerts" + q + " group by k", args)
    )
    step = h * 150
    end = int(time.time())
    bins = [0] * 24
    for idx, num in common.db.execute(
        "select (? - t)/?,count(*) from alerts" + q + " and k=? group by 1",
        (end, step, *args, "scan"),
    ):
        bins[23 - min(23, max(0, idx))] += num
    recent = list(
        common.db.execute(
            "select t,n,k,ip,info from alerts"
            + q
            + " order by t desc,rowid desc limit 200",
            args,
        )
    )
    last = dict(common.db.execute("select n,max(t) from alerts group by n"))
    return dict(
        bins=bins,
        items=[[stamp(t), a, LABEL.get(k, k), ip, s] for t, a, k, ip, s in recent],
        stats={LABEL[k]: totals.get(k, 0) for k in LABEL},
        nodes={a: stamp(last[a]) if a in last else "Chưa có cảnh báo" for a in keys},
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
        put("chat", cid)
        put("pair", "")
        note("✅ VPS Guard đã kết nối. /nodes · /status · /ssh · /attack · /banned")
        put("last_update", uid)
        return
    if get("chat") != cid or not text.startswith("/"):
        return
    put("last_update", uid)
    d = snapshot()
    if text == "/nodes":
        note(
            "Cảnh báo gần nhất • VN\n"
            + "\n".join(a + " · " + t for a, t in d["nodes"].items())
        )
    elif text in ("/status", "/security"):
        note(
            "Trong 24 giờ\n"
            + "\n".join(k + " · " + str(v) for k, v in d["stats"].items())
        )
    elif text in ("/ssh", "/attack", "/banned"):
        k = {"/ssh": "login", "/attack": "scan", "/banned": "ban"}[text]
        note(
            "\n".join(
                " ".join([stamp(t), a, ip, s])
                for t, a, ip, s in common.db.execute(
                    "select t,n,ip,info from alerts where k=? order by t desc limit 8",
                    (k,),
                )
            )
            or "Chưa có cảnh báo"
        )
    else:
        note("/nodes /status /ssh /attack /banned")


def pair():
    bot = tg("getMe", {})["username"]
    nonce = secrets.token_urlsafe(24)
    with lock, common.db:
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
        put("pair", nonce)
        put("expiry", str(int(time.time()) + 300))
    return {"url": "https://t.me/" + bot + "?start=" + nonce}


class Web(http.server.BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(12)

    def log_message(self, *a):
        pass

    def reply(self, obj, status=200):
        html = obj is PAGE
        data = obj if isinstance(obj, bytes) else json.dumps(obj).encode()
        self.send_response(status)
        if status == 401:
            self.send_header("WWW-Authenticate", 'Basic realm="Guard"')
        self.send_header(
            "Content-Type", "text/html; charset=utf-8" if html else "application/json"
        )
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'",
        )
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self.handle_one(False)

    def do_POST(self):
        self.handle_one(True)

    def handle_one(self, postmethod):
        try:
            path = urllib.parse.urlsplit(self.path)
            p = path.path
            auth = self.headers.get("Authorization", "").encode()
            if postmethod and p == "/ingest":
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
            if not hmac.compare_digest(
                auth, b"Basic " + base64.b64encode(("admin:" + PASSWORD).encode())
            ):
                return self.reply({}, 401)
            if not postmethod:
                if p == "/":
                    return self.reply(PAGE)
                if p == "/api":
                    q = urllib.parse.parse_qs(path.query)
                    n = q.get("node", [""])[0]
                    h = int(q.get("h", ["24"])[0])
                    with lock:
                        d = snapshot(n, h if h in (24, 168, 720) else 24)
                    return self.reply(d)
            elif self.headers.get("X-Guard") == "1":
                if p == "/pair":
                    return self.reply(pair())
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
        except Exception as e:
            print("HTTP error", type(e).__name__, flush=True)
            self.reply({"error": "Kiểm tra token bot, HTTPS và domain."}, 400)

    def body(self, limit):
        size = int(self.headers.get("Content-Length", 0))
        if not 0 < size <= limit:
            raise ValueError()
        return json.loads(self.rfile.read(size))


def run():
    start(lambda: sendloop(deliver))
    print("Hub listening on 9187", flush=True)
    http.server.ThreadingHTTPServer(("0.0.0.0", 9187), Web).serve_forever()
