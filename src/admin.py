"""Single administrator. All state changes run under common.lock."""

import base64
import hashlib
import hmac
import ipaddress
import json
import re
import secrets
import time
from collections import deque

import common
from common import get, put

sessions = {}
attempts = deque()
recovered = set()
SESSION = 8 * 3600
IDLE = 1800
fp = re.compile(r"([A-Za-z0-9._-]{1,64}) · publickey (SHA256:[A-Za-z0-9+/]{43}=?)")


def audit(action):
    common.db.execute(
        "insert into audit(t,info) values(?,?)", (int(time.time()), action)
    )
    if not get("logPolicy"):
        common.db.execute("delete from audit where id <= (select max(id)-500 from audit)")
    if get("chat") and action.startswith(
        (
            "Thêm passkey",
            "Đăng nhập passkey",
            "Bật xác thực",
            "Tắt xác thực",
            "Đã dùng mã",
            "Tin cậy",
            "Thu hồi",
            "Cập nhật Telegram",
            "Nhiều lần",
        )
    ):
        common.queue(
            {
                "chat": get("chat"),
                "text": "VPS Guard · "
                + action.split(" · ")[0]
                + " · "
                + common.stamp(time.time())
                + " VN",
            }
        )


def otp(seed, step):
    # RFC 6238, SHA-1 / 30 seconds / six digits for Authenticator compatibility.
    digest = hmac.digest(base64.b32decode(seed), step.to_bytes(8, "big"), "sha1")
    pos = digest[-1] & 15
    return f"{(int.from_bytes(digest[pos:pos+4],'big') & 0x7fffffff)%1000000:06d}"


def check_code(seed, code):
    if not re.fullmatch("[0-9]{6}", code):
        return False
    now = int(time.time()) // 30
    for step in (now, now - 1, now + 1):
        if step > int(get("otp_step") or "0") and hmac.compare_digest(
            otp(seed, step), code
        ):
            put("otp_step", str(step))
            return True
    return False


def limit():
    now = time.monotonic()
    while attempts and attempts[0] < now - 60:
        attempts.popleft()
    if len(attempts) >= 10:
        raise TimeoutError()
    attempts.append(now)


def valid(sid):
    now = time.monotonic()
    for s, (created, last) in list(sessions.items()):
        if now - created > SESSION or now - last > IDLE:
            sessions.pop(s, None)
            recovered.discard(s)
    if sid not in sessions:
        return False
    sessions[sid][1] = now
    return True


def authenticate(data, password):
    limit()
    if not hmac.compare_digest(
        str(data.get("password", "")).encode(), password.encode()
    ):
        return ""
    recovery = False
    seed = get("otp")
    code = str(data.get("code", "")).strip()
    if seed and not check_code(seed, code):
        if (
            not code
            or not get("backup")
            or not hmac.compare_digest(
                hashlib.sha256(code.encode()).hexdigest(), get("backup")
            )
        ):
            return ""
        recovery = True
        put("backup", "")
        sessions.clear()
        recovered.clear()
        audit("Đã dùng mã khôi phục một lần")
    attempts.pop()
    return new_session(recovery, "Đăng nhập Dashboard")


def new_session(recovery, action):
    valid("")
    if len(sessions) >= 6:
        oldest = next(iter(sessions))
        recovered.discard(oldest)
        sessions.pop(oldest)
    sid = secrets.token_urlsafe(32)
    sessions[sid] = [time.monotonic()] * 2
    if recovery:
        recovered.add(sid)
    audit(action)
    return sid


def identity(ip, info):
    m = fp.fullmatch(info)
    if not m:
        return None
    try:
        addr = str(ipaddress.ip_address(ip))
    except ValueError:
        return None
    return "@".join([m[1], addr, m[2]])


def trusted(node, ip, info, t):
    key = identity(ip, info)
    return (
        key
        and common.db.execute(
            "select 1 from trust where node=? and identity=? and created<=? and expires>?",
            (node, key, t, max(t, int(time.time()))),
        ).fetchone()
    )


def settings():
    return dict(
        pending=common.db.execute("select count(*) from queue").fetchone()[0],
        mfa=bool(get("otp")),
        backup=bool(get("backup")),
        passkeys=common.db.execute(
            "select id,name,created,used from passkeys order by id desc"
        ).fetchall(),
        rules=common.db.execute(
            "select id,node,identity,name,expires from trust order by id desc"
        ).fetchall(),
        muted=json.loads(get("muted", "[]")),
        audit=common.db.execute(
            "select t,info from audit order by id desc limit 50"
        ).fetchall(),
        failed=get("failure"),
        lost=int(get("dropped", "0")),
        linked=bool(get("chat")),
    )


def change(data, sid, password, nodes):
    action = data["action"]
    if action == "settings":
        return settings()
    if action == "review":
        ident = data["id"]
        if not common.db.execute(
            "select 1 from alerts where id=?", (ident,)
        ).fetchone():
            raise ValueError()
        if data["done"]:
            common.db.execute(
                "insert or replace into reviewed values(?,?)", (ident, int(time.time()))
            )
        else:
            common.db.execute("delete from reviewed where id=?", (ident,))
        audit(("Đã xem " if data["done"] else "Mở lại ") + ident)
        return {}
    limit()
    if not hmac.compare_digest(data.get("password", "").encode(), password.encode()):
        raise PermissionError()
    attempts.pop()
    now = int(time.time())
    if action == "begin" and not get("otp"):
        secret = base64.b32encode(secrets.token_bytes(20)).decode()
        put("enroll", secret)
        put("enroll_until", str(now + 300))
        put("enroll_sid", hashlib.sha256(sid.encode()).hexdigest())
        return dict(secret=secret)
    if action == "enable" and not get("otp"):
        limit()
        seed = get("enroll")
        if (
            not seed
            or get("enroll_sid") != hashlib.sha256(sid.encode()).hexdigest()
            or now >= int(get("enroll_until", "0"))
            or not check_code(seed, data["code"])
        ):
            raise PermissionError()
        attempts.pop()
        put("otp", seed)
        for k in ("enroll", "enroll_sid", "enroll_until"):
            put(k, "")
        backup = secrets.token_hex(16)
        put("backup", hashlib.sha256(backup.encode()).hexdigest())
        sessions.clear()
        recovered.clear()
        audit("Bật xác thực hai bước")
        return dict(backup=backup)
    if action == "disable" and get("otp"):
        limit()
        if sid not in recovered and not check_code(get("otp"), data.get("code", "")):
            raise PermissionError()
        attempts.pop()
        put("otp_step", "0")
        for k in ("otp", "backup", "enroll", "enroll_sid", "enroll_until"):
            put(k, "")
        sessions.clear()
        recovered.clear()
        audit("Tắt xác thực hai bước")
        return {}
    if action == "trust":
        row = common.db.execute(
            "select n,ip,info from alerts where id=? and k='login'", (data["id"],)
        ).fetchone()
        if not row or row[0] not in nodes:
            raise ValueError()
        ident = identity(row[1], row[2])
        name = data["name"].strip()
        days = int(data["days"])
        if not ident or not 1 <= len(name) <= 48 or days not in (1, 7, 30, 90):
            raise ValueError()
        common.db.execute("delete from trust where expires<=?", (now,))
        if common.db.execute("select count(*) from trust").fetchone()[0] >= 100:
            raise ValueError()
        common.db.execute(
            "insert or replace into trust(node,identity,name,created,expires) values(?,?,?,?,?)",
            (row[0], ident, name, now, now + days * 86400),
        )
        audit(f"Tin cậy {row[0]} · {name} · {days} ngày")
    elif action == "revoke":
        row = common.db.execute(
            "select node,name from trust where id=?", (data["id"],)
        ).fetchone()
        if not row:
            raise ValueError()
        common.db.execute("delete from trust where id=?", (data["id"],))
        audit("Thu hồi " + " · ".join(row))
    elif action == "mute":
        opts = data["muted"]
        if not isinstance(opts, list) or not set(opts) <= {
            n + ":" + k for n in nodes for k in ("scan", "ban", "app_log")
        }:
            raise ValueError()
        put("muted", json.dumps(sorted(set(opts))))
        audit("Cập nhật Telegram · tắt " + (", ".join(opts) if 0 < len(opts) <= 10 else str(len(opts)) + " mục"))
    elif action == "unlink":
        for k in ("chat", "pair", "hook", "expiry"):
            put(k, "")
        common.db.execute("delete from queue")
        audit("Ngắt nhận tin Telegram trên Hub")
    else:
        raise ValueError()
    return {}
