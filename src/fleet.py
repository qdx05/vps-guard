"""Hub-only administration. Caller holds common.lock and a SQLite transaction."""
import hashlib
import hmac
import json
import re
import secrets
import time

import admin
import common
import passkeys

ACTIONS = {"addNode", "rotateNode", "disableNode", "newHook", "stopHook", "resolve"}
GROUPS = {
    "deployment": "Triển khai", "backup": "Sao lưu", "volume_backup": "Sao lưu volume",
    "task": "Tác vụ", "docker_cleanup": "Dọn Docker", "server": "Kết nối VPS",
    "runtime": "Trạng thái ứng dụng", "container_restarted": "Container khởi động lại",
    "high_disk_usage": "Ổ đĩa gần đầy", "server_ssh_host_key_changed": "SSH host key thay đổi",
    "image_exploited_problem": "Cảnh báo image", "test": "Thử webhook",
    "https": "Website HTTPS", "tls": "Hạn chứng chỉ",
}


def digest(key):
    return hashlib.sha256(key.encode()).hexdigest()


def names(keys):
    with common.lock:
        return list(dict.fromkeys([*keys, *(x[0] for x in common.db.execute(
            "select name from agents order by name"))]))


def authenticate(auth, keys):
    if not auth.startswith(b"Bearer "):
        return None
    with common.lock:
        row = common.db.execute("select name from agents where hash=?",
                                (hashlib.sha256(auth[7:]).hexdigest(),)).fetchone()
        if row:
            return row[0]
        for name, key in keys.items():
            if hmac.compare_digest(auth[7:], key.encode()):
                if not common.db.execute("select 1 from agents where name=?", (name,)).fetchone():
                    return name


def hook_ok(token):
    key = common.get("coolify")
    return bool(key and hmac.compare_digest(key, digest(token)))


def change(data, sid, password, keys, note):
    passkeys.check_password(data, password, sid)
    action = data["action"]
    token = secrets.token_hex(32)
    if action in ("newHook", "stopHook"):
        common.put("coolify", digest(token) if action == "newHook" else "")
        msg = "Cấp URL Coolify" if action == "newHook" else "Tắt webhook Coolify"
    elif action == "resolve":
        now = int(time.time())
        row = common.db.execute("update incidents set ended=?,manual=1 where id=? and ended is null "
                                "returning label,started,ref", (now, data["id"])).fetchone()
        if not row:
            raise ValueError()
        common.db.execute("delete from hook_seen where ref=?", (row[2],))
        msg = f"Đóng thủ công · {row[0]} · {now-row[1]} giây"
    else:
        name = data["node"]
        if not re.fullmatch("[a-z][a-z0-9-]{0,31}", name):
            raise ValueError()
        known = names(keys)
        if action == "addNode":
            if name in known or len(known) >= 256:
                raise ValueError()
            desc = " ".join(data.get("description", "").split())[:80]
            common.db.execute("insert into agents values(?,?,?)", (name, desc, digest(token)))
            msg = "Thêm VPS " + name
        else:
            if name not in known:
                raise ValueError()
            disable = action == "disableNode"
            common.db.execute("insert into agents values(?,'',?) on conflict(name) "
                              "do update set hash=excluded.hash", (name, None if disable else digest(token)))
            msg = ("Vô hiệu hóa khóa " if disable else "Đổi khóa ") + name
    admin.audit(msg)
    note("VPS Guard · " + msg)
    return {"secret": token} if action in ("addNode", "rotateNode", "newHook") else {}


def open_count():
    return common.db.execute("select count(*) from incidents where ended is null").fetchone()[0]


def summary(seen, apps=True):
    meta = {n: (desc, bool(active)) for n, desc, active in common.db.execute(
        "select name,description,hash is not null from agents")}
    return dict(mfa=bool(common.get("otp")), openApps=open_count(), hook=bool(common.get("coolify")),
                hosts=[[n, t, *meta.get(n, ("", True))] for n, t in seen.items()],
                incidents=common.db.execute(
                    "select id,label,started,ended,hits,manual from incidents "
                    "order by ended is null desc,id desc limit 356").fetchall() if apps else [],
                history=common.db.execute(
                    "select t,label,event from history order by id desc limit 100").fetchall() if apps else [])


def signal(ref, label, event, state, note):
    now = int(time.time())
    db = common.db
    db.execute("insert into history(t,label,event) values(?,?,?)", (now, label, event))
    if not common.get("logPolicy"):
        db.execute("delete from history where id <= (select max(id)-1000 from history)")
    msg = None
    if state == "bad":
        if db.execute("update incidents set hits=hits+1 where ref=? and ended is null",
                      (ref,)).rowcount:
            return
        db.execute("insert into incidents(ref,label,started) values(?,?,?)", (ref, label, now))
        msg = "🔴 Sự cố"
    elif state == "good":
        row = db.execute("update incidents set ended=? where ref=? and ended is null "
                         "returning started", (now, ref)).fetchone()
        if row:
            msg = f"🟢 Phục hồi sau {now-row[0]} giây"
    else:
        msg = "🔔 Thông báo"
    if msg:
        note(f"{msg} · {label}\n{event} · {common.stamp(now)} VN")
    if not common.get("logPolicy"):
        db.execute("delete from incidents where ended is not null and id <= "
               "(select max(id)-1000 from incidents)")


def receive(data, note):
    event = data["event"]
    ok = data["success"]
    if type(ok) is not bool or not re.fullmatch("[a-z_]{1,64}", event):
        raise ValueError()
    group = re.sub("_(failed|success|recovered|disabled)$", "", event)
    group = {"status_changed": "runtime", "restart_limit_reached": "runtime",
             "server_reachable": "server", "server_unreachable": "server",
             "backup_success_with_s3_warning": "backup"}.get(event, group)
    if group not in GROUPS or group in ("tls", "https"):
        return False
    state = "good" if ok else "bad"
    if event in ("container_restarted", "test", "backup_success_with_s3_warning"):
        state = "notice"
    elif event in ("restart_limit_reached", "high_disk_usage", "server_ssh_host_key_changed",
                   "image_exploited_problem", "task_disabled"):
        state = "bad"

    if group == "volume_backup":
        if data.get("upload_failed") is True:
            state, event = "bad", "volume_backup_upload_failed"
        elif event == "volume_backup_success" and data.get("warning"):
            state, event = "notice", "volume_backup_warning"

    def field(*fields):
        for k in fields:
            v = data.get(k)
            if isinstance(v, (str, int)) and v:
                return " ".join(str(v).split())[:96]
        return ""

    name = field("application_name", "application", "container_name", "task_name",
                 "database_name", "resource_name", "server_name", "name")
    ident = field("task_uuid", "application_uuid", "database_uuid", "resource_uuid", "uuid")
    context = [field("project"), field("environment"), field("server_name")]
    if group == "volume_backup":
        storage = field("storage")
        context.append(storage)
        # Separate volumes of one resource. A backup UUID alone does not identify
        # which resource/storage pair was previously reported as failed.
        if ident and storage:
            ident = [ident, storage]
    if group in ("server", "docker_cleanup", "high_disk_usage", "server_ssh_host_key_changed"):
        ident = field("server_uuid") or ident
    pr = field("pull_request_id")
    label = " · ".join(dict.fromkeys(filter(None, [GROUPS[group], *context, name, "PR "+pr if pr else ""])))
    if group == "volume_backup" and event == "volume_backup_recovered" and not (ident or name):
        label += " · Kiểm tra volume và đóng thủ công"
    if not (ident or name):
        state = "notice"
    ref = digest(json.dumps([group, ident or [field("server_uuid"), *context, name], pr]))
    # Suppress immediate retries, but never suppress recovery followed by another failure.
    fingerprint = digest(json.dumps(data, sort_keys=True))
    now = int(time.time())
    db = common.db
    db.execute("delete from hook_seen where t<?", (now-60,))
    if db.execute("select 1 from hook_seen where ref=? and hash=?", (ref, fingerprint)).fetchone():
        return True
    db.execute("insert or replace into hook_seen values(?,?,?)", (ref, fingerprint, now))
    signal(ref, label, event, state, note)
    return True
