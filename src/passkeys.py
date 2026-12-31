"""WebAuthn for the single administrator. Call only under common.lock."""
import hmac
import secrets
import time
from collections import OrderedDict

import admin
import common

pending = OrderedDict()
TTL = 120


def server(domain):
    from fido2.server import Fido2Server, reject_cross_origin
    from fido2.webauthn import PublicKeyCredentialRpEntity
    return Fido2Server(
        PublicKeyCredentialRpEntity(id=domain.split(":")[0], name="VPS Guard"),
        timeout=90000, allowed_algorithms=[-7],
        verify_origin=lambda origin: origin == "https://" + domain,
        verify_top_origin=reject_cross_origin,
    )


def credentials():
    from fido2.webauthn import AttestedCredentialData
    return [AttestedCredentialData(row[0]) for row in
            common.db.execute("select data from passkeys")]


def begin(domain, register, sid):
    from fido2.webauthn import (PublicKeyCredentialUserEntity,
        ResidentKeyRequirement, UserVerificationRequirement)
    service = server(domain)
    uv = UserVerificationRequirement.REQUIRED
    if register:
        if not admin.valid(sid) or sid in admin.recovered:
            raise PermissionError()
        if common.db.execute("select count(*) from passkeys").fetchone()[0] >= 10:
            raise ValueError()
        handle = common.get("passkey_user")
        if not handle:
            handle = secrets.token_hex(32)
            common.put("passkey_user", handle)
        options, state = service.register_begin(
            PublicKeyCredentialUserEntity(id=bytes.fromhex(handle), name="admin",
                                          display_name="VPS Guard Admin"),
            credentials=credentials(), user_verification=uv,
            resident_key_requirement=ResidentKeyRequirement.REQUIRED,
        )
    else:
        options, state = service.authenticate_begin(user_verification=uv)
    now = time.monotonic()
    while pending and (len(pending) >= 128 or next(iter(pending.values()))[0] <= now):
        pending.popitem(last=False)
    token = secrets.token_urlsafe(32)
    pending[token] = (now + TTL, sid if register else None, state)
    return dict(options), token


def check_password(data, password, sid):
    if not admin.valid(sid) or sid in admin.recovered:
        raise PermissionError()
    admin.limit()
    if not hmac.compare_digest(data.get("password", "").encode(), password.encode()):
        raise PermissionError()
    if common.get("otp") and not admin.check_code(common.get("otp"), data.get("code", "")):
        raise PermissionError()
    admin.attempts.pop()


def finish(domain, register, sid, token, data):
    entry = pending.pop(token, None)
    if not entry or entry[0] <= time.monotonic() or entry[1] != (sid if register else None):
        raise PermissionError()
    response = data["credential"]
    service = server(domain)
    if register:
        if not admin.valid(sid) or sid in admin.recovered:
            raise PermissionError()
        name = data["name"].strip()
        if not 1 <= len(name) <= 48 or len(credentials()) >= 10:
            raise ValueError()
        auth = service.register_complete(entry[2], response)
        cred = auth.credential_data
        if not cred or not 1 <= len(cred.credential_id) <= 1023:
            raise PermissionError()
        common.db.execute(
            "insert into passkeys(ident,data,name,created,counter) values(?,?,?,?,?)",
            (cred.credential_id, bytes(cred), name, int(time.time()), auth.counter),
        )
        admin.audit("Thêm passkey · " + name)
        return None

    from fido2.webauthn import AuthenticationResponse
    result = AuthenticationResponse.from_dict(response)
    if result.response.user_handle != bytes.fromhex(common.get("passkey_user")):
        raise PermissionError()
    cred = service.authenticate_complete(entry[2], credentials(), result)
    count = result.response.authenticator_data.counter
    row = common.db.execute("select counter,name from passkeys where ident=?",
                            (cred.credential_id,)).fetchone()
    if (count or row[0]) and count <= row[0]:
        raise PermissionError()
    common.db.execute("update passkeys set counter=?,used=? where ident=?",
                      (count, int(time.time()), cred.credential_id))
    return admin.new_session(False, "Đăng nhập passkey · " + row[1])


def revoke(data, password, sid):
    check_password(data, password, sid)
    row = common.db.execute("select name from passkeys where id=?", (data["id"],)).fetchone()
    if not row:
        raise ValueError()
    common.db.execute("delete from passkeys where id=?", (data["id"],))
    admin.audit("Thu hồi passkey · " + row[0])
    pending.clear()
    admin.sessions.clear()
    admin.recovered.clear()
