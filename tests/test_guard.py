import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
os.environ.update(
    VG_NODE="dev-vm",
    VG_KEY="x" * 64,
    VG_HUB="https://guard.example.com",
    VG_DOMAIN="guard.example.com",
    VG_LOCAL="y" * 64,
    VG_QDX="z" * 64,
    VG_DEV="x" * 64,
    VG_PASSWORD="p" * 64,
    VG_TOKEN="fake",
    VG_TRUST="",
)
import agent
import common
import hub


class TestGuard(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(folder.name)
        common.init()
        self.addCleanup(common.db.close)

    def pending(self):
        return [
            json.loads(x[0])
            for x in common.db.execute("select body from queue order by id")
        ]

    def test_threshold_and_gap(self):
        now = int(time.time())
        msg = "Invalid user admin from 192.0.2.1 port 4545"
        for i in range(4):
            agent.ssh(msg, now - 3600 * (4 - i))
        self.assertEqual(self.pending(), [])
        for i in range(101):
            agent.ssh(msg, now)
        self.assertEqual([e["k"] for e in self.pending()], ["scan"])

    def test_dedup(self):
        e = dict(
            k="ban",
            t=int(time.time()),
            n="dev-vm",
            id="a" * 32,
            ip="192.0.2.2",
            info="sshd",
        )
        with common.db:
            common.put("chat", "123")
            hub.save(e)
            hub.save(e)
        self.assertEqual(len(self.pending()), 1)
        self.assertEqual(hub.snapshot()["stats"][hub.LABEL["ban"]], 1)

    def test_key(self):
        fp = "SHA256:" + "a" * 43
        with patch.object(agent, "TRUST", {"root@10.0.2.7@" + fp}):
            forip = "Accepted publickey for root from {} port 42 ssh2: ED25519 " + fp
            agent.ssh(forip.format("10.0.2.7"), int(time.time()))
            agent.ssh(forip.format("10.0.2.9"), int(time.time()))
        self.assertEqual([e["ip"] for e in self.pending()], ["10.0.2.9"])

    def test_pair(self):
        with common.db:
            common.put("pair", "one-time")
            common.put("expiry", str(int(time.time()) + 300))
            for user in (123, 456):
                hub.botupdate(
                    dict(
                        update_id=user,
                        message=dict(
                            text="/start one-time",
                            chat=dict(type="private", id=user),
                            **{"from": {"id": user}},
                        ),
                    )
                )
            self.assertEqual(common.get("chat"), "123")
        self.assertIn("VPS Guard", hub.PAGE.decode())

    def test_search_outside_200(self):
        now = int(time.time())
        with common.db:
            common.db.executemany(
                "insert into alerts values(?,?,?,?,?,?)",
                [
                    (str(i), now - i, "dev-vm", "login", "192.0.2.1", "user" + str(i))
                    for i in range(300)
                ],
            )
        d = hub.snapshot("dev-vm", 24, "login", "user270")
        self.assertEqual(d["items"][0][-1], "user270")
        self.assertEqual(hub.snapshot("quynhdx")["items"], [])
        self.assertTrue(hub.snapshot()["more"])
        self.assertEqual(hub.snapshot(page=1)["items"][0][-1], "user25")

    def test_telegram_privacy(self):
        fp = "SHA256:" + "c" * 43
        with common.db:
            common.put("chat", "123")
            hub.save(
                dict(
                    id="a" * 32,
                    t=int(time.time()),
                    n="dev-vm",
                    k="login",
                    ip="192.0.2.99",
                    info="root · publickey " + fp,
                )
            )
            with patch.object(hub, "snapshot", side_effect=AssertionError):
                hub.botupdate(
                    {
                        "update_id": 2,
                        "message": {
                            "text": "/ssh",
                            "from": {"id": 123},
                            "chat": {"type": "private", "id": 123},
                        },
                    }
                )
        self.assertEqual(len(self.pending()), 2)
        for msg in self.pending():
            self.assertNotIn(fp, msg["text"])
            self.assertNotIn("192.0.2.99", msg["text"])
            self.assertIn("192.0.2.0/24", msg["text"])
        self.assertIn(fp, hub.snapshot()["items"][0][-1])
        self.assertEqual(hub.private_login("2001:db8:1::123", "")[0], "2001:db8:1::/48")

    def test_validation(self):
        with self.assertRaisesRegex(RuntimeError, "VG_PASSWORD"):
            hub.validate("short", hub.keys)
        with self.assertRaisesRegex(RuntimeError, "dev-vm"):
            hub.validate("p" * 32, dict(hub.keys, **{"dev-vm": "a" * 24}))
        with self.assertRaisesRegex(RuntimeError, "distinct"):
            hub.validate("p" * 32, dict.fromkeys(hub.keys, "y" * 32))

    def test_atomic(self):
        with self.assertRaises(ValueError):
            with common.db:
                agent.ssh(
                    "Accepted publickey for root from 192.0.2.12 port 15 ",
                    int(time.time()),
                    agent.record,
                )
                raise ValueError()
        self.assertEqual(self.pending(), [])

    def test_repair_drops_old_recipient(self):
        with common.db:
            common.put("chat", "111")
            hub.note("old")
            common.put("pair", "abc")
            common.put("expiry", str(int(time.time()) + 300))
            hub.botupdate(
                {
                    "update_id": 3,
                    "message": {
                        "text": "/start abc",
                        "from": {"id": 123},
                        "chat": {"type": "private", "id": 123},
                    },
                }
            )
        self.assertEqual([m["chat"] for m in self.pending()], ["123"])
        with patch.object(hub, "tg") as tg:
            hub.deliver({"chat": "111", "text": "old"})
            tg.assert_not_called()

    def test_exact_trust_and_revoke(self):
        import admin

        now = int(time.time())
        e = dict(
            t=now,
            k="login",
            n="oracle-main",
            ip="192.0.2.10",
            info="root · publickey SHA256:" + "A" * 43,
            id="0" * 32,
        )
        with common.db:
            hub.save(e)
            admin.change(
                dict(
                    action="trust",
                    password=hub.PASSWORD,
                    name="Oracle",
                    id=e["n"] + e["id"],
                    days=1,
                ),
                "s",
                hub.PASSWORD,
                hub.keys,
            )
            common.put("chat", "123")
            hub.save(dict(e, id="1" * 32, t=int(time.time())))
            self.assertEqual(len(self.pending()), 0)
            self.assertEqual(
                common.db.execute(
                    "select count(*) from alerts where k='trusted'"
                ).fetchone()[0],
                1,
            )
            for i, edit in enumerate(
                [
                    dict(ip="192.0.2.11"),
                    dict(n="dev-vm"),
                    dict(info=e["info"].replace("root", "ubuntu")),
                    dict(info=e["info"][:-1] + "B"),
                ],
                2,
            ):
                hub.save(dict(e, id=str(i) * 32, **edit))
            self.assertEqual(len(self.pending()), 4)
            self.assertFalse(admin.trusted(e["n"], e["ip"], e["info"], now + 86402))
            admin.change(
                dict(action="revoke", password=hub.PASSWORD, id=1),
                "s",
                hub.PASSWORD,
                hub.keys,
            )
            self.assertFalse(admin.trusted(e["n"], e["ip"], e["info"], now))
            self.assertEqual(hub.save(dict(e, k="trusted")), 400)

    def test_local_only(self):
        fp = "SHA256:" + "b" * 43
        with patch.object(agent, "TRUST", {"root@10.0.2.7@" + fp}):
            agent.ssh(
                "Accepted publickey for root from 10.0.2.7 port 22 ssh2: ED25519 " + fp,
                int(time.time()),
            )
        self.assertEqual(self.pending(), [])
        self.assertEqual(
            common.db.execute("select count(*) from local_log").fetchone()[0], 1
        )

    def test_mute_scope(self):
        import admin

        with common.db:
            admin.change(
                dict(action="mute", password=hub.PASSWORD, muted=["dev-vm:scan"]),
                "s",
                hub.PASSWORD,
                hub.keys,
            )
            common.put("chat", "123")
            for n in hub.keys:
                hub.save(
                    dict(
                        t=int(time.time()),
                        k="scan",
                        n=n,
                        ip="192.0.2.1",
                        id="f" * 32,
                        info="test",
                    )
                )
            self.assertEqual(len(self.pending()), 2)
            with self.assertRaises(ValueError):
                admin.change(
                    dict(action="mute", password=hub.PASSWORD, muted=["dev-vm:login"]),
                    "s",
                    hub.PASSWORD,
                    hub.keys,
                )

    def test_totp_rfc6238_replay(self):
        import admin, base64

        seed = base64.b32encode(b"12345678901234567890").decode()
        self.assertEqual(admin.otp(seed, 59 // 30), "287082")
        with patch.object(admin.time, "time", return_value=59):
            self.assertTrue(admin.check_code(seed, "287082"))
            self.assertFalse(admin.check_code(seed, "287082"))

    def test_mfa_recovery(self):
        import admin

        admin.attempts.clear()

        def change(action, **kwargs):
            return admin.change(
                dict(action=action, password=hub.PASSWORD, **kwargs),
                "id",
                hub.PASSWORD,
                hub.keys,
            )

        seed = change("begin")["secret"]
        code = admin.otp(seed, int(time.time()) // 30)
        backup = change("enable", code=code)["backup"]
        self.assertEqual(
            admin.authenticate(dict(password=hub.PASSWORD, code=code), hub.PASSWORD), ""
        )
        sid = admin.authenticate(dict(password=hub.PASSWORD, code=backup), hub.PASSWORD)
        self.assertTrue(admin.valid(sid))
        self.assertFalse(
            admin.authenticate(dict(password=hub.PASSWORD, code=backup), hub.PASSWORD)
        )
        with self.assertRaises(PermissionError):
            change("disable")
        admin.change(
            dict(action="disable", password=hub.PASSWORD), sid, hub.PASSWORD, hub.keys
        )
        self.assertFalse(admin.valid(sid))
        admin.attempts.clear()

    def test_idle_and_throttle(self):
        import admin

        admin.attempts.clear()
        sid = admin.authenticate(dict(password=hub.PASSWORD), hub.PASSWORD)
        admin.sessions[sid][1] -= 1801
        self.assertFalse(admin.valid(sid))
        for _ in range(10):
            self.assertFalse(admin.authenticate({}, hub.PASSWORD))
        with self.assertRaises(TimeoutError):
            admin.authenticate({}, hub.PASSWORD)
        admin.attempts.clear()

    def test_review_filters(self):
        import admin

        with common.db:
            common.db.execute(
                "insert into alerts values(?,?,?,?,?,?)",
                ("event", int(time.time()), "dev-vm", "file", "", "demo"),
            )
            admin.change(
                dict(action="review", id="event", done=True), "", hub.PASSWORD, hub.keys
            )
        self.assertEqual(hub.snapshot(status="open")["items"], [])
        self.assertEqual(hub.snapshot(status="done")["ids"], ["event"])

    def test_http_auth(self):
        import threading, http.client

        s = hub.BoundedServer(("127.0.0.1", 0), hub.Web)
        self.addCleanup(s.server_close)
        threading.Thread(target=s.serve_forever, daemon=True).start()
        self.addCleanup(s.shutdown)

        def send(path, body, headers, status):
            c = http.client.HTTPConnection("127.0.0.1", s.server_port, timeout=5)
            c.request("POST", path, body, headers)
            r = c.getresponse()
            r.read()
            c.close()
            self.assertEqual(r.status, status)
            return r.getheader("Set-Cookie")

        headers = {"Origin": "https://" + hub.DOMAIN, "X-Guard": "1"}
        send("/api", "", headers, 401)
        send("/login", "{}", {}, 403)
        cookie = send("/login", json.dumps({"password": hub.PASSWORD}), headers, 200)
        self.assertIn("HttpOnly; Secure; SameSite=Strict", cookie)
        headers["Cookie"] = cookie.split(";")[0]
        send("/api", "", headers, 200)
        send("/api", "", dict(headers, Origin="https://elsewhere.invalid"), 403)
        send("/logout", "{}", headers, 200)
        send("/api", "", headers, 401)
        send(
            "/ingest",
            '{"n":"dev-vm"}',
            {"Authorization": "Bearer " + hub.keys["oracle-main"]},
            403,
        )
        send("/telegram", "{}", {}, 403)

    def test_ban_resume(self):
        path = Path("fail2ban.log")
        path.write_text("[sshd] Ban 192.0.2.1\n")
        with patch.object(agent, "watch", side_effect=lambda folder, fn, only: fn()):
            agent.bans(".")
            self.assertEqual(len(self.pending()), 0)
            with path.open("a") as f:
                f.write("[sshd] Ban 192.0.2.2\n")
            agent.bans(".")
            agent.bans(".")
            self.assertEqual([r["ip"] for r in self.pending()], ["192.0.2.2"])

    def test_old_db_migration(self):
        # Original table structure, with shared Agent and Hub storage fields.
        import sqlite3

        common.db.close()
        Path("alerts.sqlite").unlink()
        d = sqlite3.connect("alerts.sqlite")
        d.executescript("""
        create table kv(k text primary key,v text);
        insert into kv values('chat','123'),('cur','saved'),('hook','secret');
        create table alerts(id text primary key,t integer,n text,k text,ip text,info text);
        insert into alerts values('legacy',1,'oracle-main','file','','ok');
        create table queue(id integer primary key autoincrement,body text);
        insert into queue(body) values('{}');
        """)
        d.close()
        common.init()
        self.addCleanup(common.db.close)
        self.assertEqual(common.get("cur"), "saved")
        self.assertEqual(common.get("chat"), "123")
        self.assertEqual(common.get("hook"), "secret")
        self.assertEqual(self.pending(), [{}])
        self.assertEqual(
            common.db.execute("select id from alerts").fetchone()[0], "legacy"
        )

    def test_reenable_mfa_after_recovery(self):
        import admin

        admin.attempts.clear()
        def apply(action, **kwargs):
            with common.db:
                return admin.change(
                    dict(action=action, password=hub.PASSWORD, **kwargs),
                    "session", hub.PASSWORD, hub.keys,
                )
        with patch.object(admin.time, "time", return_value=1800000000):
            seed = apply("begin")["secret"]
            apply("enable", code=admin.otp(seed, 60000000))
        with patch.object(admin.time, "time", return_value=1800000030):
            apply("disable", code=admin.otp(seed, 60000001))
            # Also support databases from a build that left an empty otp_step.
            with common.db:
                common.put("otp_step", "")
            new = apply("begin")["secret"]
            apply("enable", code=admin.otp(new, 60000001))
            self.assertEqual(common.get("otp"), new)
            self.assertEqual(common.get("enroll"), "")
            self.assertFalse(admin.check_code(new, admin.otp(new, 60000001)))

    def test_journal_batch_checkpoint(self):
        now = int(time.time())
        msg = "Invalid user bad from 192.0.2.15 port 34"
        agent.process_batch([])
        agent.process_batch([(msg, now, str(i)) for i in range(4)])
        self.assertEqual(common.get("cur"), "3")
        self.assertEqual(self.pending(), [])
        with patch.object(agent, "put", side_effect=RuntimeError):
            with self.assertRaises(RuntimeError):
                agent.process_batch([(msg, now, "4")])
        self.assertEqual(common.get("cur"), "3")
        self.assertEqual(self.pending(), [])
        agent.process_batch([(msg, now, "4"), (None, now, "5")])
        self.assertEqual(common.get("cur"), "5")
        self.assertEqual([x["k"] for x in self.pending()], ["scan"])

    def test_journal_mixed_trust_transaction(self):
        fp = "SHA256:" + "z" * 43
        now = int(time.time())
        msg = "Accepted publickey for root from {} port 22 ssh2: ED25519 " + fp
        rows = [(msg.format(ip), now, ip) for ip in ("192.0.2.10", "192.0.2.11")]
        with patch.object(agent, "TRUST", {"root@192.0.2.11@" + fp}):
            with patch.object(agent, "put", side_effect=RuntimeError):
                with self.assertRaises(RuntimeError):
                    agent.process_batch(rows)
            self.assertEqual(self.pending(), [])
            self.assertEqual(common.db.execute("select count(*) from local_log").fetchone()[0], 0)
            agent.process_batch(rows)
        self.assertEqual([x["ip"] for x in self.pending()], ["192.0.2.10"])
        self.assertEqual(common.db.execute("select count(*) from local_log").fetchone()[0], 1)

    def test_counts_window_boundaries(self):
        now = int(time.time())
        with common.db:
            for i, (node, t) in enumerate([
                ("dev-vm", now - 86400), ("dev-vm", now - 86399),
                ("dev-vm", now), ("quynhdx", now), ("quynhdx", now + 1),
            ]):
                common.db.execute("insert into alerts values(?,?,?,?,?,?)",
                                  (str(i), t, node, "scan", "", ""))
        for node, expected in [("dev-vm", 2), ("", 3), ("oracle-main", 0)]:
            d = hub.snapshot(node, until=now)
            self.assertEqual(sum(d["stats"].values()), expected)
            self.assertEqual(len(d["items"]), expected)
            self.assertEqual(sum(d["bins"]), expected)

    def test_encoding_preference(self):
        self.assertTrue(hub.accepts_gzip("br, gzip;q=0.8"))
        self.assertFalse(hub.accepts_gzip("gzip;q=0, br"))
        self.assertFalse(hub.accepts_gzip("br"))

    def test_quarantine_survives_restart_and_keeps_valid_event(self):
        import diagnostics
        with common.db:
            common.queue({"n": "quynhdx", "id": "old"})
            common.db.execute("insert into queue(body) values('invalid')")
            common.queue({"n": "dev-vm", "id": "next"})
        original = common.db.execute("select id,body from queue order by id limit 2").fetchall()
        self.assertEqual(common.next_delivery()[1]["id"], "next")
        common.db.close()
        common.init()
        self.addCleanup(common.db.close)
        self.assertEqual(common.db.execute(
            "select id,body from quarantine order by id").fetchall(), original)
        self.assertEqual(diagnostics.report(common.db), 2)
        self.assertEqual(self.pending(), [{"n": "dev-vm", "id": "next"}])
        with patch.object(diagnostics, "agent_check") as probe:
            self.assertEqual(diagnostics.check("queue"), 0)
            probe.assert_not_called()

    def test_retry_keeps_events_and_safe_ray(self):
        from urllib.error import HTTPError
        error = HTTPError("https://example.invalid/private", 403, "private",
                          {"CF-Ray": "12345678abcdefad-SIN", "Server": "cloudflare",
                           "Authorization": "private"}, None)
        with common.db:
            common.queue(dict(n="dev-vm", id="a"*32, t=1, ip="", info="", k="ban"))
        with patch.object(common.urgent_wake, "wait", side_effect=InterruptedError):
            with self.assertRaises(InterruptedError):
                common.sendloop(lambda e: (_ for _ in ()).throw(error))
        self.assertEqual(len(self.pending()), 1)
        self.assertEqual(common.next_delivery()[1]["id"], "a"*32)
        self.assertIn("CF-Ray=12345678abcdefad-SIN", common.get("failure"))
        self.assertNotIn("private", common.get("failure"))
        self.assertNotIn("Hub:", common.get("failure"))

    def test_idle_and_hub_queue(self):
        with patch.object(common, "NODE", ""):
            with common.db:
                common.queue({"chat": "123", "text": "example"})
            self.assertEqual(common.next_delivery()[1]["chat"], "123")
            with common.db:
                common.db.execute("delete from queue")
            self.assertIsNone(common.next_delivery())
            self.assertFalse(common.wake.is_set())

    def test_health_and_doctor_http(self):
        import http.client
        import threading
        import diagnostics
        from urllib.error import HTTPError

        s = hub.BoundedServer(("127.0.0.1", 0), hub.Web)
        self.addCleanup(s.server_close)
        threading.Thread(target=s.serve_forever, daemon=True).start()
        self.addCleanup(s.shutdown)
        url = "http://127.0.0.1:" + str(s.server_port)

        def request(method, path):
            conn = http.client.HTTPConnection("127.0.0.1", s.server_port, timeout=3)
            conn.request(method, path)
            r = conn.getresponse()
            data = r.read()
            conn.close()
            self.assertEqual(r.getheader("Cache-Control"), "no-store")
            return r.status, data

        for path in ("/health", "/ready"):
            self.assertEqual(request("GET", path), (200, b'{"status":"ok"}'))
            self.assertEqual(request("HEAD", path), (200, b""))
        with patch.object(hub, "ready", return_value=False):
            self.assertEqual(request("GET", "/ready")[0], 503)
            self.assertEqual(request("GET", "/health")[0], 200)
        with patch.object(agent, "URL", url), patch.object(
            agent, "post", wraps=common.post
        ) as post:
            with patch("diagnostics.Path.read_text", return_value="fake"), patch(
                "diagnostics.glob.iglob", return_value=iter(["alerts.sqlite"])
            ), patch("diagnostics.os.access", return_value=True):
                self.assertEqual(diagnostics.check("doctor"), 0)
            probe = {"n": agent.NODE, "probe": True}
            self.assertEqual(json.loads(agent.ingest(probe)), {"ready": True})
            self.assertTrue(post.call_args.args[2]["User-Agent"].startswith("VPS-Guard-Agent/3.5.0"))
            for key, reason in [("other", "auth"), (hub.keys["quynhdx"], "node")]:
                with patch.object(agent, "KEY", key):
                    with self.assertRaises(HTTPError) as error:
                        agent.ingest(probe)
                    self.assertEqual(error.exception.code, 403)
                    self.assertIn("Hub:" + reason, common.describe_error(error.exception))
                    error.exception.close()
            self.assertEqual(common.db.execute("select count(*) from alerts").fetchone()[0], 0)
            self.assertEqual(self.pending(), [])
            event = dict(n=agent.NODE, t=int(time.time()), k="login", ip="192.0.2.4",
                         info="demo", id="d"*32)
            agent.deliver(event)
            agent.deliver(event)
            self.assertEqual(len(hub.snapshot()["items"]), 1)
            self.assertEqual(post.call_args.args[2]["User-Agent"], agent.USER_AGENT)

    def test_ready_missing_table(self):
        self.assertTrue(hub.ready())
        with common.db:
            common.db.execute("drop table queue")
        self.assertFalse(hub.ready())

    def test_backlog_recovery(self):
        with common.db:
            for i in range(97):
                common.queue({"n": "quynhdx", "i": i})
            common.queue({"n": agent.NODE, "i": 97})
        self.assertEqual(common.next_delivery()[1]["i"], 97)
        self.assertEqual(common.db.execute("select count(*) from quarantine").fetchone()[0], 97)
        self.assertEqual(len(self.pending()), 1)

    def test_tls_context_reuse(self):
        import ssl
        ctx = common.tls_context()
        self.assertIs(ctx, common.tls_context())
        self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(ctx.check_hostname)

    def backlog(self, count):
        rows = [dict(n=agent.NODE, k="ban", id=f"{i:032x}", t=int(time.time()),
                     ip="192.0.2.1", info="sshd") for i in range(count)]
        with common.db:
            for row in rows:
                common.queue(row)
        return rows

    def test_backlog_http(self):
        import threading
        from urllib.error import HTTPError
        import contextlib, io
        server = hub.BoundedServer(("127.0.0.1", 0), hub.Web)
        self.addCleanup(server.server_close)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)
        rows = self.backlog(97)
        with patch.object(agent, "URL", f"http://127.0.0.1:{server.server_port}"), patch.object(
            agent, "post", wraps=common.post
        ) as post, contextlib.redirect_stdout(io.StringIO()):
            while item := common.next_delivery(validate=True):
                common.flush_item(item, agent.deliver, agent.deliver_batch)
            self.assertEqual(post.call_count, 4)
            sizes = [len(call.args[1].get("events", [None])) for call in post.call_args_list]
            self.assertEqual(sizes, [32, 32, 32, 1])
            agent.deliver_batch(rows[:32])
            self.assertEqual(common.db.execute("select count(*) from alerts").fetchone()[0], 97)
            self.assertEqual(self.pending(), [])
            fresh = dict(rows[0], id="e"*32)
            for bad, code in [(dict(fresh,n="quynhdx"),403), (dict(fresh,k="bad"),400)]:
                with self.assertRaises(HTTPError) as err:
                    agent.deliver_batch([fresh, bad])
                self.assertEqual(err.exception.code, code)
                err.exception.close()
            self.assertEqual(common.db.execute("select count(*) from alerts").fetchone()[0], 97)

    def test_ack_and_fallback(self):
        from urllib.error import HTTPError
        rows = self.backlog(4)
        first = common.next_delivery(validate=True)
        with patch.object(agent, "ingest", return_value=b"OK"):
            with self.assertRaises(ValueError):
                common.flush_item(first, agent.deliver, agent.deliver_batch)
        self.assertEqual(self.pending(), rows)
        for code in (403, 429, 503, 400, 413):
            error = HTTPError("https://example.invalid", code, "", {}, None)
            with patch.object(agent, "ingest", side_effect=[error, b"OK"]):
                first = common.next_delivery(validate=True)
                if code in (400, 413):
                    self.assertIsNone(common.flush_item(first, agent.deliver, agent.deliver_batch))
                    rows.pop(0)
                else:
                    with self.assertRaises(HTTPError):
                        common.flush_item(first, agent.deliver, agent.deliver_batch)
                self.assertEqual(self.pending(), rows)
                error.close()

    def test_batch_does_not_cross_bad_rows(self):
        rows = self.backlog(2)
        with common.db:
            common.queue(dict(rows[0], n="oracle-main"))
            common.queue(dict(rows[0], k="invalid"))
            common.queue(dict(rows[0], id="e"*32))
        first = common.next_delivery(validate=True)
        self.assertEqual(len(common.pending_batch(first)), 2)
        with patch.object(agent, "ingest", return_value=b"BATCH-OK"):
            common.flush_item(first, agent.deliver, agent.deliver_batch)
        self.assertEqual(common.next_delivery(validate=True)[1]["id"], "e"*32)
        self.assertEqual(common.db.execute("select count(*) from quarantine").fetchone()[0], 2)

    def test_batch_max_bytes(self):
        with common.db:
            for i in range(32):
                common.queue(dict(n=agent.NODE, k="ban", id=f"{i:032x}", t=1,
                                  ip="192.0.2.1", info="🔥"*240))
        first = common.next_delivery(validate=True)
        items = common.pending_batch(first)
        self.assertLess(len(items), 32)
        data = {"n": agent.NODE, "events": [row for _, row in items]}
        self.assertLessEqual(len(json.dumps(data, separators=(",", ":"))), common.MAX_BODY)

    def test_passkey_management(self):
        import admin, passkeys
        admin.attempts.clear()
        sid = admin.authenticate(dict(password=hub.PASSWORD), hub.PASSWORD)
        with common.db:
            common.db.execute("insert into passkeys(ident,data,name,created,counter) values(?,?,?,?,?)",
                              (b"test", b"test", "iPhone", 1, 0))
            common.put("otp", "JBSWY3DPEHPK3PXP")
        data = dict(password=hub.PASSWORD, id=1)
        with self.assertRaises(PermissionError):
            passkeys.check_password(data, hub.PASSWORD, sid)
        self.assertEqual(len(admin.settings()["passkeys"]), 1)
        with patch.object(admin.time, "time", return_value=1800000000), common.db:
            data["code"] = admin.otp(common.get("otp"), 60000000)
            passkeys.revoke(data, hub.PASSWORD, sid)
        self.assertFalse(admin.valid(sid))
        self.assertEqual(admin.settings()["passkeys"], [])
        with self.assertRaises(PermissionError):
            passkeys.check_password(data, hub.PASSWORD, sid)
        admin.attempts.clear()

    def test_flow_expiry(self):
        import passkeys
        passkeys.pending["stale"] = (0, None, {})
        with self.assertRaises(PermissionError):
            passkeys.finish(hub.DOMAIN, False, "", "stale", {})
        self.assertNotIn("stale", passkeys.pending)

    def test_favicon_assets(self):
        self.assertIn(b'href="/favicon.svg"', hub.PAGE)
        self.assertIn(b'link rel="apple-touch-icon"', hub.PAGE)
        self.assertTrue(hub.ICONS["/apple-touch-icon.png"][1].startswith(b"\x89PNG"))
        self.assertIn(b"<svg", hub.ICONS["/favicon.svg"][1])
