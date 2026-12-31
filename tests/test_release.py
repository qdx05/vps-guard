"""Release checks. No network, host logs or external credentials required."""

import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from test_guard import agent, common, hub

import admin


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(folder.name)
        common.init()
        self.addCleanup(common.db.close)
        for state in (admin.sessions, admin.recovered, admin.attempts):
            state.clear()
            self.addCleanup(state.clear)
        self.now = int(time.time())

    def change(self, action, sid, **kwargs):
        with common.db:
            return admin.change(
                dict(action=action, password=hub.PASSWORD, **kwargs),
                sid,
                hub.PASSWORD,
                hub.keys,
            )

    def test_reenable_mfa_after_recovery(self):
        with common.db:
            sid = admin.authenticate({"password": hub.PASSWORD}, hub.PASSWORD)
        for _ in range(2):
            seed = self.change("begin", sid)["secret"]
            otp = admin.otp(seed, int(time.time()) // 30)
            backup = self.change("enable", sid, code=otp)["backup"]
            self.assertFalse(admin.valid(sid))
            with common.db:
                sid = admin.authenticate(
                    {"password": hub.PASSWORD, "code": backup}, hub.PASSWORD
                )
            self.assertIn(sid, admin.recovered)
            self.change("disable", sid)
            self.assertFalse(admin.valid(sid))
            with common.db:
                sid = admin.authenticate({"password": hub.PASSWORD}, hub.PASSWORD)
            self.assertTrue(sid)

    def test_existing_disabled_mfa_state(self):
        with common.db:
            common.put("otp_step", "")
        seed = self.change("begin", "session")["secret"]
        code = admin.otp(seed, int(time.time()) // 30)
        self.assertIn("backup", self.change("enable", "session", code=code))

    def test_expired_enrollment(self):
        seed = self.change("begin", "one")["secret"]
        code = admin.otp(seed, int(time.time()) // 30)
        with self.assertRaises(PermissionError):
            self.change("enable", "other", code=code)
        with common.db:
            common.put("enroll_until", "1")
        with self.assertRaises(PermissionError):
            self.change("enable", "one", code=code)
        self.assertFalse(common.get("otp"))

    def test_bans_rotated_during_restart(self):
        p = Path("fail2ban.log")
        p.write_text("[sshd] Ban 192.0.2.10\n")
        with patch.object(agent, "watch", side_effect=lambda folder, fn, only: fn()):
            agent.bans(".")
            with p.open("a") as f:
                f.write("[sshd] Ban 192.0.2.11\n")
            p.rename("fail2ban.log.1")
            p.write_text("[sshd] Ban 192.0.2.12\n[sshd] Ban 192.0.2.1")
            agent.bans(".")
            with p.open("a") as f:
                f.write("3\n")
            agent.bans(".")
            agent.bans(".")
        self.assertEqual(
            [
                json.loads(r[0])["ip"]
                for r in common.db.execute("select body from queue order by id")
            ],
            [f"192.0.2.{i}" for i in (11, 12, 13)],
        )

    def test_transaction_for_trusted_local_login(self):
        fp = "SHA256:" + "a" * 43
        with patch.object(agent, "TRUST", {"root@192.0.2.1@" + fp}):
            with self.assertRaises(RuntimeError), common.db:
                agent.ssh(
                    "Accepted publickey for root from 192.0.2.1 port 111 ssh2: ED25519 "
                    + fp,
                    self.now,
                    agent.record,
                )
                common.put("cur", "one")
                raise RuntimeError("rollback")
        self.assertEqual(common.get("cur"), "")
        self.assertEqual(
            common.db.execute("select count(*) from local_log").fetchone()[0], 0
        )

    def test_login_without_fingerprint_is_not_trusted(self):
        with patch.object(agent, "TRUST", {"root@192.0.2.1@SHA256:" + "a" * 43}):
            agent.ssh(
                "Accepted publickey for root from 192.0.2.1 port 111 ssh2: ED25519",
                self.now,
            )
        self.assertEqual(
            json.loads(common.db.execute("select body from queue").fetchone()[0])["k"],
            "login",
        )

    def test_paging_during_ingest(self):
        with common.db:
            for i in range(50):
                common.db.execute(
                    "insert into alerts values(?,?,?,?,?,?)",
                    (str(i), self.now, "dev-vm", "ban", "192.0.2.1", "test"),
                )
        d = hub.read_snapshot()
        with common.db:
            common.db.execute(
                "insert into alerts values(?,?,?,?,?,?)",
                ("new", self.now, "dev-vm", "ban", "192.0.2.1", "test"),
            )
        second = hub.read_snapshot(page=1, until=d["end"], watermark=d["watermark"])
        self.assertEqual(
            d["ids"] + second["ids"], [str(i) for i in reversed(range(50))]
        )
        self.assertEqual(hub.read_snapshot()["ids"][0], "new")

    def test_buckets_all_periods(self):
        for hours in (24, 168, 720):
            step = hours * 150
            with common.db:
                common.db.execute("delete from alerts")
                common.db.executemany(
                    "insert into alerts values(?,?,?,?,?,?)",
                    [
                        (
                            str(i),
                            self.now - i * step,
                            "quynhdx" if i % 2 else "dev-vm",
                            "scan",
                            "",
                            "",
                        )
                        for i in range(25)
                    ],
                )
            full = hub.read_snapshot(h=hours, until=self.now)
            node = hub.read_snapshot("dev-vm", hours, until=self.now)
            self.assertEqual(full["bins"], [1] * 24)
            self.assertEqual(node["bins"], [0, 1] * 12)
            self.assertEqual(node["stats"][hub.LABEL["scan"]], 12)

    def test_reader_isolation(self):
        with common.db:
            common.db.execute(
                "insert into alerts values('e',?, 'dev-vm','login','','')", (self.now,)
            )
            self.assertFalse(hub.read_snapshot()["items"])
        self.assertEqual(hub.read_snapshot()["ids"], ["e"])

    def test_queue_limit(self):
        with common.db:
            for i in range(5002):
                common.queue({"item": i})
        self.assertEqual(common.get("dropped"), "2")
        self.assertEqual(
            common.db.execute("select count(*) from queue").fetchone()[0], 5000
        )

    def test_no_delivery_after_unlink(self):
        with common.db:
            common.put("chat", "123")
            common.put("failure", "old error")
            hub.note("pending")
        self.change("unlink", "s")
        with patch.object(hub, "tg") as tg:
            hub.deliver({"chat": "123", "text": "pending"})
            tg.assert_not_called()
        self.assertFalse(admin.settings()["pending"])
        self.assertFalse(common.get("failure"))

    def test_all_nodes_and_dedup(self):
        from email.message import Message

        for n, k in hub.keys.items():
            h = Message()
            h["Authorization"] = "Bearer " + k
            payload = json.dumps(
                dict(
                    n=n, id="a" * 32, t=self.now, k="ban", info="sshd", ip="192.0.2.123"
                )
            ).encode()
            for _ in range(3):
                self.assertEqual(hub.Web("/ingest", h, payload).handle_one()[0], 200)
        self.assertEqual(len(hub.read_snapshot()["items"]), 3)

    def test_valid_header_keys(self):
        self.assertFalse(common.valid_key(" " * 64))
        self.assertFalse(common.valid_key("x" * 32 + " "))
        self.assertTrue(common.valid_key("c" * 64))

    def test_retention_boundary_and_trigger(self):
        cutoff = self.now - 30 * 86400
        db = common.db
        with db, patch.object(time, "time", return_value=self.now):
            for i, t in enumerate([cutoff - 1, cutoff, cutoff + 1, self.now]):
                db.execute(
                    "insert into alerts values(?,?,'dev-vm','login','','')", (str(i), t)
                )
                db.execute("insert into reviewed values(?,?)", (str(i), self.now))
                db.execute("insert into local_log values(?,?)", (t, "fixture"))
            common.put("clean", str(self.now - 3600))
            common.clean()
            self.assertEqual(db.execute("select count(*) from alerts").fetchone()[0], 4)
        with db, patch.object(time, "time", return_value=self.now + 1):
            hub.save(
                dict(
                    n="dev-vm",
                    t=self.now,
                    k="ban",
                    ip="192.0.2.1",
                    info="sshd",
                    id="a" * 32,
                )
            )
            self.assertEqual(db.execute("select count(*) from alerts").fetchone()[0], 3)
            self.assertEqual(
                db.execute("select count(*) from local_log").fetchone()[0], 2
            )
            self.assertEqual(
                db.execute("select id from reviewed order by id").fetchall(),
                [("2",), ("3",)],
            )

    def test_bounded_audit_and_agent_history(self):
        fp = "SHA256:" + "a" * 43
        with common.db, patch.object(agent, "TRUST", {"root@192.0.2.1@" + fp}):
            for i in range(510):
                admin.audit(f"test {i}")
            for i in range(1003):
                agent.ssh(
                    "Accepted publickey for root from 192.0.2.1 port 22 ssh2: ED25519 "
                    + fp,
                    self.now - i,
                    agent.record,
                )
        self.assertEqual(
            common.db.execute("select count(*) from audit").fetchone()[0], 500
        )
        self.assertEqual(
            common.db.execute("select count(*) from local_log").fetchone()[0], 1000
        )
