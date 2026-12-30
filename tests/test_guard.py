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
