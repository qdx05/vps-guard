import json
import os
from pathlib import Path
import sqlite3
import tempfile
import time
import unittest
from unittest.mock import patch

from test_guard import common, hub
import archive_db
import location


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(tmp.name)
        common.init()
        self.addCleanup(common.db.close)
        self.now = int(time.time())

    def save(self, i, k="login", ip="8.8.8.8"):
        with common.db:
            hub.save(dict(n="dev-vm", t=self.now, id=f"{i:032x}", k=k, ip=ip, info="test"))

    def test_ipv4_mapped(self):
        self.assertEqual(hub.private_login("::ffff:8.8.8.8", "")[0], "8.8.8.0/24")

    def test_unpaired_does_no_lookup(self):
        with patch.object(location, "lookup", side_effect=AssertionError):
            self.save(1)
            self.save(2, "ban")

    def test_first_and_new_country(self):
        common.put("chat", "123")
        with patch.object(location, "lookup", return_value=("VN","VN","")):
            self.save(1)
        with patch.object(location, "lookup", return_value=("US","US","")):
            self.save(2)
            self.save(2)
            self.save(3)
            self.assertFalse(hub.new_country("other", "8.8.8.8", self.now))
        rows = [json.loads(x[0])["text"] for x in common.db.execute("select body from queue order by id")]
        self.assertEqual(["Quốc gia mới" in x for x in rows], [False, True, False])

    def test_country_reports_and_filter(self):
        with common.db:
            common.db.executemany("insert into alerts values(?,?,?,?,?,?)",
                [(str(i),self.now,"dev-vm","scan",str(i%2),"attempt") for i in range(60)])
        with patch.object(location,"lookup",side_effect=lambda ip: ("", "US" if ip=="0" else "VN", "")):
            for page, export, expected in [(0, False, 25),(1,False,5),(0,True,30)]:
                d = hub.snapshot()
                hub.geography(d,"dev-vm",24,"scan","att",page,"open",export,"VN")
                self.assertEqual(len(d["items"]), expected)
                self.assertEqual(sum(x[2] for x in d["countries"]), 60)
                self.assertTrue(all(r[3]=="1" for r in d["items"]))

    def test_noise_only(self):
        with patch.object(common,"NODE",""):
            with common.db:
                for i in range(5):
                    hub.common.put("chat","55")
                    hub.note(str(i),noise=i!=3)
            first = common.next_delivery()
            with self.assertRaises(OSError):
                common.flush_item(first,lambda _: (_ for _ in ()).throw(OSError()))
            self.assertEqual(common.db.execute("select count(*) from queue").fetchone()[0],5)
            out = []
            while item := common.next_delivery():
                common.flush_item(item, out.append)
            self.assertEqual([m["text"] for m in out],["3","0\n\n1\n\n2\n\n4"])

    def test_record_version(self):
        hub.remember_version("dev-vm", {"User-Agent": "VPS-Guard-Agent/3.2.0 (demo)"})
        hub.remember_version("dev-vm", {"User-Agent": "unknown"})
        self.assertEqual(common.db.execute("select * from versions").fetchall(),[("dev-vm","3.2.0")])

    def test_backup_restore(self):
        with common.db:
            common.put("sentinel", "known")
        archive_db.copy_state()
        with self.assertRaises(FileExistsError):
            archive_db.copy_state()
        with self.assertRaises(FileExistsError):
            archive_db.copy_state(True)
        Path("fresh").mkdir()
        Path("guard-backup.sqlite").rename("fresh/guard-backup.sqlite")
        os.chdir("fresh")
        archive_db.copy_state(True)
        self.assertEqual(Path("alerts.sqlite").stat().st_mode & 0o777,0o600)
        db = sqlite3.connect("alerts.sqlite")
        self.addCleanup(db.close)
        self.assertEqual(db.execute("select v from kv where k='sentinel'").fetchone()[0],"known")

    def test_reject_corrupt_restore(self):
        Path("fresh").mkdir()
        os.chdir("fresh")
        Path("guard-backup.sqlite").write_bytes(b"not sqlite")
        with self.assertRaises(sqlite3.DatabaseError):
            archive_db.copy_state(True)
        self.assertFalse(Path("alerts.sqlite").exists())
