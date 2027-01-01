import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch
from test_guard import agent, hub, common
import archive_db
import fleet
import location


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(tmp.name)
        common.init()
        self.addCleanup(common.db.close)
        self.now = int(time.time()) - 1

    def test_priority_full(self):
        with patch.object(common,"NODE",""), common.db:
            common.put("chat","55")
            for _ in range(1000):
                hub.note("noise",noise=True)
            hub.save(dict(n="dev-vm", k="login", t=self.now, id="1"*32,ip="10.0.2.7",info="root"))
            self.assertIn("root", common.next_delivery()[1]["text"])
            for _ in range(5000):
                hub.note("noise",noise=True)
            self.assertIn("root",common.next_delivery()[1]["text"])
            self.assertEqual(common.get("dropped"),"1001")
            self.assertEqual(common.db.execute("select count(*) from queue").fetchone()[0],5000)

    def test_priority_agent_and_retry(self):
        agent.event("scan","192.0.2.1")
        agent.event("login","10.0.2.7")
        first = common.next_delivery(True)
        self.assertEqual(first[1]["k"],"login")
        with self.assertRaises(OSError):
            common.flush_item(first,lambda _: (_ for _ in ()).throw(OSError()),agent.deliver_batch)
        self.assertEqual(first,common.next_delivery(True))
        common.flush_item(first,lambda _: None)
        self.assertEqual(common.next_delivery(True)[1]["k"],"scan")

    def test_delayed_country(self):
        with patch.object(location,"lookup",side_effect=lambda ip: ("",ip,"")):
            self.assertFalse(hub.new_country("a","VN",self.now))
            self.assertTrue(hub.new_country("a","US",self.now-20))
            self.assertFalse(hub.new_country("a","US",self.now+1))

    def test_after_failures(self):
        for _ in range(3):
            agent.event("fail","192.0.2.5",t=self.now)
        agent.event("login","192.0.2.5",t=self.now)
        self.assertTrue(common.next_delivery(True)[1]["recent_fail"])

    def test_login_features(self):
        with patch.object(location,"lookup",side_effect=lambda ip: ("","VN",ip)), \
             patch.object(location,"network",side_effect=lambda addr: "AS"+addr[0]):
            labels=[]
            for c in ("1","2","2"):
                labels.append(hub.login_signals(dict(n="a",ip=c+".1.1.1",t=self.now,
                          info="root · publickey SHA256:"+c*43)))
            self.assertEqual(labels,[[],["IP mới","ASN mới","Fingerprint mới"],[]])

    def test_muted_container_records_incident(self):
        with patch.object(common, "NODE", ""), common.db:
            common.put("chat", "55")
            common.put("muted", '["dev-vm:container"]')
            hub.save(dict(n="dev-vm", k="container", t=self.now, id="2"*32, ip="", info="web · oom"))
            self.assertEqual(common.db.execute("select count(*) from incidents").fetchone()[0], 1)
            self.assertEqual(common.db.execute("select count(*) from queue").fetchone()[0], 0)

    def test_system_messages(self):
        self.assertIn("OOM",agent.system_message("Out of memory: Killed process 1 (demo)"))
        self.assertIn("I/O",agent.system_message("I/O error, dev sda"))
        self.assertIn("redis.service",agent.system_message("redis.service: Failed with result 'exit-code'."))
        self.assertIsNone(agent.system_message("Started example.service"))

    def test_docker_event_to_incident_and_recovery(self):
        def emit(action,code=""):
            with common.db:
                agent.container_event("VGDOCKER|"+action+"|demo|"+"f"*64+"|"+code,self.now)
        emit("die","0")
        self.assertIsNone(common.next_delivery())
        emit("oom")
        emit("die","137")
        emit("health_status: healthy")
        rows = [json.loads(x[0]) for x in common.db.execute("select body from queue order by id")]
        self.assertEqual([x["info"] for x in rows],["demo · oom","demo · healthy"])
        hub.save(rows[0])
        self.assertEqual(fleet.open_count(),1)
        hub.save(rows[1])
        self.assertEqual(fleet.open_count(),0)

    def test_manual_close_immediate_recurrence(self):
        hub.admin.attempts.clear()
        sid=hub.admin.authenticate({"password":hub.PASSWORD},hub.PASSWORD)
        event=dict(event="deployment_failed",application_name="demo",success=False)
        fleet.receive(event,hub.note)
        ident=fleet.summary({})["incidents"][0][0]
        fleet.change(dict(action="resolve",id=ident,password=hub.PASSWORD),sid,hub.PASSWORD,hub.keys,hub.note)
        self.assertEqual(fleet.open_count(),0)
        fleet.receive(event,hub.note)
        self.assertEqual(fleet.open_count(),1)

    def test_cache_reuse(self):
        with common.db:
            common.db.execute("insert into alerts values('test',?,'a','scan','8.8.8.8','demo')",(self.now,))
        with patch.object(location,"signature",side_effect=["v1","v1","v2"]), \
             patch.object(location,"lookup",return_value=("", "US", "")) as lookup:
            for i in range(3):
                d=hub.snapshot()
                hub.geography(d,"",24,"","",0,"",False,"US")
                self.assertEqual(d["ids"],["test"])
            self.assertEqual(lookup.call_count,2)
        self.assertFalse(hub.snapshot(level="critical")["items"])

    def test_backup_rotation(self):
        for i in range(5):
            with patch.object(time,"strftime",return_value=f"auto-2026010{i+1}.sqlite"):
                archive_db.automatic()
        self.assertEqual(len(list(Path(".").glob("auto-*.sqlite"))),3)
