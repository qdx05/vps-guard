import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

from test_guard import agent, common, hub
import checks
import fleet


class Release34(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(tmp.name)
        common.init()
        self.addCleanup(common.db.close)
        self.now = int(time.time())-50
        self.flags = agent.active.copy()
        self.addCleanup(agent.active.update, self.flags)
        self.addCleanup(agent.active.clear)

    def rows(self):
        return [json.loads(x[0]) for x in common.db.execute("select body from queue order by id")]

    def test_mixed_delivery(self):
        with common.db:
            for i in range(300):
                common.queue(dict(k=("scan","health","login")[i%3], n=agent.NODE,
                                  id=f"{i:032x}", info="", ip="", t=i))
        batches = []
        while item := common.next_delivery(True):
            common.flush_item(item, self.fail, batches.append)
        self.assertEqual(len(batches),12)
        self.assertEqual([x["t"] for b in batches for x in b],
                         [i for offset in (2,1,0) for i in range(offset,300,3)])

    def docker(self,action,t,code=""):
        with common.db:
            agent.container_event(f"VGDOCKER|{action}|web|{'a'*64}|{code}", self.now+t)

    def test_restart_storm(self):
        for t in range(35):
            self.docker("restart",t)
        self.docker("health_status: healthy",36)
        rows=self.rows()
        self.assertEqual([r["info"] for r in rows],["web · restart","web · restart-loop","web · healthy"])
        hub.save(rows[0])
        hub.save(rows[1])
        self.assertEqual(fleet.open_count(),1)
        hub.save(rows[2])
        self.assertEqual(fleet.open_count(),0)

    def test_exit_storm(self):
        self.docker("die",0,"0")
        self.docker("die",1,"9"*6000)
        for t in range(20):
            self.docker("die",t,"137")
        self.assertEqual([r["info"] for r in self.rows()],["web · exit-137","web · exit-loop"])

    def test_slow_restart(self):
        for t in (0,200,400):
            self.docker("restart",t)
        self.assertNotIn("web · restart-loop",[r["info"] for r in self.rows()])

    def test_docker_memory(self):
        with patch.dict(checks.names,clear=True),patch.object(agent.path,"isdir",return_value=True):
            self.docker("snapshot",0)
            folder=Path("docker-"+"a"*64+".scope")
            folder.mkdir()
            (folder/"memory.stat").write_text("inactive_file 20\n")
            (folder/"memory.max").write_text("100")
            (folder/"memory.current").write_text("111")
            streak={}
            for _ in range(2):
                checks.sample(checks.containers(".",200),{"RAM":90},streak,agent.record)
            (folder/"memory.max").write_text("max")
            for _ in range(2):
                checks.sample(checks.containers(".",200),{"RAM":90},streak,agent.record)
            self.assertEqual([r["k"] for r in self.rows()],["resource","normal"])
            self.assertIn("web 91.0%",self.rows()[0]["info"])

    def test_growth_and_missing_sample(self):
        history={}
        for t,v in ((0,10),(700,30),(760,36),(800,42)):
            checks.growth(history,t,{"Disk /state":v},agent.record)
        self.assertEqual(len(self.rows()),1)
        streak={}
        for v in ({"Swap":91,"Inode /state":88},{},{"Swap":92,"Inode /state":90}):
            checks.sample(v,{"RAM":90,"Disk":85},streak,agent.record)
        self.assertEqual(len(self.rows()),1)
        checks.sample(v,{"RAM":90,"Disk":85},streak,agent.record)
        self.assertEqual(len(self.rows()),3)

    def test_new_service_only(self):
        Path("old.service").touch()
        def simulate(folder,check):
            check()
            Path("abc.timer").touch()
            check()
            Path("new.service").touch()
            check()
            check()
        with patch.object(agent,"watch",side_effect=simulate):
            agent.units(".")
        self.assertEqual(len(self.rows()),1)
        self.assertIn("new.service",self.rows()[0]["info"])

    def test_feature_header(self):
        with patch.object(agent,"post",return_value=b"OK") as send:
            self.docker("start",0)
            agent.ingest({})
            headers=send.call_args.args[2]
            hub.remember_version("dev-vm",headers)
            self.assertIn("docker",common.get("watch:dev-vm"))
            hub.remember_version("dev-vm",{**headers,"X-VG-Features":"invalid!"})
            self.assertIn("docker",common.get("watch:dev-vm"))

    def test_setup_matches_service(self):
        root=Path(__file__).resolve().parents[1]
        script=json.loads(re.search(r"const installEvents = (.*);",(root/"src/dash.html").read_text())[1])
        self.assertIn((root/"extras/vps-guard-events.service").read_text(),script)
        subprocess.run(["bash","-n"],input=script,text=True,check=True)
