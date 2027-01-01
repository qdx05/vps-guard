import os
import tempfile
import time
import unittest

from test_guard import common,hub
import logbook


class LogbookTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.addCleanup(os.chdir,os.getcwd())
        os.chdir(tmp.name)
        common.init()
        self.addCleanup(common.db.close)
        self.now=int(time.time())
        hub.admin.attempts.clear()
        self.sid=hub.admin.authenticate({"password":hub.PASSWORD},hub.PASSWORD)
        self.addCleanup(logbook.reschedule.clear)

    def add(self,key,kind="scan",node="dev-vm",ip="192.0.2.4",age=0):
        common.db.execute("insert into alerts values(?,?,?,?,?,?)",
                          (key,self.now-age,node,kind,ip,"item "+key))
        common.db.commit()

    def scope(self,**values):
        scope=dict(node="",kind="",h=24,end=self.now,status="",search="",level="",country="",
                   anchor=logbook.snapshot_id()[0],group=False)
        scope.update(values)
        return scope

    def change(self,**values):
        data=dict(action="reviewMany",mode="filtered",done=True)
        data.update(values)
        with common.lock,common.db:
            return logbook.change(data,self.sid,hub.PASSWORD,hub.filters)

    def test_filtered_all_pages_and_late_delivery(self):
        for i in range(72):
            self.add(str(i))
        self.add("other",node="quynhdx")
        self.add("different",ip="192.0.2.5")
        self.add("wrong","login")
        self.add("older",age=90000)
        common.db.execute("insert into geo_cache values('192.0.2.4','VN','')")
        scope=self.scope(status="open",country="VN",kind="scan",node="dev-vm",level="medium",search="item")
        self.add("late",age=3600)
        self.add("concurrent")
        self.assertEqual(self.change(scope=scope)["changed"],72)
        self.assertEqual(self.change(scope=scope)["changed"],0)
        self.assertEqual(logbook.snapshot_id()[1],6)
        self.assertEqual(self.change(mode="all",scope=scope)["changed"],4)
        self.assertEqual(logbook.snapshot_id()[1],2)
        self.assertEqual(common.db.execute("select count(*) from audit where info like 'Đã xem %'").fetchone()[0],2)
        self.assertEqual(common.db.execute("select count(*) from queue").fetchone()[0],0)

    def test_stale_anchor(self):
        self.add("a")
        s=self.scope()
        common.db.execute("delete from alerts")
        self.add("b")
        with self.assertRaises(ValueError):
            self.change(mode="all",scope=s)

    def test_selected_reopen(self):
        self.add("a")
        self.add("b")
        self.assertEqual(self.change(mode="selected",scope=self.scope(),ids=["a"])["changed"],1)
        self.assertEqual(self.change(mode="selected",scope=self.scope(status="done"),ids=["a"],done=False)["changed"],1)
        self.assertEqual(logbook.snapshot_id()[1],2)

    def test_group_boundaries(self):
        for i in range(28):
            self.add(str(i),age=i)
        self.add("ban",kind="ban")
        self.add("other",node="oracle-main")
        self.add("login1",kind="login")
        self.add("login2",kind="login")
        self.change(mode="selected",scope=self.scope(),ids=["0"])
        scope=self.scope(group=True)
        self.add("late")
        d={}
        logbook.grouped(d,*logbook.scope_sql(scope,hub.filters),0)
        self.assertEqual(len(d["items"]),5)
        self.assertIn((self.now-27,28,27),d["groups"])
        args=dict(scope=scope,ids=["0"],mode="selected")
        self.assertEqual(len(self.change(action="groupRows",page=1,**args)["rows"]),3)
        self.assertEqual(self.change(**args)["changed"],27)
        self.assertEqual(logbook.snapshot_id()[1],5)
        self.assertEqual(self.change(done=False,**args)["changed"],28)

    def test_retention_preview_and_expiry(self):
        for k in common.LOG_TYPES:
            self.add(k,k,age=15*86400)
        db=common.db
        db.execute("insert into history(t) values(?)",(self.now-31*86400,))
        db.execute("insert into incidents(ref,started) values('open',?)",(self.now-90*86400,))
        db.execute("insert into incidents(ref,ended) values('closed',?)",(self.now-31*86400,))
        db.execute("insert into audit(t) values(?)",(self.now-91*86400,))
        db.execute("insert into signals values('scan','demo')")
        self.change(scope=self.scope(),mode="all")
        before=logbook.storage()
        self.assertFalse(before["custom"])
        self.assertGreater(before["size"]+before["wal"],0)
        policy=dict(common.RECOMMENDED)
        preview=self.change(action="previewRetention",days=policy)
        self.assertEqual(preview,dict(scan=1,trusted=1,ban=1,login=0,system=0,apps=2,audit=1))
        self.assertEqual(logbook.storage()["count"],len(common.LOG_TYPES))
        self.change(action="setRetention",password=hub.PASSWORD,previous=before["days"],days=policy)
        with db:
            common.clean()
        self.assertEqual(logbook.storage()["count"],len(common.LOG_TYPES)-3)
        self.assertEqual(db.execute("select ref from incidents").fetchall(),[("open",)])
        self.assertEqual(db.execute("select count(*) from signals").fetchone()[0],0)
        self.assertEqual(logbook.snapshot_id()[1],0)
        self.assertEqual(common.policy(),policy)
        self.assertTrue(logbook.reschedule.is_set())

    def test_invalid_days_and_reauth(self):
        for x in (True,0,91,"30"):
            with self.assertRaises(ValueError):
                self.change(action="previewRetention",days=dict(common.RECOMMENDED,scan=x))
        with self.assertRaises(PermissionError):
            self.change(action="setRetention",days=common.RECOMMENDED,password="wrong")
        self.assertFalse(common.get("logPolicy"))

    def test_ingest_retention(self):
        self.change(action="setRetention",password=hub.PASSWORD,previous=common.policy(),days=common.RECOMMENDED)
        with common.db:
            for kind in ("login","scan"):
                hub.save(dict(id="a"*32,ip="192.0.2.1",info="test",k=kind,n="dev-vm",t=self.now-40*86400))
        self.assertEqual(hub.snapshot(h=2160)["items"][0][2],"login")
        self.assertEqual(hub.snapshot(h=720)["items"],[])
