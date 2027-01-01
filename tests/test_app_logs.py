import json
import os
import tempfile
import time
import unittest
from unittest.mock import patch

from test_guard import common,hub,agent
import app_logs


class AppLogs(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.addCleanup(os.chdir,os.getcwd())
        os.chdir(tmp.name)
        common.init()
        self.addCleanup(common.db.close)
        self.t=int(time.time())-305

    def test_patterns(self):
        for line,code in [
            ("Traceback (most recent call last):","exception"),
            ("java.lang.IllegalStateException: example","exception"),
            ('{"level":"error","msg":"connect ECONNREFUSED"}',"connect"),
            ("[error] upstream timed out","timeout"),
            ("ERROR SQLSTATE 1234","db"),("panic: crash","fatal"),
            ("FATAL ERROR: Reached heap limit","memory"),("ENOSPC","space"),
            ('"GET / HTTP/1.1" 503 0',"5xx"),('{"level":"info","status":502}',"5xx"),
            ('{"level":50,"msg":"oops"}',"error"),
            ("INFO complete",None), ("0 errors",None),("no error",None),
            ('"GET /error HTTP/1.1" 200 3 "error"',None),("a"*4096+" ERROR",None),
            ('{"level":"info","msg":"error"}',None),("["*2000,None),
            ("{"*4096,None)]:
            with self.subTest(line=line[:50]):
                self.assertEqual(app_logs.classify(line),code)

    def test_end_to_end(self):
        batch=app_logs.Batches(agent.record)
        code=app_logs.classify("ERROR password=example-private")
        for i in range(1000):
            batch.add("api",code,self.t+i//10,str(i))
        batch.flush(self.t+299)
        self.assertEqual(common.db.execute("select count(*) from queue").fetchone()[0],1)
        batch.flush(self.t+300)
        self.assertEqual(common.get("app_cur"),"999")
        rows=[json.loads(r[0]) for r in common.db.execute("select body from queue order by id")]
        self.assertEqual([r["info"] for r in rows],["api|error|0","api|error|999"])
        common.put("chat","123")
        with patch.object(hub,"note") as note:
            for e in rows+rows:
                self.assertEqual(hub.save(e),200)
            note.assert_called_once()
            self.assertIn("api",str(note.call_args))
            self.assertNotIn("example-private",str(note.call_args))
            common.put("muted",json.dumps([agent.NODE+":app_log"]))
            hub.save(dict(rows[0],id="f"*32,info="other-api|db|0"))
            note.assert_called_once()
        self.assertEqual(app_logs.summary()[0],(agent.NODE,"api",1000,self.t+99))
        sql,args=hub.filters("select count(*) from alerts where 1",[],"app_log","app:api","")
        self.assertEqual(common.db.execute(sql,args).fetchone()[0],2)
        self.assertNotIn("example-private","".join(common.db.iterdump()))

    def test_restart_and_cap(self):
        emit=[]
        def capture(kind,**kw):
            emit.append((kind,kw["info"]))
        app_logs.Batches(capture).add("api","db",self.t,"a")
        b=app_logs.Batches(capture)
        b.add("api","db",self.t+1,"b")
        b.flush(self.t+300)
        self.assertEqual(emit,[("app_log","api|db|0"),("app_log","api|db|1")])
        with patch.object(app_logs,"CAP",1):
            for name in ["api","web","worker"]:
                b.add(name,"db",self.t+301,"c")
            self.assertEqual(len(b.windows),1)
            self.assertEqual([k for k,_ in emit].count("health"),1)

    def test_invalid(self):
        for info in ("foo|secret|1","bad name|error|0","db|error|-1","foo|5xx|1|unsafe",""):
            self.assertEqual(hub.save(dict(n=agent.NODE,k="app_log",ip="",info=info,
                                          id="a"*32,t=self.t)),400)
        self.assertFalse(app_logs.summary())
