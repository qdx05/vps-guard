import json
import os
import tempfile
import time
import unittest
from unittest.mock import patch

from test_guard import common,hub
import sites
import checks
import fleet


class SiteTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.addCleanup(os.chdir,os.getcwd())
        os.chdir(tmp.name)
        common.init()
        self.addCleanup(common.db.close)
        hub.admin.attempts.clear()
        self.sid=hub.admin.authenticate({"password":hub.PASSWORD},hub.PASSWORD)
        self.notes=[]
        for flag in (sites.wake,sites.sync,sites.manual):
            flag.clear()
            self.addCleanup(flag.clear)

    def change(self,action="siteSave",**kwargs):
        data=dict(password=hub.PASSWORD,action=action,host="app.example.org",enabled=True,minutes=30)
        data.update(kwargs)
        with common.lock,common.db:
            sites.change(data,self.sid,hub.PASSWORD)

    def rows(self):
        return sites.summary()["rows"]

    def test_webhook_suggests_only(self):
        data=dict(event="deployment_success",fqdn="https://App.example.org:9187,https://xyz.example.org/")
        with patch.dict(common.env,VG_COOLIFY_TOKEN=""):
            sites.webhook(dict(data,pull_request_id=4))
            self.assertFalse(self.rows())
            sites.webhook(data)
            sites.webhook(data)
            self.assertEqual([r[:3] for r in self.rows()],[("app.example.org","hook",0),("xyz.example.org","hook",0)])
            self.assertFalse(sites.sync.is_set())

    def test_api_events(self):
        with patch.dict(common.env,VG_COOLIFY_TOKEN="test",VG_COOLIFY_URL="https://control.example.org"):
            sites.webhook(dict(event="backup_success"))
            self.assertFalse(sites.sync.is_set())
            sites.webhook(dict(event="status_changed"))
            self.assertTrue(sites.sync.is_set())
            self.change("siteAuto")
            with patch.object(sites,"fetch",side_effect=[[{"uuid":"vps1"},{"uuid":"vps2"}],
                    [{"domains":["app.example.org","https://app.example.org:5252"]}],
                    [{"domains":["app.example.org"]}]]) as fetch:
                sites.refresh()
                self.assertEqual(fetch.call_count,3)
            self.assertEqual(self.rows()[0][:4],("app.example.org","api",1,15))
            self.change(enabled=False,rev=self.rows()[0][-1])
            sites.discover({"app.example.org"},"api")
            self.assertEqual(self.rows()[0][2],0)

    def test_missing_and_partial(self):
        self.change(host="manual.example.org")
        sites.discover({"app.example.org"},"api")
        with patch.object(sites,"fetch",side_effect=[[{"uuid":"one"},{"uuid":"two"}],[],TimeoutError()]):
            sites.refresh()
        self.assertEqual(self.rows()[1][-2],0)
        sites.discover(set(),"api")
        self.assertEqual(self.rows()[1][-2],1)
        sites.discover({"app.example.org"},"api")
        self.assertEqual(self.rows()[1][-2],0)
        sites.discover(set(),"api")
        sites.discover(set(),"api")
        self.assertEqual([r[0] for r in self.rows()],["manual.example.org"])

    def test_legacy_toggle_survives_restart(self):
        with patch.dict(common.env,VG_SITES="App.example.org"):
            sites.init(self.notes.append)
            self.assertEqual(self.rows()[0][2],1)
            self.change(enabled=False,rev=self.rows()[0][-1])
            sites.init(self.notes.append)
            self.assertEqual(self.rows()[0][2:4],(0,30))
            self.change("siteRemove",rev=self.rows()[0][-1])
            sites.init(self.notes.append)
            self.assertFalse(self.rows())

    def test_outdated_probe(self):
        self.change()
        rev=self.rows()[0][-1]
        with patch.object(checks,"probe",return_value=(502,10)):
            checks.site("app.example.org",self.notes.append,rev)
            self.assertEqual(fleet.open_count(),2)
            self.change(enabled=False,rev=rev)
            checks.site("app.example.org",self.notes.append,rev)
            self.assertEqual(fleet.open_count(),0)
            self.assertEqual(len(self.notes),2)
        with self.assertRaises(ValueError):
            self.change(rev=rev)

    def test_period_and_sleep(self):
        self.change()
        with patch.object(checks,"probe",return_value=(200,60)) as probe,\
             patch.object(sites.wake,"wait",side_effect=StopIteration) as wait:
            with self.assertRaises(StopIteration):
                sites.monitor(self.notes.append)
            probe.assert_called_once()
            self.assertTrue(1790 < wait.call_args.args[0] <= 1800)
            self.change(enabled=False,rev=self.rows()[0][-1])
            with self.assertRaises(StopIteration):
                sites.monitor(self.notes.append)
            wait.assert_called_with()
            probe.assert_called_once()

    def test_input(self):
        for host in ("https://example.org","127.0.0.1","abc","a.b-/","x.y:443","*.example.org"):
            with self.assertRaises(ValueError):
                self.change(host=host)
        with self.assertRaises(ValueError):
            self.change(minutes=1)
        with self.assertRaises(PermissionError):
            self.change(password="wrong")
        self.assertFalse(self.rows())

    def test_api_only_fixed_origin(self):
        with patch.dict(common.env,VG_COOLIFY_TOKEN="dummy-token",VG_COOLIFY_URL="https://panel.example.org"),\
             patch("http.client.HTTPSConnection") as conn:
            response=conn.return_value.getresponse.return_value
            response.status=302
            with self.assertRaises(ValueError):
                sites.fetch("servers")
            self.assertEqual(conn.call_count,1)
            response.status=200
            response.read.return_value=b"[]"
            self.assertEqual(sites.fetch("servers"),[])
            self.assertNotIn("dummy-token",json.dumps(sites.summary()))
