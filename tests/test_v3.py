import http.client
import json
import os
import tempfile
import threading
import unittest
from unittest.mock import patch

from test_guard import common, hub, agent
import checks
import fleet


class FleetTests(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(d.name)
        common.init()
        self.addCleanup(common.db.close)
        hub.admin.attempts.clear()
        self.sid = hub.admin.authenticate({"password": hub.PASSWORD}, hub.PASSWORD)
        self.notes = []

    def change(self, action, **data):
        with common.lock, common.db:
            return fleet.change(dict(action=action, password=hub.PASSWORD, **data), self.sid,
                                hub.PASSWORD, hub.keys, self.notes.append)

    def lookup(self, token):
        return fleet.authenticate(("Bearer " + token).encode(), hub.keys)

    def test_new_agent(self):
        token = self.change("addNode", node="web-4")["secret"]
        self.assertEqual(self.lookup(token), "web-4")
        self.assertIn("web-4", hub.snapshot()["nodes"])
        self.assertNotIn(token, "\n".join(common.db.iterdump()))
        with self.assertRaises(ValueError):
            self.change("addNode", node="web-4")
        new = self.change("rotateNode", node="web-4")["secret"]
        self.assertIsNone(self.lookup(token))
        self.assertEqual(self.lookup(new), "web-4")
        self.change("disableNode", node="web-4")
        self.assertIsNone(self.lookup(new))

    def test_override_survives_restart(self):
        node = "quynhdx"
        self.change("disableNode", node=node)
        common.db.close()
        common.init()
        self.addCleanup(common.db.close)
        self.assertIsNone(self.lookup(hub.keys[node]))
        token = self.change("rotateNode", node=node)["secret"]
        self.assertEqual(self.lookup(token), node)
        self.assertIsNone(self.lookup(hub.keys[node]))

    def test_reauth(self):
        with self.assertRaises(PermissionError):
            fleet.change({"action": "newHook"}, self.sid, hub.PASSWORD, hub.keys, self.notes.append)
        self.assertFalse(common.get("coolify"))

    def test_hook_http(self):
        server = hub.BoundedServer(("127.0.0.1", 0), hub.Web)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)

        def post(url):
            c = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=3)
            c.request("POST", url, json.dumps({"success": True, "event": "test"}))
            r = c.getresponse()
            r.read()
            c.close()
            return r.status

        url = "/coolify/" + self.change("newHook")["secret"]
        self.assertEqual(post(url), 200)
        self.change("stopHook")
        self.assertEqual(post(url), 403)
        self.assertEqual(common.db.execute("select count(*) from history").fetchone()[0], 1)

    def test_incident_lifecycle(self):
        event = dict(event="deployment_failed", application_name="shop", success=False,
                     message="private data", application_uuid="x")
        for payload in [event, event, dict(event, deployment_uuid="2"),
                        dict(event, event="status_changed"),
                        dict(event, event="deployment_success", success=True)]:
            fleet.receive(payload, self.notes.append)
        self.assertEqual(len(self.notes), 3)
        items = fleet.summary({})["incidents"]
        self.assertEqual(items[1][4], 2)
        self.assertIsNone(items[0][3])
        self.assertIsNotNone(items[1][3])
        self.change("resolve", id=items[0][0])
        self.assertFalse(any(not row[3] for row in fleet.summary({})["incidents"]))
        self.assertNotIn("private data", "\n".join(common.db.iterdump()))

    def test_restart_and_recurrence(self):
        event = dict(event="container_restarted", success=True, container_name="proxy")
        fleet.receive(event, self.notes.append)
        self.assertEqual(len(self.notes), 1)
        self.assertFalse(fleet.summary({})["incidents"])
        for ok in (False, True, False):
            fleet.receive(dict(event="status_changed", resource_name="api", success=ok),
                          self.notes.append)
        self.assertEqual(len(self.notes), 4)

    def test_resource_hysteresis(self):
        streak = {}
        for n in (91, 60, 92, 92, 95, 89, 85, 84, 80):
            checks.sample({"RAM": n}, {"RAM": 90}, streak, agent.record)
        rows = [json.loads(r[0]) for r in common.db.execute("select body from queue order by id")]
        self.assertEqual([e["k"] for e in rows], ["resource", "normal"])
        self.assertTrue(all(common.valid_alert(e) for e in rows))

    def test_site_transitions(self):
        with patch.object(checks, "probe", side_effect=[(200, 31), (503, 8), (503, 8),
                                                       OSError(), (200, 30)]):
            for _ in range(5):
                checks.site("example.org", self.notes.append)
        self.assertEqual(len(self.notes), 4)
        self.assertFalse(any(not row[3] for row in fleet.summary({})["incidents"]))

    def test_telegram_apps(self):
        common.put("chat", "55")
        fleet.receive(dict(event="status_changed", resource_name="web", success=False),
                      self.notes.append)
        hub.botupdate(dict(update_id=1, message={"text": "/apps", "from": {"id": 55},
                                                "chat": {"id": 55, "type": "private"}}))
        self.assertIn("web", common.db.execute("select body from queue").fetchone()[0])

    def test_256_hosts(self):
        with common.db:
            common.db.executemany("insert into agents values(?, '', ?)",
                                  [(f"vps-{i}", fleet.digest(str(i))) for i in range(253)])
        self.assertEqual(len(hub.snapshot()["nodes"]), 256)
        self.assertEqual(self.lookup("252"), "vps-252")
        self.assertFalse(fleet.summary(hub.last_seen(), False)["history"])
        with self.assertRaises(ValueError):
            self.change("addNode", node="one-more")
        common.put("chat", "55")
        hub.botupdate(dict(update_id=2, message={"text": "/nodes", "from": {"id": 55},
                                                "chat": {"id": 55, "type": "private"}}))
        texts = [json.loads(r[0])["text"] for r in common.db.execute("select body from queue")]
        self.assertEqual(len(texts), 6)
        self.assertLess(max(map(len, texts)), 4096)

    def test_isolate_preview(self):
        fleet.receive(dict(event="deployment_failed", success=False, application_uuid="a",
                           application_name="api"), self.notes.append)
        fleet.receive(dict(event="deployment_success", success=True, application_uuid="a",
                           application_name="api", pull_request_id=7), self.notes.append)
        self.assertEqual(fleet.open_count(), 1)

    def test_empty_by_default(self):
        from pathlib import Path
        for path in (Path(__file__).resolve().parents[1] / "compose").glob("*.yaml"):
            content = path.read_text()
            self.assertNotIn("docker.sock", content)
            self.assertIn("$" + "{VG_LIMITS:-}", content)
            if path.stem == "oracle":
                self.assertIn("$" + "{VG_SITES:-}", content)

    def test_volume_upload_failure_and_warning(self):
        event = dict(event="volume_backup_success", success=True, storage="data",
                     resource_name="db", upload_failed=True, warning="private output")
        fleet.receive(event, self.notes.append)
        fleet.receive(event, self.notes.append)
        self.assertEqual(fleet.open_count(), 1)
        self.assertEqual(len(self.notes), 1)
        self.assertIn("volume_backup_upload_failed", self.notes[0])
        fleet.receive(dict(event, upload_failed=False), self.notes.append)
        self.assertEqual(fleet.open_count(), 1)
        self.assertIn("volume_backup_warning", self.notes[-1])
        fleet.receive(dict(event, upload_failed=False, warning=None), self.notes.append)
        self.assertEqual(fleet.open_count(), 0)
        self.assertIn("Phục hồi", self.notes[-1])
        self.assertNotIn("private output", str(self.notes) + str(fleet.summary({})))

    def test_distinct_volumes(self):
        event = dict(event="volume_backup_failed", resource_uuid="db", resource_name="db",
                     storage="vol-a", success=False)
        fleet.receive(event, self.notes.append)
        fleet.receive(dict(event, storage="vol-b"), self.notes.append)
        self.assertEqual(fleet.open_count(), 2)
        fleet.receive(dict(event="volume_backup_recovered", success=True,
                           backup_uuid="unknown"), self.notes.append)
        self.assertEqual(fleet.open_count(), 2)
        fleet.receive(dict(event, event="volume_backup_success", success=True), self.notes.append)
        self.assertEqual(fleet.open_count(), 1)
        self.assertIn("vol-b", fleet.summary({})["incidents"][0][1])

    def test_invalid_optional_configuration(self):
        for value in ("90,90", "0,0,101", "nope"):
            checks.monitor(value, agent.record)
        self.assertEqual(common.db.execute("select count(*) from queue").fetchone()[0], 1)
        with patch.object(checks, "probe") as probe:
            import sites
            with patch.dict(common.env,VG_SITES="https://example.org/private"):
                sites.init(self.notes.append)
            probe.assert_not_called()
        self.assertNotIn("private", self.notes[0])
        self.assertIn("VG_SITES", self.notes[0])

    def test_metrics_resume_after_read_error(self):
        with patch.object(checks, "cpu", side_effect=[OSError(), (5, 3), (6, 3), (7, 3)]), \
             patch.object(checks, "resources", return_value={"CPU": 99}), \
             patch.object(checks.time, "sleep", side_effect=[None, None, None, StopIteration]):
            with self.assertRaises(StopIteration):
                checks.monitor("90,90,85", agent.record)
        self.assertEqual([json.loads(r[0])["k"] for r in common.db.execute(
            "select body from queue order by id")], ["health", "resource"])

    def test_concurrent_webhook_retries(self):
        from concurrent.futures import ThreadPoolExecutor

        url = "/coolify/" + self.change("newHook")["secret"]
        with common.db:
            common.put("chat", "55")
        server = hub.BoundedServer(("127.0.0.1", 0), hub.Web)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)

        def send(i):
            c = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=5)
            try:
                c.request("POST", url, json.dumps(dict(event="deployment_failed",
                          application_uuid=str(i % 10), application_name="app", success=False)))
                r = c.getresponse()
                return r.status, json.loads(r.read())["accepted"]
            finally:
                c.close()

        with ThreadPoolExecutor(max_workers=4) as pool:
            self.assertEqual(list(pool.map(send, range(40))), [(200, True)] * 40)
        self.assertEqual(fleet.open_count(), 10)
        self.assertEqual(common.db.execute("select count(*) from queue").fetchone()[0], 10)
        self.assertEqual(common.db.execute("pragma integrity_check").fetchone()[0], "ok")
