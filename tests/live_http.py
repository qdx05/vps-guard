"""Test a real ASGI server on loopback with disposable local data.

Run separately with the pinned Hub dependencies. No Telegram calls.
"""

import concurrent.futures
import gzip
import http.client
import json
import os
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path

import uvicorn
from test_guard import common, hub


class LiveHTTP(unittest.TestCase):
    def test_concurrent_traffic(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.addCleanup(os.chdir, Path.cwd())
        os.chdir(folder.name)
        common.init()
        self.addCleanup(common.db.close)
        sock = socket.socket()
        self.addCleanup(sock.close)
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        server = uvicorn.Server(
            uvicorn.Config(
                hub.application,
                host="127.0.0.1",
                port=port,
                log_level="error",
                ws="none",
                lifespan="off",
                access_log=False,
                http="h11",
                proxy_headers=False,
                limit_concurrency=20,
            )
        )
        thread = threading.Thread(
            target=server.run, kwargs={"sockets": [sock]}, daemon=True
        )
        thread.start()

        def stop():
            server.should_exit = True
            thread.join(5)
            self.assertFalse(thread.is_alive())

        self.addCleanup(stop)
        for _ in range(250):
            if server.started:
                break
            time.sleep(0.02)
        self.assertTrue(server.started)

        def request(path, body, headers, status=200):
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=8)
            try:
                c.request("GET" if body is None else "POST", path, body, headers)
                r = c.getresponse()
                content = r.read()
                self.assertEqual(r.status, status)
                return content, r.headers
            finally:
                c.close()

        page, headers = request("/", None, {"Accept-Encoding": "gzip"})
        self.assertEqual(gzip.decompress(page), hub.PAGE)
        self.assertIn(hub.SCRIPT_HASH, headers["Content-Security-Policy"])
        h = {"Origin": "https://" + hub.DOMAIN, "X-Guard": "1"}
        _, headers = request("/login", json.dumps(dict(password=hub.PASSWORD)), h)
        h["Cookie"] = headers["Set-Cookie"].split(";")[0]

        def ingest(i):
            n = list(hub.keys)[i % 3]
            body = json.dumps(
                dict(
                    n=n,
                    t=int(time.time()),
                    k="ban",
                    ip="192.0.2.20",
                    info="sshd",
                    id=f"{i:032x}",
                )
            )
            for _ in range(2):
                self.assertEqual(
                    request(
                        "/ingest", body, {"Authorization": "Bearer " + hub.keys[n]}
                    )[0],
                    b"OK",
                )
            result = json.loads(request("/api", "h=720", h)[0])
            self.assertLessEqual(len(result["items"]), 25)

        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(ingest, range(60)))
        snapshot = json.loads(request("/api", "export=1", h)[0])
        self.assertEqual(len(set(snapshot["ids"])), 60)
        self.assertEqual(snapshot["stats"][hub.LABEL["ban"]], 60)
        request("/logout", "{}", h)
        request("/api", "", h, 401)
        self.assertEqual(
            common.db.execute("pragma integrity_check").fetchone(), ("ok",)
        )


if __name__ == "__main__":
    unittest.main()
