"""Run from repo root with python3 tools/benchmark.py . 30000.
Use the same script with a path to an unpacked original 2.0 release for comparison.
Only uses transient, synthetic data.
"""

import json
import os
import statistics
import sys
import tempfile
import time
from pathlib import Path

sys.path[:0] = [str(Path(sys.argv[1], p).resolve()) for p in ["tests", "src"]]
from test_guard import common, hub

N = int(sys.argv[2])
with tempfile.TemporaryDirectory() as folder:
    os.chdir(folder)
    common.init()
    db = common.db
    now = int(time.time())
    t = time.perf_counter()
    with db:
        db.executemany(
            "insert into alerts values(?,?,?,?,?,?)",
            (
                (
                    f"{i:032x}",
                    now - (i * 731) % 2592000,
                    ("dev-vm", "oracle-main", "quynhdx")[i % 3],
                    ("scan", "ban", "health", "login", "trusted", "login", "file")[
                        i % 7
                    ],
                    f"192.0.2.{i % 252 + 1}",
                    "user · publickey SHA256:" + "D" * 43,
                )
                for i in range(N)
            ),
        )
    print(sys.argv[1], N, "bulk seconds", round(time.perf_counter() - t, 3))
    db.execute("pragma wal_checkpoint(truncate)")
    print("database KiB", os.stat("alerts.sqlite").st_size / 1024)

    def bench(title, fun):
        fun()
        s = []
        for _ in range(31):
            t = time.perf_counter()
            v = fun()
            s.append((time.perf_counter() - t) * 1000)
        print(
            title,
            "ms median/p95",
            round(statistics.median(s), 3),
            round(sorted(s)[29], 3),
        )
        return v

    snap = getattr(hub, "read_snapshot", hub.snapshot)
    for args in [
        (),
        ("oracle-main", 720),
        ("", 720),
        ("", 720, "", "does-not-exist"),
        ("dev-vm", 720, "login"),
    ]:
        v = bench(str(args), lambda: snap(*args))
        if not args:
            print(
                "response",
                len(
                    json.dumps(
                        v,
                        **(
                            dict(ensure_ascii=False, separators=(",", ":"))
                            if hasattr(hub, "read_snapshot")
                            else {}
                        ),
                    ).encode()
                ),
            )
    with db:
        common.put("chat", "123")
        bench(
            "ssh",
            lambda: hub.botupdate(
                dict(
                    update_id=time.perf_counter_ns(),
                    message={
                        "chat": {"type": "private", "id": 123},
                        "from": {"id": 123},
                        "text": "/ssh",
                    },
                )
            ),
        )
    db.close()
