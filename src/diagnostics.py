"""Explicit operator commands only. No periodic requests or queue mutations."""
import glob
import http.client
import json
import os
import sqlite3
from contextlib import closing
from pathlib import Path

import common


def report(db):
    count = db.execute("select count(*) from queue").fetchone()[0]
    held = db.execute("select count(*) from quarantine").fetchone()[0]
    dropped = db.execute("select v from kv where k='dropped'").fetchone()
    print(f"VPS Guard {common.VERSION} | Node", common.NODE or "Hub", "pending", count, "quarantined", held,
          "dropped", int(dropped[0]) if dropped else 0)
    for reason, total in db.execute("select reason,count(*) from quarantine group by reason"):
        print("Held", reason if reason in ("bad-json", "wrong-node", "bad-event") else "other", total)
    if count:
        error = db.execute("select v from kv where k='failure'").fetchone()
        if error and error[0]:
            print("Previous delivery error", error[0][:160])
    return held


def hub_check():
    with closing(http.client.HTTPConnection("127.0.0.1", 9187, timeout=5)) as conn:
        conn.request("GET", "/ready")
        response = conn.getresponse()
        return response.status == 200 and json.loads(response.read(512)) == {"status": "ok"}


def agent_check():
    import agent
    machine = Path("/machine").read_text().strip()
    journal = any(os.access(f, os.R_OK) for f in glob.iglob("/logs/journal/" + machine + "/*.journal"))
    bans = os.access("/logs/fail2ban.log", os.R_OK)
    print("Readable journal", journal, "Fail2ban", bans)
    result = json.loads(agent.ingest({"n": common.NODE, "probe": True}))
    accepted = result == {"ready": True}
    print("Hub /ingest", "OK" if accepted else "unexpected response")
    return journal and bans and accepted


def check(command):
    try:
        with closing(sqlite3.connect("file:alerts.sqlite?mode=ro", uri=True, timeout=3)) as db:
            db.execute("BEGIN")
            held = report(db)
        if command == "queue":
            return 0
        ok = agent_check() if common.NODE else hub_check()
        if not common.NODE:
            import location
            ok = location.doctor() and ok
        print("Doctor", "OK" if ok else "FAILED", "(review quarantine)" if held else "")
        return 0 if ok else 1
    except Exception as exc:
        print("Doctor failed", common.describe_error(exc))
        return 1
