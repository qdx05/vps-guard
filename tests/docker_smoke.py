"""CI only. Run against the local agent-check image, without network access."""
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import time

root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root / "src"))
os.environ.update(VG_NODE="dev-vm", VG_KEY="x"*64, VG_HUB="https://test.invalid")
import agent
import common


def docker(*args):
    return subprocess.check_output(["docker",*args],text=True,timeout=30).strip()


unit = (root/"extras/vps-guard-events.service").read_text().splitlines()
def command(prefix):
    return shlex.split(next(line for line in unit if line.startswith(prefix)).split("=",1)[1])[1:]


name = f"guard-smoke-{os.getpid()}"
since = int(time.time())-1
ident = docker("run","--rm=false","--name",name,"--network","none","-d",
               "--health-cmd=exit 1","--health-interval=1s","--health-retries=1",
               "--entrypoint","python3","agent-check","-c","import time,sys; time.sleep(5); sys.exit(7)")
try:
    snapshot = docker(*command("ExecStartPre="),"--filter","id="+ident)
    assert snapshot == f"VGDOCKER|snapshot|{name}|{ident}|",snapshot
    assert docker("wait",ident) == "7"
    events = docker(*command("ExecStart="),"--filter","container="+ident,"--since",str(since),
                    "--until",str(int(time.time())+1)).splitlines()
    with tempfile.TemporaryDirectory() as d:
        os.chdir(d)
        common.init()
        with common.db:
            for line in events:
                agent.container_event(line,int(time.time()))
        assert any("|start|" in line for line in events),events
        assert any("|die|" in line and line.endswith("|7") for line in events),events
        assert any("|health_status: unhealthy|" in line for line in events),events
        assert common.next_delivery(True)[1]["info"] == name+" · unhealthy",events
        common.db.close()
        os.chdir(root)
    print("Docker snapshot, start, unhealthy, exit 7 and Agent queue OK")
finally:
    docker("rm","-f",ident)

# Validate the real Docker journald fields and the Agent's libsystemd reader.
# Seed the journal so that even a fresh, volatile runner has a matching file.
tag = ("--log-driver","journald","--log-opt","tag=vps-guard-app")
def emit(suffix,code):
    docker("run","--rm","--network","none","--name",name+suffix,*tag,
           "--entrypoint","python3","agent-check","-c",code)


emit("-anchor","print('INFO ready')")
reader = """
import agent, common, glob, os, sys, time, threading, tempfile
os.chdir(tempfile.mkdtemp())
common.init()
folders=glob.glob('/journals/*/*/system.journal')
assert folders, "journal unavailable"
for f in folders:
    ready=threading.Event()
    threading.Thread(target=agent.journal,args=(os.path.dirname(f),False,True,ready.set),daemon=True).start()
    assert ready.wait(3)
print('READY',flush=True)
assert common.wake.wait(15), "no application error delivered"
with common.lock:
    event=common.next_delivery(True)[1]
    assert event["k"]=="app_log" and event["info"]==sys.argv[1]+"|error|0"
    assert "private-sample" not in "".join(common.db.iterdump())
print('PASS',flush=True)
"""
reader_id=docker("run","-d","--network","none","--entrypoint","python3",
                 "-e","PYTHONPATH=/opt/guard","-e","VG_NODE=dev-vm","-e","VG_KEY="+"x"*64,
                 "-e","VG_HUB=https://test.invalid","-v","/run/log/journal:/journals/run:ro",
                 "-v","/var/log/journal:/journals/var:ro","agent-check","-B","-c",reader,name+"-app")
try:
    for _ in range(30):
        if "READY" in docker("logs",reader_id):
            break
        time.sleep(0.2)
    else:
        raise RuntimeError("application journal reader did not start")
    emit("-app","print('INFO start'); print('ERROR private-sample')")
    assert docker("wait",reader_id)=="0" and "PASS" in docker("logs",reader_id)
    print("Docker journald application delivery OK")
finally:
    docker("rm","-f",reader_id)
