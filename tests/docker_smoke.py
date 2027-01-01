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
