#!/usr/bin/env bash
# No network outside the test container, no host logs or user data.
set -euo pipefail
image=${1:?image required}
args=(--network none --read-only --cap-drop ALL --security-opt no-new-privileges
      --pids-limit 64 --tmpfs /state:rw,mode=0700,size=16m --tmpfs /tmp:rw,mode=1777,size=16m)
docker run --rm "${args[@]}" --user 65532:65532 --memory 96m --memory-swap 96m \
   -v "$PWD/tests:/app/tests:ro" -e PYTHONPATH=/opt/guard --entrypoint python3 \
   "$image" -B -m unittest discover -s /app/tests -q
docker run --rm "${args[@]}" --user 65532:65532 --memory 128m --memory-swap 128m \
   -v "$PWD/tests:/app/tests:ro" -e PYTHONPATH=/opt/guard --entrypoint python3 \
   "$image" -B /app/tests/live_http.py -v
docker run --rm "${args[@]}" --cap-add CHOWN --cap-add SETUID --cap-add SETGID \
   --memory 96m --memory-swap 96m -e VG_NODE=dev-vm -e VG_JOURNAL_GID=999 \
   -e VG_KEY="$(openssl rand -hex 32)" -e VG_HUB=https://hub.example.org \
   -e PYTHONPATH=/opt/guard --entrypoint python3 "$image" -B -c '
import ctypes, os, common, time
common.bootstrap()
common.init()
import agent
ctypes.CDLL("libsystemd.so.0")
assert os.getuid()==65532 and 999 in os.getgroups()
for _ in range(6):
    agent.ssh("Invalid user test from 192.0.2.100 port 123", int(time.time()))
assert common.db.execute("select count(*) from queue").fetchone()==(1,)
print("OK: Agent, libsystemd, SQLite, scan threshold")
'
cid=$(docker run -d "${args[@]}" --memory 128m --memory-swap 128m \
    --cap-add CHOWN --cap-add SETUID --cap-add SETGID \
    -e VG_PASSWORD="$(openssl rand -hex 32)" -e VG_DOMAIN=hub.example.org -e VG_TOKEN=fake \
    -e VG_LOCAL="$(openssl rand -hex 32)" -e VG_QDX="$(openssl rand -hex 32)" \
    -e VG_DEV="$(openssl rand -hex 32)" "$image")
trap 'docker logs "$cid"; docker rm -f "$cid" >/dev/null' EXIT
docker exec --user 65532:65532 "$cid" python3 -B -c '
import time, urllib.request
for _ in range(40):
    try:
        with urllib.request.urlopen("http://127.0.0.1:9187/",timeout=2) as response:
            assert response.status==200 and b"VPS Guard" in response.read()
        print("OK: Hub entrypoint HTTP 200")
        break
    except OSError:
        time.sleep(.25)
else:
    raise SystemExit("Hub did not start")
'
