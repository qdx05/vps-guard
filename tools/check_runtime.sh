#!/usr/bin/env bash
# Exercise the uploaded source against the already-published upstream Python
# runtime. No Dockerfile build, registry login, host logs or production data.
set -euo pipefail
base=$(awk '$1=="FROM" && $2 ~ /^python:.*@sha256:/ {print $2}' Dockerfile)
[[ "$base" =~ ^python:3\.13-slim-trixie@sha256:[0-9a-f]{64}$ ]]
deps=$(mktemp -d)
trap 'rm -rf -- "$deps"' EXIT
chmod 755 "$deps"
python -m pip install --disable-pip-version-check --no-compile --require-hashes \
  --only-binary=:all: --platform any --no-deps --target "$deps" -r requirements.txt
docker pull "$base"
args=(--rm --network none --read-only --cap-drop ALL
      --security-opt no-new-privileges --pids-limit 64
      --tmpfs /state:rw,mode=0700,size=16m --tmpfs /tmp:rw,mode=1777,size=16m
      -v "$PWD/src:/app/src:ro" -v "$PWD/tests:/app/tests:ro"
      -v "$deps:/deps:ro" -e PYTHONPATH=/deps:/app/src -w /app)
for role in '' dev-vm; do
  limit=128m
  if [[ -n "$role" ]]; then limit=96m; fi
  docker run "${args[@]}" --memory "$limit" --memory-swap "$limit" \
    --cap-add CHOWN --cap-add SETUID --cap-add SETGID \
    -e VG_NODE="$role" -e VG_JOURNAL_GID=999 "$base" python3 -B -c '
import ctypes,os,platform,common
common.bootstrap()
assert os.getuid()==os.getgid()==65532
assert sorted(os.getgroups())==([4,999] if common.NODE else [])
common.init()
assert common.db.execute("pragma integrity_check").fetchone()==("ok",)
ctypes.CDLL("libsystemd.so.0")
import uvicorn,click,h11
print(platform.machine(),platform.python_version(),common.NODE or "hub","bootstrap OK")
'
done
docker run "${args[@]}" --user 65532:65532 --memory 96m --memory-swap 96m \
  "$base" python3 -B -m unittest discover -s tests -q
docker run "${args[@]}" --user 65532:65532 --memory 128m --memory-swap 128m \
  "$base" python3 -B tests/live_http.py -v
