"""One-off local SQLite export and restore. Never replace a running database."""
from contextlib import closing
from pathlib import Path
import os
import sqlite3
import tempfile


def copy_state(restore=False, target="guard-backup.sqlite"):
    live = Path("alerts.sqlite")
    archive = Path(target)
    source, dest = (archive, live) if restore else (live, archive)
    if not source.is_file() or source.is_symlink():
        raise ValueError("Missing source database")
    if any(Path(str(dest) + suffix).exists() for suffix in ("", "-wal", "-shm", "-journal")):
        raise FileExistsError("Destination must be empty")
    with tempfile.TemporaryDirectory(dir=".") as folder:
        tmp = Path(folder) / "copy.sqlite"
        with closing(sqlite3.connect("file:" + str(source) + "?mode=ro", uri=True)) as src, \
             closing(sqlite3.connect(tmp)) as out:
            src.backup(out, pages=256)
            out.execute("pragma journal_mode=delete")
            if out.execute("pragma integrity_check").fetchone() != ("ok",):
                raise ValueError("Backup integrity failed")
            for table in ("kv", "agents", "alerts", "passkeys", "queue"):
                out.execute("select 1 from " + table + " limit 1")
        os.chmod(tmp, 0o600)
        os.link(tmp, dest)
    print("Verified", dest)

def automatic():
    import time
    # Keep only the last three successful daily snapshots.
    dest = Path(time.strftime("auto-%Y%m%d.sqlite", time.gmtime()))
    if not dest.exists():
        copy_state(target=dest)
    files = sorted(Path(".").glob("auto-" + "[0-9]" * 8 + ".sqlite"))
    for old in files[:-3]:
        old.unlink()


def periodic(note):
    import time
    import common
    while True:
        try:
            automatic()
        except (OSError, ValueError, sqlite3.Error) as exc:
            print("Backup failed", type(exc).__name__, flush=True)
            with common.lock, common.db:
                note("Sao lưu tự động Hub thất bại. Kiểm tra ổ đĩa và quyền /state.")
        time.sleep(86400)
