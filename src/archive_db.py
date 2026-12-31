"""One-off local SQLite export and restore. Never replace a running database."""
from contextlib import closing
from pathlib import Path
import os
import sqlite3
import tempfile


def copy_state(restore=False):
    live = Path("alerts.sqlite")
    archive = Path("guard-backup.sqlite")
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
