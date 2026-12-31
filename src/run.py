"""Hub image supports both roles. The minimal Agent image requires VG_NODE."""

import sys

import common


def main():
    common.bootstrap()
    if sys.argv[1:]:
        if not common.NODE and sys.argv[1:] in (["backup"], ["restore"]):
            from archive_db import copy_state
            copy_state(sys.argv[1] == "restore")
            return
        if sys.argv[1:] not in (["doctor"], ["queue"]):
            raise SystemExit("Usage: run.py [doctor|queue]")
        import diagnostics
        raise SystemExit(diagnostics.check(sys.argv[1]))
    common.init()
    if common.NODE:
        import agent as app
    else:
        import hub as app
    app.run()


if __name__ == "__main__":
    main()
