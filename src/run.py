"""The Hub is selected when VG_NODE is absent. Both roles share one image."""

import sys

import common


def main():
    common.bootstrap()
    if sys.argv[1:]:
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
