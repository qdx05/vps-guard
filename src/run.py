"""The Hub is selected when VG_NODE is absent. Both roles share one image."""

import common


def main():
    common.bootstrap()
    common.init()
    if common.NODE:
        import agent as app
    else:
        import hub as app
    app.run()


if __name__ == "__main__":
    main()
