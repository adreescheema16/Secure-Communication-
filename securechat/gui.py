"""SecureChat desktop client (PySide6).

The command line is validated BEFORE Qt is imported, so --help and argument errors work even without a display.
The server address and port are given on the command line only - they are never typed into the UI.

Usage:  python3 gui.py --host 127.0.0.1 --port 5000 --cafile certs/ca.pem
"""
import argparse
import os
import sys

from config import add_client_tls_args, add_server_args, default_cafile, validate_server_args


def parse_args(argv=None):
    ap = argparse.ArgumentParser(description="SecureChat client (GUI).",
                                 epilog="Example: python3 gui.py --host 127.0.0.1 --port 5000 --cafile certs/ca.pem")
    add_server_args(ap)
    add_client_tls_args(ap)
    ap.add_argument("--strict-verify", action="store_true",
                    help="refuse to message contacts whose fingerprint you have not verified")
    ap.add_argument("--name", default="", help="pre-fill the username field")
    ap.add_argument("--password", default="", help=argparse.SUPPRESS)      # demo launcher only
    ap.add_argument("--auto", action="store_true", help=argparse.SUPPRESS)  # demo launcher only
    ap.add_argument("--pos", default="", help=argparse.SUPPRESS)
    a = ap.parse_args(argv)
    validate_server_args(ap, a)
    if a.cafile and not os.path.exists(a.cafile):
        ap.error(f"--cafile '{a.cafile}' not found")
    try:
        pos = tuple(int(v) for v in a.pos.split(",")) if a.pos else None
    except ValueError:
        ap.error("invalid --pos")
    return a, dict(host=a.host, port=a.port, cafile=default_cafile(a.cafile), data_dir=a.data_dir, strict=a.strict_verify,
                   name=a.name, password=a.password, auto=a.auto, pos=pos)


def main():
    args, cfg = parse_args()
    try:
        from PySide6 import QtWidgets
    except ImportError:
        sys.exit("SecureChat's interface needs PySide6.  Install it with:  pip install -r requirements.txt")
    os.makedirs(args.data_dir, mode=0o700, exist_ok=True)
    import gui_app
    app = QtWidgets.QApplication(sys.argv[:1])
    app.setApplicationName("SecureChat")
    win = gui_app.MainWindow(cfg)
    win.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
