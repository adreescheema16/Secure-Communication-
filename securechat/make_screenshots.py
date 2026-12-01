"""Renders real screenshots of the interface (needs PySide6; runs headless):   python3 make_screenshots.py

Starts a throw-away TLS server, creates two accounts, exchanges a few messages and saves PNGs to ./screenshots.
"""
import os
import shutil
import sys
import tempfile
import time

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from PySide6 import QtCore, QtWidgets

import certs
import test_securechat as T
import gui_app

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "screenshots")


def pump(sec=0.6):
    end = time.time() + sec
    while time.time() < end:
        QtWidgets.QApplication.processEvents()
        time.sleep(0.02)


def shot(win, name):
    pump(0.4)
    win.grab().save(os.path.join(OUT, name + ".png"))
    print("saved", name)


def main():
    os.makedirs(OUT, exist_ok=True)
    tmp = tempfile.mkdtemp()
    QtCore.QSettings.setDefaultFormat(QtCore.QSettings.IniFormat)
    QtCore.QSettings.setPath(QtCore.QSettings.IniFormat, QtCore.QSettings.UserScope, tmp)
    app = QtWidgets.QApplication([])
    env = T.Env()
    cfg = dict(host="127.0.0.1", port=env.port, cafile=T.CERTS["ca.pem"], data_dir=tmp, strict=False, name="", password="", auto=False, pos=None)
    win = gui_app.MainWindow(cfg)
    win.client.kdf_n = T.KDF
    win.resize(1280, 800)
    win.show()
    pump(1.5)
    shot(win, "01-sign-in")
    win.auth.set_mode("register")
    shot(win, "02-create-account")
    maya = T.signup(env, "Maya", "maya password long")
    win.auth.user.setText("Daniel"); win.auth.pw.setText("daniel-password"); win.auth.pw2.setText("daniel-password")
    win.auth.btn.click()
    pump(2)
    shot(win, "03-home")
    win.client.add_contact("Maya")
    maya.wait("contacts", lambda e: win.client.handle in e[2])
    shot(win, "04-pending-request")
    maya.c.accept_contact(win.client.handle)
    pump(1.5)
    handle = next(iter(win.model.contacts))
    maya.c.send("Hi Daniel - the slides are ready for tomorrow.", to=win.client.handle)
    pump(1)
    win.shell.btns["contacts"].click()
    win.shell.contacts.list.setCurrentRow(0)
    shot(win, "05-contacts")
    win.open_conversation(handle)
    win.shell.chats.chat.composer.setPlainText("Great, I will review them tonight.")
    win.shell.chats.chat._send()
    maya.c.send("Perfect. Verify my fingerprint when we meet.", to=win.client.handle)
    pump(1.5)
    shot(win, "06-conversation")
    win.shell.btns["settings"].click()
    win.shell.settings.show_section("Privacy")
    shot(win, "07-settings-privacy")
    win.close()
    env.close()
    shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
