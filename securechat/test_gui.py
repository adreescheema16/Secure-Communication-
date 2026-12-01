"""GUI tests for the PySide6 interface. They run headless (Qt "offscreen" platform) and are SKIPPED when PySide6 is missing.

    pip install -r requirements.txt
    python3 -m unittest -v test_gui
"""
import os
import tempfile
import time
import unittest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
try:
    from PySide6 import QtCore, QtWidgets
    HAVE_QT = True
except ImportError:
    HAVE_QT = False

import test_securechat as T

if HAVE_QT:
    import gui_app
    QtCore.QSettings.setDefaultFormat(QtCore.QSettings.IniFormat)
    QtCore.QSettings.setPath(QtCore.QSettings.IniFormat, QtCore.QSettings.UserScope, tempfile.mkdtemp(prefix="sc-qset-"))
    APP = QtWidgets.QApplication.instance() or QtWidgets.QApplication([])


@unittest.skipUnless(HAVE_QT, "PySide6 is not installed")
class GuiTests(unittest.TestCase):
    def setUp(self):
        QtCore.QSettings("SecureChat", "SecureChat").clear()
        self.env = T.Env()
        cfg = dict(host="127.0.0.1", port=self.env.port, cafile=T.CERTS["ca.pem"], data_dir=tempfile.mkdtemp(),
                   strict=False, name="", password="", auto=False, pos=None)
        self.win = gui_app.MainWindow(cfg)
        self.win.client.kdf_n = T.KDF                    # fast vault key derivation for tests
        self.win.show()

    def tearDown(self):
        self.win.client.close()
        self.win.close()
        self.env.close()

    # ---- helpers
    def wait(self, pred, timeout=10):
        end = time.time() + timeout
        while time.time() < end:
            APP.processEvents()
            if pred():
                return True
            time.sleep(0.02)
        return False

    def register(self, name="Ali", pw="password-one-1", pw2=None):
        self.assertTrue(self.wait(lambda: self.win.auth.btn.isEnabled()), "never connected")
        a = self.win.auth
        a.set_mode("register")
        a.user.setText(name); a.pw.setText(pw); a.pw2.setText(pw if pw2 is None else pw2)
        a.btn.click()

    def sign_in(self, name="Ali", pw="password-one-1"):
        self.win.auth.set_mode("login")
        self.win.auth.user.setText(name); self.win.auth.pw.setText(pw)
        self.assertTrue(self.wait(lambda: self.win.auth.btn.isEnabled()))
        self.win.auth.btn.click()

    def in_app(self):
        return self.wait(lambda: self.win.in_app and self.win.root.currentWidget() is self.win.shell)

    def friend(self, name="Bob"):
        bob = T.signup(self.env, name, "bob password long")
        self.register()
        self.assertTrue(self.in_app())
        self.win.client.add_contact(name)
        bob.wait("contacts", lambda e: self.win.client.handle in e[2])
        bob.c.accept_contact(self.win.client.handle)
        self.assertTrue(self.wait(lambda: len(self.win.model.contacts) == 1))
        return bob, next(iter(self.win.model.contacts))

    # ---- registration / login
    def test_registration_validation_messages(self):
        self.register(pw2="different-pass")
        self.assertIn("do not match", self.win.auth.msg.text())
        self.win.auth.pw2.setText("password-one-1"); self.win.auth.user.setText("a b")
        self.win.auth.btn.click()
        self.assertIn("Username must be", self.win.auth.msg.text())
        self.assertFalse(self.win.in_app)

    def test_registration_then_logout_and_login(self):
        self.register()
        self.assertTrue(self.in_app())
        self.assertEqual(self.win.client.username, "Ali")
        self.win.logout()
        self.assertTrue(self.wait(lambda: self.win.root.currentWidget() is self.win.auth))
        self.sign_in("ALI")                                         # login is case-insensitive
        self.assertTrue(self.in_app())

    def test_duplicate_username_is_reported_clearly(self):
        T.signup(self.env, "Ali")
        self.register("ali")
        self.assertTrue(self.wait(lambda: "already taken" in self.win.auth.msg.text()))
        self.assertFalse(self.win.in_app)

    def test_wrong_password_shows_error_and_toast(self):
        T.signup(self.env, "Ali", "the right password")
        self.assertTrue(self.wait(lambda: self.win.auth.btn.isEnabled()))
        self.sign_in("Ali", "the wrong password")
        self.assertTrue(self.wait(lambda: "Invalid username or password" in self.win.auth.msg.text()))
        self.assertTrue(self.win.toast.isVisible())

    def test_untrusted_certificate_blocks_the_form(self):
        win = gui_app.MainWindow(dict(host="127.0.0.1", port=self.env.port, cafile=T.OTHER_CERTS["ca.pem"], data_dir=tempfile.mkdtemp(),
                                      strict=False, name="", password="", auto=False, pos=None))
        try:
            self.assertTrue(self.wait(lambda: "certificate" in win.auth.conn.text()))
            self.assertFalse(win.auth.btn.isEnabled())
        finally:
            win.client.close(); win.close()

    # ---- navigation / contacts / messaging
    def test_navigation_between_sections(self):
        self.register(); self.assertTrue(self.in_app())
        sh = self.win.shell
        for key, page in (("chats", sh.chats), ("contacts", sh.contacts), ("settings", sh.settings), ("home", sh.home)):
            sh.btns[key].click()
            APP.processEvents()
            self.assertIs(sh.pages.currentWidget(), page)
            self.assertTrue(sh.btns[key].isChecked())

    def test_contact_request_accept_search_and_select(self):
        bob, handle = self.friend()
        sh = self.win.shell
        self.assertEqual(sh.contacts.list.count(), 1)
        sh.contacts.search.setText("zzz"); APP.processEvents()
        self.assertEqual(sh.contacts.list.count(), 0)
        sh.contacts.search.setText("BO"); APP.processEvents()
        self.assertEqual(sh.contacts.list.count(), 1)
        self.win.open_conversation(handle)
        self.assertIs(sh.pages.currentWidget(), sh.chats)
        self.assertEqual(sh.chats.chat.name.text(), "Bob")

    def test_send_and_receive_with_delivery_status(self):
        bob, handle = self.friend()
        self.win.open_conversation(handle)
        chat = self.win.shell.chats.chat
        chat.composer.setPlainText("hello bob")
        chat._send()
        self.assertEqual(bob.wait("message")[2], "hello bob")
        self.assertTrue(self.wait(lambda: any(c.status_lbl.text().endswith("Delivered") for c in chat.cards.values())))
        bob.c.send("hi back", to=self.win.client.handle)
        self.assertTrue(self.wait(lambda: len([c for c in chat.findChildren(gui_app.MessageCard)]) == 2))

    def test_incoming_message_is_plain_text_not_html(self):
        bob, handle = self.friend()
        self.win.open_conversation(handle)
        bob.c.send("<b>bold?</b><img src=x>", to=self.win.client.handle)
        chat = self.win.shell.chats.chat
        self.assertTrue(self.wait(lambda: len(chat.findChildren(gui_app.MessageCard)) == 1))
        texts = [l.text() for l in chat.findChildren(QtWidgets.QLabel)]
        self.assertIn("<b>bold?</b><img src=x>", texts)

    def test_unread_counter_and_badge_when_chat_is_not_open(self):
        bob, handle = self.friend()
        self.win.shell.btns["home"].click()
        bob.c.send("ping", to=self.win.client.handle)
        self.assertTrue(self.wait(lambda: self.win.model.unread.get(handle) == 1))
        self.assertFalse(self.win.shell.badge.isHidden())
        self.win.open_conversation(handle)
        self.assertEqual(self.win.model.total_unread(), 0)
        self.assertTrue(self.win.shell.badge.isHidden())

    def test_offline_contact_shows_as_offline_and_messages_queue(self):
        bob, handle = self.friend()
        bob.c.logout(); bob.wait("logged_out")
        self.assertTrue(self.wait(lambda: not self.win.model.contacts[handle]["online"]))
        self.win.open_conversation(handle)
        chat = self.win.shell.chats.chat
        self.assertIn("Offline", chat.presence.text())
        chat.composer.setPlainText("for later"); chat._send()
        self.assertTrue(self.wait(lambda: any("Sent" in c.status_lbl.text() for c in chat.cards.values())))

    def test_remove_contact_updates_lists(self):
        bob, handle = self.friend()
        self.win.client.remove_contact(handle)
        self.assertTrue(self.wait(lambda: not self.win.model.contacts))
        self.assertEqual(self.win.shell.contacts.list.count(), 0)

    # ---- settings / notifications / resizing
    def test_settings_controls_work(self):
        self.register(); self.assertTrue(self.in_app())
        st = self.win.shell.settings
        st.strict.setChecked(True)
        self.assertTrue(self.win.client.strict)
        st.accent.setCurrentText("Cyan")
        self.assertIn("#06B6D4", APP.styleSheet())
        st.n_on.setChecked(False)
        self.assertFalse(self.win.settings.value("notify", True, type=bool))
        self.win.client.change_password("password-one-1", "a-new-password-2")
        self.assertTrue(self.wait(lambda: self.win.toast.isVisible() and "Password changed" in self.win.toast.text()))

    def test_error_notification_for_unknown_user(self):
        self.register(); self.assertTrue(self.in_app())
        self.win.client.add_contact("nobody-at-all")
        self.assertTrue(self.wait(lambda: self.win.toast.isVisible() and "No account" in self.win.toast.text()))

    def test_window_resizing_keeps_layout_usable(self):
        self.register(); self.assertTrue(self.in_app())
        for w, h in ((980, 640), (1400, 900), (1920, 1080), (1000, 700)):
            self.win.resize(w, h)
            APP.processEvents()
            self.assertGreaterEqual(self.win.width(), self.win.minimumWidth())
            self.assertGreater(self.win.shell.pages.width(), 600)
        self.assertGreaterEqual(self.win.minimumWidth(), 900)


if __name__ == "__main__":
    unittest.main(verbosity=2)
