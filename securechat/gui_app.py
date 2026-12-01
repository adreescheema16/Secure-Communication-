"""SecureChat desktop client - PySide6 application (imported by gui.py after the command line was validated).

Layering: ChatClient (networking, TLS, end-to-end crypto, vault) knows nothing about Qt. Its events arrive on a
background thread and are handed to the GUI thread through a Qt signal (queued connection), so widgets are only
ever touched from the GUI thread. Blocking calls (connect / reconnect) run in short-lived worker threads.
"""
import math
import re
import ssl
import threading
import time

from PySide6 import QtCore, QtGui, QtWidgets
from PySide6.QtCore import QObject, Qt, QTimer, Signal

from chat_client import ChatClient
from gui_model import ConversationModel, TRUST_LABEL, day_label, format_time, group_fingerprint, preview
from gui_widgets import (ACCENTS, P, AddContactDialog, Avatar, Composer, LogoMark, MessageCard, NewConversationDialog,
                         PasswordDialog, Toast, TrustBadge, VerifyDialog, build_qss, fade_in, trust_color)

USERNAME_RE = re.compile(r"[A-Za-z0-9_.-]{3,32}")
ERROR_FRIENDLY = {"username_taken": "That username is already taken. Please choose another one.",
                  "vault_locked": "Your local key vault could not be unlocked with this password."}


# ----------------------------------------------------------------------------- icons
def line_icon(kind, active=False, size=26):
    """Minimalist stroked icons drawn in code (no image assets needed)."""
    scale = 2
    pm = QtGui.QPixmap(size * scale, size * scale)
    pm.setDevicePixelRatio(scale)
    pm.fill(Qt.transparent)
    p = QtGui.QPainter(pm)
    p.setRenderHint(QtGui.QPainter.Antialiasing)
    pen = QtGui.QPen(QtGui.QColor(P["cyan"] if active else P["muted"]), 1.8, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin)
    p.setPen(pen)
    p.setBrush(Qt.NoBrush)
    path = QtGui.QPainterPath()
    if kind == "home":
        path.moveTo(4, 12.5); path.lineTo(13, 4.5); path.lineTo(22, 12.5)
        path.moveTo(6.5, 10.5); path.lineTo(6.5, 21.5); path.lineTo(19.5, 21.5); path.lineTo(19.5, 10.5)
        path.moveTo(11, 21.5); path.lineTo(11, 15.5); path.lineTo(15, 15.5); path.lineTo(15, 21.5)
    elif kind == "chat":
        path.addRoundedRect(QtCore.QRectF(4, 5, 18, 13), 4, 4)
        path.moveTo(9, 18); path.lineTo(9, 22.5); path.lineTo(13.5, 18)
    elif kind == "people":
        path.addEllipse(QtCore.QPointF(10, 9), 3.6, 3.6)
        path.moveTo(3.5, 21); path.cubicTo(3.5, 15.5, 16.5, 15.5, 16.5, 21)
        path.addEllipse(QtCore.QPointF(18.5, 10), 2.7, 2.7)
        path.moveTo(19, 15); path.cubicTo(22, 15.4, 23.2, 17.8, 23.2, 20.5)
    elif kind == "gear":
        path.addEllipse(QtCore.QPointF(13, 13), 3.2, 3.2)
        path.addEllipse(QtCore.QPointF(13, 13), 7.2, 7.2)
        for i in range(8):
            a = i * math.pi / 4
            path.moveTo(13 + 7.2 * math.cos(a), 13 + 7.2 * math.sin(a))
            path.lineTo(13 + 10 * math.cos(a), 13 + 10 * math.sin(a))
    elif kind == "plus":
        path.moveTo(13, 6); path.lineTo(13, 20); path.moveTo(6, 13); path.lineTo(20, 13)
    elif kind == "send":
        path.moveTo(5, 13); path.lineTo(21, 13); path.moveTo(14, 6); path.lineTo(21, 13); path.lineTo(14, 20)
    p.drawPath(path)
    p.end()
    return QtGui.QIcon(pm)


def nav_icon(kind):
    icon = QtGui.QIcon()
    icon.addPixmap(line_icon(kind, False).pixmap(26, 26), QtGui.QIcon.Normal, QtGui.QIcon.Off)
    icon.addPixmap(line_icon(kind, True).pixmap(26, 26), QtGui.QIcon.Normal, QtGui.QIcon.On)
    return icon


def hline():
    f = QtWidgets.QFrame()
    f.setObjectName("hairline")
    f.setFrameShape(QtWidgets.QFrame.NoFrame)
    return f


def label(text="", name=None, wrap=False):
    l = QtWidgets.QLabel(text)
    if name:
        l.setObjectName(name)
    l.setWordWrap(wrap)
    return l


# ----------------------------------------------------------------------------- bridge
class Bridge(QObject):
    event = Signal(object)          # ChatClient events (emitted from the network thread)
    net = Signal(str)               # connection attempts (emitted from worker threads)


# ----------------------------------------------------------------------------- sign in / create account
class AuthPage(QtWidgets.QWidget):
    submitted = Signal(str, str, str, str)       # mode, username, password, confirm
    retry = Signal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self.mode = "login"
        root = QtWidgets.QHBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        brand = QtWidgets.QFrame()
        brand.setObjectName("brandPanel")
        bl = QtWidgets.QVBoxLayout(brand)
        bl.setContentsMargins(56, 56, 56, 48)
        bl.addWidget(LogoMark(56), 0, Qt.AlignLeft)
        bl.addSpacing(18)
        bl.addWidget(label("SecureChat", "h1"))
        tag = label("Conversations that only the people in them can read.", "h3", True)
        tag.setStyleSheet(f"color:{P['cyan']}; font-size:17px; font-weight:600;")
        bl.addWidget(tag)
        bl.addSpacing(18)
        for line in ("Messages are encrypted on your device and opened on theirs.",
                     "Contacts see you only after you accept each other.",
                     "Offline friends receive messages when they come back."):
            r = label(line, "muted", True)
            r.setStyleSheet(f"color:{P['muted']}; font-size:14px;")
            bl.addWidget(r)
            bl.addSpacing(4)
        bl.addStretch(1)
        root.addWidget(brand, 5)

        right = QtWidgets.QWidget()
        rl = QtWidgets.QVBoxLayout(right)
        rl.setAlignment(Qt.AlignCenter)
        card = QtWidgets.QFrame()
        card.setObjectName("glass")
        card.setFixedWidth(400)
        cl = QtWidgets.QVBoxLayout(card)
        cl.setContentsMargins(32, 30, 32, 24)
        cl.setSpacing(6)
        self.title = label("", "h2")
        self.subtitle = label("", "muted", True)
        cl.addWidget(self.title)
        cl.addWidget(self.subtitle)
        cl.addSpacing(10)
        self.user = QtWidgets.QLineEdit()
        self.user.setPlaceholderText("Username")
        self.user.setMaxLength(32)
        self.user_hint = label("3-32 characters: letters, digits, _ . -  (not case-sensitive)", "faint", True)
        self.pw = QtWidgets.QLineEdit()
        self.pw.setPlaceholderText("Password")
        self.pw.setEchoMode(QtWidgets.QLineEdit.Password)
        self.pw2 = QtWidgets.QLineEdit()
        self.pw2.setPlaceholderText("Confirm password")
        self.pw2.setEchoMode(QtWidgets.QLineEdit.Password)
        self.msg = label("", "error", True)
        self.btn = QtWidgets.QPushButton()
        self.btn.setObjectName("primary")
        self.btn.setMinimumHeight(42)
        self.btn.setDefault(True)
        self.switch_row = QtWidgets.QHBoxLayout()
        self.switch_text = label("", "muted")
        self.switch_btn = QtWidgets.QPushButton()
        self.switch_btn.setObjectName("link")
        self.switch_btn.setCursor(Qt.PointingHandCursor)
        self.switch_row.addStretch(1)
        self.switch_row.addWidget(self.switch_text)
        self.switch_row.addWidget(self.switch_btn)
        self.switch_row.addStretch(1)
        for w in (self.user, self.user_hint, self.pw, self.pw2):
            cl.addWidget(w)
        cl.addSpacing(2)
        cl.addWidget(self.msg)
        cl.addWidget(self.btn)
        cl.addLayout(self.switch_row)
        cl.addSpacing(4)
        cl.addWidget(hline())
        st = QtWidgets.QHBoxLayout()
        self.conn = QtWidgets.QLabel("Connecting...")
        self.retry_btn = QtWidgets.QPushButton("Retry")
        self.retry_btn.setObjectName("link")
        self.retry_btn.hide()
        self.retry_btn.clicked.connect(self.retry)
        st.addWidget(self.conn, 1)
        st.addWidget(self.retry_btn)
        cl.addLayout(st)
        rl.addWidget(card, 0, Qt.AlignCenter)
        root.addWidget(right, 6)

        self.btn.clicked.connect(self._submit)
        self.switch_btn.clicked.connect(lambda: self.set_mode("register" if self.mode == "login" else "login"))
        for e in (self.user, self.pw, self.pw2):
            e.returnPressed.connect(self._submit)
            e.textChanged.connect(self._clear_invalid)
        self.set_mode("login")
        self.btn.setEnabled(False)

    # ---- state
    def set_mode(self, mode):
        self.mode = mode
        reg = mode == "register"
        self.title.setText("Create your account" if reg else "Welcome back")
        self.subtitle.setText("Pick a unique username. Your encryption keys are created on this device."
                              if reg else "Sign in to continue your conversations.")
        self.btn.setText("Create account" if reg else "Sign in")
        self.switch_text.setText("Already have an account?" if reg else "New to SecureChat?")
        self.switch_btn.setText("Sign in" if reg else "Create an account")
        self.user_hint.setVisible(reg)
        self.pw2.setVisible(reg)
        self.msg.setText("")
        self._clear_invalid()
        self.user.setFocus()

    def set_connection(self, text, kind, retry=False):
        col = {"ok": P["ok"], "warn": P["warn"], "bad": P["bad"]}[kind]
        self.conn.setText(f"\u25CF  {text}")
        self.conn.setStyleSheet(f"color:{col}; font-size:12px; font-weight:600;")
        self.retry_btn.setVisible(retry)
        self.btn.setEnabled(kind == "ok")

    def set_error(self, text, color=None):
        self.msg.setText(text)
        self.msg.setStyleSheet(f"color:{color or P['bad']};")
        self.btn.setEnabled(True)
        self.btn.setText("Create account" if self.mode == "register" else "Sign in")

    def set_busy(self):
        self.btn.setEnabled(False)
        self.btn.setText("Creating account..." if self.mode == "register" else "Signing in...")

    def reset_fields(self):
        self.pw.clear()
        self.pw2.clear()
        self.btn.setText("Create account" if self.mode == "register" else "Sign in")

    def _clear_invalid(self, *_):
        for e in (self.user, self.pw, self.pw2):
            if e.property("invalid"):
                e.setProperty("invalid", False)
                e.style().unpolish(e)
                e.style().polish(e)

    def _flag(self, edit, text):
        edit.setProperty("invalid", True)
        edit.style().unpolish(edit)
        edit.style().polish(edit)
        self.set_error(text)
        edit.setFocus()

    def _submit(self):
        if not self.btn.isEnabled():
            return
        u, p, p2 = self.user.text().strip(), self.pw.text(), self.pw2.text()
        if not u:
            return self._flag(self.user, "Enter your username.")
        if self.mode == "register":
            if not USERNAME_RE.fullmatch(u):
                return self._flag(self.user, "Username must be 3-32 characters: letters, digits, underscore, dot or hyphen.")
            if not 8 <= len(p) <= 128:
                return self._flag(self.pw, "Password must be 8-128 characters.")
            if p != p2:
                return self._flag(self.pw2, "The two passwords do not match.")
        elif not p:
            return self._flag(self.pw, "Enter your password.")
        self.msg.setText("")
        self.set_busy()
        self.submitted.emit(self.mode, u, p, p2)


# ----------------------------------------------------------------------------- conversation explorer
class ConversationRow(QtWidgets.QWidget):
    def __init__(self, name, online, trust, text, ts, unread):
        super().__init__()
        self.setAttribute(Qt.WA_TranslucentBackground)
        lay = QtWidgets.QHBoxLayout(self)
        lay.setContentsMargins(12, 8, 12, 8)
        lay.setSpacing(12)
        av = Avatar(name, 42)
        av.set_presence(online)
        lay.addWidget(av)
        mid = QtWidgets.QVBoxLayout()
        mid.setSpacing(2)
        top = QtWidgets.QHBoxLayout()
        n = QtWidgets.QLabel(name)
        n.setStyleSheet("font-weight:650; font-size:14px;")
        top.addWidget(n)
        if trust == "changed":
            w = QtWidgets.QLabel("\u26A0")
            w.setToolTip("This contact's security key changed - open the conversation to review it.")
            w.setStyleSheet(f"color:{P['bad']};")
            top.addWidget(w)
        top.addStretch(1)
        mid.addLayout(top)
        pv = QtWidgets.QLabel(text or ("Online" if online else "Offline"))
        pv.setObjectName("muted" if text else "faint")
        pv.setStyleSheet(f"color:{P['muted'] if text else P['faint']};")
        mid.addWidget(pv)
        lay.addLayout(mid, 1)
        right = QtWidgets.QVBoxLayout()
        right.setSpacing(4)
        t = QtWidgets.QLabel(format_time(ts) if ts else "")
        t.setObjectName("faint")
        t.setAlignment(Qt.AlignRight)
        right.addWidget(t)
        if unread:
            b = QtWidgets.QLabel(str(unread if unread < 100 else "99+"))
            b.setAlignment(Qt.AlignCenter)
            b.setMinimumWidth(22)
            b.setFixedHeight(20)
            b.setStyleSheet(f"background:{ACCENTS['Electric blue'][0]}; color:#04101F; border-radius:10px; font-weight:700; font-size:11px; padding:0 6px;")
            right.addWidget(b, 0, Qt.AlignRight)
        else:
            right.addStretch(1)
        lay.addLayout(right)


class Explorer(QtWidgets.QWidget):
    selected = Signal(str)
    new_requested = Signal()

    def __init__(self, model):
        super().__init__()
        self.model = model
        self.setObjectName("panel")
        self.setMinimumWidth(270)
        self.setMaximumWidth(420)
        lay = QtWidgets.QVBoxLayout(self)
        lay.setContentsMargins(0, 18, 0, 8)
        lay.setSpacing(10)
        head = QtWidgets.QHBoxLayout()
        head.setContentsMargins(18, 0, 14, 0)
        head.addWidget(label("Conversations", "h2"))
        head.addStretch(1)
        self.new_btn = QtWidgets.QPushButton("New")
        self.new_btn.setIcon(line_icon("plus", True, 18))
        self.new_btn.setToolTip("Start a new conversation (Ctrl+N)")
        self.new_btn.clicked.connect(self.new_requested)
        head.addWidget(self.new_btn)
        lay.addLayout(head)
        sw = QtWidgets.QHBoxLayout()
        sw.setContentsMargins(14, 0, 14, 0)
        self.search = QtWidgets.QLineEdit()
        self.search.setObjectName("search")
        self.search.setPlaceholderText("Search conversations and contacts")
        self.search.setClearButtonEnabled(True)
        self.search.textChanged.connect(self.refresh)
        sw.addWidget(self.search)
        lay.addLayout(sw)
        self.list = QtWidgets.QListWidget()
        self.list.setVerticalScrollMode(QtWidgets.QAbstractItemView.ScrollPerPixel)
        self.list.currentItemChanged.connect(lambda cur, _prev: cur and self._clicked(cur))
        lay.addWidget(self.list, 1)
        self.empty = label("", "muted", True)
        self.empty.setAlignment(Qt.AlignCenter)
        self.empty.setContentsMargins(24, 0, 24, 0)
        lay.addWidget(self.empty)

    def _clicked(self, item):
        h = item.data(Qt.UserRole)
        if h:
            self.selected.emit(h)

    def refresh(self):
        m, q = self.model, self.search.text()
        self.list.blockSignals(True)
        self.list.clear()
        convs = m.conversations(q)
        others = [h for h in m.contact_list(q) if h not in convs] if q.strip() else []
        sections = [(convs, None), (others, "Contacts without messages yet")]
        for hs, title in sections:
            if not hs:
                continue
            if title:
                head = QtWidgets.QListWidgetItem(title)
                head.setFlags(Qt.NoItemFlags)
                head.setForeground(QtGui.QColor(P["faint"]))
                self.list.addItem(head)
            for h in hs:
                c = m.contacts[h]
                it = QtWidgets.QListWidgetItem()
                it.setData(Qt.UserRole, h)
                it.setSizeHint(QtCore.QSize(0, 68))
                self.list.addItem(it)
                self.list.setItemWidget(it, ConversationRow(c["name"], c["online"], c["trust"], m.last_text.get(h, ""),
                                                            m.last_ts.get(h, 0), m.unread.get(h, 0)))
                if h == m.current:
                    self.list.setCurrentItem(it)
        self.list.blockSignals(False)
        if not m.contacts:
            self.empty.setText("No contacts yet.\nOpen Contacts and add someone by username to start chatting.")
        elif q.strip() and not convs and not others:
            self.empty.setText("Nothing matches your search.")
        elif not convs and not q.strip():
            self.empty.setText("No conversations yet.\nChoose New to message one of your contacts.")
        else:
            self.empty.setText("")
        self.empty.setVisible(bool(self.empty.text()))


# ----------------------------------------------------------------------------- conversation workspace
class ChatView(QtWidgets.QWidget):
    send_requested = Signal(str)
    verify_requested = Signal()

    def __init__(self):
        super().__init__()
        self.setObjectName("workspace")
        self.cards = {}                                 # local_id -> MessageCard
        self._last_day = None
        lay = QtWidgets.QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(0)

        self.header = QtWidgets.QFrame()
        self.header.setObjectName("header")
        hl = QtWidgets.QHBoxLayout(self.header)
        hl.setContentsMargins(22, 14, 22, 14)
        hl.setSpacing(14)
        self.avatar = Avatar("?", 44)
        hl.addWidget(self.avatar)
        col = QtWidgets.QVBoxLayout()
        col.setSpacing(2)
        self.name = label("", "h2")
        sub = QtWidgets.QHBoxLayout()
        sub.setSpacing(14)
        self.presence = QtWidgets.QLabel()
        self.trust = TrustBadge()
        sub.addWidget(self.presence)
        sub.addWidget(self.trust)
        sub.addStretch(1)
        col.addWidget(self.name)
        col.addLayout(sub)
        hl.addLayout(col, 1)
        self.verify_btn = QtWidgets.QPushButton("Verify identity")
        self.verify_btn.clicked.connect(self.verify_requested)
        hl.addWidget(self.verify_btn)
        lay.addWidget(self.header)

        self.banner = QtWidgets.QFrame()
        bl = QtWidgets.QHBoxLayout(self.banner)
        bl.setContentsMargins(16, 10, 16, 10)
        self.banner_text = label("", None, True)
        self.banner_btn = QtWidgets.QPushButton("Review")
        self.banner_btn.clicked.connect(self.verify_requested)
        bl.addWidget(self.banner_text, 1)
        bl.addWidget(self.banner_btn)
        bw = QtWidgets.QHBoxLayout()
        bw.setContentsMargins(22, 12, 22, 0)
        bw.addWidget(self.banner)
        self.banner_wrap = QtWidgets.QWidget()
        self.banner_wrap.setLayout(bw)
        lay.addWidget(self.banner_wrap)

        self.scroll = QtWidgets.QScrollArea()
        self.scroll.setWidgetResizable(True)
        self.scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.inner = QtWidgets.QWidget()
        self.inner.setObjectName("workspace")
        self.tl = QtWidgets.QVBoxLayout(self.inner)
        self.tl.setContentsMargins(22, 14, 22, 14)
        self.tl.setSpacing(8)
        self.tl.addStretch(1)
        self.scroll.setWidget(self.inner)
        lay.addWidget(self.scroll, 1)
        self.empty_hint = label("No messages yet. Say hello - what you write is encrypted before it leaves this device.", "muted", True)
        self.empty_hint.setAlignment(Qt.AlignCenter)
        self.tl.insertWidget(0, self.empty_hint)

        bar = QtWidgets.QFrame()
        bar.setObjectName("composerBar")
        cl = QtWidgets.QVBoxLayout(bar)
        cl.setContentsMargins(22, 12, 22, 8)
        cl.setSpacing(6)
        row = QtWidgets.QHBoxLayout()
        row.setSpacing(10)
        self.composer = Composer()
        self.composer.submitted.connect(self._send)
        self.composer.textChanged.connect(self._toggle_send)
        self.send_btn = QtWidgets.QPushButton()
        self.send_btn.setObjectName("send")
        self.send_btn.setIcon(line_icon("send", False, 22))
        self.send_btn.setIconSize(QtCore.QSize(22, 22))
        self.send_btn.setToolTip("Send (Enter)")
        self.send_btn.setEnabled(False)
        self.send_btn.clicked.connect(self._send)
        row.addWidget(self.composer, 1)
        row.addWidget(self.send_btn, 0, Qt.AlignBottom)
        cl.addLayout(row)
        self.note = label("\U0001F512  End-to-end encrypted. Shift+Enter adds a new line.", "faint")
        cl.addWidget(self.note)
        lay.addWidget(bar)

    def _toggle_send(self):
        ok = bool(self.composer.toPlainText().strip()) and self.composer.isEnabled()
        self.send_btn.setEnabled(ok)
        self.send_btn.setIcon(line_icon("send", False, 22) if not ok else self._dark_send())

    def _dark_send(self):
        pm = QtGui.QPixmap(44, 44)
        pm.setDevicePixelRatio(2)
        pm.fill(Qt.transparent)
        p = QtGui.QPainter(pm)
        p.setRenderHint(QtGui.QPainter.Antialiasing)
        p.setPen(QtGui.QPen(QtGui.QColor("#04101F"), 2.0, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin))
        path = QtGui.QPainterPath()
        path.moveTo(5, 11); path.lineTo(17, 11); path.moveTo(11, 5); path.lineTo(17, 11); path.lineTo(11, 17)
        p.drawPath(path)
        p.end()
        return QtGui.QIcon(pm)

    def _send(self):
        text = self.composer.toPlainText().strip()
        if text and self.composer.isEnabled():
            self.composer.clear()
            self.send_requested.emit(text)

    # ---- content
    def set_contact(self, name, online, trust):
        self.avatar.set_name(name)
        self.avatar.set_presence(online)
        self.name.setText(name)
        self.presence.setText("\u25CF  Online" if online else "\u25CB  Offline - messages are delivered when they return")
        self.presence.setStyleSheet(f"color:{P['ok'] if online else P['muted']}; font-size:12px;")
        self.trust.set_trust(trust)
        self.verify_btn.setText("Review key change" if trust == "changed" else ("Verified" if trust == "verified" else "Verify identity"))
        self.verify_btn.setObjectName("primary" if trust != "verified" else "")
        self.verify_btn.style().unpolish(self.verify_btn)
        self.verify_btn.style().polish(self.verify_btn)
        if trust == "changed":
            self._banner(f"{name}'s security key changed. Messages with {name} are paused until you compare the new fingerprint with them.", True)
        elif trust == "unverified":
            self._banner(f"You have not verified {name} yet. Compare fingerprints once to be sure nobody is in the middle.", False)
        else:
            self.banner_wrap.hide()
        blocked = trust == "changed"
        self.composer.setEnabled(not blocked)
        self.composer.setPlaceholderText("Verify the new key to continue" if blocked else "Write a message")
        self._toggle_send()

    def _banner(self, text, bad):
        self.banner.setObjectName("bannerBad" if bad else "banner")
        self.banner.style().unpolish(self.banner)
        self.banner.style().polish(self.banner)
        self.banner_text.setText(text)
        self.banner_btn.setText("Review key" if bad else "Verify")
        self.banner_wrap.show()

    def clear(self):
        while self.tl.count() > 1:
            it = self.tl.takeAt(0)
            if it.widget():
                it.widget().deleteLater()
        self.cards.clear()
        self._last_day = None
        self.empty_hint = label("No messages yet. Say hello - what you write is encrypted before it leaves this device.", "muted", True)
        self.empty_hint.setAlignment(Qt.AlignCenter)
        self.tl.insertWidget(0, self.empty_hint)

    def _drop_hint(self):
        if self.empty_hint is not None:
            self.empty_hint.deleteLater()
            self.empty_hint = None

    def add_message(self, who, text, ts, outgoing, status=None, local_id=None):
        self._drop_hint()
        d = day_label(ts)
        if d != self._last_day:
            self._last_day = d
            dl = label(d, "day")
            dl.setAlignment(Qt.AlignCenter)
            self.tl.insertWidget(self.tl.count() - 1, dl)
        card = MessageCard(who, text, ts, outgoing, status, local_id)
        self.tl.insertWidget(self.tl.count() - 1, card)
        if local_id:
            self.cards[local_id] = card
        QTimer.singleShot(0, self.scroll_bottom)

    def add_note(self, text):
        self._drop_hint()
        n = label(text, "sysNote", True)
        self.tl.insertWidget(self.tl.count() - 1, n)
        QTimer.singleShot(0, self.scroll_bottom)

    def set_status(self, local_id, status):
        c = self.cards.get(local_id)
        if c:
            c.set_status(status)

    def scroll_bottom(self):
        bar = self.scroll.verticalScrollBar()
        bar.setValue(bar.maximum())


class ChatsPage(QtWidgets.QWidget):
    def __init__(self, model):
        super().__init__()
        lay = QtWidgets.QHBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        self.explorer = Explorer(model)
        self.stack = QtWidgets.QStackedWidget()
        self.chat = ChatView()
        empty = QtWidgets.QWidget()
        empty.setObjectName("workspace")
        el = QtWidgets.QVBoxLayout(empty)
        el.setAlignment(Qt.AlignCenter)
        el.addWidget(LogoMark(64), 0, Qt.AlignCenter)
        el.addSpacing(12)
        t = label("Choose a conversation", "h2")
        t.setAlignment(Qt.AlignCenter)
        d = label("Pick someone from the list, or start a new conversation with one of your contacts.", "muted", True)
        d.setAlignment(Qt.AlignCenter)
        d.setMaximumWidth(360)
        self.empty_new = QtWidgets.QPushButton("New conversation")
        self.empty_new.setObjectName("primary")
        el.addWidget(t)
        el.addWidget(d, 0, Qt.AlignCenter)
        el.addSpacing(10)
        el.addWidget(self.empty_new, 0, Qt.AlignCenter)
        self.stack.addWidget(empty)
        self.stack.addWidget(self.chat)
        sp = QtWidgets.QSplitter()
        sp.setChildrenCollapsible(False)
        sp.addWidget(self.explorer)
        sp.addWidget(self.stack)
        sp.setStretchFactor(0, 0)
        sp.setStretchFactor(1, 1)
        sp.setSizes([320, 700])
        lay.addWidget(sp)


# ----------------------------------------------------------------------------- home
class StatCard(QtWidgets.QFrame):
    clicked = Signal()

    def __init__(self, title):
        super().__init__()
        self.setObjectName("card")
        self.setCursor(Qt.PointingHandCursor)
        lay = QtWidgets.QVBoxLayout(self)
        lay.setContentsMargins(18, 16, 18, 16)
        lay.setSpacing(4)
        self.title = label(title, "muted")
        self.value = label("0", "h1")
        self.note = label("", "faint", True)
        lay.addWidget(self.title)
        lay.addWidget(self.value)
        lay.addWidget(self.note)

    def set(self, value, note):
        self.value.setText(str(value))
        self.note.setText(note)

    def mousePressEvent(self, _e):
        self.clicked.emit()


class HomePage(QtWidgets.QWidget):
    open_chats = Signal()
    open_contacts = Signal()
    open_chat = Signal(str)
    new_conversation = Signal()
    add_contact = Signal()

    def __init__(self, model):
        super().__init__()
        self.model = model
        lay = QtWidgets.QVBoxLayout(self)
        lay.setContentsMargins(40, 34, 40, 24)
        lay.setSpacing(16)
        self.hello = label("", "h1")
        lay.addWidget(self.hello)
        lay.addWidget(label("Here is what is waiting for you.", "muted"))
        row = QtWidgets.QHBoxLayout()
        row.setSpacing(14)
        self.c_unread, self.c_contacts, self.c_req = StatCard("Unread messages"), StatCard("Contacts"), StatCard("Contact requests")
        self.c_unread.clicked.connect(self.open_chats)
        self.c_contacts.clicked.connect(self.open_contacts)
        self.c_req.clicked.connect(self.open_contacts)
        for c in (self.c_unread, self.c_contacts, self.c_req):
            row.addWidget(c)
        lay.addLayout(row)
        actions = QtWidgets.QHBoxLayout()
        b1 = QtWidgets.QPushButton("New conversation")
        b1.setObjectName("primary")
        b1.clicked.connect(self.new_conversation)
        b2 = QtWidgets.QPushButton("Add contact")
        b2.clicked.connect(self.add_contact)
        actions.addWidget(b1)
        actions.addWidget(b2)
        actions.addStretch(1)
        lay.addLayout(actions)
        lay.addSpacing(6)
        lay.addWidget(label("Recent conversations", "h3"))
        self.recent = QtWidgets.QListWidget()
        self.recent.setMaximumHeight(330)
        self.recent.itemClicked.connect(lambda it: self.open_chat.emit(it.data(Qt.UserRole)))
        lay.addWidget(self.recent)
        self.recent_empty = label("Nothing yet. Add a contact, and once they accept you can start talking.", "muted", True)
        lay.addWidget(self.recent_empty)
        lay.addStretch(1)

    def refresh(self, username):
        m = self.model
        self.hello.setText(f"Hello, {username}")
        u = m.total_unread()
        self.c_unread.set(u, "Open conversations to read them" if u else "You are all caught up")
        self.c_contacts.set(len(m.contacts), f"{m.online_count()} online now" if m.contacts else "Add your first contact")
        n = len(m.incoming)
        self.c_req.set(n, "Waiting for your answer" if n else f"{len(m.outgoing)} sent, waiting for a reply" if m.outgoing else "No pending requests")
        self.recent.clear()
        for h in m.conversations()[:6]:
            it = QtWidgets.QListWidgetItem()
            it.setData(Qt.UserRole, h)
            it.setSizeHint(QtCore.QSize(0, 68))
            self.recent.addItem(it)
            c = m.contacts[h]
            self.recent.setItemWidget(it, ConversationRow(c["name"], c["online"], c["trust"], m.last_text.get(h, ""),
                                                          m.last_ts.get(h, 0), m.unread.get(h, 0)))
        self.recent_empty.setVisible(self.recent.count() == 0)
        self.recent.setVisible(self.recent.count() > 0)


# ----------------------------------------------------------------------------- contacts
class RequestRow(QtWidgets.QFrame):
    def __init__(self, name, incoming):
        super().__init__()
        self.setObjectName("card")
        lay = QtWidgets.QHBoxLayout(self)
        lay.setContentsMargins(12, 10, 12, 10)
        lay.addWidget(Avatar(name, 36))
        col = QtWidgets.QVBoxLayout()
        col.setSpacing(0)
        col.addWidget(label(name, "h3"))
        col.addWidget(label("wants to connect with you" if incoming else "request sent - waiting for them", "faint"))
        lay.addLayout(col, 1)
        self.primary = QtWidgets.QPushButton("Accept" if incoming else "Cancel request")
        if incoming:
            self.primary.setObjectName("primary")
        self.secondary = QtWidgets.QPushButton("Decline") if incoming else None
        lay.addWidget(self.primary)
        if self.secondary:
            lay.addWidget(self.secondary)


class ContactsPage(QtWidgets.QWidget):
    message = Signal(str)
    verify = Signal(str)
    remove = Signal(str)
    add = Signal()
    accept = Signal(str)
    decline = Signal(str)
    cancel = Signal(str)

    def __init__(self, model):
        super().__init__()
        self.model, self.sel = model, None
        lay = QtWidgets.QHBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        left = QtWidgets.QWidget()
        left.setObjectName("panel")
        left.setMinimumWidth(300)
        left.setMaximumWidth(440)
        ll = QtWidgets.QVBoxLayout(left)
        ll.setContentsMargins(0, 18, 0, 8)
        ll.setSpacing(10)
        head = QtWidgets.QHBoxLayout()
        head.setContentsMargins(18, 0, 14, 0)
        head.addWidget(label("Contacts", "h2"))
        head.addStretch(1)
        ab = QtWidgets.QPushButton("Add contact")
        ab.setIcon(line_icon("plus", True, 18))
        ab.clicked.connect(self.add)
        head.addWidget(ab)
        ll.addLayout(head)
        sw = QtWidgets.QHBoxLayout()
        sw.setContentsMargins(14, 0, 14, 0)
        self.search = QtWidgets.QLineEdit()
        self.search.setObjectName("search")
        self.search.setPlaceholderText("Search contacts")
        self.search.setClearButtonEnabled(True)
        self.search.textChanged.connect(self.refresh)
        sw.addWidget(self.search)
        ll.addLayout(sw)
        self.req_box = QtWidgets.QVBoxLayout()
        self.req_box.setContentsMargins(14, 0, 14, 0)
        self.req_box.setSpacing(8)
        ll.addLayout(self.req_box)
        self.list = QtWidgets.QListWidget()
        self.list.currentItemChanged.connect(self._changed)
        ll.addWidget(self.list, 1)
        self.empty = label("", "muted", True)
        self.empty.setAlignment(Qt.AlignCenter)
        ll.addWidget(self.empty)
        lay.addWidget(left)

        self.detail = QtWidgets.QWidget()
        self.detail.setObjectName("workspace")
        dl = QtWidgets.QVBoxLayout(self.detail)
        dl.setContentsMargins(40, 36, 40, 30)
        dl.setSpacing(12)
        top = QtWidgets.QHBoxLayout()
        top.setSpacing(16)
        self.d_avatar = Avatar("?", 72)
        top.addWidget(self.d_avatar)
        col = QtWidgets.QVBoxLayout()
        self.d_name = label("", "h1")
        self.d_presence = label("", "muted")
        self.d_trust = TrustBadge()
        col.addWidget(self.d_name)
        col.addWidget(self.d_presence)
        col.addWidget(self.d_trust)
        top.addLayout(col, 1)
        dl.addLayout(top)
        dl.addSpacing(6)
        self.fp_card = QtWidgets.QFrame()
        self.fp_card.setObjectName("card")
        fl = QtWidgets.QVBoxLayout(self.fp_card)
        fl.setContentsMargins(18, 14, 18, 14)
        fl.addWidget(label("Identity fingerprint", "h3"))
        fl.addWidget(label("Compare this with your contact over a trusted channel to confirm nobody is intercepting your conversation.", "muted", True))
        self.d_fp = QtWidgets.QLabel()
        self.d_fp.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self.d_fp.setStyleSheet("font-family:'JetBrains Mono','Cascadia Mono','Consolas','Menlo',monospace; font-size:15px; letter-spacing:1px;")
        fl.addWidget(self.d_fp)
        dl.addWidget(self.fp_card)
        btns = QtWidgets.QHBoxLayout()
        self.b_msg = QtWidgets.QPushButton("Send message")
        self.b_msg.setObjectName("primary")
        self.b_ver = QtWidgets.QPushButton("Verify identity")
        self.b_rm = QtWidgets.QPushButton("Remove contact")
        self.b_rm.setObjectName("danger")
        for b in (self.b_msg, self.b_ver, self.b_rm):
            btns.addWidget(b)
        btns.addStretch(1)
        dl.addLayout(btns)
        dl.addStretch(1)
        self.placeholder = QtWidgets.QWidget()
        self.placeholder.setObjectName("workspace")
        pl = QtWidgets.QVBoxLayout(self.placeholder)
        pl.setAlignment(Qt.AlignCenter)
        pt = label("Select a contact to see their details", "muted")
        pt.setAlignment(Qt.AlignCenter)
        pl.addWidget(pt)
        self.right = QtWidgets.QStackedWidget()
        self.right.addWidget(self.placeholder)
        self.right.addWidget(self.detail)
        lay.addWidget(self.right, 1)
        self.b_msg.clicked.connect(lambda: self.sel and self.message.emit(self.sel))
        self.b_ver.clicked.connect(lambda: self.sel and self.verify.emit(self.sel))
        self.b_rm.clicked.connect(lambda: self.sel and self.remove.emit(self.sel))
        self.fingerprints = lambda handle: None             # set by the main window

    def _changed(self, cur, _prev):
        self.sel = cur.data(Qt.UserRole) if cur else None
        self._detail()

    def refresh(self):
        m = self.model
        while self.req_box.count():
            it = self.req_box.takeAt(0)
            if it.widget():
                it.widget().deleteLater()
        for h, name in m.incoming.items():
            r = RequestRow(name, True)
            r.primary.clicked.connect(lambda _=False, h=h: self.accept.emit(h))
            r.secondary.clicked.connect(lambda _=False, h=h: self.decline.emit(h))
            self.req_box.addWidget(r)
        for h, name in m.outgoing.items():
            r = RequestRow(name, False)
            r.primary.clicked.connect(lambda _=False, h=h: self.cancel.emit(h))
            self.req_box.addWidget(r)
        self.list.blockSignals(True)
        self.list.clear()
        hs = m.contact_list(self.search.text())
        for h in hs:
            c = m.contacts[h]
            it = QtWidgets.QListWidgetItem()
            it.setData(Qt.UserRole, h)
            it.setSizeHint(QtCore.QSize(0, 62))
            self.list.addItem(it)
            row = QtWidgets.QWidget()
            row.setAttribute(Qt.WA_TranslucentBackground)
            rl = QtWidgets.QHBoxLayout(row)
            rl.setContentsMargins(12, 6, 12, 6)
            av = Avatar(c["name"], 38)
            av.set_presence(c["online"])
            rl.addWidget(av)
            col = QtWidgets.QVBoxLayout()
            col.setSpacing(0)
            col.addWidget(label(c["name"], "h3"))
            tl = QtWidgets.QLabel(f"\u25CF {TRUST_LABEL.get(c['trust'])}")
            tl.setStyleSheet(f"color:{trust_color(c['trust'])}; font-size:12px;")
            col.addWidget(tl)
            rl.addLayout(col, 1)
            self.list.setItemWidget(it, row)
            if h == self.sel:
                self.list.setCurrentItem(it)
        self.list.blockSignals(False)
        if self.sel not in m.contacts:
            self.sel = None
        self.empty.setText("" if hs else ("Nothing matches your search." if self.search.text().strip() else
                                         "No contacts yet. Choose Add contact and enter a username."))
        self.empty.setVisible(not hs)
        self._detail()

    def _detail(self):
        m = self.model
        if not self.sel or self.sel not in m.contacts:
            self.right.setCurrentIndex(0)
            return
        c = m.contacts[self.sel]
        self.right.setCurrentIndex(1)
        self.d_avatar.set_name(c["name"])
        self.d_avatar.set_presence(c["online"])
        self.d_name.setText(c["name"])
        self.d_presence.setText("Online now" if c["online"] else "Offline")
        self.d_trust.set_trust(c["trust"])
        fps = self.fingerprints(self.sel)
        if fps and fps.get("theirs"):
            self.d_fp.setText(group_fingerprint(fps["theirs"]))
        self.b_ver.setText("Review key change" if c["trust"] == "changed" else "Verified" if c["trust"] == "verified" else "Verify identity")
        self.b_ver.setEnabled(c["trust"] != "verified")


# ----------------------------------------------------------------------------- settings
class SettingsPage(QtWidgets.QWidget):
    logout = Signal()
    change_password = Signal()
    delete_account = Signal()
    accent_changed = Signal(str)
    strict_changed = Signal(bool)

    SECTIONS = ("Account", "Profile", "Privacy", "Notifications", "Security")

    def __init__(self, settings):
        super().__init__()
        self.s = settings
        lay = QtWidgets.QHBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        left = QtWidgets.QWidget()
        left.setObjectName("panel")
        left.setFixedWidth(230)
        ll = QtWidgets.QVBoxLayout(left)
        ll.setContentsMargins(0, 18, 0, 14)
        ll.addWidget(label("Settings", "h2"))
        ll.itemAt(0).widget().setContentsMargins(18, 0, 0, 6)
        self.nav = QtWidgets.QListWidget()
        for n in self.SECTIONS:
            it = QtWidgets.QListWidgetItem(n)
            it.setSizeHint(QtCore.QSize(0, 42))
            self.nav.addItem(it)
        ll.addWidget(self.nav, 1)
        self.logout_btn = QtWidgets.QPushButton("Log out")
        self.logout_btn.setObjectName("danger")
        self.logout_btn.clicked.connect(self.logout)
        lw = QtWidgets.QHBoxLayout()
        lw.setContentsMargins(14, 0, 14, 0)
        lw.addWidget(self.logout_btn)
        ll.addLayout(lw)
        lay.addWidget(left)
        self.pages = QtWidgets.QStackedWidget()
        lay.addWidget(self.pages, 1)
        self.nav.currentRowChanged.connect(self._go)

        # ---- Account
        self.acc_name = label("", "h1")
        self.acc_uuid_note = label("Your username is how people find you. It cannot be changed, and it is unique across the server regardless of capitalisation.", "muted", True)
        b_pw = QtWidgets.QPushButton("Change password")
        b_pw.clicked.connect(self.change_password)
        b_del = QtWidgets.QPushButton("Delete account")
        b_del.setObjectName("danger")
        b_del.clicked.connect(self.delete_account)
        self.pages.addWidget(self._page("Account", [
            self.acc_name, self.acc_uuid_note, self._gap(),
            self._card("Password", "Changing it also re-protects the encrypted history stored on this device.", [b_pw]),
            self._card("Delete account", "Removes your account, your contacts' link to you and any undelivered messages from the server, and erases the local vault on this device. This cannot be undone.", [b_del])]))

        # ---- Profile
        self.prof_avatar = Avatar("?", 84)
        self.prof_name = label("", "h2")
        self.accent = QtWidgets.QComboBox()
        self.accent.addItems(list(ACCENTS))
        self.accent.setCurrentText(self.s.value("accent", "Electric blue"))
        self.accent.currentTextChanged.connect(self._accent)
        ph = QtWidgets.QHBoxLayout()
        ph.addWidget(self.prof_avatar)
        pc = QtWidgets.QVBoxLayout()
        pc.addWidget(self.prof_name)
        pc.addWidget(label("Your avatar colour is generated from your username, so your contacts always see the same one.", "muted", True))
        ph.addLayout(pc, 1)
        pw = QtWidgets.QWidget()
        pw.setLayout(ph)
        self.pages.addWidget(self._page("Profile", [pw, self._gap(), self._card("Accent colour", "Changes the highlight colour of this app on this device.", [self.accent])]))

        # ---- Privacy
        self.strict = QtWidgets.QCheckBox("Require fingerprint verification before messaging a contact")
        self.strict.setChecked(self.s.value("strict", False, type=bool))
        self.strict.toggled.connect(self.strict_changed)
        self.del_hist = QtWidgets.QCheckBox("Delete chat history on this device when I remove a contact")
        self.del_hist.setChecked(self.s.value("delete_history", True, type=bool))
        self.del_hist.toggled.connect(lambda v: self.s.setValue("delete_history", v))
        see = label(
            "<b>The server can see:</b> your username, who your contacts are, when you are online, and when and how large "
            "(in size classes) your messages are.<br><br>"
            "<b>The server cannot see:</b> what your messages say. They are encrypted on your device and only your contact "
            "can open them.<br><br>"
            "<b>Not hidden:</b> SecureChat does not hide who talks to whom from the server operator, and it is not an "
            "anonymity tool.", None, True)
        see.setTextFormat(Qt.RichText)
        self.pages.addWidget(self._page("Privacy", [
            self._card("Verification", "Verified contacts protect you against someone sitting between you and the server.", [self.strict]),
            self._card("History", "Message history lives only in your encrypted vault on this device.", [self.del_hist]),
            self._card("What the server can and cannot see", "", [see])]))

        # ---- Notifications
        self.n_on = QtWidgets.QCheckBox("Show desktop notifications for new messages")
        self.n_on.setChecked(self.s.value("notify", True, type=bool))
        self.n_on.toggled.connect(lambda v: self.s.setValue("notify", v))
        self.n_req = QtWidgets.QCheckBox("Notify me about new contact requests")
        self.n_req.setChecked(self.s.value("notify_requests", True, type=bool))
        self.n_req.toggled.connect(lambda v: self.s.setValue("notify_requests", v))
        self.n_text = QtWidgets.QCheckBox("Include the message text in notifications")
        self.n_text.setChecked(self.s.value("notify_text", False, type=bool))
        self.n_text.toggled.connect(lambda v: self.s.setValue("notify_text", v))
        self.pages.addWidget(self._page("Notifications", [
            self._card("Alerts", "Notifications appear only while SecureChat is in the background.", [self.n_on, self.n_req]),
            self._card("Message text", "Off by default so nothing private appears on a locked or shared screen.", [self.n_text])]))

        # ---- Security
        self.sec_session = label("", "muted", True)
        self.sec_fp = QtWidgets.QLabel()
        self.sec_fp.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self.sec_fp.setStyleSheet("font-family:'JetBrains Mono','Cascadia Mono','Consolas','Menlo',monospace; font-size:15px; letter-spacing:1px;")
        cp = QtWidgets.QPushButton("Copy fingerprint")
        cp.clicked.connect(lambda: QtWidgets.QApplication.clipboard().setText(self.sec_fp.text().replace("\n", " ")))
        out = QtWidgets.QPushButton("Sign out of this session")
        out.clicked.connect(self.logout)
        pw2 = QtWidgets.QPushButton("Change password")
        pw2.clicked.connect(self.change_password)
        self.pages.addWidget(self._page("Security", [
            self._card("Your identity fingerprint", "Read this to a contact so they can verify it is really you.", [self.sec_fp, cp]),
            self._card("Session", "", [self.sec_session, out]),
            self._card("Password", "Use a long, unique password. Your messages are only as safe as the password protecting this device's vault.", [pw2])]))
        self.nav.setCurrentRow(0)

    def _gap(self):
        w = QtWidgets.QWidget()
        w.setFixedHeight(6)
        return w

    def _card(self, title, text, widgets):
        f = QtWidgets.QFrame()
        f.setObjectName("card")
        v = QtWidgets.QVBoxLayout(f)
        v.setContentsMargins(20, 16, 20, 16)
        v.setSpacing(8)
        v.addWidget(label(title, "h3"))
        if text:
            v.addWidget(label(text, "muted", True))
        for w in widgets:
            if isinstance(w, (QtWidgets.QPushButton, QtWidgets.QComboBox)):
                v.addWidget(w, 0, Qt.AlignLeft)
            else:
                v.addWidget(w)
        return f

    def _page(self, title, widgets):
        sc = QtWidgets.QScrollArea()
        sc.setWidgetResizable(True)
        inner = QtWidgets.QWidget()
        inner.setObjectName("workspace")
        v = QtWidgets.QVBoxLayout(inner)
        v.setContentsMargins(40, 30, 40, 30)
        v.setSpacing(14)
        v.setAlignment(Qt.AlignTop)
        if title != "Account":                                    # the account page leads with the username instead
            v.addWidget(label(title, "h1"))
        for w in widgets:
            if isinstance(w, QtWidgets.QFrame):                   # QFrame includes QLabel: keeps text lines readable
                w.setMaximumWidth(640)
            v.addWidget(w)
        v.addStretch(1)
        sc.setWidget(inner)
        return sc

    def _go(self, row):
        if row >= 0:
            self.pages.setCurrentIndex(row)
            fade_in(self.pages.currentWidget())

    def _accent(self, name):
        self.s.setValue("accent", name)
        self.accent_changed.emit(name)

    def show_section(self, name):
        self.nav.setCurrentRow(self.SECTIONS.index(name))

    def refresh(self, username, fingerprint_text, expires_at):
        self.acc_name.setText(username or "")
        self.prof_name.setText(username or "")
        self.prof_avatar.set_name(username or "?")
        self.sec_fp.setText(group_fingerprint(fingerprint_text) if fingerprint_text else "")
        when = time.strftime("%d %b %Y, %H:%M", time.localtime(expires_at)) if expires_at else "unknown"
        self.sec_session.setText(f"This session expires on {when}. After that you will be asked to sign in again. "
                                 "Signing out ends the session on the server immediately.")


# ----------------------------------------------------------------------------- main window
class MainWindow(QtWidgets.QMainWindow):
    def __init__(self, cfg):
        super().__init__()
        self.cfg = cfg
        self.setWindowTitle("SecureChat")
        self.settings = QtCore.QSettings("SecureChat", "SecureChat")
        self.model = ConversationModel()
        self.bridge = Bridge()
        self.bridge.event.connect(self._on_event)
        self.bridge.net.connect(self._on_net)
        strict = cfg["strict"] or self.settings.value("strict", False, type=bool)
        self.client = ChatClient(self.bridge.event.emit, cfg["data_dir"], cfg["cafile"], strict)
        self.in_app, self.connected, self.reconnecting = False, False, False
        self.auto_stage = "login" if cfg["auto"] and cfg["name"] and cfg["password"] else None
        self._seeded = False
        self._kicked = False
        self._prev_incoming = set()
        self._pending_pw = None

        self.root = QtWidgets.QStackedWidget()
        self.root.setObjectName("root")
        self.setCentralWidget(self.root)
        self.auth = AuthPage()
        self.auth.submitted.connect(self._auth_submit)
        self.auth.retry.connect(self._try_connect)
        if cfg["name"]:
            self.auth.user.setText(cfg["name"])
        self.root.addWidget(self.auth)
        self.shell = None
        self.toast = Toast(self)
        self.tray = None
        self.setMinimumSize(980, 640)
        self.resize(1180, 760)
        if cfg["pos"]:
            self.move(*cfg["pos"])
        self._apply_theme()
        self._try_connect()

    # ---------------------------------------------------------------- theme / helpers
    def _apply_theme(self, accent=None):
        QtWidgets.QApplication.instance().setStyleSheet(build_qss(accent or self.settings.value("accent", "Electric blue")))

    def notify(self, text, kind="info"):
        self.toast.show_message(text, kind)

    def resizeEvent(self, e):
        super().resizeEvent(e)
        if self.toast.isVisible():
            self.toast.move((self.width() - self.toast.width()) // 2, self.height() - self.toast.height() - 28)

    # ---------------------------------------------------------------- connection
    def _try_connect(self):
        self.auth.set_connection("Connecting to the server...", "warn")

        def work():
            try:
                self.client.connect(self.cfg["host"], self.cfg["port"])
                self.bridge.net.emit("connected")
            except ssl.SSLCertVerificationError:
                self.bridge.net.emit("tls_failed")
            except ssl.SSLError:
                self.bridge.net.emit("tls_error")
            except OSError:
                self.bridge.net.emit("failed")
        threading.Thread(target=work, daemon=True).start()

    def _on_net(self, what):
        if self.in_app:                                         # outcome of an automatic reconnect
            if what != "connected":
                self._set_conn("Reconnecting...", "warn")
                QTimer.singleShot(3000, self._reconnect)
            return
        self.connected = what == "connected"
        if what == "connected":
            self.auth.set_connection(f"Secure connection ({self.client.tls_version})", "ok")
            if self.auto_stage:
                self._auto_try()
            return
        text = {"failed": "Cannot reach the server. Is it running?",
                "tls_failed": "The server's certificate could not be verified. Connection refused.",
                "tls_error": "A secure connection could not be established."}[what]
        self.auth.set_connection(text, "bad", retry=True)

    def _reconnect(self):
        if not self.in_app or self.client.connected:
            return

        def work():
            try:
                self.client.reconnect()
                self.bridge.net.emit("connected")
            except OSError:
                self.bridge.net.emit("failed")
        threading.Thread(target=work, daemon=True).start()

    def _set_conn(self, text, kind):
        if self.shell:
            self.shell.set_conn(text, kind, self.client.tls_version)

    # ---------------------------------------------------------------- auth
    def _auth_submit(self, mode, user, pw, _pw2):
        ok = self.client.register(user, pw) if mode == "register" else self.client.login(user, pw)
        if not ok:
            self.auth.set_error("Not connected to the server.")
            self.auth.set_connection("Disconnected from the server", "bad", retry=True)

    def _auto_try(self):
        n, p = self.cfg["name"], self.cfg["password"]
        (self.client.login if self.auto_stage == "login" else self.client.register)(n, p)

    def _on_auth_error(self, code, text):
        if self.auto_stage == "login" and code == "invalid_credentials":
            self.auto_stage = "register"                       # demo mode: first run creates the account
            return self._auto_try()
        self.auto_stage = None
        if code == "username_taken":
            self.auth._flag(self.auth.user, ERROR_FRIENDLY[code])
        else:
            self.auth.set_error(ERROR_FRIENDLY.get(code, text))
        self.notify(ERROR_FRIENDLY.get(code, text), "error")

    def _enter_app(self):
        self.auto_stage = None
        self.in_app, self._seeded = True, False
        self.model = ConversationModel()
        self._prev_incoming = set()
        if self.shell is None:
            self.shell = Shell(self)
            self.root.addWidget(self.shell)
        self.shell.reset(self.model, self.client.username)
        self.root.setCurrentWidget(self.shell)
        fade_in(self.shell)
        self._set_conn("Connected", "ok")
        self._setup_tray()
        self.auth.reset_fields()

    def _to_auth(self, message="", kind="bad"):
        self.in_app = False
        self.client.reset()
        self.root.setCurrentWidget(self.auth)
        self.auth.set_mode("login")
        self.auth.reset_fields()
        if message:
            self.auth.set_error(message, P["ok"] if kind == "ok" else P["bad"])
        self.auth.btn.setText("Sign in")
        self._try_connect()                                   # the server closes the old connection on logout

    def _setup_tray(self):
        if self.tray is None and QtWidgets.QSystemTrayIcon.isSystemTrayAvailable():
            pm = LogoMark(64).grab()
            self.tray = QtWidgets.QSystemTrayIcon(QtGui.QIcon(pm), self)
            self.tray.show()

    def _os_notify(self, title, text):
        if self.tray and not self.isActiveWindow():
            self.tray.showMessage(title, text, QtWidgets.QSystemTrayIcon.Information, 5000)

    # ---------------------------------------------------------------- events from ChatClient
    def _on_event(self, ev):
        kind = ev[0]
        if kind == "auth_error":
            return self._on_auth_error(ev[1], ev[2])
        if kind == "auth_ok":
            return self._enter_app()
        if kind == "logged_out":
            return self._to_auth("You have been signed out.", "ok")
        if kind == "account_deleted":
            return self._to_auth("Your account was deleted.", "ok")
        if kind == "session_expired":
            return self._to_auth("Your session expired. Please sign in again.")
        if kind == "kicked":
            self._kicked = True
            return
        if kind == "disconnected":
            return self._on_disconnected()
        if not self.in_app:
            return
        if kind == "resumed":
            self.reconnecting = False
            self._set_conn("Connected", "ok")
            self.notify("Back online. Queued messages are being sent.", "ok")
        elif kind == "contacts":
            self._on_contacts(ev[1], ev[2], ev[3])
        elif kind == "message":
            self._on_message(ev[1], ev[2], ev[3])
        elif kind == "status":
            self.shell.chats.chat.set_status(ev[1], ev[2])
        elif kind == "trust":
            self._on_trust(ev[1], ev[2])
        elif kind == "password_changed":
            self.notify("Password changed.", "ok")
        elif kind == "system":
            self.notify(ev[1], "error" if any(w in ev[1].lower() for w in ("not sent", "rejected", "incorrect", "failed", "too long", "no account")) else "warn")

    def _on_disconnected(self):
        self.connected = False
        if not self.in_app:
            self.auth.set_connection("Disconnected from the server", "bad", retry=True)
            return
        if self._kicked or self.client.kicked:
            self._kicked = False
            return self._to_auth("This account was signed in from another place.")
        self._set_conn("Reconnecting...", "warn")
        self.notify("Connection lost. Reconnecting - messages you write are queued and sent when you are back.", "warn")
        QTimer.singleShot(3000, self._reconnect)

    def _on_contacts(self, view, incoming, outgoing):
        new_req = set(incoming) - self._prev_incoming
        first = not self._seeded
        self.model.set_contacts(view, incoming, outgoing)
        if not self._seeded:                                    # previews/order from the encrypted local history
            self._seeded = True
            for h in view:
                hist = self.client.history(h)
                if hist:
                    last = hist[-1]
                    self.model.seed(h, last["text"], last["ts"], last["kind"] == "out")
        if new_req and not first:
            for h in new_req:
                self.notify(f"{incoming[h]} wants to connect with you. Open Contacts to answer.", "info")
                if self.settings.value("notify_requests", True, type=bool):
                    self._os_notify("New contact request", f"{incoming[h]} wants to connect.")
        self._prev_incoming = set(incoming)
        self.shell.refresh_all()

    def _on_message(self, handle, text, ts):
        m = self.model
        viewing = self.shell.chats_visible() and m.current == handle
        if viewing:
            m.note_message(handle, text, ts)
        else:                                                    # open-but-hidden conversation still counts as unread
            cur, m.current = m.current, None
            m.note_message(handle, text, ts)
            m.current = cur
            self.shell.chats_stale = self.shell.chats_stale or handle == cur
        if viewing:
            self.shell.chats.chat.add_message(m.name(handle), text, ts, False)
            m.unread.pop(handle, None)
        elif self.settings.value("notify", True, type=bool):
            body = preview(text, 90) if self.settings.value("notify_text", False, type=bool) else "Open SecureChat to read it."
            self._os_notify(f"New message from {m.name(handle)}", body)
        self.shell.refresh_all()

    def _on_trust(self, handle, status):
        name = self.model.name(handle)
        if status == "changed":
            self.notify(f"Warning: {name}'s security key changed. Messages are paused until you verify it.", "error")
        elif status == "verified":
            self.notify(f"{name} is now verified.", "ok")
        if handle in self.model.contacts:
            self.model.contacts[handle]["trust"] = status
        self.shell.refresh_all()

    # ---------------------------------------------------------------- actions used by pages
    def open_conversation(self, handle):
        m = self.model
        if handle not in m.contacts:
            return
        m.open(handle)
        self.shell.chats_stale = False
        self.shell.show_section("chats", reload=False)
        chat = self.shell.chats.chat
        c = m.contacts[handle]
        chat.set_contact(c["name"], c["online"], c["trust"])
        chat.clear()
        for h in self.client.history(handle):
            out = h["kind"] == "out"
            chat.add_message("You" if out else c["name"], h["text"], h["ts"], out, h["status"], h["local_id"])
        self.shell.chats.stack.setCurrentIndex(1)
        chat.composer.setFocus()
        self.shell.refresh_all()

    def reload_current(self):
        """Re-render the open conversation (used when returning to Chats after messages arrived elsewhere)."""
        if self.model.current:
            self.open_conversation(self.model.current)

    def send_message(self, text):
        h = self.model.current
        if not h:
            return
        res = self.client.send(text, to=h)
        if res is None:
            return
        local_id, ts, status = res
        self.model.note_message(h, text, ts, outgoing=True)
        self.shell.chats.chat.add_message("You", text, ts, True, status, local_id)
        self.shell.refresh_all()

    def open_verify(self, handle=None):
        handle = handle or self.model.current
        if not handle or handle not in self.model.contacts:
            return
        c = self.model.contacts[handle]
        fps = self.client.fingerprints(handle)
        if not fps.get("theirs"):
            return self.notify("This contact's key is not available yet.", "warn")
        dlg = VerifyDialog(self, c["name"], fps, c["trust"])
        dlg.exec()
        if dlg.confirmed:
            self.client.confirm_contact(handle)

    def add_contact_dialog(self):
        dlg = AddContactDialog(self)
        dlg.edit.setFocus()
        if dlg.exec() == QtWidgets.QDialog.Accepted:
            name = dlg.username()
            if not name:
                return
            if self.client.add_contact(name):
                self.notify(f"Request sent to {name}.", "ok")
            else:
                self.notify("Not connected to the server.", "error")

    def new_conversation(self):
        dlg = NewConversationDialog(self, self.model)
        if dlg.exec() == QtWidgets.QDialog.Accepted and dlg.chosen:
            self.open_conversation(dlg.chosen)

    def remove_contact(self, handle):
        c = self.model.contacts.get(handle)
        if not c:
            return
        history = self.settings.value("delete_history", True, type=bool)
        extra = " Your chat history with them on this device will also be deleted." if history else ""
        box = QtWidgets.QMessageBox(self)
        box.setWindowTitle("Remove contact")
        box.setText(f"Remove {c['name']} from your contacts?")
        box.setInformativeText("You will no longer see each other online or be able to exchange messages, and anything not yet "
                               "delivered between you is discarded." + extra)
        rm = box.addButton("Remove", QtWidgets.QMessageBox.DestructiveRole)
        box.addButton("Cancel", QtWidgets.QMessageBox.RejectRole)
        box.exec()
        if box.clickedButton() is rm:
            was = self.model.current == handle
            self.client.remove_contact(handle, delete_history=history)
            for d in (self.model.last_ts, self.model.last_text):
                d.pop(handle, None)
            if was:
                self.model.current = None
                self.shell.chats.stack.setCurrentIndex(0)
            self.notify(f"{c['name']} was removed from your contacts.", "ok")

    def change_password(self):
        dlg = PasswordDialog(self, "Change password",
                             "Enter your current password and choose a new one. Your local encrypted history is re-protected with it.")
        if dlg.exec() == QtWidgets.QDialog.Accepted:
            self.client.change_password(dlg.old.text(), dlg.new.text())

    def delete_account(self):
        dlg = PasswordDialog(self, "Delete account",
                             "This permanently deletes your account and the encrypted history on this device. Enter your password to confirm.",
                             only_current=True, button="Delete my account")
        if dlg.exec() == QtWidgets.QDialog.Accepted:
            self.client.delete_account(dlg.old.text())

    def logout(self):
        if not self.client.logout():
            self._to_auth("You have been signed out.", "ok")

    def set_strict(self, value):
        self.client.strict = bool(value)
        self.settings.setValue("strict", bool(value))
        self.notify("Verification is now required before messaging." if value else "Verification is no longer required.", "info")

    def closeEvent(self, e):
        try:
            if self.in_app and self.client.connected:
                self.client.logout()                           # ends the server-side session
                time.sleep(0.15)
        finally:
            self.client.close()
        super().closeEvent(e)


# ----------------------------------------------------------------------------- application shell
class Shell(QtWidgets.QWidget):
    SECTIONS = ("home", "chats", "contacts", "settings")

    def __init__(self, win):
        super().__init__()
        self.win = win
        self.chats_stale = False
        self.setObjectName("root")
        lay = QtWidgets.QHBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(0)
        rail = QtWidgets.QWidget()
        rail.setObjectName("rail")
        rail.setFixedWidth(84)
        rl = QtWidgets.QVBoxLayout(rail)
        rl.setContentsMargins(10, 16, 10, 14)
        rl.setSpacing(6)
        rl.addWidget(LogoMark(40), 0, Qt.AlignHCenter)
        brand = QtWidgets.QLabel("SecureChat")
        brand.setAlignment(Qt.AlignCenter)
        brand.setStyleSheet(f"color:{P['muted']}; font-size:10px; font-weight:600;")
        rl.addWidget(brand)
        rl.addSpacing(14)
        self.group = QtWidgets.QButtonGroup(self)
        self.group.setExclusive(True)
        self.btns = {}
        for key, text, icon in (("home", "Home", "home"), ("chats", "Chats", "chat"), ("contacts", "Contacts", "people"), ("settings", "Settings", "gear")):
            b = QtWidgets.QToolButton()
            b.setObjectName("nav")
            b.setText(text)
            b.setIcon(nav_icon(icon))
            b.setIconSize(QtCore.QSize(26, 26))
            b.setToolButtonStyle(Qt.ToolButtonTextUnderIcon)
            b.setCheckable(True)
            b.setCursor(Qt.PointingHandCursor)
            b.setFixedHeight(64)
            b.setSizePolicy(QtWidgets.QSizePolicy.Expanding, QtWidgets.QSizePolicy.Fixed)
            b.setToolTip(f"{text}")
            self.group.addButton(b)
            self.btns[key] = b
            rl.addWidget(b)
            b.clicked.connect(lambda _=False, k=key: self.show_section(k))
        self.badge = QtWidgets.QLabel("", self.btns["chats"])
        self.badge.setAlignment(Qt.AlignCenter)
        self.badge.setFixedHeight(18)
        self.badge.setMinimumWidth(18)
        self.badge.setStyleSheet(f"background:{ACCENTS['Electric blue'][0]}; color:#04101F; border-radius:9px; font-size:10px; font-weight:700; padding:0 5px;")
        self.badge.move(46, 4)
        self.badge.hide()
        self.req_badge = QtWidgets.QLabel("", self.btns["contacts"])
        self.req_badge.setAlignment(Qt.AlignCenter)
        self.req_badge.setFixedHeight(18)
        self.req_badge.setMinimumWidth(18)
        self.req_badge.setStyleSheet(f"background:{P['warn']}; color:#1B1200; border-radius:9px; font-size:10px; font-weight:700; padding:0 5px;")
        self.req_badge.move(46, 4)
        self.req_badge.hide()
        rl.addStretch(1)
        self.conn = QtWidgets.QLabel("")
        self.conn.setAlignment(Qt.AlignCenter)
        self.conn.setWordWrap(True)
        rl.addWidget(self.conn)
        self.profile = QtWidgets.QToolButton()
        self.profile.setObjectName("nav")
        self.profile.setCursor(Qt.PointingHandCursor)
        self.profile.setToolTip("Your profile")
        self.profile.setFixedHeight(56)
        self.profile.setSizePolicy(QtWidgets.QSizePolicy.Expanding, QtWidgets.QSizePolicy.Fixed)
        self.profile.setIconSize(QtCore.QSize(40, 40))
        self.profile.clicked.connect(self._open_profile)
        rl.addWidget(self.profile)
        lay.addWidget(rail)

        self.pages = QtWidgets.QStackedWidget()
        lay.addWidget(self.pages, 1)
        m = win.model
        self.home = HomePage(m)
        self.chats = ChatsPage(m)
        self.contacts = ContactsPage(m)
        self.settings = SettingsPage(win.settings)
        for w in (self.home, self.chats, self.contacts, self.settings):
            self.pages.addWidget(w)
        self._wire()
        self._shortcuts()

    def _open_profile(self):
        self.show_section("settings")
        self.settings.show_section("Profile")

    def _wire(self):
        w = self.win
        h, c, k, s = self.home, self.chats, self.contacts, self.settings
        h.open_chats.connect(lambda: self.show_section("chats"))
        h.open_contacts.connect(lambda: self.show_section("contacts"))
        h.open_chat.connect(w.open_conversation)
        h.new_conversation.connect(w.new_conversation)
        h.add_contact.connect(w.add_contact_dialog)
        c.explorer.selected.connect(w.open_conversation)
        c.explorer.new_requested.connect(w.new_conversation)
        c.empty_new.clicked.connect(w.new_conversation)
        c.chat.send_requested.connect(w.send_message)
        c.chat.verify_requested.connect(lambda: w.open_verify())
        k.add.connect(w.add_contact_dialog)
        k.message.connect(w.open_conversation)
        k.verify.connect(w.open_verify)
        k.remove.connect(w.remove_contact)
        k.accept.connect(lambda hd: w.client.accept_contact(hd))
        k.decline.connect(lambda hd: w.client.decline_contact(hd))
        k.cancel.connect(lambda hd: w.client.cancel_request(hd))
        k.fingerprints = lambda hd: w.client.fingerprints(hd) if w.client.vault else None
        s.logout.connect(w.logout)
        s.change_password.connect(w.change_password)
        s.delete_account.connect(w.delete_account)
        s.accent_changed.connect(w._apply_theme)
        s.strict_changed.connect(w.set_strict)

    def _shortcuts(self):
        QtGui.QShortcut(QtGui.QKeySequence("Ctrl+N"), self, activated=self.win.new_conversation)
        for i, key in enumerate(self.SECTIONS, 1):
            QtGui.QShortcut(QtGui.QKeySequence(f"Ctrl+{i}"), self, activated=lambda k=key: self.show_section(k))
        QtGui.QShortcut(QtGui.QKeySequence("Ctrl+F"), self, activated=lambda: self.chats.explorer.search.setFocus())

    def reset(self, model, username):
        for p in (self.home, self.chats.explorer, self.contacts):
            p.model = model
        self.username = username
        self.chats.stack.setCurrentIndex(0)
        self.chats.chat.clear()
        self.profile.setIcon(QtGui.QIcon(Avatar(username, 40).grab()))
        self.chats_stale = False
        self.settings.strict.blockSignals(True)
        self.settings.strict.setChecked(self.win.client.strict)
        self.settings.strict.blockSignals(False)
        self.show_section("home", animate=False)
        self.refresh_all()

    def chats_visible(self):
        return self.pages.currentWidget() is self.chats

    def show_section(self, key, animate=True, reload=True):
        self.btns[key].setChecked(True)
        idx = self.SECTIONS.index(key)
        if self.pages.currentIndex() != idx:
            self.pages.setCurrentIndex(idx)
            if animate:
                fade_in(self.pages.currentWidget())
        if key == "chats" and reload and self.chats_stale and self.win.model.current:
            return self.win.reload_current()
        self.refresh_all()

    def set_conn(self, text, kind, tls):
        col = {"ok": P["ok"], "warn": P["warn"], "bad": P["bad"]}[kind]
        self.conn.setText(f"\u25CF {text}")
        self.conn.setStyleSheet(f"color:{col}; font-size:10px; font-weight:600;")
        if kind == "ok":
            self.conn.setToolTip(f"Your connection to the server is encrypted ({tls or 'TLS'}). The server still sees who you talk to and when; "
                                 "it cannot read message contents.")
        else:
            self.conn.setToolTip("")

    def refresh_all(self):
        w, m = self.win, self.win.model
        un = m.total_unread()
        self.badge.setText(str(un if un < 100 else "99+"))
        self.badge.setVisible(un > 0)
        rq = len(m.incoming)
        self.req_badge.setText(str(rq))
        self.req_badge.setVisible(rq > 0)
        self.home.refresh(w.client.username or "")
        self.chats.explorer.refresh()
        self.contacts.refresh()
        fp = ""
        if w.client.identity:
            from crypto_utils import fingerprint
            fp = fingerprint(w.client.identity.pub_bytes)
        self.settings.refresh(w.client.username, fp, w.client.expires_at)
        cur = m.current
        if cur is None and self.chats.stack.currentIndex() == 1:
            self.chats.stack.setCurrentIndex(0)                    # the open contact was removed
        if cur and cur in m.contacts and self.chats.stack.currentIndex() == 1:
            c = m.contacts[cur]
            self.chats.chat.set_contact(c["name"], c["online"], c["trust"])
