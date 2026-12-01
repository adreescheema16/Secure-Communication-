"""SecureChat Qt widgets (PySide6): theme, logo mark, avatars, message cards, composer, toasts and dialogs.

Visual identity: deep navy surfaces, an electric-blue to cyan signature gradient, and a "transcript" message style
(every message is a flat card with a coloured edge rail, all in one column) - deliberately unlike chat bubbles.
All message text is rendered as PLAIN text (never HTML), so a message can never inject markup into the UI.
"""
from PySide6 import QtCore, QtGui, QtWidgets
from PySide6.QtCore import QEasingCurve, QPointF, QPropertyAnimation, QRectF, Qt, QTimer, Signal

from gui_model import STATUS_LABEL, TRUST_LABEL, avatar_hue, format_time, group_fingerprint, initials

# ----------------------------------------------------------------------------- palette
P = {
    "bg": "#0A1020",          # window background
    "rail": "#070C18",        # navigation rail
    "panel": "#0F172A",       # side panels
    "card": "#141F36",        # raised cards
    "card2": "#1A2744",       # hovered / selected card
    "line": "#233152",        # hairlines
    "text": "#E8EEF9",
    "muted": "#8DA0C0",
    "faint": "#5B6E91",
    "blue": "#3B82F6",
    "cyan": "#22D3EE",
    "ok": "#34D399",
    "warn": "#F5B84B",
    "bad": "#FF5C7A",
}
ACCENTS = {"Electric blue": ("#3B82F6", "#22D3EE"), "Cyan": ("#06B6D4", "#67E8F9"), "Indigo": ("#6366F1", "#38BDF8")}
FONT_STACK = '"Inter", "Segoe UI Variable Display", "Segoe UI", "SF Pro Text", "Helvetica Neue", "Noto Sans", Arial, sans-serif'


def build_qss(accent="Electric blue"):
    a, b = ACCENTS.get(accent, ACCENTS["Electric blue"])
    return f"""
* {{ font-family: {FONT_STACK}; font-size: 13px; color: {P['text']}; outline: 0; }}
QMainWindow, QWidget#root {{ background: {P['bg']}; }}
QWidget#rail {{ background: {P['rail']}; border-right: 1px solid {P['line']}; }}
QWidget#panel {{ background: {P['panel']}; border-right: 1px solid {P['line']}; }}
QWidget#workspace {{ background: {P['bg']}; }}
QLabel {{ background: transparent; }}
QLabel#h1 {{ font-size: 26px; font-weight: 700; }}
QLabel#h2 {{ font-size: 18px; font-weight: 650; }}
QLabel#h3 {{ font-size: 14px; font-weight: 650; }}
QLabel#muted {{ color: {P['muted']}; }}
QLabel#faint {{ color: {P['faint']}; font-size: 12px; }}
QLabel#error {{ color: {P['bad']}; }}
QLabel#okText {{ color: {P['ok']}; }}

QFrame#card {{ background: {P['card']}; border: 1px solid {P['line']}; border-radius: 12px; }}
QFrame#glass {{ background: rgba(20,31,54,0.78); border: 1px solid rgba(120,160,230,0.22); border-radius: 18px; }}
QFrame#brandPanel {{ background: qlineargradient(x1:0,y1:0,x2:1,y2:1, stop:0 #0B1B3F, stop:0.55 #0A1530, stop:1 #08212F); }}
QFrame#header {{ background: {P['panel']}; border-bottom: 1px solid {P['line']}; }}
QFrame#composerBar {{ background: {P['panel']}; border-top: 1px solid {P['line']}; }}
QFrame#hairline {{ background: {P['line']}; max-height: 1px; min-height: 1px; border: 0; }}

QFrame#msgIn, QFrame#msgOut {{ background: {P['card']}; border: 1px solid {P['line']}; border-left: 3px solid {P['faint']}; border-radius: 8px; }}
QFrame#msgOut {{ background: #122347; border-left: 3px solid {a}; }}
QFrame#msgOut:hover, QFrame#msgIn:hover {{ border-color: {P['faint']}; }}
QFrame#msgFailed {{ background: #2A1522; border: 1px solid {P['bad']}; border-left: 3px solid {P['bad']}; border-radius: 8px; }}
QLabel#day {{ color: {P['faint']}; font-size: 12px; }}
QLabel#sysNote {{ color: {P['muted']}; background: {P['card']}; border: 1px dashed {P['line']}; border-radius: 8px; padding: 8px 12px; }}

QFrame#banner {{ background: #2B1B12; border: 1px solid {P['warn']}; border-radius: 10px; }}
QFrame#bannerBad {{ background: #2A1522; border: 1px solid {P['bad']}; border-radius: 10px; }}

QLineEdit, QPlainTextEdit {{ background: {P['card']}; border: 1px solid {P['line']}; border-radius: 10px; padding: 9px 12px;
    selection-background-color: {a}; }}
QLineEdit:focus, QPlainTextEdit:focus {{ border: 1px solid {a}; }}
QLineEdit[invalid="true"] {{ border: 1px solid {P['bad']}; }}
QLineEdit#search {{ background: {P['bg']}; border-radius: 16px; padding: 7px 14px; }}
QPlainTextEdit#composer {{ background: {P['bg']}; border-radius: 14px; padding: 10px 14px; }}

QPushButton {{ background: {P['card2']}; border: 1px solid {P['line']}; border-radius: 10px; padding: 9px 16px; font-weight: 600; }}
QPushButton:hover {{ border-color: {a}; }}
QPushButton:pressed {{ background: {P['card']}; }}
QPushButton:disabled {{ color: {P['faint']}; background: {P['card']}; border-color: {P['line']}; }}
QPushButton:focus {{ border: 1px solid {a}; }}
QPushButton#primary {{ background: qlineargradient(x1:0,y1:0,x2:1,y2:0, stop:0 {a}, stop:1 {b}); border: 0; color: #04101F; }}
QPushButton#primary:hover {{ background: qlineargradient(x1:0,y1:0,x2:1,y2:0, stop:0 {b}, stop:1 {a}); }}
QPushButton#primary:disabled {{ background: {P['card2']}; color: {P['faint']}; }}
QPushButton#danger {{ background: transparent; border: 1px solid {P['bad']}; color: {P['bad']}; }}
QPushButton#danger:hover {{ background: #2A1522; }}
QPushButton#link {{ background: transparent; border: 0; color: {b}; padding: 4px; font-weight: 600; }}
QPushButton#link:hover {{ text-decoration: underline; }}
QPushButton#send {{ background: qlineargradient(x1:0,y1:0,x2:1,y2:1, stop:0 {a}, stop:1 {b}); border: 0; border-radius: 14px; color: #04101F;
    min-width: 46px; max-width: 46px; min-height: 46px; max-height: 46px; padding: 0; font-size: 18px; }}
QPushButton#send:disabled {{ background: {P['card2']}; color: {P['faint']}; }}

QToolButton#nav {{ background: transparent; border: 0; border-radius: 12px; padding: 10px 0 6px 0; color: {P['muted']}; font-size: 11px; }}
QToolButton#nav:hover {{ background: {P['card']}; color: {P['text']}; }}
QToolButton#nav:checked {{ background: {P['card2']}; color: {P['text']}; }}
QToolButton#nav:focus {{ border: 1px solid {a}; }}

QListWidget {{ background: transparent; border: 0; }}
QListWidget::item {{ border-radius: 10px; margin: 2px 8px; }}
QListWidget::item:hover {{ background: {P['card']}; }}
QListWidget::item:selected {{ background: {P['card2']}; }}
QScrollArea {{ border: 0; background: transparent; }}
QScrollBar:vertical {{ background: transparent; width: 10px; margin: 2px; }}
QScrollBar::handle:vertical {{ background: {P['line']}; border-radius: 4px; min-height: 28px; }}
QScrollBar::handle:vertical:hover {{ background: {P['faint']}; }}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{ height: 0; }}
QScrollBar:horizontal {{ height: 0; }}
QSplitter::handle {{ background: {P['line']}; width: 1px; }}

QCheckBox {{ spacing: 10px; }}
QCheckBox::indicator {{ width: 18px; height: 18px; border-radius: 5px; border: 1px solid {P['faint']}; background: {P['bg']}; }}
QCheckBox::indicator:checked {{ background: {a}; border: 1px solid {a}; }}
QComboBox {{ background: {P['card']}; border: 1px solid {P['line']}; border-radius: 10px; padding: 8px 12px; min-width: 160px; }}
QComboBox QAbstractItemView {{ background: {P['card']}; border: 1px solid {P['line']}; selection-background-color: {P['card2']}; }}
QDialog, QMessageBox {{ background: {P['panel']}; }}
QToolTip {{ background: {P['card2']}; color: {P['text']}; border: 1px solid {P['line']}; padding: 4px 8px; }}
QLabel#toast {{ border-radius: 12px; padding: 12px 18px; font-weight: 600; }}
"""


# ----------------------------------------------------------------------------- brand mark
class LogoMark(QtWidgets.QWidget):
    """SecureChat's mark: a shield-shaped hexagon (gradient ring) with a keyhole that doubles as a speech tail."""

    def __init__(self, size=40, parent=None):
        super().__init__(parent)
        self.setFixedSize(size, size)

    def paintEvent(self, _e):
        p = QtGui.QPainter(self)
        p.setRenderHint(QtGui.QPainter.Antialiasing)
        w = float(self.width())
        s = w / 40.0
        path = QtGui.QPainterPath()
        pts = [(20, 2), (35, 8.5), (35, 21), (20, 38), (5, 21), (5, 8.5)]
        path.moveTo(QPointF(pts[0][0] * s, pts[0][1] * s))
        for x, y in pts[1:]:
            path.lineTo(QPointF(x * s, y * s))
        path.closeSubpath()
        g = QtGui.QLinearGradient(0, 0, w, w)
        a, b = ACCENTS["Electric blue"]
        g.setColorAt(0, QtGui.QColor(a))
        g.setColorAt(1, QtGui.QColor(b))
        p.setPen(Qt.NoPen)
        p.setBrush(g)
        p.drawPath(path)
        p.setBrush(QtGui.QColor(P["bg"]))                      # keyhole: circle + tapered stem
        p.drawEllipse(QPointF(20 * s, 17 * s), 4.6 * s, 4.6 * s)
        stem = QtGui.QPolygonF([QPointF(17.6 * s, 20 * s), QPointF(22.4 * s, 20 * s), QPointF(23.6 * s, 28.5 * s), QPointF(16.4 * s, 28.5 * s)])
        p.drawPolygon(stem)


class Avatar(QtWidgets.QWidget):
    """Round initials badge with a stable colour per username, optional presence dot."""

    def __init__(self, name="?", size=40, parent=None):
        super().__init__(parent)
        self._name, self._size, self._presence = name, size, None
        self.setFixedSize(size, size)

    def set_name(self, name):
        self._name = name
        self.update()

    def set_presence(self, online):
        self._presence = online
        self.update()

    def paintEvent(self, _e):
        p = QtGui.QPainter(self)
        p.setRenderHint(QtGui.QPainter.Antialiasing)
        h = avatar_hue(self._name)
        g = QtGui.QLinearGradient(0, 0, self._size, self._size)
        g.setColorAt(0, QtGui.QColor.fromHsl(h, 150, 95))
        g.setColorAt(1, QtGui.QColor.fromHsl((h + 24) % 360, 150, 70))
        p.setPen(Qt.NoPen)
        p.setBrush(g)
        p.drawRoundedRect(QRectF(0, 0, self._size, self._size), self._size * 0.34, self._size * 0.34)
        f = p.font()
        f.setBold(True)
        f.setPixelSize(int(self._size * 0.38))
        p.setFont(f)
        p.setPen(QtGui.QColor("#EAF2FF"))
        p.drawText(QRectF(0, 0, self._size, self._size), Qt.AlignCenter, initials(self._name))
        if self._presence is not None:
            r = self._size * 0.17
            c = QPointF(self._size - r - 1, self._size - r - 1)
            p.setBrush(QtGui.QColor(P["panel"]))
            p.drawEllipse(c, r + 2.5, r + 2.5)
            p.setBrush(QtGui.QColor(P["ok"] if self._presence else P["faint"]))
            p.drawEllipse(c, r, r)


def trust_color(trust):
    return {"verified": P["ok"], "unverified": P["warn"], "changed": P["bad"]}.get(trust, P["faint"])


class TrustBadge(QtWidgets.QLabel):
    """Small shield + label showing a contact's verification state (shown contextually, not a dashboard)."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.set_trust(None)

    def set_trust(self, trust):
        col = trust_color(trust)
        self.setText(f"\u25CF  {TRUST_LABEL.get(trust, 'Unknown')}")
        self.setStyleSheet(f"color:{col}; font-size:12px; font-weight:600;")


# ----------------------------------------------------------------------------- messages
class MessageCard(QtWidgets.QFrame):
    """One message in the transcript. Plain text only."""

    def __init__(self, who, text, ts, outgoing, status=None, local_id=None, parent=None):
        super().__init__(parent)
        self.local_id, self.outgoing = local_id, outgoing
        self.setObjectName("msgOut" if outgoing else "msgIn")
        self.setMaximumWidth(760)
        lay = QtWidgets.QVBoxLayout(self)
        lay.setContentsMargins(14, 10, 14, 9)
        lay.setSpacing(4)
        head = QtWidgets.QHBoxLayout()
        name = QtWidgets.QLabel(who)
        name.setStyleSheet(f"font-weight:700; color:{P['cyan'] if outgoing else P['text']};")
        stamp = QtWidgets.QLabel(format_time(ts))
        stamp.setObjectName("faint")
        head.addWidget(name)
        head.addStretch(1)
        head.addWidget(stamp)
        lay.addLayout(head)
        body = QtWidgets.QLabel(text)
        body.setTextFormat(Qt.PlainText)                       # never interpreted as HTML
        body.setWordWrap(True)
        body.setTextInteractionFlags(Qt.TextSelectableByMouse)
        body.setStyleSheet("font-size:14px;")
        lay.addWidget(body)
        foot = QtWidgets.QHBoxLayout()
        lock = QtWidgets.QLabel("\U0001F512 End-to-end encrypted")
        lock.setObjectName("faint")
        foot.addWidget(lock)
        foot.addStretch(1)
        self.status_lbl = QtWidgets.QLabel()
        foot.addWidget(self.status_lbl)
        lay.addLayout(foot)
        if outgoing:
            self.set_status(status or "pending")
        else:
            self.status_lbl.hide()

    def set_status(self, status):
        col = {"pending": P["warn"], "sent": P["muted"], "delivered": P["ok"], "failed": P["bad"]}[status]
        self.status_lbl.setText(f"\u25CF {STATUS_LABEL[status]}")
        self.status_lbl.setStyleSheet(f"color:{col}; font-size:12px; font-weight:600;")
        if status == "failed":
            self.setObjectName("msgFailed")
            self.style().unpolish(self)
            self.style().polish(self)


class Composer(QtWidgets.QPlainTextEdit):
    """Enter sends, Shift+Enter inserts a new line."""
    submitted = Signal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("composer")
        self.setPlaceholderText("Write a message")
        self.setFixedHeight(48)
        self.textChanged.connect(self._fit)

    def _fit(self):
        lines = min(5, max(1, self.document().blockCount()))
        self.setFixedHeight(22 + 20 * lines)

    def keyPressEvent(self, e):
        if e.key() in (Qt.Key_Return, Qt.Key_Enter) and not (e.modifiers() & Qt.ShiftModifier):
            self.submitted.emit()
            return
        super().keyPressEvent(e)


# ----------------------------------------------------------------------------- toasts
class Toast(QtWidgets.QLabel):
    """Short-lived notification anchored to the bottom centre of its parent window. Fades in and out."""

    def __init__(self, parent):
        super().__init__(parent)
        self.setObjectName("toast")
        self.setWordWrap(True)
        self.setAlignment(Qt.AlignCenter)
        self.setAttribute(Qt.WA_TransparentForMouseEvents)
        self._fx = QtWidgets.QGraphicsOpacityEffect(self)
        self.setGraphicsEffect(self._fx)
        self._anim = QPropertyAnimation(self._fx, b"opacity", self)
        self._timer = QTimer(self)
        self._timer.setSingleShot(True)
        self._timer.timeout.connect(self._fade_out)
        self.hide()

    def show_message(self, text, kind="info", ms=4200):
        bg, fg = {"info": ("#16294D", P["text"]), "ok": ("#0F3A2E", "#B8F5DD"),
                  "warn": ("#3A2A0F", "#FFE2A6"), "error": ("#3D1424", "#FFC2CF")}[kind]
        edge = {"info": P["blue"], "ok": P["ok"], "warn": P["warn"], "error": P["bad"]}[kind]
        self.setStyleSheet(f"QLabel#toast {{ background:{bg}; color:{fg}; border:1px solid {edge}; }}")
        self.setText(text)
        self.setFixedWidth(min(520, max(260, self.parent().width() - 80)))
        self.adjustSize()
        self.move((self.parent().width() - self.width()) // 2, self.parent().height() - self.height() - 28)
        self.raise_()
        self.show()
        self._anim.stop()
        self._anim.setDuration(180)
        self._anim.setEasingCurve(QEasingCurve.OutCubic)
        self._anim.setStartValue(self._fx.opacity())
        self._anim.setEndValue(1.0)
        self._anim.start()
        self._timer.start(ms)

    def _fade_out(self):
        self._anim.stop()
        self._anim.setDuration(320)
        self._anim.setStartValue(self._fx.opacity())
        self._anim.setEndValue(0.0)
        self._anim.finished.connect(self._done)
        self._anim.start()

    def _done(self):
        try:
            self._anim.finished.disconnect(self._done)
        except (RuntimeError, TypeError):
            pass
        if self._fx.opacity() < 0.05:
            self.hide()


def fade_in(widget, ms=170):
    """Subtle page transition used when switching sections (answers a user action; nothing animates on its own)."""
    fx = QtWidgets.QGraphicsOpacityEffect(widget)
    widget.setGraphicsEffect(fx)
    anim = QPropertyAnimation(fx, b"opacity", widget)
    anim.setDuration(ms)
    anim.setStartValue(0.0)
    anim.setEndValue(1.0)
    anim.setEasingCurve(QEasingCurve.OutCubic)
    anim.finished.connect(lambda: widget.setGraphicsEffect(None))
    anim.start(QPropertyAnimation.DeleteWhenStopped)
    widget._fade = anim


# ----------------------------------------------------------------------------- dialogs
class VerifyDialog(QtWidgets.QDialog):
    """Compare fingerprints out-of-band, then confirm. Also used to accept a changed key explicitly."""

    def __init__(self, parent, name, fps, status):
        super().__init__(parent)
        self.setWindowTitle(f"Verify {name}")
        self.setMinimumWidth(520)
        lay = QtWidgets.QVBoxLayout(self)
        lay.setContentsMargins(24, 22, 24, 20)
        lay.setSpacing(12)
        changed = status == "changed"
        title = QtWidgets.QLabel(f"{name}'s security key changed" if changed else f"Verify {name}")
        title.setObjectName("h2")
        lay.addWidget(title)
        intro = QtWidgets.QLabel(
            "This can happen when they set up a new device, but it is also what an attack would look like. Compare the "
            "NEW fingerprint with them over a channel you trust (in person or a phone call) before accepting it."
            if changed else
            "Compare these fingerprints with your contact over a channel you trust (in person or a phone call). "
            "If both sides match, nobody - including the server - is sitting between you.")
        intro.setObjectName("muted")
        intro.setWordWrap(True)
        lay.addWidget(intro)
        self.confirmed = False

        def block(label, text, color=None):
            f = QtWidgets.QFrame()
            f.setObjectName("card")
            v = QtWidgets.QVBoxLayout(f)
            v.setContentsMargins(16, 12, 16, 12)
            cap = QtWidgets.QLabel(label)
            cap.setObjectName("faint")
            val = QtWidgets.QLabel(group_fingerprint(text))
            val.setTextInteractionFlags(Qt.TextSelectableByMouse)
            val.setStyleSheet(f"font-family: 'JetBrains Mono','Cascadia Mono','Consolas','Menlo',monospace; font-size:15px;"
                              f"letter-spacing:1px; color:{color or P['text']};")
            v.addWidget(cap)
            v.addWidget(val)
            lay.addWidget(f)
        if changed and fps.get("new"):
            block(f"{name}'s NEW fingerprint (what the server is presenting now)", fps["new"], P["bad"])
            block(f"{name}'s previously trusted fingerprint", fps["theirs"])
        else:
            block(f"{name}'s fingerprint", fps["theirs"])
        block("Your fingerprint (read this one to them)", fps["mine"], P["cyan"])
        row = QtWidgets.QHBoxLayout()
        copy = QtWidgets.QPushButton("Copy my fingerprint")
        copy.clicked.connect(lambda: QtWidgets.QApplication.clipboard().setText(fps["mine"]))
        close = QtWidgets.QPushButton("Not now")
        close.clicked.connect(self.reject)
        if status == "verified":
            ok_btn = None
        else:
            ok_btn = QtWidgets.QPushButton("They match - accept new key" if changed else "They match - mark as verified")
            ok_btn.setObjectName("primary")
            ok_btn.clicked.connect(self._ok)
        row.addWidget(copy)
        row.addStretch(1)
        row.addWidget(close)
        if ok_btn:
            row.addWidget(ok_btn)
        lay.addLayout(row)

    def _ok(self):
        self.confirmed = True
        self.accept()


class AddContactDialog(QtWidgets.QDialog):
    def __init__(self, parent):
        super().__init__(parent)
        self.setWindowTitle("Add contact")
        self.setMinimumWidth(420)
        lay = QtWidgets.QVBoxLayout(self)
        lay.setContentsMargins(24, 22, 24, 20)
        lay.setSpacing(10)
        t = QtWidgets.QLabel("Add a contact")
        t.setObjectName("h2")
        d = QtWidgets.QLabel("Enter their exact username. They will get a request and must accept it before either of you "
                             "can see the other online or exchange messages.")
        d.setObjectName("muted")
        d.setWordWrap(True)
        self.edit = QtWidgets.QLineEdit()
        self.edit.setPlaceholderText("username")
        self.edit.setMaxLength(32)
        self.edit.returnPressed.connect(self.accept)
        row = QtWidgets.QHBoxLayout()
        cancel = QtWidgets.QPushButton("Cancel")
        cancel.clicked.connect(self.reject)
        self.ok = QtWidgets.QPushButton("Send request")
        self.ok.setObjectName("primary")
        self.ok.clicked.connect(self.accept)
        row.addStretch(1)
        row.addWidget(cancel)
        row.addWidget(self.ok)
        for w in (t, d, self.edit):
            lay.addWidget(w)
        lay.addSpacing(6)
        lay.addLayout(row)

    def username(self):
        return self.edit.text().strip()


class NewConversationDialog(QtWidgets.QDialog):
    """Pick a contact to start (or reopen) a conversation with."""

    def __init__(self, parent, model):
        super().__init__(parent)
        self.model, self.chosen = model, None
        self.setWindowTitle("New conversation")
        self.setMinimumSize(400, 460)
        lay = QtWidgets.QVBoxLayout(self)
        lay.setContentsMargins(20, 20, 20, 16)
        t = QtWidgets.QLabel("New conversation")
        t.setObjectName("h2")
        self.search = QtWidgets.QLineEdit()
        self.search.setObjectName("search")
        self.search.setPlaceholderText("Search contacts")
        self.search.textChanged.connect(self._fill)
        self.list = QtWidgets.QListWidget()
        self.list.itemActivated.connect(self._pick)
        self.list.itemDoubleClicked.connect(self._pick)
        self.empty = QtWidgets.QLabel("No contacts yet. Add a contact first from the Contacts section.")
        self.empty.setObjectName("muted")
        self.empty.setWordWrap(True)
        lay.addWidget(t)
        lay.addWidget(self.search)
        lay.addWidget(self.list, 1)
        lay.addWidget(self.empty)
        self._fill()

    def _fill(self):
        self.list.clear()
        hs = self.model.contact_list(self.search.text())
        for h in hs:
            c = self.model.contacts[h]
            it = QtWidgets.QListWidgetItem(f"{c['name']}   \u00B7   {'online' if c['online'] else 'offline'}")
            it.setData(Qt.UserRole, h)
            it.setSizeHint(QtCore.QSize(0, 44))
            self.list.addItem(it)
        self.empty.setVisible(not self.model.contacts)

    def _pick(self, item):
        self.chosen = item.data(Qt.UserRole)
        self.accept()


class PasswordDialog(QtWidgets.QDialog):
    """Used for 'change password' (old + new + confirm) and, with only_current=True, to confirm a destructive action."""

    def __init__(self, parent, title, text, only_current=False, button="Save"):
        super().__init__(parent)
        self.setWindowTitle(title)
        self.setMinimumWidth(420)
        self.only_current = only_current
        lay = QtWidgets.QVBoxLayout(self)
        lay.setContentsMargins(24, 22, 24, 20)
        lay.setSpacing(8)
        t = QtWidgets.QLabel(title)
        t.setObjectName("h2")
        d = QtWidgets.QLabel(text)
        d.setObjectName("muted")
        d.setWordWrap(True)
        lay.addWidget(t)
        lay.addWidget(d)

        def field(ph):
            e = QtWidgets.QLineEdit()
            e.setEchoMode(QtWidgets.QLineEdit.Password)
            e.setPlaceholderText(ph)
            lay.addWidget(e)
            return e
        self.old = field("Current password")
        self.new = self.confirm = None
        if not only_current:
            self.new = field("New password (8-128 characters)")
            self.confirm = field("Repeat new password")
        self.err = QtWidgets.QLabel("")
        self.err.setObjectName("error")
        self.err.setWordWrap(True)
        lay.addWidget(self.err)
        row = QtWidgets.QHBoxLayout()
        cancel = QtWidgets.QPushButton("Cancel")
        cancel.clicked.connect(self.reject)
        ok = QtWidgets.QPushButton(button)
        ok.setObjectName("danger" if only_current else "primary")
        ok.clicked.connect(self._check)
        row.addStretch(1)
        row.addWidget(cancel)
        row.addWidget(ok)
        lay.addLayout(row)

    def _check(self):
        if not self.old.text():
            self.err.setText("Enter your current password.")
        elif not self.only_current and not 8 <= len(self.new.text()) <= 128:
            self.err.setText("The new password must be 8-128 characters long.")
        elif not self.only_current and self.new.text() != self.confirm.text():
            self.err.setText("The new passwords do not match.")
        elif not self.only_current and self.new.text() == self.old.text():
            self.err.setText("The new password must differ from the current one.")
        else:
            self.accept()
