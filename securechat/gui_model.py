"""Qt-independent GUI logic (ordering, unread counters, search, formatting) - unit-testable without a display."""
import hashlib
import time

TRUST_LABEL = {"verified": "Verified", "unverified": "Not verified", "changed": "Key changed", None: "Unknown"}
STATUS_LABEL = {"pending": "Queued", "sent": "Sent", "delivered": "Delivered", "failed": "Failed"}
AVATAR_HUES = (212, 188, 262, 160, 330, 28, 244, 142)       # blues / cyans / violets / greens: stays on-brand


def initials(name):
    parts = [p for p in name.replace("_", " ").replace(".", " ").replace("-", " ").split() if p]
    if not parts:
        return "?"
    if len(parts) == 1:
        return parts[0][:2].upper()
    return (parts[0][0] + parts[1][0]).upper()


def avatar_hue(name):
    """Stable colour per username (case-insensitive)."""
    d = hashlib.sha256(name.casefold().encode()).digest()
    return AVATAR_HUES[d[0] % len(AVATAR_HUES)]


def format_time(ts, now=None):
    now = now or time.time()
    lt, ln = time.localtime(ts), time.localtime(now)
    if (lt.tm_year, lt.tm_yday) == (ln.tm_year, ln.tm_yday):
        return time.strftime("%H:%M", lt)
    if now - ts < 6 * 86400:
        return time.strftime("%a %H:%M", lt)
    return time.strftime("%d %b %Y", lt)


def day_label(ts, now=None):
    now = now or time.time()
    lt, ln = time.localtime(ts), time.localtime(now)
    if (lt.tm_year, lt.tm_yday) == (ln.tm_year, ln.tm_yday):
        return "Today"
    y = time.localtime(now - 86400)
    if (lt.tm_year, lt.tm_yday) == (y.tm_year, y.tm_yday):
        return "Yesterday"
    return time.strftime("%d %B %Y", lt)


def group_fingerprint(fp):
    """'AAAA BBBB ...' (8 groups of 4) -> two lines of four groups, easier to compare aloud."""
    g = fp.split()
    return " ".join(g[:4]) + "\n" + " ".join(g[4:])


def preview(text, n=46):
    one = " ".join(text.split())
    return one if len(one) <= n else one[:n - 1] + "\u2026"


class ConversationModel:
    """Contact list state for the explorer: search, ordering, unread counts, last-message previews."""

    def __init__(self):
        self.contacts = {}              # handle -> {"name", "online", "trust"}
        self.incoming, self.outgoing = {}, {}
        self.unread, self.last_ts, self.last_text = {}, {}, {}
        self.current = None

    # ---- updates
    def set_contacts(self, view, incoming, outgoing):
        self.contacts, self.incoming, self.outgoing = dict(view), dict(incoming), dict(outgoing)
        for h in list(self.unread):
            if h not in self.contacts:
                self.unread.pop(h, None)
        if self.current not in self.contacts:
            self.current = None

    def note_message(self, handle, text, ts, outgoing=False):
        """Records activity; incoming messages in a conversation that is not open raise its unread counter."""
        self.last_ts[handle] = max(ts, self.last_ts.get(handle, 0))
        self.last_text[handle] = ("You: " if outgoing else "") + preview(text)
        if not outgoing and handle != self.current:
            self.unread[handle] = self.unread.get(handle, 0) + 1

    def seed(self, handle, text, ts, outgoing=False):
        """Preview/ordering from stored history at login: never affects unread counters."""
        if ts >= self.last_ts.get(handle, 0):
            self.last_ts[handle] = ts
            self.last_text[handle] = ("You: " if outgoing else "") + preview(text)

    def open(self, handle):
        self.current = handle if handle in self.contacts else None
        if self.current:
            self.unread.pop(handle, None)

    # ---- queries
    def name(self, handle):
        c = self.contacts.get(handle)
        return c["name"] if c else "Unknown contact"

    def total_unread(self):
        return sum(self.unread.values())

    def conversations(self, query=""):
        """Handles that have history/activity, newest first, filtered by name (case-insensitive substring)."""
        q = query.strip().casefold()
        hs = [h for h in self.contacts if h in self.last_ts and q in self.contacts[h]["name"].casefold()]
        return sorted(hs, key=lambda h: (-self.last_ts[h], self.contacts[h]["name"].casefold()))

    def contact_list(self, query=""):
        """All contacts, online first, then alphabetical, filtered by name."""
        q = query.strip().casefold()
        hs = [h for h in self.contacts if q in self.contacts[h]["name"].casefold()]
        return sorted(hs, key=lambda h: (not self.contacts[h]["online"], self.contacts[h]["name"].casefold()))

    def online_count(self):
        return sum(1 for c in self.contacts.values() if c["online"])

    def needs_attention(self):
        """Contacts whose key changed: shown as a warning in the explorer and the conversation header."""
        return [h for h, c in self.contacts.items() if c["trust"] == "changed"]
