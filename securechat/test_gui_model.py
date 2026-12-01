"""Tests for the Qt-independent GUI logic. No display needed:  python3 -m unittest test_gui_model"""
import time
import unittest

from gui_model import (ConversationModel, avatar_hue, day_label, format_time, group_fingerprint, initials, preview)
from crypto_utils import Identity, fingerprint


def contacts(**kw):
    return {h: {"name": n, "online": on, "trust": tr} for h, (n, on, tr) in kw.items()}


class ModelTests(unittest.TestCase):
    def setUp(self):
        self.m = ConversationModel()
        self.m.set_contacts(contacts(a=("Zoe", False, "verified"), b=("alice", True, "unverified"),
                                     c=("Bob", True, "changed")), {}, {})

    def test_contact_search_is_case_insensitive_and_online_first(self):
        self.assertEqual(self.m.contact_list(), ["b", "c", "a"])                  # online alphabetically (alice, Bob), then offline (Zoe)
        self.assertEqual(self.m.contact_list("ALI"), ["b"])
        self.assertEqual(self.m.contact_list("  o "), ["c", "a"])                 # Bob, Zoe (contain "o")
        self.assertEqual(self.m.contact_list("nobody"), [])

    def test_conversations_only_include_active_ones_newest_first(self):
        self.assertEqual(self.m.conversations(), [])
        self.m.note_message("a", "old", 100)
        self.m.note_message("b", "new", 200)
        self.assertEqual(self.m.conversations(), ["b", "a"])
        self.assertEqual(self.m.conversations("zo"), ["a"])

    def test_unread_counts_follow_the_open_conversation(self):
        self.m.open("a")
        self.m.note_message("a", "seen live", 1)
        self.m.note_message("b", "unseen 1", 2)
        self.m.note_message("b", "unseen 2", 3)
        self.assertEqual((self.m.unread.get("a"), self.m.unread.get("b")), (None, 2))
        self.assertEqual(self.m.total_unread(), 2)
        self.m.open("b")
        self.assertEqual(self.m.total_unread(), 0)

    def test_outgoing_messages_never_count_as_unread(self):
        self.m.note_message("b", "mine", 5, outgoing=True)
        self.assertEqual(self.m.total_unread(), 0)
        self.assertEqual(self.m.last_text["b"], "You: mine")

    def test_seeding_from_history_orders_conversations_without_unread(self):
        self.m.seed("a", "older", 10)
        self.m.seed("b", "newer", 20, outgoing=True)
        self.m.seed("a", "stale", 5)                                              # an older entry never overwrites a newer one
        self.assertEqual(self.m.conversations(), ["b", "a"])
        self.assertEqual((self.m.last_text["a"], self.m.last_text["b"]), ("older", "You: newer"))
        self.assertEqual(self.m.total_unread(), 0)

    def test_removed_contact_clears_state(self):
        self.m.open("a"); self.m.note_message("b", "x", 1)
        self.m.set_contacts(contacts(a=("Zoe", False, "verified")), {}, {})
        self.assertNotIn("b", self.m.unread)
        self.m.set_contacts({}, {}, {})
        self.assertIsNone(self.m.current)

    def test_key_changed_contacts_are_flagged(self):
        self.assertEqual(self.m.needs_attention(), ["c"])
        self.assertEqual(self.m.online_count(), 2)


class FormatTests(unittest.TestCase):
    def test_initials_and_stable_avatar_colour(self):
        self.assertEqual((initials("alice"), initials("john_doe"), initials("a.b"), initials("")), ("AL", "JD", "AB", "?"))
        self.assertEqual(avatar_hue("Ali"), avatar_hue("ALI"))

    def test_time_and_day_labels(self):
        now = time.time()
        self.assertRegex(format_time(now - 5, now), r"^\d\d:\d\d$")
        self.assertEqual(day_label(now - 5, now), "Today")
        self.assertEqual(day_label(now - 86400, now), "Yesterday")
        self.assertRegex(format_time(now - 30 * 86400, now), r"^\d\d \w{3} \d{4}$")

    def test_fingerprint_layout_keeps_all_digits(self):
        fp = fingerprint(Identity().pub_bytes)
        shown = group_fingerprint(fp)
        self.assertEqual(shown.replace("\n", " "), fp)
        self.assertEqual(shown.count("\n"), 1)

    def test_preview_truncates_and_flattens_lines(self):
        self.assertEqual(preview("a\nb   c"), "a b c")
        self.assertEqual(len(preview("x" * 200)), 46)


if __name__ == "__main__":
    unittest.main(verbosity=2)
