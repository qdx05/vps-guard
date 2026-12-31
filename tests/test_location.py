import unittest
from unittest.mock import patch

from test_guard import hub
import location


class TestLocation(unittest.TestCase):
    def setUp(self):
        location.region.cache_clear()
        self.addCleanup(location.region.cache_clear)

    def test_local_and_special(self):
        with patch.object(location, "reader") as read:
            for ip in ("10.0.2.7", "172.16.2.1", "192.168.1.1", "fd00::1", "::ffff:10.0.2.7"):
                self.assertEqual(location.region(ip), "Mạng nội bộ")
            self.assertEqual(location.region("::1"), "Máy cục bộ")
            self.assertEqual(location.region("100.64.0.1"), "Mạng dùng chung (CGNAT)")
            self.assertEqual(location.region(""), "")
            self.assertEqual(location.region("bad"), "IP không hợp lệ")
            read.assert_not_called()

    def test_cache_and_mask(self):
        with patch.object(location, "reader") as read:
            read.return_value.get.return_value = dict(city="Demo", state1="Demo", country_code="VN")
            for _ in range(2):
                msg = hub.message_source("login", "8.8.8.8", "root · publickey SHA256:" + "a"*43)
                self.assertIn("8.8.8.0/24", msg)
                self.assertNotIn("8.8.8.8", msg)
                self.assertNotIn("a"*43, msg)
                self.assertEqual(msg.count("Demo"), 1)
                self.assertIn("🇻🇳 VN", msg)
            read.assert_called_once_with(4)
            read.return_value.get.assert_called_once_with("8.8.8.8")

    def test_ipv6(self):
        with patch.object(location, "reader") as read:
            read.return_value.get.return_value = dict(city="City", state1="State", country_code="US")
            msg = hub.message_source("ban", "2606:4700:4700::1111", "sshd")
            self.assertIn("City, State, 🇺🇸 US", msg)
            read.assert_called_once_with(6)

    def test_unavailable(self):
        with patch.object(location, "reader", return_value=None):
            self.assertIn("8.8.8.8", hub.message_source("scan", "8.8.8.8", "scan"))
        with patch.object(location, "reader") as read:
            read.return_value.get.side_effect = ValueError()
            self.assertIn("Chưa rõ", hub.message_source("ban", "1.1.1.1", "sshd"))
