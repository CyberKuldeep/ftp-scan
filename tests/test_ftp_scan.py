import importlib.util, pathlib, unittest
from unittest import mock
spec = importlib.util.spec_from_file_location("ftp_scan", pathlib.Path(__file__).parent.parent / "ftp-scan.py")
mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
class TestParse(unittest.TestCase):
    def test_single_and_cidr(self):
        self.assertEqual(mod.parse_targets("192.168.1.10"), ["192.168.1.10"])
        self.assertEqual(len(mod.parse_targets("192.168.1.0/30")), 2)
    def test_cidr_cap(self):
        with self.assertRaises(ValueError): mod.parse_targets("10.0.0.0/8")
    def test_ports(self):
        self.assertEqual(mod.parse_ports("21,2121,21"), [21, 2121])
        with self.assertRaises(ValueError): mod.parse_ports("0")
        with self.assertRaises(ValueError): mod.parse_ports("99999")
class TestVulnMatch(unittest.TestCase):
    def test_entries_and_match(self):
        entries = mod.load_vulnerable_versions()
        self.assertTrue(entries and all(e["signature"] for e in entries))
        self.assertTrue(mod.match_vulnerable("220 (vsFTPd 2.3.4)", entries))
        self.assertFalse(mod.match_vulnerable("220 (vsFTPd 3.0.5)", entries))
        self.assertFalse(mod.match_vulnerable("", entries))
class TestScanHost(unittest.TestCase):
    def test_anonymous_and_no_tls_findings(self):
        fake = mock.MagicMock()
        fake.__enter__.return_value.recv.return_value = b"220 (vsFTPd 3.0.5)\r\n"
        with mock.patch.object(mod.socket, "create_connection", return_value=fake), mock.patch.object(mod, "check_anonymous", return_value={"allowed": True, "listing": ["pub"], "feat": "211-Features:\n211 End", "error": None}):
            result = mod.scan_host("127.0.0.1", [21], delay=0)
        titles = [f["title"] for f in result["ports"][0]["findings"]]
        self.assertIn("Anonymous FTP login allowed", titles)
        self.assertIn("Explicit FTPS (AUTH TLS) not advertised", titles)
    def test_closed_port(self):
        with mock.patch.object(mod.socket, "create_connection", side_effect=OSError("refused")):
            self.assertFalse(mod.scan_host("127.0.0.1", [21], delay=0)["ports"][0]["open"])
if __name__ == "__main__": unittest.main()
