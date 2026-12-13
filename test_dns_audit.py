import io
import os
import tempfile
import unittest
from contextlib import redirect_stdout

import dns_audit as m


CLEAN_ZONE = """$TTL 3600
@   IN  SOA ns1.example.com. admin.example.com. (
        2026121301 ; serial
        7200       ; refresh
        3600       ; retry
        1209600    ; expire
        300 )      ; minimum
@       IN  NS   ns1.example.com.
@       IN  NS   ns2.example.com.
@       IN  A    203.0.113.10
www     IN  CNAME example.com.
"""

BAD_ZONE = """@   IN  A   203.0.113.10
www IN  CNAME example.com
www IN  A   203.0.113.20
*   IN  A   203.0.113.30
mail IN MX 10 mail.example.com
"""


class TestHosts(unittest.TestCase):
    def test_clean_hosts_no_findings(self):
        text = "127.0.0.1 localhost\n::1 localhost ip6-localhost\n"
        self.assertEqual(m.audit_hosts(text), [])

    def test_invalid_ip(self):
        findings = m.audit_hosts("999.1.1.1 host\n")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, m.ERROR)

    def test_duplicate_entry(self):
        findings = m.audit_hosts("127.0.0.1 a\n127.0.0.1 a\n")
        self.assertTrue(any(f.severity == m.WARN and "duplicate" in f.message
                            for f in findings))

    def test_localhost_not_loopback(self):
        findings = m.audit_hosts("203.0.113.5 localhost\n")
        self.assertTrue(any(f.severity == m.ERROR and "non-loopback" in f.message
                            for f in findings))

    def test_hostname_multiple_ips_is_info(self):
        findings = m.audit_hosts("10.0.0.1 router\n10.0.0.2 router\n")
        self.assertTrue(any(f.severity == m.INFO for f in findings))

    def test_entry_without_name(self):
        findings = m.audit_hosts("127.0.0.1\n")
        self.assertTrue(any("no hostname" in f.message for f in findings))


class TestZone(unittest.TestCase):
    def test_clean_zone_no_errors(self):
        findings = m.audit_zone(CLEAN_ZONE)
        self.assertFalse([f for f in findings if f.severity == m.ERROR])

    def test_missing_soa_and_ns(self):
        findings = m.audit_zone(BAD_ZONE)
        messages = [f.message for f in findings]
        self.assertTrue(any("no SOA" in msg for msg in messages))
        self.assertTrue(any("no NS" in msg for msg in messages))

    def test_cname_coexistence(self):
        findings = m.audit_zone(BAD_ZONE)
        self.assertTrue(any("CNAME" in f.message and f.severity == m.ERROR
                            for f in findings))

    def test_wildcard_reported(self):
        findings = m.audit_zone(BAD_ZONE)
        self.assertTrue(any("wildcard" in f.message for f in findings))

    def test_relative_target_without_dot(self):
        findings = m.audit_zone(BAD_ZONE)
        self.assertTrue(any("trailing dot" in f.message for f in findings))

    def test_serial_convention_info(self):
        findings = m.audit_zone(CLEAN_ZONE.replace("2026121301", "7"))
        self.assertTrue(any("serial" in f.message for f in findings))


class TestCli(unittest.TestCase):
    def _run(self, mode, content):
        with tempfile.NamedTemporaryFile(
            "w", encoding="utf-8", delete=False
        ) as fh:
            fh.write(content)
            path = fh.name
        try:
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = m.main([mode, path])
            return rc, buf.getvalue()
        finally:
            os.unlink(path)

    def test_clean_file_exit_zero(self):
        rc, out = self._run("zone", CLEAN_ZONE)
        self.assertEqual(rc, 0)
        self.assertIn("looks clean", out)

    def test_bad_file_exit_one(self):
        rc, out = self._run("zone", BAD_ZONE)
        self.assertEqual(rc, 1)
        self.assertIn("ERROR", out)

    def test_hosts_mode(self):
        rc, out = self._run("hosts", "127.0.0.1 localhost\n")
        self.assertEqual(rc, 0)




class TestHostsCaseInsensitivity(unittest.TestCase):
    def test_duplicate_differing_only_in_case_is_flagged(self):
        text = "10.0.0.5 Host\n10.0.0.5 host\n"
        findings = m.audit_hosts(text)
        dup = [f for f in findings if "duplicate entry" in f.message]
        self.assertEqual(len(dup), 1)
        self.assertEqual(dup[0].line, 2)

if __name__ == "__main__":
    unittest.main()
