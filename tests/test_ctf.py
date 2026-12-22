"""CTF template tests. Only talks to a fake web server on 127.0.0.1."""
from __future__ import annotations

import sys
import threading
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).parent))
import practice_box  # noqa: E402

from vulnscan import ctf, nmap_backend, report, templates  # noqa: E402
from vulnscan.models import HostResult, PortResult, Software  # noqa: E402
from vulnscan.targets import Target  # noqa: E402


class WebTests(unittest.TestCase):
    def _scan(self, catch_all=False, flaky=False):
        srv = practice_box.make(catch_all=catch_all, flaky=flaky)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        h = HostResult("127.0.0.1", "127.0.0.1", ports=[PortResult(srv.server_port, service="http")])
        ctf.assess([h], [Target("127.0.0.1", "127.0.0.1")])
        return h, " | ".join(f"{r.title}: {r.detail}" for r in h.all_risks())

    def test_finds_the_planted_leads(self):
        h, text = self._scan(False)
        for want in ("practice.htb", "dev.practice.htb", "remove test account", "Disallow: /secret",
                     "Login form on /login.php", "Git repository exposed", "Possible flag: flag{pr4ctice_b0x}"):
            self.assertIn(want, text)
        self.assertNotIn("flag{color", text)
        self.assertNotIn("\x1b", text)
        self.assertNotIn("/admin ", text)
        cmds = "\n".join(s["cmd"] for s in h.next_steps)
        for want in ("/etc/hosts", "git-dumper http://practice.htb", "gobuster dir -u http://practice.htb", "FUZZ.practice.htb"):
            self.assertIn(want, cmds)
        for render in (report.render_markdown, report.render_html):
            self.assertIn("gobuster", render([h], {"targets": ["x"]}))
        self.assertEqual(report.summary([h])["risk_total"], 0)

    def test_dropped_connections_are_retried(self):
        _, text = self._scan(flaky=True)
        for want in ("Disallow: /secret", "Login form on /login.php", "flag{pr4ctice_b0x}", "Git repository exposed"):
            self.assertIn(want, text)
        self.assertNotIn("got no answer", text)

    def test_soft_404_site_reports_no_fake_paths(self):
        _, text = self._scan(True)
        self.assertNotIn("interesting path", text)
        self.assertNotIn("Git repository", text)


class CommandTests(unittest.TestCase):
    def test_hostile_text_never_reaches_a_command(self):
        sw = Software("Evil; rm -rf ~ `id` $(id)", version="1.0; reboot")
        h = HostResult("10.0.0.5", "10.0.0.5", ports=[PortResult(8080, service="http-x", software=[sw])])
        ctf_names = ["ok.htb"]
        cmds = "\n".join(s["cmd"] for s in ctf.next_steps(h, {}, ctf_names) if s["cmd"].startswith("searchsploit"))
        self.assertTrue(cmds)
        self.assertNotRegex(cmds, r"[;`$()|&]")
        self.assertIsNone(ctf._HOSTNAME.match("a.htb;id"))

    def test_script_leads(self):
        leads, names = ctf.script_leads({(21, "ftp-anon"): "Anonymous FTP login allowed\n-rw-r--r-- note.txt",
                                         (443, "ssl-cert"): "Subject: commonName=box.htb\nDNS:api.box.htb",
                                         (None, "smb-enum-shares"): "ERROR: failed"})
        self.assertEqual([r.port for r in leads], [21])
        self.assertEqual(names, {"box.htb", "api.box.htb"})

    def test_single_box_only(self):
        with self.assertRaises(ValueError):
            ctf.check_targets([Target(str(i), f"10.0.0.{i}") for i in range(20)])
        self.assertTrue(templates.get("ctf").ctf)


class TwoPhaseTests(unittest.TestCase):
    def test_second_phase_only_gets_open_ports(self):
        xml = ET.fromstring('<nmaprun><host><address addr="10.0.0.5" addrtype="ipv4"/><ports><port portid="22">'
                            '<state state="open"/></port><port portid="99"><state state="filtered"/></port></ports></host></nmaprun>')
        with mock.patch.object(nmap_backend, "nmap_path", return_value="nmap"), \
                mock.patch.object(nmap_backend, "_run", return_value=xml), \
                mock.patch.object(nmap_backend, "scan", return_value=[]) as second:
            nmap_backend.scan_two_phase([Target("10.0.0.5", "10.0.0.5")], list(range(1, 1000)))
        self.assertEqual(second.call_args[0][1], [22])


if __name__ == "__main__":
    unittest.main()
