"""Pure parser tests: text in, data out, no target contact."""

from __future__ import annotations

import unittest

from medjed_deepdive import parsers

NMAP = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <status state="up"/>
    <address addr="172.31.0.10" addrtype="ipv4"/>
    <hostnames><hostname name="foothold"/></hostnames>
    <ports>
      <port protocol="tcp" portid="8080">
        <state state="open"/>
        <service name="http" product="lab" version="1.0"/>
      </port>
      <port protocol="tcp" portid="22">
        <state state="closed"/>
      </port>
    </ports>
  </host>
  <host>
    <status state="down"/>
    <address addr="172.31.0.11" addrtype="ipv4"/>
  </host>
</nmaprun>
"""


class NmapParserTest(unittest.TestCase):
    def test_parses_hosts_and_hostnames(self) -> None:
        hosts = parsers.parse_nmap_xml(NMAP)
        self.assertEqual(len(hosts), 2)
        self.assertEqual(hosts[0]["address"], "172.31.0.10")
        self.assertEqual(hosts[0]["state"], "up")
        self.assertEqual(hosts[0]["hostnames"], ["foothold"])
        self.assertEqual(parsers.parse_nmap_live_hosts(NMAP), ["172.31.0.10"])

    def test_parses_only_open_services(self) -> None:
        services = parsers.parse_nmap_services(NMAP)
        self.assertEqual(len(services), 1)
        self.assertEqual(services[0]["port"], 8080)
        self.assertEqual(services[0]["name"], "http")
        self.assertEqual(services[0]["host"], "172.31.0.10")

    def test_malformed_xml_raises(self) -> None:
        with self.assertRaises(parsers.ParseError):
            parsers.parse_nmap_xml("<nmaprun>")


class IdentityParserTest(unittest.TestCase):
    def test_parses_root_identity(self) -> None:
        identity = parsers.parse_id("uid=0(root) gid=0(root) groups=0(root)\n")
        self.assertEqual(identity["uid"], 0)
        self.assertEqual(identity["user"], "root")
        self.assertEqual(identity["groups"], ["root"])

    def test_parses_effective_uid_from_a_suid_payload(self) -> None:
        identity = parsers.parse_id(
            "uid=65534(nobody) gid=65534(nogroup) euid=0(root) groups=65534(nogroup)\n"
        )
        self.assertEqual(identity["uid"], 65534)
        self.assertEqual(identity["euid"], 0)
        self.assertEqual(identity["euser"], "root")

    def test_missing_identity_is_none(self) -> None:
        self.assertIsNone(parsers.parse_id("command not found"))


class EnumerationParserTest(unittest.TestCase):
    def test_parses_sudo_list(self) -> None:
        text = "Matching Defaults entries for nobody:\n(root) NOPASSWD: /usr/bin/find, /usr/bin/vim\n"
        self.assertEqual(parsers.parse_sudo_list(text), ["/usr/bin/find", "/usr/bin/vim"])

    def test_parses_suid_paths_only(self) -> None:
        text = "find: /proc/1/fd: Permission denied\n/usr/local/bin/find\n/usr/local/bin/bash\n"
        self.assertEqual(
            parsers.parse_suid_list(text), ["/usr/local/bin/find", "/usr/local/bin/bash"]
        )

    def test_parses_host_addresses_from_all_three_sources(self) -> None:
        text = (
            "172.31.0.10 172.31.1.20\n"
            "    inet 10.0.0.5/24 scope global eth0\n"
            "      |-- 192.168.1.7\n"
            "999.1.1.1 172.31.0.10\n"
        )
        self.assertEqual(
            parsers.parse_host_addresses(text),
            ["172.31.0.10", "172.31.1.20", "10.0.0.5", "192.168.1.7"],
        )


class HttpParserTest(unittest.TestCase):
    def test_parses_headers_and_folds_continuations(self) -> None:
        text = "HTTP/1.1 200 OK\r\nX-Lab: cmdi\r\nX-Long: one\r\n two\r\n\r\nbody: ignored\r\n"
        headers = parsers.parse_http_headers(text)
        self.assertEqual(headers["x-lab"], "cmdi")
        self.assertEqual(headers["x-long"], "one two")
        self.assertNotIn("body", headers)

    def test_parses_status(self) -> None:
        self.assertEqual(parsers.parse_http_status("HTTP/1.1 204 No Content\r\n"), 204)
        self.assertIsNone(parsers.parse_http_status("not http"))

    def test_empty_header_block_is_empty(self) -> None:
        self.assertEqual(parsers.parse_http_headers(""), {})


class EvidenceParserTest(unittest.TestCase):
    def test_parses_token(self) -> None:
        self.assertEqual(parsers.parse_token("noise here\nvictim-token\n"), "victim-token")
        self.assertEqual(parsers.parse_token("abc"), "")

    def test_parses_flag(self) -> None:
        self.assertEqual(
            parsers.parse_flag("proof MEDJED{deep-dive-lateral} done"),
            "MEDJED{deep-dive-lateral}",
        )
        self.assertEqual(parsers.parse_flag("nothing"), "")

    def test_parses_ssh_key(self) -> None:
        text = "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----\n"
        key = parsers.parse_ssh_key(text)
        self.assertTrue(key.startswith("-----BEGIN OPENSSH PRIVATE KEY-----"))
        self.assertTrue(key.endswith("-----END OPENSSH PRIVATE KEY-----"))

    def test_parses_history_lines(self) -> None:
        self.assertEqual(parsers.parse_history("id\n\n cat /root/flag.txt \n"), ["id", "cat /root/flag.txt"])


if __name__ == "__main__":
    unittest.main()
