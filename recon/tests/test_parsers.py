"""Parser contract and per-tool parsing tests.

Every fixture is a small, hand-trimmed sample of the real tool grammar the
parsers were built against. Tests assert observable output only: asset/finding/service counts, the fields
downstream rules depend on, and that unparseable lines reach ``dead_letter``.
"""

import base64
import json
import unittest

from medjed_recon.parsers import ParsedObservation, Parser, get, parse


class TestInterface(unittest.TestCase):
    def test_observation_defaults_are_empty_collections(self):
        obs = ParsedObservation(tool="demo")
        self.assertEqual(obs.tool, "demo")
        self.assertEqual(obs.summary, "")
        self.assertEqual(obs.assets, [])
        self.assertEqual(obs.findings, [])
        self.assertEqual(obs.services, [])
        self.assertEqual(obs.dead_letter, [])
        self.assertEqual(obs.context, {})

    def test_get_unknown_returns_none(self):
        self.assertIsNone(get("no-such-tool"))

    def test_get_normalizes_case_and_hyphens(self):
        self.assertIs(get("NMAP"), get("nmap"))
        self.assertIs(get("git-dumper"), get("git_dumper"))

    def test_parse_accepts_none_and_bytes(self):
        empty = parse("lines", None, None, None)
        self.assertEqual(empty.assets, [])
        self.assertEqual(empty.dead_letter, [])
        decoded = parse("lines", b"https://shop.invalid\n")
        self.assertEqual(len(decoded.assets), 1)

    def test_unknown_tool_falls_back_to_lines_and_says_so(self):
        obs = parse("mystery-tool", "https://shop.invalid\nnot a host!\n")
        self.assertEqual(obs.tool, "mystery-tool")
        self.assertEqual(len(obs.assets), 1)
        self.assertEqual(obs.assets[0]["kind"], "url")
        self.assertEqual(len(obs.dead_letter), 1)
        self.assertIn("fallback", obs.summary)

    def test_parser_base_catches_exceptions_as_dead_letter(self):
        class Broken(Parser):
            tool = "broken"

            def _parse(self, stdout, stderr, action):
                raise RuntimeError("boom")

        obs = Broken().parse("anything")
        self.assertEqual(obs.tool, "broken")
        self.assertIn("RuntimeError", obs.summary)
        self.assertEqual(len(obs.dead_letter), 1)


class TestLines(unittest.TestCase):
    def test_urls_hosts_and_host_ports(self):
        stdout = (
            "https://shop.invalid/search?q=x\n"
            "www.shop.invalid\n"
            "192.0.2.10:443\n"
            "2001:db8::1\n"
            "not a host!\n"
        )
        obs = parse("lines", stdout)
        self.assertEqual(len(obs.assets), 4)
        self.assertEqual(obs.assets[0]["kind"], "url")
        self.assertEqual(obs.assets[1]["value"], "www.shop.invalid")
        self.assertEqual(obs.assets[1]["kind"], "host")
        self.assertEqual(obs.assets[2]["extra"]["port"], 443)
        self.assertEqual(obs.assets[3]["value"], "2001:db8::1")
        self.assertEqual(len(obs.dead_letter), 1)

    def test_empty_input_is_a_clean_empty_result(self):
        obs = parse("lines", "")
        self.assertEqual(obs.assets, [])
        self.assertEqual(obs.dead_letter, [])


class TestHttpx(unittest.TestCase):
    def test_jsonl_assets_carry_status_tech_and_waf(self):
        stdout = (
            '{"url":"https://shop.invalid","status_code":200,"title":"Shop",'
            '"tech":["nginx","React"],"webserver":"nginx","http2":true,'
            '"cdn_type":"cloud"}\n'
            '{"url":"https://api.invalid","status_code":403,'
            '"title":"Attention Required! | Cloudflare",'
            '"tech":["Cloudflare"],"webserver":"cloudflare"}\n'
            '{"url":\n'
        )
        obs = parse("httpx", stdout)
        self.assertEqual(len(obs.assets), 2)
        first = obs.assets[0]
        self.assertEqual(first["kind"], "url")
        self.assertEqual(first["value"], "https://shop.invalid")
        self.assertEqual(first["extra"]["status_code"], 200)
        self.assertEqual(first["extra"]["tech"], ["nginx", "React"])
        self.assertTrue(first["extra"]["http2"])
        self.assertTrue(first["extra"]["cloud"])
        second = obs.assets[1]
        self.assertEqual(second["extra"]["waf"], "cloudflare")
        self.assertTrue(second["extra"]["waf_blocked"])
        self.assertEqual(len(obs.dead_letter), 1)

    def test_json_array_form(self):
        stdout = (
            '[{"url":"https://shop.invalid","status_code":200,'
            '"title":"Shop","tech":"nginx, React"}]'
        )
        obs = parse("httpx", stdout)
        self.assertEqual(len(obs.assets), 1)
        self.assertEqual(obs.assets[0]["extra"]["tech"], ["nginx", "React"])

    def test_text_form_positions_title_webserver_and_tech(self):
        stdout = (
            "https://shop.invalid [200] [Shop, Inc.] [nginx] [nginx,React]\n"
            "https://api.invalid [403] [Forbidden] [cloudflare]\n"
            "garbage line\n"
        )
        obs = parse("httpx", stdout)
        self.assertEqual(len(obs.assets), 2)
        self.assertEqual(obs.assets[0]["extra"]["title"], "Shop, Inc.")
        self.assertEqual(obs.assets[0]["extra"]["webserver"], "nginx")
        self.assertEqual(obs.assets[0]["extra"]["tech"], ["nginx", "React"])
        self.assertEqual(obs.assets[1]["extra"]["waf"], "cloudflare")
        self.assertEqual(len(obs.dead_letter), 1)


class TestNmap(unittest.TestCase):
    XML = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <address addr="192.0.2.10" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open"/>
        <service name="ssh" product="OpenSSH" version="8.9" extrainfo="Ubuntu"/>
      </port>
      <port protocol="tcp" portid="80">
        <state state="closed"/>
        <service name="http"/>
      </port>
      <port protocol="tcp" portid="445">
        <state state="open"/>
        <service name="microsoft-ds" product="Samba" version="4.15"/>
      </port>
    </ports>
  </host>
</nmaprun>
"""

    def test_open_ports_become_services(self):
        obs = parse("nmap", self.XML, action={"host": "192.0.2.10"})
        self.assertEqual(len(obs.services), 2)
        self.assertEqual(obs.services[0]["port"], 22)
        self.assertEqual(obs.services[0]["protocol"], "tcp")
        self.assertEqual(obs.services[0]["service_name"], "ssh")
        self.assertEqual(obs.services[0]["product"], "OpenSSH")
        self.assertEqual(obs.services[0]["version"], "8.9")
        self.assertEqual(obs.services[0]["banner"], "Ubuntu")
        self.assertEqual(obs.services[1]["port"], 445)
        self.assertEqual(len(obs.assets), 1)
        self.assertEqual(obs.assets[0]["kind"], "host")
        self.assertEqual(obs.assets[0]["extra"]["nmap_host"], "192.0.2.10")

    def test_malformed_xml_is_dead_lettered(self):
        obs = parse("nmap", "<nmaprun><host>")
        self.assertEqual(obs.services, [])
        self.assertEqual(len(obs.dead_letter), 1)


class TestNuclei(unittest.TestCase):
    STDOUT = (
        '{"template-id":"CVE-2021-41773","info":{"name":"Apache Path '
        'Traversal","severity":"critical","tags":["cve","apache"]},'
        '"matched-at":"https://shop.invalid/cgi-bin/.%2e/etc/passwd",'
        '"type":"http"}\n'
        '{"template-id":"tech-detect","info":{"name":"Technology Detection",'
        '"severity":"info","tags":["tech"]},"matched-at":'
        '"https://shop.invalid","type":"http"}\n'
        "{broken json\n"
    )

    def test_jsonl_findings_and_class_mapping(self):
        obs = parse("nuclei", self.STDOUT)
        self.assertEqual(len(obs.findings), 2)
        first = obs.findings[0]
        self.assertEqual(first["class"], "cve")
        self.assertEqual(first["severity"], "critical")
        self.assertEqual(first["url"], "https://shop.invalid/cgi-bin/.%2e/etc/passwd")
        self.assertEqual(first["detector"], "nuclei")
        self.assertEqual(first["extra"]["template_id"], "CVE-2021-41773")
        self.assertEqual(obs.findings[1]["class"], "fingerprint")
        self.assertEqual(len(obs.dead_letter), 1)

    def test_ssrf_template_records_injection_point(self):
        stdout = (
            '{"template-id":"ssrf-url","info":{"name":"SSRF","severity":"high"},'
            '"matched-at":"https://shop.invalid/fetch?url=http://169.254.169.254/"}\n'
        )
        obs = parse("nuclei", stdout)
        self.assertEqual(len(obs.findings), 1)
        self.assertEqual(obs.findings[0]["extra"]["ssrf_param"], "url")
        self.assertEqual(obs.findings[0]["extra"]["ssrf_url"],
                         "https://shop.invalid/fetch")


class TestFfuf(unittest.TestCase):
    TEXT = (
        "admin                   [Status: 200, Size: 1234, Words: 50, "
        "Lines: 20, Duration: 120ms]\n"
        ".env [Status: 403, Size: 0, Words: 1, Lines: 1, Duration: 10ms]\n"
        "missing [Status: 404, Size: 0, Words: 1, Lines: 1, Duration: 5ms]\n"
        ":: Progress: [10/10] :: Job [1/1] ::\n"
        "garbage line\n"
    )

    def test_text_hits_join_base_and_flag_sensitive_paths(self):
        obs = parse("ffuf", self.TEXT, action={"url": "https://shop.invalid"})
        self.assertEqual(len(obs.assets), 2)
        self.assertEqual(obs.assets[0]["value"], "https://shop.invalid/admin")
        self.assertEqual(obs.assets[0]["extra"]["status_code"], 200)
        self.assertEqual(obs.assets[0]["extra"]["length"], 1234)
        self.assertEqual(len(obs.findings), 1)
        self.assertEqual(obs.findings[0]["class"], "info_disclosure.sensitive_file")
        self.assertEqual(obs.findings[0]["url"], "https://shop.invalid/.env")
        self.assertEqual(len(obs.dead_letter), 1)

    def test_json_results_without_url_reconstruct_from_input(self):
        stdout = (
            '{"results":[{"input":{"FUZZ":"api"},"status":200,"length":42}]}'
        )
        obs = parse("ffuf", stdout, action={"url": "https://shop.invalid/FUZZ"})
        self.assertEqual(len(obs.assets), 1)
        self.assertEqual(obs.assets[0]["value"], "https://shop.invalid/api")

    def test_truncated_json_is_dead_lettered_without_recursion(self):
        obs = parse("ffuf", "{broken")
        self.assertEqual(obs.assets, [])
        self.assertEqual(len(obs.dead_letter), 1)
        self.assertNotIn("parser error", obs.summary)

    def test_nan_json_is_dead_lettered_not_copied_into_a_fact(self):
        # Python's decoder accepts NaN; a NaN copied into an asset fact
        # aborts the run in the model validator. The parser must refuse it.
        obs = parse("httpx", '{"url":"http://target.test/","status_code":NaN}')
        self.assertEqual(obs.assets, [])
        self.assertTrue(obs.dead_letter)
        self.assertNotIn("parser error", obs.summary)

    def test_an_overflowing_json_number_is_dead_lettered(self):
        # 1e999 overflows to +inf without going through parse_constant.
        obs = parse("httpx", '{"url":"http://target.test/","status_code":1e999}')
        self.assertEqual(obs.assets, [])
        self.assertTrue(obs.dead_letter)
        self.assertNotIn("parser error", obs.summary)


class TestFeroxbuster(unittest.TestCase):
    STDOUT = (
        "200      GET      123l      456w     7890c https://shop.invalid/admin\n"
        "301      GET        9l       28w      310c https://shop.invalid/images"
        " => https://shop.invalid/images/\n"
        "404      GET        7l       11w      153c https://shop.invalid/nope\n"
        "garbage line\n"
    )

    def test_hits_redirects_and_filtered_lines(self):
        obs = parse("feroxbuster", self.STDOUT)
        self.assertEqual(len(obs.assets), 2)
        self.assertEqual(obs.assets[0]["value"], "https://shop.invalid/admin")
        self.assertEqual(obs.assets[0]["extra"]["status_code"], 200)
        self.assertEqual(obs.assets[0]["extra"]["method"], "GET")
        self.assertEqual(obs.assets[0]["extra"]["length"], 7890)
        self.assertEqual(obs.assets[1]["extra"]["redirect"],
                         "https://shop.invalid/images/")
        self.assertEqual(len(obs.dead_letter), 1)


class TestWhatweb(unittest.TestCase):
    STDOUT = (
        "https://shop.invalid [200 OK] Country[RESERVED][ZZ], HTML5, "
        "IP[192.0.2.10], Title[Shop], nginx[1.21.0], WordPress[6.4]\n"
        "garbage line\n"
    )

    def test_plugins_become_asset_facts(self):
        obs = parse("whatweb", self.STDOUT)
        self.assertEqual(len(obs.assets), 1)
        asset = obs.assets[0]
        self.assertEqual(asset["kind"], "url")
        self.assertEqual(asset["extra"]["status_code"], 200)
        self.assertEqual(asset["extra"]["plugins"]["Title"], "Shop")
        self.assertEqual(asset["extra"]["plugins"]["nginx"], "1.21.0")
        self.assertEqual(asset["extra"]["plugins"]["WordPress"], "6.4")
        self.assertIn("nginx", asset["extra"]["tech"])
        self.assertEqual(asset["extra"]["plugins"]["Country"],
                         ["RESERVED", "ZZ"])
        self.assertNotIn("RESERVED", asset["extra"]["tech"])
        self.assertEqual(len(obs.dead_letter), 1)


class TestNikto(unittest.TestCase):
    STDOUT = (
        "- Nikto v2.5.0\n"
        "---------------------------------------------------------------------------\n"
        "+ Target IP:          192.0.2.10\n"
        "+ Target Hostname:    shop.invalid\n"
        "+ Target Port:        443\n"
        "+ Server: nginx/1.21.0\n"
        "+ /: The anti-clickjacking X-Frame-Options header is not present.\n"
        "+ /admin/: Directory indexing found.\n"
        "+ OSVDB-3092: /backup.zip: This might be interesting.\n"
        "+ 1 host(s) tested\n"
    )

    def test_metadata_and_findings(self):
        obs = parse("nikto", self.STDOUT, action={"url": "https://shop.invalid"})
        self.assertEqual(len(obs.findings), 3)
        self.assertEqual(obs.findings[0]["url"], "https://shop.invalid/")
        self.assertEqual(obs.findings[1]["url"], "https://shop.invalid/admin/")
        self.assertEqual(obs.findings[2]["url"],
                         "https://shop.invalid/backup.zip")
        self.assertEqual(obs.findings[2]["extra"]["osvdb"], "3092")
        self.assertEqual(len(obs.assets), 1)
        self.assertEqual(obs.assets[0]["extra"]["webserver"], "nginx/1.21.0")
        self.assertEqual(obs.context["nikto_version"], "2.5.0")


class TestWpscan(unittest.TestCase):
    STDOUT = (
        '{"target_url":"https://shop.invalid","version":{"number":"6.4.2",'
        '"status":"latest","vulnerabilities":[{"id":"abc","title":"WP Core XSS",'
        '"references":{"cve":["2023-1234"]},"cvss":{"score":6.1}}]},'
        '"plugins":{"woocommerce":{"version":"8.0.0","location":'
        '"https://shop.invalid/wp-content/plugins/woocommerce/",'
        '"vulnerabilities":[{"title":"Woo SQLi","references":'
        '{"cve":["2024-5678"]}}]}}}'
    )

    def test_vulnerabilities_and_inventory_assets(self):
        obs = parse("wpscan", self.STDOUT)
        self.assertEqual(len(obs.findings), 2)
        self.assertEqual(obs.findings[0]["class"], "cve")
        self.assertEqual(obs.findings[0]["severity"], "medium")
        self.assertEqual(obs.findings[0]["extra"]["cve"], "CVE-2023-1234")
        self.assertEqual(obs.findings[1]["url"], "https://shop.invalid")
        self.assertEqual(obs.findings[1]["extra"]["cve"], "CVE-2024-5678")
        self.assertEqual(len(obs.assets), 2)
        self.assertEqual(obs.assets[0]["extra"]["wp_component"], "core")
        self.assertEqual(obs.assets[0]["extra"]["wp_version"], "6.4.2")
        self.assertEqual(obs.assets[1]["extra"]["wp_component"],
                         "plugin:woocommerce")

    def test_invalid_json_is_dead_lettered(self):
        obs = parse("wpscan", "{not json")
        self.assertEqual(obs.findings, [])
        self.assertEqual(len(obs.dead_letter), 1)


class TestSqlmap(unittest.TestCase):
    STDOUT = (
        "[INFO] testing connection to the target URL\n"
        "sqlmap identified the following injection point(s) with a total of "
        "1 HTTP(s) requests:\n"
        "Parameter: id (GET)\n"
        "    Type: boolean-based blind\n"
        "    Title: AND boolean-based blind - WHERE or HAVING clause\n"
        "    Type: time-based blind\n"
        "    Title: MySQL >= 5.0.12 AND time-based blind\n"
        "[INFO] the back-end DBMS is MySQL\n"
    )

    def test_one_finding_per_technique(self):
        obs = parse("sqlmap", self.STDOUT,
                    action={"url": "https://shop.invalid/item?id=1"})
        self.assertEqual(len(obs.findings), 2)
        self.assertTrue(all(f["class"] == "sqli" for f in obs.findings))
        self.assertTrue(all(f["param"] == "id" for f in obs.findings))
        self.assertEqual(obs.findings[0]["extra"]["technique"],
                         "boolean-based blind")
        self.assertEqual(obs.findings[1]["extra"]["technique"],
                         "time-based blind")
        self.assertEqual(obs.findings[0]["url"],
                         "https://shop.invalid/item?id=1")

    def test_no_confirmation_marker_is_a_clean_negative(self):
        obs = parse("sqlmap", "[INFO] testing connection\n[INFO] all tested")
        self.assertEqual(obs.findings, [])


class TestDalfox(unittest.TestCase):
    def test_poc_lines_become_reflected_xss_findings(self):
        stdout = (
            "[POC][V][GET] https://shop.invalid/search?q=test\n"
            "[INFO] testing https://shop.invalid/search\n"
            "[POC][V][GET]\n"
        )
        obs = parse("dalfox", stdout)
        self.assertEqual(len(obs.findings), 1)
        self.assertEqual(obs.findings[0]["class"], "xss.reflected")
        self.assertEqual(obs.findings[0]["url"],
                         "https://shop.invalid/search?q=test")
        self.assertEqual(len(obs.dead_letter), 1)


class TestKatana(unittest.TestCase):
    STDOUT = (
        "https://shop.invalid/\n"
        "https://shop.invalid/app.js?v=1\n"
        "https://shop.invalid/search?q=x\n"
        "https://shop.invalid/logo.png\n"
    )

    def test_cache_busters_converge_and_static_assets_dead_letter(self):
        obs = parse("katana", self.STDOUT)
        self.assertEqual(len(obs.assets), 3)
        self.assertEqual(obs.assets[0]["value"], "https://shop.invalid/")
        self.assertFalse(obs.assets[0]["extra"]["has_param"])
        self.assertEqual(obs.assets[1]["value"],
                         "https://shop.invalid/app.js")
        self.assertFalse(obs.assets[1]["extra"]["has_param"])
        self.assertEqual(obs.assets[2]["value"],
                         "https://shop.invalid/search?q=x")
        self.assertTrue(obs.assets[2]["extra"]["has_param"])
        self.assertEqual(len(obs.dead_letter), 1)


class TestArjun(unittest.TestCase):
    def test_text_discovery_lines(self):
        obs = parse("arjun",
                    "[+] Parameters discovered: renderData, callback\n",
                    action={"url": "https://shop.invalid/api"})
        self.assertEqual(len(obs.findings), 2)
        self.assertEqual(obs.findings[0]["class"],
                         "info_disclosure.hidden_param")
        self.assertEqual(obs.findings[0]["param"], "renderData")
        self.assertEqual(obs.findings[0]["url"], "https://shop.invalid/api")
        self.assertEqual(obs.findings[1]["param"], "callback")

    def test_json_object_keys_are_urls(self):
        obs = parse("arjun",
                    '{"https://shop.invalid/api": ["id", "debug"],'
                    ' "stats": {"requests": 10}}')
        self.assertEqual(len(obs.findings), 2)
        self.assertEqual(obs.findings[1]["url"], "https://shop.invalid/api")
        self.assertEqual(len(obs.dead_letter), 1)

    def test_unparseable_text_is_dead_lettered(self):
        obs = parse("arjun", "something unexpected\n")
        self.assertEqual(len(obs.dead_letter), 1)


class TestKr(unittest.TestCase):
    STDOUT = (
        '{"target":"https://shop.invalid","path":"/api/v1/users",'
        '"method":"GET","responses":[{"sc":200},{"sc":301,'
        '"uri":"/api/v1/users/"}]}\n'
        "{broken json\n"
    )

    def test_route_and_redirect_assets(self):
        obs = parse("kr", self.STDOUT)
        self.assertEqual(len(obs.assets), 2)
        self.assertEqual(obs.assets[0]["value"],
                         "https://shop.invalid/api/v1/users")
        self.assertEqual(obs.assets[0]["extra"]["status_code"], 200)
        self.assertEqual(obs.assets[0]["extra"]["method"], "GET")
        self.assertEqual(obs.assets[1]["value"],
                         "https://shop.invalid/api/v1/users/")
        self.assertEqual(len(obs.dead_letter), 1)

    def test_cross_origin_redirect_is_refused(self):
        stdout = (
            '{"target":"https://shop.invalid","path":"/go","method":"GET",'
            '"responses":[{"sc":302,"uri":"https://evil.invalid/"}]}\n'
        )
        obs = parse("kr", stdout)
        self.assertEqual(obs.assets, [])
        self.assertEqual(len(obs.dead_letter), 1)


class TestSubfinder(unittest.TestCase):
    def test_plain_host_list(self):
        obs = parse("subfinder",
                    "www.shop.invalid\napi.shop.invalid\nnot a host!\n",
                    action={"domain": "shop.invalid"})
        self.assertEqual(len(obs.assets), 2)
        self.assertEqual(obs.assets[0]["kind"], "host")
        self.assertEqual(obs.assets[0]["value"], "www.shop.invalid")
        self.assertEqual(len(obs.dead_letter), 1)

    def test_jsonl_source_is_kept(self):
        obs = parse("subfinder",
                    '{"host":"www.shop.invalid","source":"crtsh"}\n')
        self.assertEqual(len(obs.assets), 1)
        self.assertEqual(obs.assets[0]["extra"]["source"], "crtsh")


class TestNaabu(unittest.TestCase):
    def test_host_port_lines_become_hosts_and_services(self):
        stdout = (
            "shop.invalid:443\n"
            "192.0.2.10:80\n"
            "[2001:db8::1]:8443\n"
            "bad line\n"
        )
        obs = parse("naabu", stdout)
        self.assertEqual(len(obs.assets), 3)
        self.assertEqual(obs.assets[0]["extra"]["port"], 443)
        self.assertEqual(obs.assets[2]["value"], "2001:db8::1")
        self.assertEqual(len(obs.services), 3)
        self.assertEqual(obs.services[1]["port"], 80)
        self.assertEqual(obs.services[1]["protocol"], "tcp")
        self.assertEqual(len(obs.dead_letter), 1)

    def test_duplicate_host_port_is_one_service(self):
        obs = parse("naabu", "shop.invalid:443\nshop.invalid:443\n")
        self.assertEqual(len(obs.assets), 1)
        self.assertEqual(len(obs.services), 1)


class TestMasscan(unittest.TestCase):
    STDOUT = (
        "Scanning 192.0.2.0/24\n"
        "Discovered open port 443/tcp on 192.0.2.10\n"
        "Discovered open port 53/udp on 192.0.2.10\n"
        "Banner on port 443/tcp on 192.0.2.10: [ssl] TLS\n"
        "garbage\n"
    )

    def test_ports_become_services_and_banner_attaches(self):
        obs = parse("masscan", self.STDOUT)
        self.assertEqual(len(obs.services), 2)
        self.assertEqual(obs.services[0]["port"], 443)
        self.assertEqual(obs.services[0]["protocol"], "tcp")
        self.assertEqual(obs.services[0]["banner"], "[ssl] TLS")
        self.assertEqual(obs.services[1]["port"], 53)
        self.assertEqual(obs.services[1]["protocol"], "udp")
        self.assertEqual(len(obs.assets), 1)
        self.assertEqual(obs.assets[0]["value"], "192.0.2.10")
        self.assertEqual(len(obs.dead_letter), 1)

    def test_repeated_port_is_one_service(self):
        stdout = (
            "Discovered open port 443/tcp on 192.0.2.10\n"
            "Discovered open port 443/tcp on 192.0.2.10\n"
        )
        obs = parse("masscan", stdout)
        self.assertEqual(len(obs.services), 1)
        self.assertEqual(len(obs.assets), 1)


class TestDnsx(unittest.TestCase):
    def test_plain_names(self):
        obs = parse("dnsx", "www.shop.invalid\napi.shop.invalid\n")
        self.assertEqual(len(obs.assets), 2)
        self.assertEqual(obs.assets[1]["value"], "api.shop.invalid")

    def test_json_records_keep_addresses(self):
        stdout = ('{"host":"www.shop.invalid","a":["192.0.2.10"],'
                  '"status_code":"NOERROR"}\n')
        obs = parse("dnsx", stdout)
        self.assertEqual(len(obs.assets), 1)
        self.assertEqual(obs.assets[0]["extra"]["addresses"], ["192.0.2.10"])
        self.assertEqual(obs.assets[0]["extra"]["status_code"], "NOERROR")


class TestGau(unittest.TestCase):
    def test_urls_with_query_mark_parameters(self):
        stdout = (
            "https://shop.invalid/search?q=x\n"
            "https://shop.invalid/app.js\n"
            "not a url\n"
        )
        obs = parse("gau", stdout)
        self.assertEqual(len(obs.assets), 2)
        self.assertTrue(obs.assets[0]["extra"]["has_param"])
        self.assertFalse(obs.assets[1]["extra"]["has_param"])
        self.assertEqual(len(obs.dead_letter), 1)


class TestUncover(unittest.TestCase):
    STDOUT = (
        '{"timestamp":1,"source":"shodan","ip":"192.0.2.10","port":443,'
        '"host":"shop.invalid","url":"https://shop.invalid"}\n'
        "shop.invalid:8443\n"
        "not a row\n"
    )

    def test_json_and_field_template_rows(self):
        obs = parse("uncover", self.STDOUT)
        self.assertEqual(len(obs.assets), 2)
        self.assertEqual(obs.assets[0]["value"], "https://shop.invalid")
        self.assertEqual(obs.assets[0]["extra"]["port"], 443)
        self.assertEqual(obs.assets[1]["value"], "shop.invalid")
        self.assertEqual(obs.assets[1]["extra"]["port"], 8443)
        self.assertEqual(obs.services, [])
        self.assertEqual(obs.findings, [])
        self.assertEqual(len(obs.dead_letter), 1)


class TestJsluice(unittest.TestCase):
    STDOUT = (
        '{"url":"https://shop.invalid/api/users"}\n'
        '{"url":"/static/app.js"}\n'
        '{"url":"EXPR:location.href"}\n'
        "not json\n"
    )

    def test_relative_urls_resolve_against_script_url(self):
        obs = parse("jsluice", self.STDOUT,
                    action={"url": "https://shop.invalid/page"})
        self.assertEqual(len(obs.assets), 2)
        self.assertEqual(obs.assets[0]["value"],
                         "https://shop.invalid/api/users")
        self.assertEqual(obs.assets[1]["value"],
                         "https://shop.invalid/static/app.js")
        self.assertEqual(len(obs.dead_letter), 2)


class TestTrufflehog(unittest.TestCase):
    STDOUT = (
        '{"DetectorName":"Github","Verified":false,"Raw":"ghp_secretsecret1234",'
        '"SourceMetadata":{"Data":{"Filesystem":{"file":"/tmp/x","line":3}}},'
        '"DecoderName":"PLAIN"}\n'
        '{"DetectorName":"Github","Verified":false,"Raw":"ghp_secretsecret1234",'
        '"SourceMetadata":{"Data":{"Filesystem":{"file":"/tmp/x","line":3}}},'
        '"DecoderName":"ESCAPED_UNICODE"}\n'
        "{broken json\n"
    )

    def test_secrets_are_fingerprinted_and_deduplicated(self):
        obs = parse("trufflehog", self.STDOUT)
        self.assertEqual(len(obs.findings), 1)
        finding = obs.findings[0]
        self.assertEqual(finding["class"], "secret.leak")
        self.assertEqual(finding["url"], "")
        self.assertEqual(finding["extra"]["detector_name"], "Github")
        self.assertEqual(finding["extra"]["source_file"], "/tmp/x")
        self.assertEqual(finding["extra"]["source_line"], 3)
        self.assertEqual(len(finding["extra"]["fingerprint"]), 8)
        self.assertNotIn("ghp_secretsecret1234", str(obs))
        self.assertEqual(len(obs.dead_letter), 1)
        self.assertNotIn("ghp_secretsecret1234", str(obs.dead_letter))

    def test_verified_secret_is_critical(self):
        stdout = ('{"DetectorName":"AWS","Verified":true,"Raw":"AKIAABCDEFGHIJKLMNOP",'
                  '"SourceMetadata":{"Data":{"Filesystem":{"file":"/tmp/y",'
                  '"line":1}}}}\n')
        obs = parse("trufflehog", stdout)
        self.assertEqual(obs.findings[0]["severity"], "critical")


class TestGitDumper(unittest.TestCase):
    def test_successful_dump_summary(self):
        stdout = (
            "[-] Testing https://shop.invalid/.git/HEAD [200]\n"
            "[-] Fetching https://shop.invalid/.git/config [200]\n"
            "[-] Fetching https://shop.invalid/.git/HEAD [200]\n"
            "[-] Sanitizing .git/config\n"
            "[-] Running git checkout .\n"
        )
        obs = parse("git_dumper", stdout,
                    stderr="Updated 2 paths from the index\n")
        self.assertEqual(obs.assets, [])
        self.assertEqual(obs.findings, [])
        self.assertIn("working tree restored", obs.summary)
        self.assertIn("2 object(s)", obs.summary)
        self.assertEqual(obs.dead_letter, [])

    def test_missing_repository_is_not_a_silent_zero(self):
        obs = parse("git_dumper",
                    "[-] Testing https://shop.invalid/.git/HEAD [404]\n")
        self.assertIn("0 objects fetched", obs.summary)
        self.assertIn("404", obs.summary)

    def test_hyphenated_alias_resolves(self):
        self.assertIsNotNone(get("git-dumper"))


class TestJwtTool(unittest.TestCase):
    @staticmethod
    def _token(header, payload, signature=""):
        def encode(value):
            raw = json.dumps(value, separators=(",", ":")).encode()
            return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
        return f"{encode(header)}.{encode(payload)}.{signature}"

    def test_alg_none_variants_land_in_context(self):
        token = self._token({"alg": "none", "typ": "JWT"}, {"sub": "1"})
        stdout = "\n".join([token, token, token, token]) + "\n"
        obs = parse("jwt_tool", stdout,
                    action={"cmd": f"jwt_tool {token} -X a -b"})
        self.assertEqual(len(obs.context.get("tampered", "")), len(token))
        self.assertEqual(obs.dead_letter, [])

    def test_jwk_injection_mode(self):
        token = self._token({"alg": "RS256", "jwk": {"kty": "RSA"}},
                            {"sub": "1"}, "signature")
        obs = parse("jwt_tool", token + "\n",
                    action={"cmd": f"jwt_tool {token} -X i"})
        self.assertNotIn("tampered", obs.context)
        self.assertEqual(obs.dead_letter, [])

    def test_unsupported_invocation_is_dead_lettered(self):
        obs = parse("jwt_tool", "garbage\n", action={"cmd": "jwt_tool x"})
        self.assertEqual(len(obs.dead_letter), 1)


class TestWhois(unittest.TestCase):
    STDOUT = (
        "% IANA preamble\n"
        "Domain Name: SHOP.INVALID\n"
        "Registrar: Example Registrar\n"
        "Creation Date: 2020-01-01\n"
        "Registry Expiry Date: 2030-01-01\n"
        "Name Server: NS1.EXAMPLE.INVALID\n"
        "Name Server: NS2.EXAMPLE.INVALID\n"
        "Domain Status: clientTransferProhibited\n"
        "Registrant Organization: Example Org\n"
        "Registrant Country: US\n"
        ">>> Last update of whois database: 2026-01-01 <<<\n"
    )

    def test_registration_record_is_one_url_less_finding(self):
        obs = parse("whois", self.STDOUT, action={"domain": "shop.invalid"})
        self.assertEqual(len(obs.findings), 1)
        finding = obs.findings[0]
        self.assertEqual(finding["class"], "fingerprint")
        self.assertEqual(finding["url"], "")
        self.assertEqual(finding["extra"]["domain"], "shop.invalid")
        self.assertEqual(finding["extra"]["registrar"], "Example Registrar")
        self.assertEqual(len(finding["extra"]["name_servers"]), 2)
        self.assertEqual(obs.assets, [])
        self.assertEqual(obs.dead_letter, [])

    def test_unknown_field_is_dead_lettered(self):
        obs = parse("whois", "Domain Name: SHOP.INVALID\nFoo Bar: baz\n")
        self.assertEqual(len(obs.dead_letter), 1)

    def test_no_match_is_a_clean_negative(self):
        obs = parse("whois", 'No match for "SHOP.INVALID".\n')
        self.assertIn("no match", obs.summary)
        self.assertEqual(obs.findings, [])


class TestEnum4Linux(unittest.TestCase):
    STDOUT = (
        "ENUM4LINUX - next generation (v1.3.10)\n"
        "[+] Server allows authentication via username '' and password ''\n"
        "[+] Found user 'alice' (RID 1001)\n"
        "[+] Found domain group 'Domain Admins' (RID 512)\n"
        "[+] Found share: IPC$\n"
        "[+] After merging OS information we have the following result:\n"
        "Completed after 1.23 seconds\n"
    )

    def test_disclosure_categories_become_findings(self):
        obs = parse("enum4linux", self.STDOUT, action={"host": "192.0.2.10"})
        self.assertEqual(len(obs.findings), 4)
        disclosures = {finding["extra"]["disclosure"]
                       for finding in obs.findings}
        self.assertEqual(disclosures,
                         {"null_session", "users", "shares", "os_info"})
        users = next(f for f in obs.findings if f["extra"]["disclosure"] == "users")
        self.assertEqual(users["extra"]["names"], ["alice"])
        self.assertEqual(users["extra"]["groups"], ["Domain Admins"])
        shares = next(f for f in obs.findings
                      if f["extra"]["disclosure"] == "shares")
        self.assertEqual(shares["extra"]["names"], ["IPC$"])
        self.assertEqual(obs.assets, [])
        self.assertEqual(obs.services, [])
        self.assertEqual(obs.dead_letter, [])

    def test_unknown_datum_is_dead_lettered(self):
        obs = parse("enum4linux", "[+] Something this parser never saw\n")
        self.assertEqual(len(obs.dead_letter), 1)

    def test_result_block_continuations_are_not_dead_letters(self):
        stdout = (
            "[+] Found user 'alice' (RID 1002)\n"
            "[+] After merging user results we have 2 user(s) total:\n"
            "1002:\n"
            "  username: alice\n"
            "[+] Found 2 (new) share(s) in total\n"
            "[+] SMBv2 is supported\n"
            "[+] 192.0.2.5 (Windows 6.1) (Samba 4.9.5-Ubuntu)\n"
        )
        obs = parse("enum4linux", stdout, action={"host": "192.0.2.5"})
        self.assertEqual(obs.dead_letter, [])
        disclosures = {finding["extra"]["disclosure"]
                       for finding in obs.findings}
        self.assertIn("os_info", disclosures)
        self.assertIn("users", disclosures)


class TestH2csmuggler(unittest.TestCase):
    def test_success_is_one_smuggling_finding(self):
        stdout = (
            "[INFO] h2c stream established successfully.\n"
            "[INFO] Success! https://shop.invalid/ can be used for tunneling\n"
        )
        obs = parse("h2csmuggler", stdout)
        self.assertEqual(len(obs.findings), 1)
        self.assertEqual(obs.findings[0]["class"], "smuggling.h2")
        self.assertEqual(obs.findings[0]["url"], "https://shop.invalid/")

    def test_refused_upgrade_is_a_clean_negative(self):
        obs = parse("h2csmuggler",
                    "[INFO] Failed to upgrade: https://shop.invalid/\n")
        self.assertEqual(obs.findings, [])
        self.assertIn("refused", obs.summary)

    def test_traceback_is_dead_lettered(self):
        obs = parse("h2csmuggler", "",
                    stderr="Traceback (most recent call last):\n"
                           "ConnectionRefusedError: [Errno 111]\n")
        self.assertEqual(obs.findings, [])
        self.assertEqual(len(obs.dead_letter), 1)


class TestDnsrecon(unittest.TestCase):
    STDOUT = (
        "2026-10-16T09:10:00.000000+0000 INFO Starting enumeration for "
        "domain: shop.invalid\n"
        "2026-10-16T09:10:00.000000+0000 INFO \tA shop.invalid 192.0.2.10\n"
        "2026-10-16T09:10:00.000000+0000 INFO \tNS ns1.shop.invalid "
        "192.0.2.53\n"
        "2026-10-16T09:10:00.000000+0000 INFO \tNS ns.provider.invalid "
        "192.0.2.54\n"
        "2026-10-16T09:10:00.000000+0000 INFO \tMX mail.shop.invalid "
        "192.0.2.25\n"
        "2026-10-16T09:10:00.000000+0000 INFO \tTXT shop.invalid v=spf1 -all\n"
        "2026-10-16T09:10:00.000000+0000 INFO Trying NS server 192.0.2.53\n"
        "2026-10-16T09:10:00.000000+0000 INFO Zone Transfer was successful!!\n"
        "garbage\n"
    )

    def test_records_and_zone_transfer(self):
        obs = parse("dnsrecon", self.STDOUT,
                    action={"domain": "shop.invalid"})
        values = {asset["value"] for asset in obs.assets}
        self.assertEqual(values,
                         {"shop.invalid", "ns1.shop.invalid", "mail.shop.invalid"})
        self.assertEqual(len(obs.findings), 1)
        self.assertEqual(obs.findings[0]["class"],
                         "info_disclosure.dns_zone_transfer")
        self.assertEqual(obs.findings[0]["extra"]["ns_server"], "192.0.2.53")
        self.assertEqual(len(obs.dead_letter), 1)


class TestGraphw00f(unittest.TestCase):
    STDOUT = (
        "[*] Checking https://shop.invalid/graphql\n"
        "[!] Found GraphQL at https://shop.invalid/graphql\n"
        "[*] Attempting to fingerprint...\n"
        "[*] Discovered GraphQL Engine: (graphql-go)\n"
        "[!] Attack Surface Matrix: https://example.invalid/matrix\n"
        "[!] Technologies: Go\n"
        "[!] Homepage: https://github.com/graphql-go/graphql\n"
        "[*] Completed.\n"
    )

    def test_endpoint_and_engine_become_one_finding(self):
        obs = parse("graphw00f", self.STDOUT,
                    action={"url": "https://shop.invalid/graphql"})
        self.assertEqual(len(obs.findings), 1)
        finding = obs.findings[0]
        self.assertEqual(finding["class"], "fingerprint.graphql")
        self.assertEqual(finding["url"], "https://shop.invalid/graphql")
        self.assertEqual(finding["extra"]["engine"], "graphql-go")
        self.assertEqual(finding["extra"]["technologies"], ["Go"])
        self.assertEqual(obs.assets, [])

    def test_negative_verdict_is_not_a_finding(self):
        obs = parse("graphw00f", "[x] Could not find GraphQL anywhere.\n")
        self.assertEqual(obs.findings, [])
        self.assertIn("not detected", obs.summary)


class TestCurl(unittest.TestCase):
    def test_robots_lists_canary_paths_and_delay(self):
        stdout = (
            "User-agent: *\n"
            "Disallow: /admin/\n"
            "Disallow: /backup/\n"
            "Disallow: /ad%6din/\n"
            "Disallow: /public/\n"
            "Crawl-delay: 5\n"
        )
        obs = parse("curl", stdout,
                    action={"url": "https://shop.invalid/robots.txt"})
        self.assertEqual(len(obs.assets), 1)
        extra = obs.assets[0]["extra"]
        self.assertEqual(obs.assets[0]["value"], "https://shop.invalid")
        self.assertIn("/admin/", extra["canary_paths"])
        self.assertIn("/backup/", extra["canary_paths"])
        self.assertIn("/ad%6din/", extra["canary_paths"])
        self.assertEqual(extra["crawl_delay"], 5.0)

    def test_ssti_arithmetic_sentinel(self):
        obs = parse("curl", "hello 1787569 world\n",
                    action={"cmd": "curl 'https://shop.invalid/?n={{1337*1337}}'",
                            "url": "https://shop.invalid/?n={{1337*1337}}"})
        self.assertEqual(len(obs.findings), 1)
        self.assertEqual(obs.findings[0]["class"], "ssti.suspected")
        self.assertEqual(obs.findings[0]["extra"]["ssti_product"], "1787569")
        self.assertEqual(obs.dead_letter, [])

    def test_command_injection_marker(self):
        obs = parse("curl", "1792921\n",
                    action={"cmd": "curl 'https://shop.invalid/?c=;echo $((1339*1339))'",
                            "url": "https://shop.invalid/?c=;echo $((1339*1339))"})
        self.assertEqual(len(obs.findings), 1)
        self.assertEqual(obs.findings[0]["class"], "rce")
        self.assertEqual(obs.dead_letter, [])

    def test_cors_credentialed_reflection(self):
        stdout = (
            "HTTP/1.1 200 OK\n"
            "Access-Control-Allow-Origin: https://cors-probe.invalid\n"
            "Access-Control-Allow-Credentials: true\n"
            "\n"
            "ok\n"
        )
        obs = parse("curl", stdout,
                    action={"cmd": "curl -H 'Origin: https://cors-probe.invalid' "
                                   "https://shop.invalid/api",
                            "url": "https://shop.invalid/api"})
        self.assertEqual(len(obs.findings), 1)
        self.assertEqual(obs.findings[0]["class"], "misconfig.cors")
        self.assertEqual(obs.findings[0]["extra"]["cors_origin"],
                         "https://cors-probe.invalid")

    def test_crlf_split_header(self):
        stdout = (
            "HTTP/1.1 200 OK\n"
            "X-Crlf-Split-Marker: crlf-split-sentinel\n"
            "\n"
            "ok\n"
        )
        obs = parse("curl", stdout,
                    action={"cmd": "curl 'https://shop.invalid/?next=%0d%0a"
                                   "X-Crlf-Split-Marker'",
                            "url": "https://shop.invalid/?next=%0d%0a"
                                   "X-Crlf-Split-Marker"})
        self.assertEqual(len(obs.findings), 1)
        self.assertEqual(obs.findings[0]["class"], "crlf.injection")

    def test_imds_listing_through_ssrf(self):
        stdout = "ami-id\nhostname\niam\ninstance-id\n"
        obs = parse("curl", stdout,
                    action={"cmd": "curl '{ssrf_url}/latest/meta-data/'",
                            "url": "https://shop.invalid/fetch?url=http://169.254.169.254/"})
        self.assertEqual(len(obs.findings), 1)
        self.assertEqual(obs.findings[0]["class"], "ssrf.cloud_imds")
        self.assertEqual(obs.dead_letter, [])

    def test_csrf_unprotected_state_changing_form(self):
        stdout = (
            "HTTP/1.1 200 OK\n"
            "Set-Cookie: sid=1; SameSite=None\n"
            "Content-Type: text/html\n"
            "\n"
            '<html><body><form method="POST" action="/transfer">'
            '<input name="amount"></form></body></html>\n'
        )
        obs = parse("curl", stdout,
                    action={"cmd": "curl -H 'X-Form-Protection-Audit: "
                                   "passive-form-audit' https://shop.invalid/",
                            "url": "https://shop.invalid/"})
        self.assertEqual(len(obs.findings), 1)
        self.assertEqual(obs.findings[0]["class"], "misconfig.csrf")

    def test_unstructured_curl_is_dead_lettered(self):
        obs = parse("curl", "<html>hello</html>\n")
        self.assertEqual(obs.findings, [])
        self.assertEqual(len(obs.dead_letter), 1)
        self.assertIn("no structured parser", obs.summary)


REQUIRED_TOOLS = (
    "httpx", "nmap", "nuclei", "ffuf", "feroxbuster", "whatweb", "nikto",
    "wpscan", "sqlmap", "dalfox", "katana", "subfinder", "naabu", "masscan",
    "curl", "lines", "arjun", "kr", "graphw00f", "jsluice", "trufflehog",
    "git_dumper", "jwt_tool", "dnsx", "gau", "uncover", "whois",
    "enum4linux", "h2csmuggler", "dnsrecon",
)


class TestRegistryCoverage(unittest.TestCase):
    def test_every_required_tool_has_a_parser(self):
        missing = [tool for tool in REQUIRED_TOOLS if get(tool) is None]
        self.assertEqual(missing, [])

    def test_every_parser_tolerates_malformed_input(self):
        garbage = "\x00garbage\n{{{\n]not json[\n"
        for tool in REQUIRED_TOOLS:
            with self.subTest(tool=tool):
                obs = parse(tool, garbage, stderr="stderr noise\n",
                            action={"url": "https://shop.invalid/x",
                                    "cmd": "tool --x"})
                self.assertIsInstance(obs, ParsedObservation)
                self.assertEqual(obs.tool, tool)
                self.assertIsInstance(obs.assets, list)
                self.assertIsInstance(obs.findings, list)
                self.assertIsInstance(obs.services, list)
                self.assertIsInstance(obs.dead_letter, list)
                self.assertIsInstance(obs.context, dict)

    def test_line_oriented_tools_dead_letter_unreadable_text(self):
        for tool in REQUIRED_TOOLS:
            with self.subTest(tool=tool):
                obs = parse(tool, "garbage\n")
                self.assertGreater(len(obs.dead_letter), 0)

    def test_finding_asset_and_service_shapes(self):
        finding = parse("nuclei", '{"template-id":"xss","info":{"severity":'
                                  '"high"},"matched-at":"https://shop.invalid"}\n'
                        ).findings[0]
        self.assertEqual(set(finding), {
            "class", "title", "url", "param", "severity", "detector",
            "evidence", "extra",
        })
        asset = parse("httpx", "https://shop.invalid [200]\n").assets[0]
        self.assertEqual(set(asset), {"kind", "value", "extra"})
        self.assertIn(asset["kind"], {"url", "host", "service"})
        service = parse("nmap", TestNmap.XML).services[0]
        self.assertEqual(set(service), {
            "port", "protocol", "service_name", "product", "version", "banner",
        })


if __name__ == "__main__":
    unittest.main()
