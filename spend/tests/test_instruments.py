"""The spend hydra manifest: the kernel-side action contract."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MANIFEST = ROOT / "instruments" / "spend-hydra.json"
RULES_DIR = ROOT / "rules" / "spend"


class SpendHydraManifestTests(unittest.TestCase):
    def setUp(self):
        self.doc = json.loads(MANIFEST.read_text(encoding="utf-8"))

    def test_manifest_is_a_credential_write_instrument(self):
        self.assertEqual(self.doc["name"], "spend-hydra")
        self.assertEqual(self.doc["kinds"], ["credential"])
        self.assertEqual(self.doc["reversibility"], "write")
        self.assertTrue(self.doc["prefers_lane"])
        self.assertTrue(self.doc["requires_port"])

    def test_manifest_declares_the_eight_planned_services(self):
        self.assertEqual(
            self.doc["params"]["service"]["values"],
            ["http-get", "https-get", "ssh", "ftp", "rdp", "smtp", "pop3", "imap"],
        )
        self.assertTrue(self.doc["params"]["service"]["required"])

    def test_every_rule_service_is_served_by_the_manifest(self):
        services = set(self.doc["params"]["service"]["values"])
        for path in RULES_DIR.glob("*.json"):
            rule = json.loads(path.read_text(encoding="utf-8"))
            self.assertIn(rule["match"]["service"], services, path.name)

    def test_manifest_pins_the_typed_hydra_parameters(self):
        params = self.doc["params"]
        self.assertEqual(params["userlist"]["kind"], "string")
        self.assertTrue(params["userlist"]["required"])
        self.assertEqual(params["passlist"]["kind"], "string")
        self.assertTrue(params["passlist"]["required"])
        self.assertEqual(params["tasks"]["kind"], "int")
        self.assertEqual((params["tasks"]["min"], params["tasks"]["max"]), (1, 64))
        self.assertTrue(params["tasks"]["required"])
        self.assertEqual(params["stop_first"]["kind"], "bool")
        self.assertEqual(params["stop_first"]["flag"], "-f")
        self.assertTrue(params["stop_first"]["required"])

    def test_argv_is_a_closed_template_matching_render_hydra(self):
        argv = self.doc["argv"]
        self.assertIsInstance(argv, list)
        self.assertTrue(all(isinstance(token, str) and token for token in argv))
        self.assertEqual(argv[0], "hydra")
        self.assertEqual(argv[-1], "{service}")
        self.assertIn("{target}", argv)
        self.assertIn("{port}", argv)
        self.assertIn("{userlist}", argv)
        self.assertIn("{passlist}", argv)
        self.assertIn("{tasks}", argv)
        self.assertIn("{stop_first}", argv)
        # No -V: verbose attempt lines print every attempted password, and the
        # evidence store keeps raw stdout. The parser reads hits and [ERROR]
        # lockout lines from the default output instead.
        self.assertNotIn("-V", argv)
        self.assertIn("-L", argv)
        self.assertIn("-P", argv)
        self.assertIn("-s", argv)
        # Every placeholder is either a built-in target token or a declared
        # parameter; an undeclared placeholder is a manifest load error.
        builtins = {"target", "url", "port"}
        declared = set(self.doc["params"])
        for token in argv:
            if token.startswith("{") and token.endswith("}"):
                name = token[1:-1]
                self.assertTrue(name in builtins or name in declared, token)


if __name__ == "__main__":
    unittest.main()
