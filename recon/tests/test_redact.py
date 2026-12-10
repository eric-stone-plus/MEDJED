"""Redaction tests: persisted state must not carry raw credential material.

The engine stores digests and summaries, never raw stdout/stderr. These tests
pin the remaining string-level guarantees for facts, findings and events.
"""

from __future__ import annotations

import json
import unittest

from medjed_recon import redact
from medjed_recon.models import Asset, Finding, RunState


class RedactionTests(unittest.TestCase):
    def test_auth_headers_and_bearer_tokens_are_replaced(self) -> None:
        text = redact.text(
            "Authorization: Bearer abc.def.ghi\nCookie: sid=secret\nX-Api-Key: k"
        )
        self.assertNotIn("abc.def.ghi", text)
        self.assertNotIn("sid=secret", text)
        self.assertNotIn("k", text.split("X-Api-Key:")[1])
        self.assertIn("<redacted>", text)

    def test_url_userinfo_and_secret_query_values_are_replaced(self) -> None:
        text = redact.text(
            "http://user:pass@target.test/login?token=abc123&next=/home"
        )
        self.assertNotIn("user:pass", text)
        self.assertNotIn("abc123", text)
        self.assertIn("next=/home", text)

    def test_redact_url_with_userinfo_still_redacts_query_secrets(self) -> None:
        out = redact.url("http://user:pass@target.test/?token=SUPERSECRET")
        self.assertNotIn("user:pass", out)
        self.assertNotIn("SUPERSECRET", out)
        self.assertIn("<redacted>", out)

    def test_a_bare_target_jwt_survives_for_the_chain_but_not_in_text(self) -> None:
        token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln"
        facts = redact.facts({"token": token})
        self.assertEqual(facts["token"], token)
        # Reports and events still redact it.
        self.assertNotIn(token, redact.text(token))

    def test_a_secret_keyed_fact_becomes_a_digest_not_the_value(self) -> None:
        facts = redact.facts(
            {
                "password": "hunter2",
                "headers": "Authorization: Bearer abc.def.ghi",
                "url": "https://target.test/?api_key=abc123",
                "status": 200,
            }
        )
        self.assertNotIn("hunter2", str(facts))
        self.assertNotIn("abc.def.ghi", str(facts))
        self.assertNotIn("abc123", str(facts))
        self.assertEqual(facts["status"], 200)
        self.assertTrue(facts["password"].startswith("<redacted:"))

    def test_each_url_query_secret_name_is_replaced(self) -> None:
        names = (
            "sig",
            "signature",
            "x-amz-signature",
            "x-amz-credential",
            "x-amz-security-token",
            "key",
            "code",
            "auth_token",
            "id_token",
        )
        for name in names:
            with self.subTest(name=name):
                text = redact.text(
                    f"https://target.test/p?{name}=LEAKME&next=/home"
                )
                self.assertNotIn("LEAKME", text)
                self.assertIn("next=/home", text)

    def test_a_fragment_secret_is_replaced(self) -> None:
        text = redact.text("https://target.test/callback#access_token=LEAKME")
        self.assertNotIn("LEAKME", text)
        self.assertIn("#access_token=<redacted>", text)

    def test_asset_and_state_persist_redacted_targets(self) -> None:
        asset = Asset(
            id="asset-secret",
            kind="url",
            value="https://target.test/p?sig=LEAKME",
            host="target.test",
            scheme="https",
            port=443,
            path="/p?sig=LEAKME",
        )
        state = RunState(
            engagement="e",
            target="https://target.test/cb#access_token=LEAKME2",
            target_digest=redact.target_digest(
                "https://target.test/cb#access_token=LEAKME2"
            ),
            assets=[asset],
        )

        asset_data = asset.to_dict()
        state_data = state.to_dict()
        self.assertNotIn("LEAKME", json.dumps(asset_data))
        self.assertNotIn("LEAKME2", json.dumps(state_data))
        self.assertEqual(
            state_data["target_digest"],
            redact.target_digest("https://target.test/cb#access_token=LEAKME2"),
        )
        loaded = RunState.from_dict(state_data)
        self.assertNotIn("LEAKME2", loaded.target)
        self.assertEqual(loaded.target_digest, state.target_digest)

    def test_finding_signals_and_evidence_are_redacted(self) -> None:
        finding = Finding(
            id="finding-secret",
            asset_id="asset-secret",
            cls="info_disclosure",
            title="Leak",
            url="https://target.test/p?sig=LEAKME",
            param="sig",
            severity="medium",
            signals=[{"url": "https://target.test/p?sig=LEAKME", "sig": "SIGSECRET"}],
            evidence=[
                {
                    "digest": "d",
                    "excerpt": "https://target.test/cb#access_token=LEAKME2",
                    "note": "",
                }
            ],
        )
        data = finding.to_dict()
        serialized = json.dumps(data)
        self.assertNotIn("LEAKME", serialized)
        self.assertNotIn("LEAKME2", serialized)
        self.assertNotIn("SIGSECRET", serialized)

    def test_a_jwt_in_a_finding_signal_is_not_preserved(self) -> None:
        token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln"
        finding = Finding(
            id="finding-jwt",
            asset_id="asset-secret",
            cls="auth.jwt",
            title="JWT",
            url="https://target.test/",
            severity="info",
            signals=[{"token": token}],
            evidence=[{"digest": "d", "excerpt": token, "note": ""}],
        )
        serialized = json.dumps(finding.to_dict())
        self.assertNotIn(token, serialized)

    def test_a_placeholder_is_unusable(self) -> None:
        self.assertTrue(redact.unusable("<domain>"))
        self.assertTrue(redact.unusable("  "))
        self.assertTrue(redact.unusable(None))
        self.assertFalse(redact.unusable("target.test"))
        self.assertFalse(redact.unusable(443))


if __name__ == "__main__":
    unittest.main()
