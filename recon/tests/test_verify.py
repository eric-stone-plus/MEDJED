"""Validator tests: each oracle must be positive and conservative.

A validator is only as good as its marker. These tests pin the marker for every
supported class and prove that a finding which cannot be expressed yields
``None`` instead of an invented instrument or parameter.
"""

from __future__ import annotations

import unittest

from medjed_recon import verify
from medjed_recon.models import Finding


class ValidatorTests(unittest.TestCase):
    def finding(self, cls: str, url: str, param: str = "") -> Finding:
        return Finding(
            id="finding-1",
            cls=cls,
            title=cls,
            url=url,
            param=param,
            severity="high",
            detector="test",
        )

    def test_lfi_validator_is_conservative(self) -> None:
        validator = verify.lfi_validator(
            self.finding("lfi.suspected", "http://target.test/download?file=x", "file")
        )
        self.assertIsNotNone(validator)
        assert validator is not None
        self.assertEqual(validator.action["instrument"], "recon-curl")
        self.assertEqual(validator.marker, "root:x:0:0:")
        self.assertIn("file=", validator.action["params"]["data"])
        self.assertTrue(validator.judge("root:x:0:0:root:/root:/bin/bash", ""))
        self.assertFalse(validator.judge("", ""))
        self.assertFalse(validator.judge("welcome", ""))

    def test_ssti_validator_requires_the_product(self) -> None:
        validator = verify.ssti_validator(
            self.finding("ssti.suspected", "http://target.test/?q=1", "q")
        )
        self.assertIsNotNone(validator)
        assert validator is not None
        self.assertEqual(validator.marker, "1787569")
        self.assertIn("1337*1337", validator.action["params"]["data"])
        self.assertTrue(validator.judge("product 1787569", ""))
        self.assertFalse(validator.judge("49", ""))

    def test_sqli_validator_uses_the_declared_sqlmap_instrument(self) -> None:
        validator = verify.sqli_validator(
            self.finding("sqli", "http://target.test/item?id=1", "id")
        )
        self.assertIsNotNone(validator)
        assert validator is not None
        self.assertEqual(validator.action["instrument"], "recon-sqlmap")
        self.assertEqual(validator.marker, "is vulnerable")
        self.assertTrue(validator.judge("GET parameter 'id' is vulnerable", ""))
        self.assertFalse(validator.judge("[INFO] testing connection", ""))

    def test_xss_validator_requires_a_confirmation_marker(self) -> None:
        validator = verify.xss_validator(
            self.finding("xss", "http://target.test/search?q=1", "q")
        )
        self.assertIsNotNone(validator)
        assert validator is not None
        self.assertEqual(validator.action["instrument"], "recon-dalfox")
        self.assertEqual(validator.marker, "[V]")
        self.assertTrue(validator.judge("[V] reflected payload", ""))
        self.assertFalse(validator.judge("reflected payload", ""))

    def test_replay_validator_uses_a_distinctive_url_marker(self) -> None:
        validator = verify.replay_validator(
            self.finding("reflection", "http://target.test/?probe=medjed1234")
        )
        self.assertIsNotNone(validator)
        assert validator is not None
        self.assertEqual(validator.marker, "medjed1234")
        self.assertTrue(validator.judge("echo medjed1234", ""))
        self.assertFalse(validator.judge("echo", ""))

    def test_validator_for_returns_none_when_the_check_cannot_be_expressed(self) -> None:
        self.assertIsNone(
            verify.validator_for(self.finding("info.disclosure", "http://target.test/"))
        )
        self.assertIsNone(
            verify.lfi_validator(self.finding("lfi", "http://target.test/"))
        )

    def test_target_from_url_refuses_non_http_and_credentials(self) -> None:
        self.assertIsNone(verify.target_from_url("ftp://target.test/file"))
        self.assertIsNone(verify.target_from_url("http://user:pass@target.test/"))
        target = verify.target_from_url("http://target.test:8080/a?b=1")
        self.assertEqual(
            target,
            {
                "host": "target.test",
                "ip": "",
                "port": 8080,
                "scheme": "http",
                "path": "/a?b=1",
            },
        )


if __name__ == "__main__":
    unittest.main()
