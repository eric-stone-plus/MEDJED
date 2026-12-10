"""Corpus lookup tests.

The corpus is facts plus pointers. Every hit must name the source path it came
from, verbatim, so a caller can read the document without guessing where the
index was generated.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from medjed_intel.corpus import (
    MAX_INDEX_DEPTH,
    MAX_INDEX_LINE_BYTES,
    Corpus,
    CorpusError,
    default_corpus_dir,
    slug,
)

from .support import env, write_corpus


class CorpusTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="medjed-corpus-test-")
        self.root = write_corpus(Path(self.tmp.name))
        self.corpus = Corpus(self.root)

    def tearDown(self):
        self.tmp.cleanup()

    def test_cve_lookup_is_case_insensitive_and_primary_first(self):
        rows = self.corpus.cves("cve-2024-0001")

        self.assertEqual(2, len(rows))
        self.assertTrue(rows[0]["primary"])
        self.assertEqual("CVE/2024/example-widget.md", rows[0]["source"])
        self.assertFalse(rows[1]["primary"])

    def test_product_lookup_matches_only_the_product_field(self):
        rows = self.corpus.products("widget")

        self.assertEqual(1, len(rows))
        self.assertEqual("Example Widget", rows[0]["product"])
        self.assertEqual("CVE/2024/example-widget.md", rows[0]["source"])

    def test_product_lookup_prefers_primary_rows(self):
        with tempfile.TemporaryDirectory(prefix="medjed-corpus-primary-") as tmp:
            root = Path(tmp)
            rows = [
                {
                    "cve": "CVE-2024-0002",
                    "title": "cross reference",
                    "product": "Example Widget",
                    "primary": False,
                    "source": "CVE/cross.md",
                },
                {
                    "cve": "CVE-2024-0001",
                    "title": "primary advisory",
                    "product": "Example Widget",
                    "primary": True,
                    "source": "CVE/primary.md",
                },
            ]
            with open(root / "cve-index.jsonl", "w", encoding="utf-8") as handle:
                for row in rows:
                    handle.write(json.dumps(row) + "\n")
            corpus = Corpus(root)

        found = corpus.products("widget")
        self.assertEqual("CVE-2024-0001", found[0]["cve"])

    def test_title_lookup_matches_advisory_titles(self):
        rows = self.corpus.titles("remote code")

        self.assertEqual(1, len(rows))
        self.assertEqual("CVE-2024-0001", rows[0]["cve"])

    def test_poc_lookup_matches_title_category_and_cve(self):
        by_title = self.corpus.pocs("Example Widget")
        by_category = self.corpus.pocs("Network")
        by_cve = self.corpus.pocs("cve-2023-1111")

        self.assertEqual("Awesome-POC/Web/example-widget.md", by_title[0]["source"])
        self.assertEqual("Awesome-POC/Network/fortinet.md", by_category[0]["source"])
        self.assertEqual("Awesome-POC/Network/fortinet.md", by_cve[0]["source"])

    def test_fingerprint_lookup_matches_the_fofa_query(self):
        rows = self.corpus.fingerprints("example widget")

        self.assertEqual(1, len(rows))
        self.assertEqual('app="Example Widget"', rows[0]["fofa_query"])

    def test_technique_lookup_matches_name_and_title(self):
        rows = self.corpus.techniques("command")

        self.assertEqual(1, len(rows))
        self.assertEqual("Command Injection", rows[0]["name"])
        self.assertEqual("PayloadsAllTheThings/Command Injection", rows[0]["source"])

    def test_law_lookup_matches_title_and_url(self):
        by_title = self.corpus.laws("data security")
        by_url = self.corpus.laws("example.test/standard")

        self.assertEqual("https://example.test/standard", by_title[0]["url"])
        self.assertEqual("Data Security Standard", by_url[0]["title"])

    def test_lookup_unifies_every_kind(self):
        hits = self.corpus.lookup("CVE-2024-0001")

        kinds = [hit["kind"] for hit in hits]
        self.assertIn("cve", kinds)
        self.assertIn("poc", kinds)
        self.assertEqual("CVE/2024/example-widget.md", hits[0]["source"])

    def test_lookup_matches_products_and_titles(self):
        hits = self.corpus.lookup("Example Widget")

        cve_hits = [hit for hit in hits if hit["kind"] == "cve"]
        self.assertTrue(cve_hits)
        self.assertEqual("CVE/2024/example-widget.md", cve_hits[0]["source"])

    def test_lookup_respects_the_limit(self):
        hits = self.corpus.lookup("Example Widget", limit=1)

        self.assertEqual(1, len(hits))

    def test_source_paths_are_returned_verbatim(self):
        row = self.corpus.cves("CVE-2023-1111")[0]

        self.assertEqual("CVE/2023/fortinet.md", row["source"])
        self.assertNotIn(str(self.root), row["source"])

    def test_missing_index_files_are_empty_not_an_error(self):
        with tempfile.TemporaryDirectory(prefix="medjed-corpus-empty-") as empty:
            corpus = Corpus(empty)

        self.assertEqual({"cve": 0, "poc": 0, "techniques": 0, "laws": 0}, corpus.stats())
        self.assertEqual([], corpus.cves("CVE-2024-0001"))

    def test_malformed_line_names_the_file_and_line(self):
        path = self.root / "cve-index.jsonl"
        with open(path, "a", encoding="utf-8") as handle:
            handle.write('{"cve": "CVE-2024-9999"\n')

        with self.assertRaises(CorpusError) as caught:
            Corpus(self.root)

        self.assertIn("cve-index.jsonl:4", str(caught.exception))

    def test_body_reads_the_vendored_page(self):
        body = self.corpus.body("Command Injection")

        self.assertIn("A vendored page.", body)

    def test_body_of_unknown_technique_raises(self):
        with self.assertRaises(CorpusError):
            self.corpus.body("No Such Technique")

    def test_slug_matches_the_go_rule(self):
        self.assertEqual("command-injection", slug("Command Injection"))
        self.assertEqual("aws-amazon-bucket-s3", slug("AWS Amazon Bucket S3"))
        self.assertEqual("api-key-leaks", slug("API Key Leaks"))

    def test_stats_and_manifest(self):
        self.assertEqual(
            {"cve": 3, "poc": 3, "techniques": 2, "laws": 2}, self.corpus.stats()
        )
        self.assertEqual("1", self.corpus.manifest["version"])

    def test_default_corpus_dir_prefers_the_environment(self):
        with env(MEDJED_CORPUS=str(self.root), MEDJED_ROOT=None):
            self.assertEqual(str(self.root), default_corpus_dir())

    def test_manifest_malformed_is_an_error(self):
        (self.root / "manifest.json").write_text("{not json", encoding="utf-8")

        with self.assertRaises(CorpusError):
            Corpus(self.root)

    def test_row_nested_past_the_depth_limit_is_rejected(self):
        depth = 30_000
        row = (
            '{"cve":"CVE-2024-9999","nested":'
            + '{"n":' * depth
            + "0"
            + "}" * depth
            + "}"
        )
        with open(self.root / "cve-index.jsonl", "a", encoding="utf-8") as handle:
            handle.write(row + "\n")

        with self.assertRaises(CorpusError):
            Corpus(self.root)

    def test_row_deep_enough_to_overflow_the_decoder_is_a_corpus_error(self):
        depth = 100_000
        row = (
            '{"cve":"CVE-2024-9999","nested":'
            + '{"n":' * depth
            + "0"
            + "}" * depth
            + "}"
        )
        with open(self.root / "cve-index.jsonl", "a", encoding="utf-8") as handle:
            handle.write(row + "\n")

        with self.assertRaises(CorpusError):
            Corpus(self.root)

    def test_row_at_the_depth_limit_is_accepted(self):
        nested = MAX_INDEX_DEPTH - 1
        row = (
            '{"cve":"CVE-2024-9999","nested":'
            + '{"n":' * nested
            + "0"
            + "}" * nested
            + "}"
        )
        with open(self.root / "cve-index.jsonl", "a", encoding="utf-8") as handle:
            handle.write(row + "\n")

        self.assertEqual(4, Corpus(self.root).stats()["cve"])

    def test_row_one_level_past_the_depth_limit_is_rejected(self):
        nested = MAX_INDEX_DEPTH
        row = (
            '{"cve":"CVE-2024-9999","nested":'
            + '{"n":' * nested
            + "0"
            + "}" * nested
            + "}"
        )
        with open(self.root / "cve-index.jsonl", "a", encoding="utf-8") as handle:
            handle.write(row + "\n")

        with self.assertRaises(CorpusError) as caught:
            Corpus(self.root)

        self.assertIn("nests deeper than", str(caught.exception))

    def test_line_cap_counts_utf8_bytes(self):
        # Under the character cap, over the byte cap: four bytes per character.
        text = (
            '{"cve":"CVE-2024-9999","title":"'
            + "\U0001F600" * (MAX_INDEX_LINE_BYTES // 4 + 16)
            + '"}'
        )
        self.assertLessEqual(len(text), MAX_INDEX_LINE_BYTES)
        self.assertGreater(len(text.encode("utf-8")), MAX_INDEX_LINE_BYTES)
        (self.root / "cve-index.jsonl").write_text(text + "\n", encoding="utf-8")

        with self.assertRaises(CorpusError) as caught:
            Corpus(self.root)

        self.assertIn("line exceeds", str(caught.exception))

    def test_body_refuses_a_symlinked_page(self):
        secret = Path(self.tmp.name) / "secret.txt"
        secret.write_text("TOP-SECRET-PAYLOAD", encoding="utf-8")
        page = self.root / "payloads" / "command-injection.md"
        page.unlink()
        page.symlink_to(secret)

        with self.assertRaises(CorpusError) as caught:
            self.corpus.body("Command Injection")

        self.assertIn("not a regular file", str(caught.exception))

    def test_index_symlink_is_refused(self):
        secret = Path(self.tmp.name) / "secret.jsonl"
        secret.write_text('{"cve": "CVE-2024-9999"}\n', encoding="utf-8")
        path = self.root / "cve-index.jsonl"
        path.unlink()
        path.symlink_to(secret)

        with self.assertRaises(CorpusError) as caught:
            Corpus(self.root)

        self.assertIn("not a regular file", str(caught.exception))

    def test_manifest_symlink_is_refused(self):
        secret = Path(self.tmp.name) / "secret-manifest.json"
        secret.write_text('{"version": "1"}\n', encoding="utf-8")
        path = self.root / "manifest.json"
        path.unlink()
        path.symlink_to(secret)

        with self.assertRaises(CorpusError) as caught:
            Corpus(self.root)

        self.assertIn("not a regular file", str(caught.exception))

    def test_integer_beyond_the_digit_limit_is_a_corpus_error(self):
        row = '{"cve":"CVE-2024-9999","n":' + "9" * 5000 + "}"
        with open(self.root / "cve-index.jsonl", "a", encoding="utf-8") as handle:
            handle.write(row + "\n")

        with self.assertRaises(CorpusError):
            Corpus(self.root)


if __name__ == "__main__":
    unittest.main()
