"""Prioritisation tests.

The formula is fixed: ``epss * (1 + 0.5*kev) * (1 + 0.3*exploit) *
asset_criticality``. Expected values here are worked by hand, not recomputed
from the implementation.
"""

from __future__ import annotations

import unittest

from medjed_intel.prioritize import prioritize, score


class ScoreTest(unittest.TestCase):
    def test_epss_only(self):
        self.assertAlmostEqual(0.5, score(0.5, 0, 0, 1.0))

    def test_kev_multiplier(self):
        self.assertAlmostEqual(0.75, score(0.5, 1, 0, 1.0))

    def test_exploit_multiplier(self):
        self.assertAlmostEqual(0.65, score(0.5, 0, 1, 1.0))

    def test_all_components(self):
        # 0.9 * 1.5 * 1.3 * 1.2 = 2.106
        self.assertAlmostEqual(2.106, score(0.9, 1, 1, 1.2))

    def test_zero_epss_stays_zero(self):
        self.assertEqual(0.0, score(0.0, 1, 1, 2.0))

    def test_maximum(self):
        # 1.0 * 1.5 * 1.3 * 1.0 = 1.95
        self.assertAlmostEqual(1.95, score(1.0, 1, 1, 1.0))

    def test_rejects_an_epss_outside_zero_to_one(self):
        with self.assertRaises(ValueError):
            score(1.5, 0, 0)
        with self.assertRaises(ValueError):
            score(-0.1, 0, 0)

    def test_rejects_negative_criticality(self):
        with self.assertRaises(ValueError):
            score(0.5, 0, 0, -1.0)

    def test_rejects_a_non_finite_criticality(self):
        with self.assertRaises(ValueError):
            score(0.5, 0, 0, float("nan"))
        with self.assertRaises(ValueError):
            score(0.5, 0, 0, float("inf"))

    def test_rejects_a_score_that_overflows_to_infinity(self):
        with self.assertRaises(ValueError) as caught:
            score(1.0, 1, 1, 1.7e308)

        self.assertIn("not finite", str(caught.exception))

    def test_booleans_are_accepted(self):
        self.assertAlmostEqual(1.95, score(1.0, True, True, 1.0))


class PrioritizeTest(unittest.TestCase):
    def test_sorted_descending_with_every_component(self):
        rows = [
            {"cve": "CVE-2024-0002", "epss": 0.5, "kev": 0, "exploit": 0},
            {"cve": "CVE-2024-0001", "epss": 0.9, "kev": 1, "exploit": 1},
            {"cve": "CVE-2024-0003", "epss": 0.0, "kev": 0, "exploit": 1},
        ]

        ranked = prioritize(rows, asset_criticality=1.0)

        self.assertEqual(
            ["CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003"],
            [row["cve"] for row in ranked],
        )
        self.assertAlmostEqual(1.755, ranked[0]["score"])
        self.assertEqual(0.9, ranked[0]["epss"])
        self.assertEqual(1, ranked[0]["kev"])
        self.assertEqual(1, ranked[0]["exploit"])
        self.assertEqual(1.0, ranked[0]["asset_criticality"])

    def test_asset_criticality_applies_to_every_row(self):
        ranked = prioritize(
            [{"cve": "CVE-2024-0001", "epss": 0.5, "kev": 0, "exploit": 0}],
            asset_criticality=2.0,
        )

        self.assertAlmostEqual(1.0, ranked[0]["score"])

    def test_ties_break_on_cve_id(self):
        ranked = prioritize(
            [
                {"cve": "CVE-2024-0009", "epss": 0.5},
                {"cve": "CVE-2024-0001", "epss": 0.5},
            ]
        )

        self.assertEqual(["CVE-2024-0001", "CVE-2024-0009"], [row["cve"] for row in ranked])

    def test_missing_components_default_to_zero(self):
        ranked = prioritize([{"cve": "CVE-2024-0001"}])

        self.assertEqual(0.0, ranked[0]["score"])
        self.assertEqual(0.0, ranked[0]["epss"])
        self.assertEqual(0, ranked[0]["kev"])
        self.assertEqual(0, ranked[0]["exploit"])

    def test_input_rows_are_not_mutated(self):
        row = {"cve": "CVE-2024-0001", "epss": 0.5}
        prioritize([row])

        self.assertEqual({"cve": "CVE-2024-0001", "epss": 0.5}, row)

    def test_rejects_a_row_whose_score_overflows(self):
        with self.assertRaises(ValueError):
            prioritize(
                [
                    {
                        "cve": "CVE-2024-0001",
                        "epss": 1.0,
                        "kev": 1,
                        "exploit": 1,
                        "asset_criticality": 1.7e308,
                    }
                ]
            )


if __name__ == "__main__":
    unittest.main()
