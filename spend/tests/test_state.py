"""Attempt history, hits, lockouts, and the atomic state file."""

from __future__ import annotations

import hashlib
import json
import shutil
import stat
import tempfile
import unittest
from pathlib import Path

from medjed_spend.planner import pair_digest
from medjed_spend.state import KEY_BYTES, State, StateError


class StateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="medjed-spend-state-"))
        self.dir = self.tmp / "state"

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def load(self, engagement: str = "range-lab") -> State:
        return State.load(self.dir, engagement=engagement)

    def test_missing_state_is_empty(self):
        state = self.load()
        self.assertEqual(state.attempts, [])
        self.assertEqual(state.hits, [])
        self.assertEqual(state.locked, {})
        self.assertEqual(state.denials, [])
        self.assertEqual(state.runs, [])
        self.assertFalse(state.path.exists())

    def test_attempts_are_target_scoped_and_round_trip(self):
        state = self.load()
        state.record_attempt("alice", "s3cr3t", "10.0.0.5", 80, "spend-1", "no_hit")
        state.save()
        again = self.load()
        self.assertTrue(again.has_attempt("alice", "s3cr3t", "10.0.0.5", 80))
        self.assertFalse(again.has_attempt("alice", "s3cr3t", "10.0.0.6", 80))
        self.assertFalse(again.has_attempt("alice", "other", "10.0.0.5", 80))
        self.assertEqual(len(again.attempts), 1)

    def test_attempt_and_lockout_keys_fold_principal_case(self):
        state = self.load()
        state.record_attempt(
            "Administrator", "s3cr3t", "10.0.0.5", 80, "spend-1", "no_hit"
        )
        state.record_lockout("Administrator", "account locked", "spend-1")
        self.assertTrue(state.has_attempt("administrator", "s3cr3t", "10.0.0.5", 80))
        self.assertTrue(state.is_locked("administrator"))
        self.assertIn("administrator", state.locked)
        self.assertEqual(state.locked["administrator"]["principal"], "Administrator")
        state.save()
        again = self.load()
        self.assertTrue(again.has_attempt("ADMINISTRATOR", "s3cr3t", "10.0.0.5", 80))
        self.assertTrue(again.is_locked("Administrator"))

    def test_a_hit_dedupes_across_principal_case(self):
        state = self.load()
        state.record_hit("Administrator", "p1", "10.0.0.5", 80, "spend-1", "e" * 64)
        state.record_hit("administrator", "p1", "10.0.0.5", 80, "spend-2", "e" * 64)
        self.assertEqual(len(state.hits), 1)
        self.assertEqual(len(state.attempts), 1)
        self.assertEqual(state.attempts[0]["outcome"], "hit")

    def test_unknown_outcome_is_retryable(self):
        state = self.load()
        state.record_attempt("alice", "p1", "10.0.0.5", 80, "spend-1", "unknown")
        self.assertFalse(state.has_attempt("alice", "p1", "10.0.0.5", 80))
        state.save()
        again = self.load()
        self.assertFalse(again.has_attempt("alice", "p1", "10.0.0.5", 80))
        # A later terminal outcome retires the pair.
        again.record_attempt("alice", "p1", "10.0.0.5", 80, "spend-2", "no_hit")
        self.assertTrue(again.has_attempt("alice", "p1", "10.0.0.5", 80))
        # ... and a regression to unknown reopens it.
        again.record_attempt("alice", "p1", "10.0.0.5", 80, "spend-3", "unknown")
        self.assertFalse(again.has_attempt("alice", "p1", "10.0.0.5", 80))

    def test_recording_the_same_attempt_upserts_instead_of_duplicating(self):
        state = self.load()
        state.record_attempt("alice", "s3cr3t", "10.0.0.5", 80, "spend-1", "unknown")
        state.record_attempt("alice", "s3cr3t", "10.0.0.5", 80, "spend-2", "hit")
        self.assertEqual(len(state.attempts), 1)
        self.assertEqual(state.attempts[0]["outcome"], "hit")
        self.assertEqual(state.attempts[0]["action_id"], "spend-2")

    def test_a_hit_is_recorded_without_the_password(self):
        state = self.load()
        state.record_hit("alice", "s3cr3t", "10.0.0.5", 80, "spend-1", "digest-abc")
        self.assertEqual(len(state.hits), 1)
        self.assertTrue(state.has_attempt("alice", "s3cr3t", "10.0.0.5", 80))
        state.save()
        raw = state.path.read_text(encoding="utf-8")
        self.assertNotIn("s3cr3t", raw)
        self.assertIn("digest-abc", raw)
        self.assertIn("pair_sha256", raw)
        # The stored digest is keyed, not a plain hash an offline dictionary
        # can test directly against state.json.
        plain = hashlib.sha256(
            json.dumps(["alice", "s3cr3t"], separators=(",", ":")).encode()
        ).hexdigest()
        self.assertNotIn(plain, raw)
        self.assertNotEqual(state.hits[0]["pair_sha256"], plain)
        self.assertEqual(
            state.hits[0]["pair_sha256"],
            pair_digest("alice", "s3cr3t", state.key_path.read_bytes()),
        )

    def test_a_state_without_its_key_is_refused(self):
        state = self.load()
        state.record_attempt("alice", "p1", "10.0.0.5", 80, "spend-1", "no_hit")
        state.save()
        state.key_path.unlink()
        with self.assertRaises(StateError):
            self.load()

    def test_a_truncated_key_is_refused_not_replaced(self):
        state = self.load()
        state.record_attempt("alice", "p1", "10.0.0.5", 80, "spend-1", "no_hit")
        state.save()
        state.key_path.write_bytes(b"short")
        with self.assertRaises(StateError):
            self.load()

    def test_each_state_directory_gets_its_own_key(self):
        one = State.load(self.tmp / "state-one", engagement="range-lab")
        two = State.load(self.tmp / "state-two", engagement="range-lab")
        one.record_attempt("alice", "p1", "10.0.0.5", 80, "spend-1", "no_hit")
        two.record_attempt("alice", "p1", "10.0.0.5", 80, "spend-1", "no_hit")
        one.save()
        two.save()
        self.assertNotEqual(one.key_path.read_bytes(), two.key_path.read_bytes())
        self.assertNotEqual(
            one.attempts[0]["pair_sha256"], two.attempts[0]["pair_sha256"]
        )

    def test_lockout_is_persistent_and_credential_scoped(self):
        state = self.load()
        state.record_lockout("alice", "account locked", "spend-1")
        state.save()
        again = self.load()
        self.assertTrue(again.is_locked("alice"))
        self.assertFalse(again.is_locked("bob"))
        self.assertEqual(again.locked_principals(), {"alice"})
        self.assertEqual(again.locked["alice"]["reason"], "account locked")

    def test_denials_and_runs_round_trip(self):
        state = self.load()
        state.record_denial("alice", "spend-1", "budget.principal", "limit reached")
        state.record_run({"run_id": "run-1", "hits": 0, "stop_reason": "completed"})
        state.save()
        again = self.load()
        self.assertEqual(len(again.denials), 1)
        self.assertEqual(again.denials[0]["checker"], "budget.principal")
        self.assertEqual(len(again.runs), 1)
        self.assertEqual(again.runs[0]["run_id"], "run-1")

    def test_summary_counts_the_history(self):
        state = self.load()
        state.record_attempt("alice", "p1", "10.0.0.5", 80, "spend-1", "no_hit")
        state.record_hit("bob", "p2", "10.0.0.5", 80, "spend-2", "digest")
        state.record_lockout("carol", "lockout", "spend-3")
        state.record_denial("dave", "spend-4", "budget.principal", "no budget")
        state.record_run({"run_id": "run-1"})
        summary = state.summary()
        self.assertEqual(summary["engagement"], "range-lab")
        self.assertEqual(summary["attempts"], 2)
        self.assertEqual(summary["hits"], 1)
        self.assertEqual(summary["locked"], ["carol"])
        self.assertEqual(summary["denials"], 1)
        self.assertEqual(summary["runs"], 1)
        self.assertEqual(summary["last_run"]["run_id"], "run-1")

    def test_save_is_atomic_and_leaves_no_temporary_file(self):
        state = self.load()
        state.record_attempt("alice", "p1", "10.0.0.5", 80, "spend-1", "no_hit")
        state.save()
        state.record_attempt("bob", "p2", "10.0.0.5", 80, "spend-2", "no_hit")
        state.save()
        leftovers = [
            p.name for p in self.dir.iterdir()
            if p.name not in {"state.json", "state.key"}
        ]
        self.assertEqual(leftovers, [])
        data = json.loads(state.path.read_text(encoding="utf-8"))
        self.assertEqual(data["schema"], 1)
        self.assertEqual(data["digest"], "hmac-sha256")
        self.assertEqual(len(data["attempts"]), 2)

    def test_state_directory_files_and_key_are_owner_only(self):
        state = self.load()
        state.record_attempt("alice", "p1", "10.0.0.5", 80, "spend-1", "no_hit")
        state.save()
        self.assertEqual(stat.S_IMODE(self.dir.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(state.path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(state.key_path.stat().st_mode), 0o600)
        self.assertEqual(len(state.key_path.read_bytes()), KEY_BYTES)

    def test_an_engagement_mismatch_is_refused(self):
        state = self.load("range-lab")
        state.save()
        with self.assertRaises(StateError):
            State.load(self.dir, engagement="other-engagement")

    def write_raw_state(self, text: str) -> None:
        self.dir.mkdir(parents=True, exist_ok=True)
        (self.dir / "state.key").write_bytes(b"k" * KEY_BYTES)
        (self.dir / "state.json").write_text(text, encoding="utf-8")

    def test_a_corrupt_state_file_is_refused(self):
        self.write_raw_state("{not json")
        with self.assertRaises(StateError):
            State.load(self.dir)

    def test_an_unknown_schema_is_refused(self):
        self.write_raw_state(
            json.dumps({"schema": 2, "engagement": "range-lab"})
        )
        with self.assertRaises(StateError):
            State.load(self.dir)

    def test_locked_keys_are_folded_on_load(self):
        self.write_raw_state(json.dumps({
            "schema": 1,
            "digest": "hmac-sha256",
            "engagement": "range-lab",
            "attempts": [],
            "hits": [],
            "locked": {"Administrator": {"reason": "account locked"}},
            "denials": [],
            "runs": [],
        }))
        state = State.load(self.dir, engagement="range-lab")
        self.assertTrue(state.is_locked("administrator"))
        self.assertEqual(state.locked_principals(), {"administrator"})

    def test_a_state_without_the_digest_marker_is_refused(self):
        self.write_raw_state(
            json.dumps({"schema": 1, "engagement": "range-lab"})
        )
        with self.assertRaises(StateError):
            State.load(self.dir)

    def test_a_wrong_typed_section_is_refused(self):
        self.write_raw_state(
            json.dumps({
                "schema": 1,
                "digest": "hmac-sha256",
                "engagement": "range-lab",
                "attempts": {},
            })
        )
        with self.assertRaises(StateError):
            State.load(self.dir)


if __name__ == "__main__":
    unittest.main()
