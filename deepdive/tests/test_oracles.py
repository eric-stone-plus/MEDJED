"""Oracle-shape tests for the deep-dive templates and engine."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from medjed_deepdive import parsers
from medjed_deepdive.engine import Binding
from medjed_deepdive.models import Session
from medjed_deepdive.templates import apply_extract, evaluate_why, load_templates

from .support import INSTRUMENTS, RULES, engine


class StubKernel:
    ledger = ""
    evidence = ""

    def __init__(self, stdout: str) -> None:
        self.stdout = stdout

    def exec(self, action, timeout=300):
        return {"stdout": self.stdout, "stderr": ""}


class TemplateOracleTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.templates = {template.id: template for template in load_templates(RULES, INSTRUMENTS)}

    def test_pivot_probe_requires_an_exact_ok_line(self) -> None:
        template = self.templates["DD-PIVOT-PROBE-001"]
        _, ok = apply_extract(template, "ok\n", "")
        self.assertTrue(ok)
        for negative in ("not ok\n", "FAIL: health is not ok\n", "error: ok?\n", ""):
            with self.subTest(stdout=negative):
                _, ok = apply_extract(template, negative, "")
                self.assertFalse(ok)

    def test_privesc_oracles_parse_the_identity(self) -> None:
        non_root = "uid=65534(nobody) gid=65534(nogroup) groups=65534(nogroup)\n"
        euid_root = "uid=65534(nobody) gid=65534(nogroup) euid=0(root) groups=65534(nogroup)\n"
        uid_root = "uid=0(root) gid=0(root) groups=0(root)\n"
        euid_only = "euid=0(root)\n"
        with tempfile.TemporaryDirectory() as directory:
            machine = engine(Path(directory), dry_run=True, with_kernel=False)
            binding = Binding("session", "session:test")
            for template_id in (
                "DD-ESC-SUID-FIND-001",
                "DD-ESC-SUID-BASH-001",
                "DD-ESC-SUDO-FIND-001",
            ):
                template = self.templates[template_id]
                with self.subTest(template=template_id, stdout=non_root):
                    extracted, extract_ok = apply_extract(template, non_root, "")
                    extra_ok, _, _ = machine._post_process(
                        template, binding, non_root, "", extracted
                    )
                    self.assertTrue(extract_ok)
                    self.assertFalse(extra_ok)
                with self.subTest(template=template_id, stdout=euid_root):
                    extracted, extract_ok = apply_extract(template, euid_root, "")
                    extra_ok, _, _ = machine._post_process(
                        template, binding, euid_root, "", extracted
                    )
                    self.assertTrue(extract_ok)
                    self.assertTrue(extra_ok)
                with self.subTest(template=template_id, stdout=uid_root):
                    extracted, extract_ok = apply_extract(template, uid_root, "")
                    extra_ok, _, _ = machine._post_process(
                        template, binding, uid_root, "", extracted
                    )
                    self.assertTrue(extract_ok)
                    self.assertTrue(extra_ok)
                with self.subTest(template=template_id, stdout=euid_only):
                    _, extract_ok = apply_extract(template, euid_only, "")
                    self.assertFalse(extract_ok)

    def test_suid_find_does_not_accept_a_bare_euid_substring(self) -> None:
        template = self.templates["DD-ESC-SUID-FIND-001"]
        values, ok = apply_extract(
            template,
            "uid=65534(nobody) gid=65534(nogroup) euid=0(root) groups=65534(nogroup)\n",
            "",
        )
        self.assertTrue(ok)
        identity = parsers.parse_id(values["root"])
        self.assertEqual(identity["uid"], 65534)
        self.assertEqual(identity["euid"], 0)

        _, ok = apply_extract(template, "euid=0(root)\n", "")
        self.assertFalse(ok)

    def test_flag_pivot_requires_a_flag_line(self) -> None:
        template = self.templates["DD-LAT-FLAG-PIVOT-001"]
        values, ok = apply_extract(template, "MEDJED{deep-dive-lateral}\n", "")
        self.assertTrue(ok)
        self.assertEqual(values["flag"], "MEDJED{deep-dive-lateral}")
        _, ok = apply_extract(template, "noise MEDJED{deep-dive-lateral} trailing\n", "")
        self.assertFalse(ok)

    def test_token_read_tries_the_case_privesc_vectors(self) -> None:
        template = self.templates["DD-LAT-TOKEN-READ-001"]
        command = template.actions[0].params["command"]
        self.assertIn("find /tmp/token-victim", command)
        self.assertIn("/usr/local/bin/bash -p", command)
        self.assertIn("sudo -n /usr/bin/find /tmp/token-victim", command)


class FailedExtractMutationTest(unittest.TestCase):
    def make_machine(self, directory: str, stdout: str):
        machine = engine(Path(directory), dry_run=True, with_kernel=False)
        machine._seed_target()
        host = machine.topology.find_host("172.31.0.10")
        session = Session(
            id="sess-user",
            host="172.31.0.10",
            port=8080,
            user="nobody",
            uid="65534",
            privilege="user",
            path="/exec",
        )
        machine.topology.sessions.append(session)
        machine.options.kernel = StubKernel(stdout)
        binding = Binding(
            "session",
            f"session:{session.id}",
            host=host,
            session=session,
        )
        return machine, host, binding

    def test_failed_sudo_enum_extract_does_not_enable_sudo_find(self) -> None:
        stdout = (
            "User nobody may run the following commands on foothold:\n"
            "    /usr/bin/find\n"
        )
        with tempfile.TemporaryDirectory() as directory:
            machine, host, binding = self.make_machine(directory, stdout)
            template = next(
                item for item in machine.templates if item.id == "DD-ESC-ENUM-SUDO-001"
            )
            machine._execute_template(template, binding)

            self.assertIsNone(host.sudo)
            self.assertFalse(machine.topology.steps[-1].oracle_ok)
            sudo_find = next(
                item for item in machine.templates if item.id == "DD-ESC-SUDO-FIND-001"
            )
            matched, _ = evaluate_why(sudo_find, machine.facts(binding))
            self.assertFalse(matched)

    def test_successful_sudo_enum_still_enables_sudo_find(self) -> None:
        stdout = "(root) NOPASSWD: /usr/bin/find\n"
        with tempfile.TemporaryDirectory() as directory:
            machine, host, binding = self.make_machine(directory, stdout)
            template = next(
                item for item in machine.templates if item.id == "DD-ESC-ENUM-SUDO-001"
            )
            machine._execute_template(template, binding)

            self.assertEqual(host.sudo, ["/usr/bin/find"])
            self.assertTrue(machine.topology.steps[-1].oracle_ok)
            sudo_find = next(
                item for item in machine.templates if item.id == "DD-ESC-SUDO-FIND-001"
            )
            matched, _ = evaluate_why(sudo_find, machine.facts(binding))
            self.assertTrue(matched)

    def test_indented_sudo_enum_still_enables_sudo_find(self) -> None:
        # Real sudo -n -l output indents the "(ALL) NOPASSWD:" line.
        stdout = (
            "Matching Defaults entries for nobody on foothold:\n"
            "    secure_path=/usr/sbin\\:/usr/bin\\:/sbin\\:/bin\n\n"
            "User nobody may run the following commands on foothold:\n"
            "    (ALL) NOPASSWD: /usr/bin/find\n"
        )
        with tempfile.TemporaryDirectory() as directory:
            machine, host, binding = self.make_machine(directory, stdout)
            template = next(
                item for item in machine.templates if item.id == "DD-ESC-ENUM-SUDO-001"
            )
            machine._execute_template(template, binding)

            self.assertEqual(host.sudo, ["/usr/bin/find"])
            self.assertTrue(machine.topology.steps[-1].oracle_ok)
            sudo_find = next(
                item for item in machine.templates if item.id == "DD-ESC-SUDO-FIND-001"
            )
            matched, _ = evaluate_why(sudo_find, machine.facts(binding))
            self.assertTrue(matched)


if __name__ == "__main__":
    unittest.main()
