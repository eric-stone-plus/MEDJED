"""Strict validation of the converted recon rule corpus.

This test owns the corpus contract, not the engine. Every rule is loaded with
strict JSON (unknown fields refused), every action names a ``recon-*``
instrument, every parameter is declared by that instrument, every target is one
of the forms the renderer understands, and every context key is in the allowed
set.

Run from the repository root:

    PYTHONPATH=recon python3 -m unittest discover -s recon/tests -t recon \
        -p 'test_rule_corpus.py'
"""

from __future__ import annotations

import json
import re
import tempfile
import unittest
from pathlib import Path

from medjed_recon.rules import RuleError, load_rules as load_rule_objects

ROOT = Path(__file__).resolve().parents[2]
RULE_DIR = ROOT / "rules" / "recon"
INSTRUMENT_DIR = ROOT / "instruments"

CATEGORIES = {"chain", "context", "scan", "tech", "vuln"}
# The corpus is fixed at 48 rules: 2 + 15 + 5 + 15 + 11.
CATEGORY_COUNTS = {"chain": 2, "context": 15, "scan": 5, "tech": 15, "vuln": 11}

OPS = {
    "eq",
    "ne",
    "contains",
    "not_contains",
    "matches",
    "in",
    "exists",
    "gt",
    "lt",
    "gte",
    "lte",
}

KINDS = {
    "probe",
    "scan",
    "verify",
    "exploit",
    "credential",
    "lateral",
    "exfiltrate",
    "privesc",
}
REVERSIBILITIES = {"read", "write", "destructive"}
PARAM_KINDS = {"string", "bool", "int", "enum", "lines"}

# The kernel owns these four names; a manifest that shadows one is refused.
BUILTIN_INSTRUMENTS = {"nmap", "httpx", "nuclei", "hydra"}

# The tools named by the converted corpus. Every one needs a recon-* manifest.
EXPECTED_TOOLS = {
    "curl",
    "nuclei",
    "trufflehog",
    "arjun",
    "jwt_tool",
    "httpx",
    "dalfox",
    "sqlmap",
    "nmap",
    "h2csmuggler",
    "git-dumper",
    "kr",
    "wpscan",
    "graphw00f",
    "jsluice",
    "gau",
    "subfinder",
    "amass",
    "katana",
    "ffuf",
    "dnsx",
    "uncover",
    "enum4linux",
    "dnsrecon",
    "whois",
}

# Context the engine may supply. ``param`` and ``tampered`` are producer keys
# carried over from the original corpus: a confirmed hidden parameter and the token emitted
# by the preceding jwt_tool action. A rule that needs one declares it here and
# the engine skips the action with a recorded reason when it is absent.
ALLOWED_REQUIRES = {
    "out",
    "token",
    "tampered",
    "ssrf_url",
    "ssrf_param",
    "wordlist_dir",
    "ua",
    "domain",
    "param",
}

# Target templates the rule renderer is allowed to parse into a kernel Target.
# The kernel appends Target.Path to {url}; a path suffix therefore lives in the
# target template, never inside a manifest argv token.
TARGET_PATTERNS = (
    re.compile(r"^\{url\}$"),
    re.compile(r"^\{url\}/[A-Za-z0-9._~!$&'()*+,;=:@%/-]+$"),
    re.compile(r"^\{host\}$"),
    re.compile(r"^https?://\{host\}:\{port\}/[A-Za-z0-9._~!$&'()*+,;=:@%/-]*$"),
    re.compile(r"^\{scheme\}://\{host\}:\{port\}/[A-Za-z0-9._~!$&'()*+,;=:@%/-]*$"),
    re.compile(
        r"^https?://(?:\d{1,3}\.){3}\d{1,3}"
        r"(?:/[A-Za-z0-9._~!$&'()*+,;=:@%/-]*)?$"
    ),
)

# Dedicated variants that are not one-tool-one-manifest: the redirect probe
# needs curl's write-out token fixed in argv, and the SSRF probe needs the
# confirmed injection URL as a parameter because the typed target vocabulary
# has no {ssrf_url} form.
EXTRA_INSTRUMENTS = {"recon-curl-redirect", "recon-curl-ssrf"}

RULE_FIELDS = {"id", "name", "category", "when", "then"}
THEN_FIELDS = {"hypothesis", "actions", "on_hit_class", "priority"}
ACTION_FIELDS = {"instrument", "kind", "params", "target", "timeout", "requires"}
PRIORITY_FIELDS = {"impact", "cost"}
LEAF_FIELDS = {"fact", "op", "value"}

MANIFEST_FIELDS = {
    "name",
    "kinds",
    "reversibility",
    "prefers_lane",
    "requires_port",
    "params",
    "argv",
}
MANIFEST_PARAM_FIELDS = {
    "kind",
    "values",
    "max_len",
    "min",
    "max",
    "flag",
    "required",
    "destination",
}

PLACEHOLDER = re.compile(r"(?<!%)\{([A-Za-z_][A-Za-z0-9_]*)\}")
TARGET_BUILTINS = {"target", "url", "port"}

EXPECTED_IDS = {
    "R-CHAIN-ACTUATOR-HEAPDUMP",
    "R-CHAIN-JWT-ALG-NONE",
    "R-CTX-CLOUD-001",
    "R-CTX-CRAWL-001",
    "R-CTX-FFUF-403-001",
    "R-CTX-JS-001",
    "R-CTX-ROBOTS-001",
    "R-CTX-SMB-001",
    "R-CTX-WAF-001",
    "R-RECON-AI-PORTS-001",
    "R-RECON-DNSRECON-001",
    "R-RECON-DNSX-001",
    "R-RECON-GAU-001",
    "R-RECON-NMAP-001",
    "R-RECON-SUB-001",
    "R-RECON-UNCOVER-001",
    "R-RECON-WHOIS-001",
    "R-BOOT-DETECT-001",
    "R-BOOT-SCAN-001",
    "R-SCAN-VPN-PORTAL-001",
    "R-SCAN-VSPHERE-SDK-001",
    "R-SCAN-VSPHERE-UI-001",
    "R-BOOT-URL-001",
    "R-TECH-AI-CONSOLE-001",
    "R-TECH-BACKUP-001",
    "R-TECH-GIT-001",
    "R-TECH-GRAPHQL-001",
    "R-TECH-GRAPHW00F-001",
    "R-TECH-HTTP2-001",
    "R-TECH-JENKINS-001",
    "R-TECH-JWT-001",
    "R-TECH-LLM-SESSION-001",
    "R-TECH-LOG4J-001",
    "R-TECH-PARAM-001",
    "R-TECH-SPRING-001",
    "R-TECH-SWAGGER-001",
    "R-TECH-WORDPRESS-001",
    "R-VULN-CMDI-PROBE-001",
    "R-VULN-CORS-PROBE-001",
    "R-VULN-CRLF-PROBE-001",
    "R-VULN-CSRF-PROBE-001",
    "R-VULN-HIDDEN-PARAM-001",
    "R-VULN-LFI-001",
    "R-VULN-REDIRECT-001",
    "R-VULN-SQLI-VERIFY-001",
    "R-VULN-SSRF-CHAIN-001",
    "R-VULN-SSTI-PROBE-001",
    "R-VULN-XSS-VERIFY-001",
}


def strict_load(path: Path):
    """Load JSON and refuse duplicate keys as well as unknown fields."""

    def no_duplicates(pairs):
        out = {}
        for key, value in pairs:
            if key in out:
                raise ValueError(f"{path}: duplicate key {key!r}")
            out[key] = value
        return out

    with path.open(encoding="utf-8") as handle:
        return json.load(handle, object_pairs_hook=no_duplicates)


def check_fields(obj, allowed, required, where):
    if not isinstance(obj, dict):
        raise AssertionError(f"{where}: expected a JSON object")
    unknown = sorted(set(obj) - allowed)
    if unknown:
        raise AssertionError(f"{where}: unknown fields {unknown}")
    missing = sorted(set(required) - set(obj))
    if missing:
        raise AssertionError(f"{where}: missing fields {missing}")


def validate_when(node, where):
    check_fields(node, {"all", "any"} | LEAF_FIELDS, set(), where)
    branches = [key for key in ("all", "any") if key in node]
    if branches:
        if set(node) - {"all", "any"}:
            raise AssertionError(f"{where}: branch mixes all/any with a leaf")
        if len(branches) != 1:
            raise AssertionError(f"{where}: branch has both all and any")
        key = branches[0]
        children = node[key]
        if not isinstance(children, list) or not children:
            raise AssertionError(f"{where}.{key}: must be a non-empty list")
        for index, child in enumerate(children):
            validate_when(child, f"{where}.{key}[{index}]")
        return

    check_fields(node, LEAF_FIELDS, {"fact", "op"}, where)
    if node["op"] not in OPS:
        raise AssertionError(f"{where}: unknown op {node['op']!r}")
    if not isinstance(node["fact"], str) or not node["fact"].strip():
        raise AssertionError(f"{where}: fact must be a non-empty string")
    if node["op"] == "exists":
        if "value" in node:
            raise AssertionError(f"{where}: exists takes no value")
        return
    if "value" not in node:
        raise AssertionError(f"{where}: op {node['op']!r} requires a value")
    if node["op"] == "matches":
        if not isinstance(node["value"], str):
            raise AssertionError(f"{where}: matches value must be a string")
        try:
            re.compile(node["value"])
        except re.error as exc:
            raise AssertionError(f"{where}: invalid regex: {exc}") from exc


def placeholders(text: str) -> set[str]:
    return set(PLACEHOLDER.findall(text))


def load_manifests():
    manifests = {}
    files = {}
    for path in sorted(INSTRUMENT_DIR.glob("*.json")):
        manifest = strict_load(path)
        check_fields(
            manifest,
            MANIFEST_FIELDS,
            {"name", "kinds", "reversibility", "params", "argv"},
            str(path),
        )
        name = manifest["name"]
        if not isinstance(name, str) or not name:
            raise AssertionError(f"{path}: name must be a non-empty string")
        if path.stem != name:
            raise AssertionError(f"{path}: file name does not match {name!r}")
        if name in BUILTIN_INSTRUMENTS:
            raise AssertionError(f"{path}: redefines built-in {name!r}")
        if name in manifests:
            raise AssertionError(f"{path}: duplicate instrument {name!r}")
        kinds = manifest["kinds"]
        if not isinstance(kinds, list) or not kinds:
            raise AssertionError(f"{path}: kinds must be a non-empty list")
        for kind in kinds:
            if kind not in KINDS:
                raise AssertionError(f"{path}: unknown kind {kind!r}")
        if len(set(kinds)) != len(kinds):
            raise AssertionError(f"{path}: duplicate kinds")
        if manifest["reversibility"] not in REVERSIBILITIES:
            raise AssertionError(f"{path}: unknown reversibility")
        params = manifest["params"]
        if not isinstance(params, dict):
            raise AssertionError(f"{path}: params must be an object")
        for param_name, param in params.items():
            check_fields(
                param,
                MANIFEST_PARAM_FIELDS,
                {"kind"},
                f"{path}: params.{param_name}",
            )
            if param["kind"] not in PARAM_KINDS:
                raise AssertionError(f"{path}: unknown param kind")
            if param["kind"] == "enum":
                values = param.get("values")
                if not isinstance(values, list) or not values:
                    raise AssertionError(f"{path}: enum {param_name} has no values")
            for bound in ("max_len", "min", "max"):
                if bound in param and not isinstance(param[bound], int):
                    raise AssertionError(f"{path}: {param_name}.{bound} must be int")
            if "required" in param and not isinstance(param["required"], bool):
                raise AssertionError(f"{path}: {param_name}.required must be bool")
            if "flag" in param and not isinstance(param["flag"], str):
                raise AssertionError(f"{path}: {param_name}.flag must be string")
        argv = manifest["argv"]
        if not isinstance(argv, list) or not argv:
            raise AssertionError(f"{path}: argv must be a non-empty list")
        for token in argv:
            if not isinstance(token, str):
                raise AssertionError(f"{path}: argv tokens must be strings")
            found = placeholders(token)
            if not found:
                continue
            # The kernel silently passes a token like "{url}/FUZZ" through as a
            # literal because it only substitutes whole tokens. Existing
            # manifests are out of this unit's ownership; recon-* manifests must
            # not repeat that shape.
            if name.startswith("recon-") and (
                token != "{" + next(iter(found)) + "}" or len(found) != 1
            ):
                raise AssertionError(
                    f"{path}: placeholder must occupy a whole argv token: {token!r}"
                )
            key = next(iter(found))
            if key in TARGET_BUILTINS:
                continue
            if key not in params:
                raise AssertionError(f"{path}: undeclared placeholder {key!r}")
        if name.startswith("recon-"):
            # A declared flag is rendered by the kernel. A literal copy of the
            # same flag in argv would render it twice.
            for index, token in enumerate(argv[:-1]):
                if not token.startswith("-"):
                    continue
                nxt = argv[index + 1]
                found = placeholders(nxt)
                if len(found) != 1 or nxt != "{" + next(iter(found)) + "}":
                    continue
                key = next(iter(found))
                if key in params and params[key].get("flag") == token:
                    raise AssertionError(
                        f"{path}: flag {token!r} is both literal and declared "
                        f"for param {key!r}"
                    )
        if name.startswith("recon-"):
            if "prefers_lane" not in manifest:
                raise AssertionError(f"{path}: recon manifest needs prefers_lane")
            if not isinstance(manifest["prefers_lane"], bool):
                raise AssertionError(f"{path}: prefers_lane must be bool")
        manifests[name] = manifest
        files[name] = path
    return manifests


def validate_action(action, where, manifests):
    check_fields(
        action,
        ACTION_FIELDS,
        {"instrument", "kind", "target"},
        where,
    )
    instrument = action["instrument"]
    if not isinstance(instrument, str) or not instrument.startswith("recon-"):
        raise AssertionError(f"{where}: instrument must be a recon-* name")
    if instrument not in manifests:
        raise AssertionError(f"{where}: unknown instrument {instrument!r}")
    manifest = manifests[instrument]
    kind = action["kind"]
    if kind not in KINDS:
        raise AssertionError(f"{where}: unknown kind {kind!r}")
    if kind not in manifest["kinds"]:
        raise AssertionError(f"{where}: {instrument} does not serve kind {kind!r}")
    target = action["target"]
    if not isinstance(target, str) or not any(
        pattern.match(target) for pattern in TARGET_PATTERNS
    ):
        raise AssertionError(f"{where}: target template not allowed: {target!r}")

    params = action.get("params", {})
    if not isinstance(params, dict):
        raise AssertionError(f"{where}: params must be an object")
    declared = manifest["params"]
    for key, value in params.items():
        if key not in declared:
            raise AssertionError(f"{where}: {instrument} has no param {key!r}")
        if not isinstance(value, (str, int, float, bool)):
            raise AssertionError(f"{where}: param {key!r} is not a JSON scalar")
    for key, declaration in declared.items():
        if declaration.get("required") and key not in params:
            raise AssertionError(
                f"{where}: required param {instrument}.{key} is not supplied"
            )

    requires = action.get("requires", [])
    if not isinstance(requires, list) or any(
        not isinstance(key, str) for key in requires
    ):
        raise AssertionError(f"{where}: requires must be a list of strings")
    if len(set(requires)) != len(requires):
        raise AssertionError(f"{where}: duplicate requires keys")
    for key in requires:
        if key not in ALLOWED_REQUIRES:
            raise AssertionError(f"{where}: requires key {key!r} not allowed")

    if "timeout" in action:
        timeout = action["timeout"]
        if not isinstance(timeout, int) or isinstance(timeout, bool) or timeout <= 0:
            raise AssertionError(f"{where}: timeout must be a positive int")

    used = placeholders(target)
    for value in params.values():
        if isinstance(value, str):
            used |= placeholders(value)
    for key in used:
        if key in TARGET_BUILTINS or key in {"host", "scheme", "path"}:
            continue
        if key in declared:
            continue
        if key not in requires:
            raise AssertionError(
                f"{where}: placeholder {key!r} is neither a declared param "
                f"nor a requires key"
            )
    unused = set(requires) - used
    if unused:
        raise AssertionError(f"{where}: requires keys not used: {sorted(unused)}")


def validate_rule(rule, path, manifests):
    where = str(path)
    check_fields(rule, RULE_FIELDS, RULE_FIELDS, where)
    for key in ("id", "name", "category"):
        if not isinstance(rule[key], str) or not rule[key].strip():
            raise AssertionError(f"{where}: {key} must be a non-empty string")
    if rule["category"] not in CATEGORIES:
        raise AssertionError(f"{where}: unknown category {rule['category']!r}")
    validate_when(rule["when"], f"{where}: when")

    then = rule["then"]
    check_fields(then, THEN_FIELDS, THEN_FIELDS, f"{where}: then")
    if not isinstance(then["hypothesis"], str) or not then["hypothesis"].strip():
        raise AssertionError(f"{where}: hypothesis must be a non-empty string")
    if then["on_hit_class"] is not None and not isinstance(
        then["on_hit_class"], str
    ):
        raise AssertionError(f"{where}: on_hit_class must be string or null")
    check_fields(then["priority"], PRIORITY_FIELDS, PRIORITY_FIELDS, f"{where}: priority")
    for key in ("impact", "cost"):
        value = then["priority"][key]
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise AssertionError(f"{where}: priority.{key} must be a number")
        if not 0 <= value <= 1:
            raise AssertionError(f"{where}: priority.{key} out of [0,1]")
    actions = then["actions"]
    if not isinstance(actions, list) or not actions:
        raise AssertionError(f"{where}: then.actions must be a non-empty list")
    for index, action in enumerate(actions):
        validate_action(action, f"{where}: then.actions[{index}]", manifests)


def load_rules():
    rules = []
    for path in sorted(RULE_DIR.glob("*.json")):
        rules.append((path, strict_load(path)))
    return rules


class RuleCorpusTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.manifests = load_manifests()
        cls.rules = load_rules()

    def test_manifest_set_is_complete_and_unique(self):
        recon = {
            name: manifest
            for name, manifest in self.manifests.items()
            if name.startswith("recon-")
        }
        expected = {"recon-" + tool for tool in EXPECTED_TOOLS} | EXTRA_INSTRUMENTS
        self.assertEqual(set(recon), expected)
        self.assertEqual(len(recon), len(EXPECTED_TOOLS) + len(EXTRA_INSTRUMENTS))
        for name in recon:
            self.assertTrue(name.startswith("recon-"))

    def test_recon_instruments_never_follow_redirects(self):
        # The kernel judges only the first hop and has no max_redirects
        # enforcement, so a recon instrument must never turn a redirect into an
        # unjudged second request. Redirect observation belongs to the fixed-argv
        # recon-curl-redirect probe.
        redirect_flags = {
            "-L",
            "--location",
            "--location-trusted",
            "-fr",
            "--follow-redirects",
        }
        for name, manifest in self.manifests.items():
            if not name.startswith("recon-"):
                continue
            argv = manifest["argv"]
            self.assertFalse(
                redirect_flags & set(argv),
                f"{name} renders a redirect-following flag: {sorted(redirect_flags & set(argv))}",
            )
            self.assertNotIn("location", manifest["params"], name)
            self.assertNotIn("follow_redirects", manifest["params"], name)

    def test_location_and_follow_redirects_are_unknown_params(self):
        documents = {
            "recon-curl": ("location", True),
            "recon-httpx": ("follow_redirects", True),
        }
        for instrument, (param, value) in documents.items():
            document = {
                "id": "R-TEST-REDIRECT-PARAM-001",
                "name": "Reject redirect params",
                "category": "tech",
                "when": {
                    "all": [{"fact": "url", "op": "matches", "value": "^https?://"}]
                },
                "then": {
                    "hypothesis": "Exercise an unknown redirect parameter",
                    "actions": [
                        {
                            "instrument": instrument,
                            "kind": "probe",
                            "params": {param: value},
                            "target": "{url}",
                        }
                    ],
                    "priority": {"impact": 0.1, "cost": 0.1},
                },
            }
            with tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "rule.json"
                path.write_text(json.dumps(document), encoding="utf-8")
                with self.assertRaises(RuleError) as caught:
                    load_rule_objects(tmp, self.manifests)
                self.assertIn(param, str(caught.exception))

    def test_rule_files_load_strictly(self):
        for path, rule in self.rules:
            validate_rule(rule, path, self.manifests)

    def test_corpus_is_complete(self):
        ids = [rule["id"] for _, rule in self.rules]
        self.assertEqual(len(ids), 48)
        self.assertEqual(len(set(ids)), 48)
        self.assertEqual(set(ids), EXPECTED_IDS)
        for path, rule in self.rules:
            self.assertEqual(path.stem, rule["id"])

    def test_categories_are_known_and_complete(self):
        counts = {category: 0 for category in CATEGORIES}
        for _, rule in self.rules:
            counts[rule["category"]] += 1
        self.assertEqual(counts, CATEGORY_COUNTS)

    def test_no_free_form_command_survives(self):
        forbidden = {"cmd", "cmd_stealth", "tool", "depends_on", "obs_url", "runtime"}

        def walk(value, where):
            if isinstance(value, dict):
                hit = sorted(set(value) & forbidden)
                self.assertEqual(hit, [], f"{where}: free-form fields {hit}")
                for key, child in value.items():
                    walk(child, f"{where}.{key}")
            elif isinstance(value, list):
                for index, child in enumerate(value):
                    walk(child, f"{where}[{index}]")

        for path, rule in self.rules:
            walk(rule, str(path))

    def test_actions_name_existing_instruments_and_params(self):
        for path, rule in self.rules:
            for index, action in enumerate(rule["then"]["actions"]):
                instrument = action["instrument"]
                self.assertIn(instrument, self.manifests, f"{path}: action {index}")
                manifest = self.manifests[instrument]
                self.assertIn(action["kind"], manifest["kinds"], f"{path}: action {index}")
                for key in action.get("params", {}):
                    self.assertIn(key, manifest["params"], f"{path}: action {index}")

    def test_targets_use_an_allowed_form(self):
        for path, rule in self.rules:
            for index, action in enumerate(rule["then"]["actions"]):
                target = action["target"]
                self.assertTrue(
                    any(pattern.match(target) for pattern in TARGET_PATTERNS),
                    f"{path}: action {index} target {target!r}",
                )

    def test_requires_keys_are_allowed(self):
        for path, rule in self.rules:
            for index, action in enumerate(rule["then"]["actions"]):
                for key in action.get("requires", []):
                    self.assertIn(key, ALLOWED_REQUIRES, f"{path}: action {index}")


if __name__ == "__main__":
    unittest.main()
