#!/usr/bin/env python3
"""Render the benchmark case compose files and cases.json.

The matrix is intentionally small: one full chain (SUID find), and two
privesc-only cases (SUID bash, sudo find). ``vectors.json`` owns the expected
node list; ``cases/compose.template.yaml`` owns the topology. Run this after
editing either:

    python3 benchmark/generate.py

It writes:

    benchmark/cases/<id>/compose.yaml
    benchmark/cases.json
"""

import json
import sys
from pathlib import Path
from string import Template

BENCH = Path(__file__).resolve().parent
TEMPLATE = BENCH / "cases" / "compose.template.yaml"
VECTORS = BENCH / "vectors.json"
CASES_JSON = BENCH / "cases.json"

TARGET = "172.31.0.0/24"

# (case id, vector). The id is also the Compose project directory name.
MATRIX = [
    ("full-chain", "suid-find"),
    ("suid-bash", "suid-bash"),
    ("sudo-find", "sudo-find"),
]


def main():
    if not TEMPLATE.is_file():
        print(f"missing template: {TEMPLATE}", file=sys.stderr)
        return 1
    vectors = json.loads(VECTORS.read_text(encoding="utf-8"))
    template = Template(TEMPLATE.read_text(encoding="utf-8"))

    cases = []
    for case_id, vector in MATRIX:
        if vector not in vectors:
            print(f"unknown vector {vector!r} for case {case_id!r}", file=sys.stderr)
            return 1
        expected = vectors[vector].get("expect")
        if not isinstance(expected, list) or not expected:
            print(f"vector {vector!r} has no expect list", file=sys.stderr)
            return 1

        out_dir = BENCH / "cases" / case_id
        out_dir.mkdir(parents=True, exist_ok=True)
        rendered = template.substitute(case_id=case_id, vector=vector)
        if "${" in rendered:
            print(f"unrendered placeholder in {case_id}", file=sys.stderr)
            return 1
        (out_dir / "compose.yaml").write_text(rendered, encoding="utf-8")

        cases.append(
            {
                "id": case_id,
                "compose": f"cases/{case_id}/compose.yaml",
                "target": TARGET,
                "vector": vector,
                "expect": expected,
            }
        )

    CASES_JSON.write_text(json.dumps(cases, indent=2) + "\n", encoding="utf-8")
    print("generated " + ", ".join(case["id"] for case in cases))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
