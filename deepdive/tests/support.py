"""Shared fixtures for the deep-dive test suite."""

from __future__ import annotations

import json
import os
from pathlib import Path

from medjed_deepdive.engine import Engine, EngineOptions
from medjed_deepdive.kernel import Kernel

ROOT = Path(__file__).resolve().parents[2]
RULES = ROOT / "rules" / "deepdive"
INSTRUMENTS = ROOT / "instruments"
FAKE_KERNEL = Path(__file__).resolve().parent / "fixtures" / "fake_kernel.py"
ROE = ROOT / "roe" / "range.json"


def kernel(tmp_path: Path) -> Kernel:
    return Kernel(
        medjed=str(FAKE_KERNEL),
        roe=str(ROE),
        ledger=str(tmp_path / "ledger"),
        evidence=str(tmp_path / "evidence"),
        instruments=str(INSTRUMENTS),
    )


def engine(
    tmp_path: Path,
    *,
    target: str = "172.31.0.10",
    dry_run: bool = False,
    with_kernel: bool = True,
    rules: Path | None = None,
    max_cycles: int = 5,
    max_actions: int = 512,
) -> Engine:
    options = EngineOptions(
        target=target,
        engagement="range-lab",
        state_dir=tmp_path / "state",
        rules_dir=rules or RULES,
        instruments_dir=INSTRUMENTS,
        dry_run=dry_run,
        max_cycles=max_cycles,
        max_actions=max_actions,
        kernel=kernel(tmp_path) if with_kernel and not dry_run else None,
    )
    return Engine(options)


def write_rule(directory: Path, name: str, template: dict) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{name}.json"
    path.write_text(json.dumps(template, indent=2) + "\n", encoding="utf-8")
    return path


def set_fake_mode(mode: str) -> None:
    os.environ["FAKE_KERNEL_MODE"] = mode


def clear_fake_mode() -> None:
    os.environ.pop("FAKE_KERNEL_MODE", None)


def base_template(**overrides) -> dict:
    template = {
        "id": "DD-TEST-PROBE-001",
        "name": "test probe",
        "phase": "map",
        "severity": "info",
        "tags": ["test"],
        "oracle": "stdout is non-empty",
        "references": [],
        "when": {"fact": "host.scanned", "op": "eq", "value": False},
        "actions": [
            {
                "instrument": "dd-nmap-discover",
                "kind": "scan",
                "target": "{host}",
            }
        ],
        "extract": [{"name": "hosts", "from": "stdout", "regex": "<host\\b"}],
        "emit": {},
        "node": None,
    }
    template.update(overrides)
    return template
