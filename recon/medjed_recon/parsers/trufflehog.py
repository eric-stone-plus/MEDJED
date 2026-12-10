"""trufflehog — credential findings with the credential left behind.

trufflehog's JSONL carries the secret in ``Raw``/``RawV2``/``SecretParts``.
No secret value reaches a finding, a summary or a dead letter: each row keeps
an 8-hex sha256 fingerprint, the detector, the source file/line and the
verified flag.  The same credential reported by two decoders is collapsed on
(fingerprint, detector, file).
"""

from __future__ import annotations

import hashlib
import json

from . import Parser, json_loads, register

_FP_LEN = 8


def _fingerprint(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()[:_FP_LEN]


@register
class TrufflehogParser(Parser):
    tool = "trufflehog"

    def _parse(self, stdout, stderr, action):
        findings: list[dict] = []
        dead: list[str] = []
        seen: set[tuple[str, str, str]] = set()

        for number, raw in enumerate(stdout.splitlines(), 1):
            line = raw.strip()
            if not line:
                continue
            try:
                item = json_loads(line)
            except ValueError:
                dead.append(self._marker(line))
                continue
            if not isinstance(item, dict) or not item.get("DetectorName"):
                dead.append(self._marker(line))
                continue

            raw_secret = str(item.get("Raw") or "")
            fingerprint = (_fingerprint(raw_secret) if raw_secret
                           else _fingerprint(f"row:{number}"))
            detector = str(item.get("DetectorName"))
            source = item.get("SourceMetadata")
            data = source.get("Data") if isinstance(source, dict) else None
            filesystem = data.get("Filesystem") if isinstance(data, dict) else None
            filesystem = filesystem if isinstance(filesystem, dict) else {}
            file_name = str(filesystem.get("file") or "")
            identity = (fingerprint, detector, file_name)
            if identity in seen:
                continue
            seen.add(identity)

            verified = bool(item.get("Verified"))
            line_no = filesystem.get("line")
            if isinstance(line_no, bool):
                line_no = None
            findings.append(self._finding(
                "secret.leak",
                f"{detector} credential in {file_name or 'scanned output'} "
                f"(fp {fingerprint})",
                url="",
                severity="critical" if verified else "high",
                extra={
                    "fingerprint": fingerprint,
                    "detector_name": detector,
                    "decoder": str(item.get("DecoderName") or ""),
                    "verified": verified,
                    "source_file": file_name,
                    "source_line": int(line_no) if isinstance(
                        line_no, (int, float)) else 0,
                    "source_url": str(action.get("url") or ""),
                },
            ))

        summary = (f"trufflehog: {len(findings)} secret(s), values withheld"
                   if findings else "trufflehog: 0 secrets")
        return self._result(summary, findings=findings, dead_letter=dead)

    @staticmethod
    def _marker(line: str) -> str:
        digest = hashlib.sha256(line.encode("utf-8", "replace")).hexdigest()[:8]
        return f"unparsed trufflehog line ({len(line)} chars, sha256 {digest})"
