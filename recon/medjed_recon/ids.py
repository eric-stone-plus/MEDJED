"""Deterministic identifiers for persisted recon records.

The engine must produce the same action and observation ids for the same input
state and fake kernel. Hashing the stable identity parts gives that property
without a random UUID, and the shape stays inside the kernel's action-id
pattern (lower-case, 3-64 characters).
"""

from __future__ import annotations

import hashlib


def identifier(prefix: str, *parts: object) -> str:
    """Return ``prefix-<24 hex>`` derived from the stable parts."""
    hasher = hashlib.sha256()
    for part in parts:
        hasher.update(str(part).encode("utf-8"))
        hasher.update(b"\x00")
    return f"{prefix}-{hasher.hexdigest()[:24]}"
