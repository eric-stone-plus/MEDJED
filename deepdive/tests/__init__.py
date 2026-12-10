"""Test package.

The documented acceptance command runs discovery from the repository root, so
make the package importable without requiring a PYTHONPATH prefix. The Makefile
runs from ``deepdive/``; this insert is harmless there too.
"""

from __future__ import annotations

import sys
from pathlib import Path

_PACKAGE_ROOT = Path(__file__).resolve().parents[1]
if str(_PACKAGE_ROOT) not in sys.path:
    sys.path.insert(0, str(_PACKAGE_ROOT))
