"""Pytest configuration for the blast-radius-calculator tests.

Puts the tool root (the parent of ``tests/``) at the front of ``sys.path`` so the
tests can ``import blast_radius`` directly, without installing the package first.
"""

import sys
from pathlib import Path

TOOL_ROOT = Path(__file__).resolve().parent.parent
if str(TOOL_ROOT) not in sys.path:
    sys.path.insert(0, str(TOOL_ROOT))
