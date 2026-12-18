# /// script
# requires-python = ">=3.11"
# dependencies = [
#     "httpx",
#     "python-dotenv",
# ]
# ///
"""Blast Radius Calculator -- entry point.

Simulates which ports a single host could reach across a Zero Networks
environment, using only platform data (no packets are sent).

Usage:
    uv run blast_radius_calculator.py --sourceHost SERVER01.corp.example.com

Implementation lives in the blast_radius/ package beside this file.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from blast_radius.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
