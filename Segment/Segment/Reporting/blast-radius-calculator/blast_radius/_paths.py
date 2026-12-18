from __future__ import annotations

import os
import sys
from pathlib import Path

ENTRY_SCRIPT_NAME = "blast_radius_calculator.py"


def project_root() -> Path:
    """Root for .env, data/, and output/.

    Resolution order:
      1. ``BRC_PROJECT_ROOT`` if set.
      2. The directory containing ``blast_radius_calculator.py`` when that script
         is the entry point (``uv run blast_radius_calculator.py ...``).
      3. The current working directory (console-script invocation, e.g.
         ``uv run blast-radius-calculator ...`` from the tool directory).
    """
    override = os.environ.get("BRC_PROJECT_ROOT")
    if override:
        return Path(override).resolve()
    argv0 = Path(sys.argv[0])
    if argv0.name == ENTRY_SCRIPT_NAME:
        return argv0.resolve().parent
    return Path.cwd()
