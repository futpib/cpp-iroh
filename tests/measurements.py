"""Save machine-readable results alongside the human-readable test output."""

import json
import os
from pathlib import Path


def save(results):
    if path := os.environ.get("IROH_TEST_RESULTS"):
        Path(path).write_text(json.dumps(results, indent=2, allow_nan=False) + "\n")
