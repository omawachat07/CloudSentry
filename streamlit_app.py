"""Root Streamlit entrypoint for CloudSentry (supports Streamlit Cloud auto-detection & local runs)."""

from __future__ import annotations

import runpy
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

# Delegate execution to the primary workbench script
runpy.run_path(str(REPO_ROOT / "app" / "streamlit_app.py"), run_name="__main__")
