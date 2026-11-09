"""Where urlV keeps its local state (.env, database, cache, scan logs)."""

from __future__ import annotations

import os
from pathlib import Path


def data_dir() -> Path:
    """Return the directory holding urlV's local state.

    Resolution order:
    1. ``URLV_HOME`` if set.
    2. The source checkout, when running from one (keeps the historical layout).
    3. ``$XDG_DATA_HOME/urlv`` (``~/.local/share/urlv``) for pip installs, where
       the package's parent directory is site-packages and must not be written.
    """
    override = os.getenv("URLV_HOME")
    if override:
        root = Path(override).expanduser()
    else:
        source_root = Path(__file__).resolve().parent.parent
        if (source_root / "pyproject.toml").is_file():
            return source_root
        base = os.getenv("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
        root = Path(base).expanduser() / "urlv"
    try:
        root.mkdir(parents=True, exist_ok=True)
    except OSError:
        pass
    return root
