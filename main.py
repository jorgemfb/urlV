#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Compatibility wrapper for the urlV CLI."""

import os
import sys
from pathlib import Path


def _reexec_with_project_venv() -> None:
    project_root = Path(__file__).resolve().parent
    venv_python = project_root / ".venv" / "bin" / "python"
    if not venv_python.exists():
        return
    if Path(sys.executable).resolve() == venv_python.resolve():
        return
    os.execv(str(venv_python), [str(venv_python), str(Path(__file__).resolve()), *sys.argv[1:]])


_reexec_with_project_venv()

from urlv.cli import main


if __name__ == "__main__":
    main()
