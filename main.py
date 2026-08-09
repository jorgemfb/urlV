#!/home/jorge/Proyectos/urlV/.venv/bin/python
# -*- coding: utf-8 -*-
"""Compatibility wrapper for the urlV CLI."""

import os
import sys
import logging
from pathlib import Path


class _BrokenHashlibBlake2Filter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        message = record.getMessage()
        return not (
            message.startswith("code for hash ")
            and message.endswith(" was not found.")
            and ("blake2b" in message or "blake2s" in message)
        )


logging.getLogger().addFilter(_BrokenHashlibBlake2Filter())


def _reexec_with_project_venv() -> None:
    project_root = Path(__file__).resolve().parent
    venv_root = project_root / ".venv"
    venv_python = project_root / ".venv" / "bin" / "python"
    if not venv_python.exists():
        return
    if Path(sys.prefix).resolve() == venv_root.resolve():
        return
    os.execv(
        str(venv_python),
        [str(venv_python), str(Path(__file__).resolve()), *sys.argv[1:]],
    )


_reexec_with_project_venv()

from urlv.cli import main


if __name__ == "__main__":
    main()
