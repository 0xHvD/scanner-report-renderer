"""The report names accounts and weaknesses of the directory. After writing it, only the current user (and SYSTEM on Windows) may
read it: on Windows the inherited permissions are removed, on other systems the mode is set to 600."""

from __future__ import annotations

import os
import subprocess
import sys


def restrict(path: str) -> None:
    """Restricts the file; failures are reported to stderr and never stop the run."""
    try:
        if sys.platform == "win32":
            _restrict_windows(path)
        else:
            os.chmod(path, 0o600)
    except (OSError, subprocess.SubprocessError, RuntimeError) as ex:
        print(f"[WARNING] The permissions of '{path}' could not be restricted: {ex}. Protect the file yourself.", file=sys.stderr)


def _restrict_windows(path: str) -> None:
    user = os.environ.get("USERDOMAIN", "") + "\\" + os.environ.get("USERNAME", "") if os.environ.get("USERNAME") else None
    if user is None:
        raise RuntimeError("the current user is unknown")
    # drop the permissions inherited from the folder, then grant full control to the user and to SYSTEM (S-1-5-18)
    result = subprocess.run(
        ["icacls", path, "/inheritance:r", "/grant:r", f"{user}:(F)", "*S-1-5-18:(F)"],
        capture_output=True, text=True, check=False)
    if result.returncode != 0:
        raise RuntimeError((result.stderr or result.stdout).strip() or f"icacls returned {result.returncode}")
