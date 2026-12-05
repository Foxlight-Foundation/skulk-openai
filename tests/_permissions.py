"""Cross-platform owner-only permission test helpers."""

import subprocess
import sys
from pathlib import Path

from skulk_openai._files import create_private_directory, is_private_path


def expose_permissions(path: Path, *, directory: bool = False) -> None:
    """Grant world read access so owner-only checks reject ``path``."""
    if sys.platform == "win32":
        subprocess.run(
            ["icacls", str(path), "/grant", "*S-1-1-0:(R)"],
            check=True,
            capture_output=True,
        )
        return
    path.chmod(0o755 if directory else 0o644)


def restore_permissions(path: Path, *, directory: bool = False) -> None:
    """Restore owner-only access on ``path``."""
    if sys.platform == "win32":
        subprocess.run(
            ["icacls", str(path), "/remove", "*S-1-1-0"],
            check=True,
            capture_output=True,
        )
        return
    path.chmod(0o700 if directory else 0o600)


__all__ = [
    "create_private_directory",
    "expose_permissions",
    "is_private_path",
    "restore_permissions",
]
