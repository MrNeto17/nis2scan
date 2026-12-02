"""Shared helpers for the parsers: file discovery and reading."""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from fnmatch import fnmatch
from pathlib import Path

# Directories that never hold the user's own infrastructure code: tool caches,
# vendored dependencies, virtualenvs. Scanning them is slow and produces noise.
DEFAULT_EXCLUDED_DIRS = frozenset(
    {".git", ".terraform", ".venv", "venv", "node_modules", "__pycache__", ".tox"}
)


def iter_files(root: Path, patterns: Iterable[str], exclude: Iterable[str] = ()) -> Iterator[Path]:
    """Yield files under root matching any glob pattern, sorted, skipping excluded paths.

    `exclude` holds fnmatch globs matched against the POSIX path relative to root
    (e.g. `legacy/*`, `*.generated.tf`).
    """
    exclude = list(exclude)
    found: set[Path] = set()
    for pattern in patterns:
        found.update(root.rglob(pattern))
    for path in sorted(found):
        if not path.is_file():
            continue
        relative = path.relative_to(root)
        if DEFAULT_EXCLUDED_DIRS.intersection(relative.parts[:-1]):
            continue
        rel_posix = relative.as_posix()
        if any(fnmatch(rel_posix, glob) for glob in exclude):
            continue
        yield path


def read_source(path: Path) -> str:
    """Read a source file as UTF-8, tolerating a BOM (common from Windows editors)."""
    return path.read_text(encoding="utf-8-sig", errors="replace")
