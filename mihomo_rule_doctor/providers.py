"""Counting entries in local rule-provider files.

Supported local formats (all three Mihomo behaviors):

- ``classical`` / ``domain`` / ``ipcidr`` YAML with a ``payload:`` list
- plain text, one entry per line (``.txt`` / ``.list`` style)

Comments (``#``) and blank lines never count. If no local file can be
found for a provider, its count stays ``None`` and the report says so
explicitly instead of guessing from the URL.
"""

from __future__ import annotations

from pathlib import Path

from .models import Config, Provider
from .parser import _unquote

_CANDIDATE_SUFFIXES = (".yaml", ".yml", ".txt", ".list")


def count_provider_entries(text: str) -> int:
    """Count entries in one provider file's text."""
    lines = text.splitlines()
    has_payload = any(line.strip() == "payload:" for line in lines)
    count = 0
    in_payload = not has_payload
    for line in lines:
        stripped = line.strip()
        if has_payload and stripped == "payload:":
            in_payload = True
            continue
        if not in_payload or not stripped or stripped.startswith("#"):
            continue
        if has_payload:
            if stripped.startswith("- "):
                if _unquote(stripped[2:]):
                    count += 1
            elif not line.startswith((" ", "\t")):
                in_payload = False  # a new top-level key ends the payload
        else:
            count += 1
    return count


def _find_local_file(
    provider: Provider, config_dir: Path, provider_dir: Path | None
) -> Path | None:
    candidates: list[Path] = []
    if provider.path:
        raw = Path(provider.path)
        candidates.append(raw if raw.is_absolute() else config_dir / raw)
        if provider_dir is not None:
            candidates.append(provider_dir / raw.name)
    if provider_dir is not None:
        for suffix in _CANDIDATE_SUFFIXES:
            candidates.append(provider_dir / f"{provider.name}{suffix}")
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None


def load_provider_counts(
    config: Config, config_dir: Path, provider_dir: Path | None = None
) -> None:
    """Fill in ``local_file`` / ``entry_count`` for each provider in place."""
    for provider in config.providers.values():
        found = _find_local_file(provider, config_dir, provider_dir)
        if found is None:
            continue
        provider.local_file = str(found)
        provider.entry_count = count_provider_entries(
            found.read_text(encoding="utf-8", errors="replace")
        )
