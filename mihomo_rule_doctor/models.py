"""Data models shared across the package."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Rule:
    """One parsed entry from the top-level ``rules:`` list.

    ``index`` is 1-based, matching how users count rules in an editor.
    ``raw`` is the rule text as written (rules never contain secrets in
    Mihomo configs; node credentials live under ``proxies:``, which this
    tool never reads).
    """

    index: int
    raw: str
    type: str
    value: str
    target: str
    options: tuple[str, ...] = ()


@dataclass
class Provider:
    """One entry from ``rule-providers:``."""

    name: str
    type: str = ""
    behavior: str = ""
    url: str = ""
    path: str = ""
    interval: str = ""
    # Filled in later when a local file is found and counted.
    local_file: str | None = None
    entry_count: int | None = None  # None means "not counted", never guessed


@dataclass
class Config:
    """The subset of a Mihomo config this tool understands."""

    rules: list[Rule] = field(default_factory=list)
    providers: dict[str, Provider] = field(default_factory=dict)
    geox_urls: dict[str, str] = field(default_factory=dict)
    external_controller: str = ""
    has_secret: bool = False  # presence only; the value is never stored
