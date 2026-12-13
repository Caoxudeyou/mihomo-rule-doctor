"""A small, honest YAML-subset parser for Mihomo configs.

Zero third-party dependencies is a design goal, so instead of PyYAML
this module parses only the shapes Mihomo configs actually use for the
fields we need:

- top-level scalars (``external-controller``, ``secret`` presence)
- ``geox-url:`` mapping of name -> URL
- ``rule-providers:`` mapping of name -> flat mapping of scalars
- ``rules:`` list of plain or quoted scalars

Anything outside that subset (flow style ``rules: [...]``, anchors,
block scalars in these sections, tabs) raises :class:`ParseError`
with the line number instead of being silently misread. Sections we
do not need (``proxies:``, ``proxy-groups:``, ...) are skipped
entirely, so node credentials are never even read into memory.
"""

from __future__ import annotations

import re

from .models import Config, Provider, Rule

_TOP_KEY = re.compile(r"^([A-Za-z0-9_-]+):\s*(.*)$")
_NESTED_KEY = re.compile(r"^(\s+)([^:\s][^:]*):\s*(.*)$")
_LIST_ITEM = re.compile(r"^(\s*)-\s+(.*)$")


class ParseError(ValueError):
    """Raised when the config uses YAML this subset cannot parse."""


def _unquote(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        inner = value[1:-1]
        if value[0] == "'":
            return inner.replace("''", "'")
        return inner.replace('\\"', '"').replace("\\\\", "\\")
    # Strip a trailing comment on unquoted scalars: "value  # note".
    if " #" in value:
        value = value.split(" #", 1)[0].rstrip()
    return value


def parse_rule(index: int, raw: str) -> Rule:
    """Split one rule string into type / value / target / options."""
    parts = [p.strip() for p in raw.split(",")]
    rule_type = parts[0].upper() if parts else ""
    if rule_type == "MATCH":
        target = parts[1] if len(parts) > 1 else ""
        return Rule(index, raw, rule_type, "", target, tuple(parts[2:]))
    value = parts[1] if len(parts) > 1 else ""
    target = parts[2] if len(parts) > 2 else ""
    return Rule(index, raw, rule_type, value, target, tuple(parts[3:]))


def parse_config(text: str) -> Config:
    """Parse config text into a :class:`Config`.

    Raises :class:`ParseError` for unsupported YAML shapes in the
    sections we read.
    """
    config = Config()
    section: str | None = None
    current_provider: Provider | None = None
    provider_indent: int | None = None

    for lineno, line in enumerate(text.splitlines(), start=1):
        if "\t" in line[: len(line) - len(line.lstrip())]:
            raise ParseError(f"line {lineno}: tab indentation is not supported")
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))

        if indent == 0:
            match = _TOP_KEY.match(line)
            if not match:
                raise ParseError(f"line {lineno}: cannot parse top-level line")
            key, value = match.group(1), match.group(2).strip()
            section = key
            current_provider = None
            provider_indent = None
            if key in ("rules", "rule-providers", "geox-url") and value:
                raise ParseError(
                    f"line {lineno}: flow-style '{key}: {value}' is not supported; "
                    "use block style"
                )
            if key == "external-controller":
                config.external_controller = _unquote(value)
            elif key == "secret":
                # Record presence only. The value is deliberately dropped.
                config.has_secret = bool(_unquote(value))
            continue

        if section == "rules":
            match = _LIST_ITEM.match(line)
            if not match:
                raise ParseError(f"line {lineno}: expected a '- RULE,...' list item")
            raw = _unquote(match.group(2))
            config.rules.append(parse_rule(len(config.rules) + 1, raw))

        elif section == "geox-url":
            match = _NESTED_KEY.match(line)
            if not match:
                raise ParseError(f"line {lineno}: expected 'name: url' under geox-url")
            config.geox_urls[match.group(2).strip()] = _unquote(match.group(3))

        elif section == "rule-providers":
            match = _NESTED_KEY.match(line)
            if not match:
                raise ParseError(f"line {lineno}: cannot parse rule-providers entry")
            name, value = match.group(2).strip(), match.group(3).strip()
            if provider_indent is None:
                provider_indent = indent
            if indent == provider_indent:
                if value:
                    raise ParseError(
                        f"line {lineno}: flow-style provider '{name}' is not supported"
                    )
                current_provider = Provider(name=name)
                config.providers[name] = current_provider
            elif current_provider is not None:
                field_name = name.lower()
                if field_name in ("type", "behavior", "url", "path", "interval"):
                    setattr(current_provider, field_name, _unquote(value))
                # Other provider fields (health-check, format, ...) are ignored.
            else:
                raise ParseError(f"line {lineno}: provider field before provider name")
        # All other sections (proxies, proxy-groups, dns, ...) are skipped.

    return config
