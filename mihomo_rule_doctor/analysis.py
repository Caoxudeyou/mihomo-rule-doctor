"""Rule statistics, duplicate/shadow detection, and memory estimation."""

from __future__ import annotations

import ipaddress
from collections import Counter
from dataclasses import dataclass, field

from .models import Config, Rule


@dataclass
class Finding:
    """One problem worth showing the user, tied to a 1-based rule index."""

    kind: str  # duplicate | shadowed | unreachable | match-position | missing-provider
    rule_index: int
    message: str


@dataclass
class Analysis:
    total_rules: int
    by_type: Counter[str]
    by_target: Counter[str]
    provider_counts: dict[str, int | None]
    expanded_total: int  # rules + counted provider entries
    uncounted_providers: list[str]
    findings: list[Finding] = field(default_factory=list)
    memory_estimate: dict[str, object] = field(default_factory=dict)


def _domain_shadow(earlier: Rule, later: Rule) -> str | None:
    """Return why ``earlier`` makes ``later`` unreachable, if it does."""
    if earlier.type == "DOMAIN-KEYWORD" and later.type in (
        "DOMAIN",
        "DOMAIN-SUFFIX",
        "DOMAIN-KEYWORD",
    ):
        keyword = earlier.value.lower()
        if keyword and keyword in later.value.lower():
            return (
                f"DOMAIN-KEYWORD '{earlier.value}' (rule #{earlier.index}) "
                f"matches first"
            )
    if earlier.type == "DOMAIN-SUFFIX" and later.type in ("DOMAIN", "DOMAIN-SUFFIX"):
        suffix = earlier.value.lower().lstrip(".")
        value = later.value.lower().lstrip(".")
        if value == suffix or value.endswith("." + suffix):
            return (
                f"DOMAIN-SUFFIX '{earlier.value}' (rule #{earlier.index}) "
                f"matches first"
            )
    if earlier.type == "DOMAIN" and later.type == "DOMAIN":
        if earlier.value.lower() == later.value.lower():
            return f"DOMAIN '{earlier.value}' (rule #{earlier.index}) matches first"
    if earlier.type in ("IP-CIDR", "IP-CIDR6") and later.type in (
        "IP-CIDR",
        "IP-CIDR6",
    ):
        try:
            earlier_net = ipaddress.ip_network(earlier.value, strict=False)
            later_net = ipaddress.ip_network(later.value, strict=False)
        except ValueError:
            return None
        if earlier_net.version == later_net.version and later_net.subnet_of(
            earlier_net
        ):
            return (
                f"{earlier.type} '{earlier.value}' (rule #{earlier.index}) "
                f"contains it and matches first"
            )
    return None


def _estimate_memory(config: Config, expanded_total: int) -> dict[str, object]:
    """Estimate rule-data memory as a range, with the method spelled out.

    This is an order-of-magnitude estimate of the *rule data*, not a
    measurement of any kernel process. Mihomo/Stash do not expose
    kernel RSS through the external-controller API, so no tool can
    report the real number from outside; anyone who shows you an exact
    figure is guessing. We assume each expanded entry costs its text
    length plus 64-128 bytes of index/trie overhead.
    """
    text_bytes = sum(len(rule.raw.encode()) for rule in config.rules)
    counted_entries = sum(
        p.entry_count or 0 for p in config.providers.values()
    )
    # Provider entry text is not retained; assume ~24 bytes per entry.
    text_bytes += counted_entries * 24
    low = text_bytes + expanded_total * 64
    high = text_bytes + expanded_total * 128
    return {
        "entries": expanded_total,
        "low_bytes": low,
        "high_bytes": high,
        "method": (
            "estimate only: entry text + 64-128 bytes/entry index overhead; "
            "not a measured kernel RSS (the external-controller API does "
            "not report kernel memory)"
        ),
    }


def analyze(config: Config) -> Analysis:
    """Compute statistics and findings for a parsed config."""
    by_type: Counter[str] = Counter(rule.type for rule in config.rules)
    by_target: Counter[str] = Counter(
        rule.target or "(none)" for rule in config.rules
    )
    provider_counts = {name: p.entry_count for name, p in config.providers.items()}
    uncounted = [name for name, count in provider_counts.items() if count is None]
    expanded_total = len(config.rules) + sum(
        count for count in provider_counts.values() if count is not None
    )

    findings: list[Finding] = []
    seen: dict[str, int] = {}
    match_index: int | None = None

    for rule in config.rules:
        normalized = ",".join(
            [rule.type, rule.value.lower(), rule.target, *rule.options]
        )
        if normalized in seen:
            findings.append(
                Finding(
                    "duplicate",
                    rule.index,
                    f"rule #{rule.index} duplicates rule #{seen[normalized]}: {rule.raw}",
                )
            )
        else:
            seen[normalized] = rule.index

        if match_index is not None:
            findings.append(
                Finding(
                    "unreachable",
                    rule.index,
                    f"rule #{rule.index} is after MATCH (rule #{match_index}) "
                    "and can never match",
                )
            )
        if rule.type == "MATCH":
            match_index = rule.index
            if rule.index != len(config.rules):
                findings.append(
                    Finding(
                        "match-position",
                        rule.index,
                        f"MATCH is rule #{rule.index} of {len(config.rules)}, "
                        "not the last rule",
                    )
                )
        if rule.type == "RULE-SET" and rule.value not in config.providers:
            findings.append(
                Finding(
                    "missing-provider",
                    rule.index,
                    f"rule #{rule.index} references RULE-SET '{rule.value}', "
                    "which is not defined in rule-providers",
                )
            )

    # Shadowing: O(n^2) is fine for hand-written rule lists (hundreds).
    for later in config.rules:
        if later.type in ("MATCH", "RULE-SET"):
            continue
        for earlier in config.rules[: later.index - 1]:
            if earlier.type in ("MATCH", "RULE-SET"):
                continue
            reason = _domain_shadow(earlier, later)
            if reason:
                # Exact duplicates are already reported as duplicates.
                if not any(
                    f.kind == "duplicate" and f.rule_index == later.index
                    for f in findings
                ):
                    findings.append(
                        Finding(
                            "shadowed",
                            later.index,
                            f"rule #{later.index} ({later.raw}) is shadowed: {reason}",
                        )
                    )
                break

    findings.sort(key=lambda f: (f.rule_index, f.kind))
    return Analysis(
        total_rules=len(config.rules),
        by_type=by_type,
        by_target=by_target,
        provider_counts=provider_counts,
        expanded_total=expanded_total,
        uncounted_providers=uncounted,
        findings=findings,
        memory_estimate=_estimate_memory(config, expanded_total),
    )
