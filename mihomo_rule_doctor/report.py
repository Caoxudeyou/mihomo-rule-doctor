"""Render an analysis as text or JSON. Secrets are never included."""

from __future__ import annotations

import json

from .analysis import Analysis
from .models import Config
from .urls import UrlCheck, redact_url


def _human_bytes(num: int) -> str:
    if num < 1024:
        return f"{num} B"
    if num < 1024 * 1024:
        return f"{num / 1024:.1f} KiB"
    return f"{num / (1024 * 1024):.2f} MiB"


def to_dict(
    config: Config, analysis: Analysis, url_checks: list[UrlCheck] | None = None
) -> dict[str, object]:
    """Build the JSON-serializable report (URLs redacted, no secrets)."""
    return {
        "rules": {
            "total": analysis.total_rules,
            "by_type": dict(analysis.by_type.most_common()),
            "by_target": dict(analysis.by_target.most_common()),
        },
        "providers": {
            name: {
                "behavior": provider.behavior,
                "url": redact_url(provider.url),
                "local_file": provider.local_file,
                "entries": provider.entry_count,  # null = not counted
            }
            for name, provider in config.providers.items()
        },
        "expanded_total": analysis.expanded_total,
        "uncounted_providers": analysis.uncounted_providers,
        "external_controller": config.external_controller or None,
        "secret_present": config.has_secret,
        "memory_estimate": analysis.memory_estimate,
        "findings": [
            {"kind": f.kind, "rule": f.rule_index, "message": f.message}
            for f in analysis.findings
        ],
        "url_checks": [
            {
                "label": check.label,
                "url": check.url,
                "ok": check.ok,
                "status": check.status,
                "error": check.error,
                "jsdelivr_mirror": check.mirror,
            }
            for check in (url_checks or [])
        ],
    }


def render_json(
    config: Config, analysis: Analysis, url_checks: list[UrlCheck] | None = None
) -> str:
    return json.dumps(to_dict(config, analysis, url_checks), indent=2, ensure_ascii=False)


def render_text(
    config: Config, analysis: Analysis, url_checks: list[UrlCheck] | None = None
) -> str:
    lines: list[str] = []
    lines.append("mihomo-rule-doctor report")
    lines.append("=" * 60)
    lines.append(f"Rules: {analysis.total_rules}")
    lines.append("  by type:   " + ", ".join(
        f"{name} {count}" for name, count in analysis.by_type.most_common()
    ))
    lines.append("  by target: " + ", ".join(
        f"{name} {count}" for name, count in analysis.by_target.most_common()
    ))

    if config.providers:
        lines.append("")
        lines.append("Rule providers:")
        for name, provider in config.providers.items():
            if provider.entry_count is None:
                detail = "entries not counted (no local file found)"
            else:
                detail = f"{provider.entry_count} entries ({provider.local_file})"
            lines.append(f"  {name} [{provider.behavior or '?'}]: {detail}")
            if provider.url:
                lines.append(f"    url: {redact_url(provider.url)}")
    lines.append("")
    expanded = f"Expanded total (rules + counted provider entries): {analysis.expanded_total}"
    if analysis.uncounted_providers:
        expanded += (
            f"  [excludes uncounted: {', '.join(analysis.uncounted_providers)}]"
        )
    lines.append(expanded)

    estimate = analysis.memory_estimate
    lines.append(
        "Rule-data memory estimate: "
        f"{_human_bytes(int(estimate['low_bytes']))} - "
        f"{_human_bytes(int(estimate['high_bytes']))} "
        f"for {estimate['entries']} entries"
    )
    lines.append(f"  ({estimate['method']})")

    if config.external_controller:
        lines.append(
            f"External controller: {config.external_controller} "
            f"(secret {'set' if config.has_secret else 'NOT set'})"
        )

    lines.append("")
    if analysis.findings:
        lines.append(f"Findings ({len(analysis.findings)}):")
        for finding in analysis.findings:
            lines.append(f"  [{finding.kind}] {finding.message}")
    else:
        lines.append("Findings: none")

    if url_checks:
        lines.append("")
        lines.append("URL checks:")
        for check in url_checks:
            status = check.status if check.status is not None else check.error
            lines.append(
                f"  {'OK ' if check.ok else 'FAIL'} {check.label}: "
                f"{check.url} ({status})"
            )
            if not check.ok and check.mirror:
                lines.append(f"       try jsDelivr mirror: {check.mirror}")
    return "\n".join(lines)
