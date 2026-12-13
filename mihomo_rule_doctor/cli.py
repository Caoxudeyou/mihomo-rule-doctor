"""Command-line interface."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .analysis import analyze
from .parser import ParseError, parse_config
from .providers import load_provider_counts
from .report import render_json, render_text
from .urls import UrlCheck, check_url


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mihomo-rule-doctor",
        description=(
            "Analyze a Clash / Mihomo / Stash config: count and expand "
            "rules, find shadowed or duplicate rules, estimate rule "
            "memory, and check rule-provider / GeoIP URLs. "
            "Secrets are never printed."
        ),
    )
    parser.add_argument("config", help="path to config.yaml")
    parser.add_argument("--json", action="store_true", help="output JSON")
    parser.add_argument(
        "--check-urls",
        action="store_true",
        help="check rule-provider and geox-url reachability (network)",
    )
    parser.add_argument(
        "--provider-dir",
        metavar="DIR",
        help="directory containing downloaded rule-provider files",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=5.0,
        help="per-URL timeout in seconds for --check-urls (default: 5)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    config_path = Path(args.config)
    try:
        text = config_path.read_text(encoding="utf-8")
    except OSError as exc:
        print(f"error: cannot read {config_path}: {exc}", file=sys.stderr)
        return 2
    try:
        config = parse_config(text)
    except ParseError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    provider_dir = Path(args.provider_dir) if args.provider_dir else None
    load_provider_counts(config, config_path.parent, provider_dir)
    analysis = analyze(config)

    url_checks: list[UrlCheck] = []
    if args.check_urls:
        for name, provider in config.providers.items():
            if provider.url:
                url_checks.append(
                    check_url(f"provider {name}", provider.url, args.timeout)
                )
        for name, url in config.geox_urls.items():
            url_checks.append(check_url(f"geox-url {name}", url, args.timeout))

    if args.json:
        print(render_json(config, analysis, url_checks))
    else:
        print(render_text(config, analysis, url_checks))
    return 0
