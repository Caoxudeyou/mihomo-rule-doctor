"""Tests for mihomo-rule-doctor. All fixture data is synthetic."""

import json
import tempfile
import unittest
from pathlib import Path

from mihomo_rule_doctor.analysis import analyze
from mihomo_rule_doctor.parser import ParseError, parse_config
from mihomo_rule_doctor.providers import count_provider_entries, load_provider_counts
from mihomo_rule_doctor.report import render_json, render_text
from mihomo_rule_doctor.urls import jsdelivr_mirror, redact_url

CONFIG = """
external-controller: 127.0.0.1:9090
secret: "super-secret-value"
geox-url:
  geoip: "https://raw.githubusercontent.com/example-org/geo/release/geoip.dat?token=abc123"
rule-providers:
  ads:
    type: http
    behavior: domain
    url: "https://example.com/ads.yaml?token=abc123"
    path: ./ruleset/ads.yaml
rules:
  - DOMAIN-SUFFIX,example.com,DIRECT
  - DOMAIN,www.example.com,DIRECT
  - DOMAIN-KEYWORD,video,Proxy
  - DOMAIN-SUFFIX,video.example.org,Proxy
  - DOMAIN-SUFFIX,example.com,DIRECT
  - RULE-SET,ads,REJECT
  - RULE-SET,ghost,Proxy
  - MATCH,Proxy
  - DOMAIN-SUFFIX,late.example.com,DIRECT
proxies:
  - name: fake-node
    type: ss
    server: 203.0.113.10
    password: "node-password-must-not-leak"
"""


class ParserTests(unittest.TestCase):
    def test_rule_count_and_groups(self):
        analysis = analyze(parse_config(CONFIG))
        self.assertEqual(analysis.total_rules, 9)
        self.assertEqual(analysis.by_type["DOMAIN-SUFFIX"], 4)
        self.assertEqual(analysis.by_type["RULE-SET"], 2)
        self.assertEqual(analysis.by_target["DIRECT"], 4)

    def test_flow_style_rules_rejected(self):
        with self.assertRaises(ParseError):
            parse_config("rules: [MATCH,DIRECT]\n")

    def test_secret_value_not_stored(self):
        config = parse_config(CONFIG)
        self.assertTrue(config.has_secret)
        self.assertNotIn("super-secret-value", repr(config))


class ProviderTests(unittest.TestCase):
    def test_payload_count(self):
        text = "payload:\n  - '+.a.example.com'\n  # comment\n  - '+.b.example.com'\n"
        self.assertEqual(count_provider_entries(text), 2)

    def test_plain_text_count(self):
        self.assertEqual(count_provider_entries("a.example.com\n\n# x\nb.example.com\n"), 2)

    def test_expansion_and_uncounted(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "ruleset").mkdir()
            (root / "ruleset" / "ads.yaml").write_text(
                "payload:\n  - '+.a.example.com'\n  - '+.b.example.com'\n  - '+.c.example.com'\n"
            )
            config = parse_config(CONFIG)
            load_provider_counts(config, root)
            analysis = analyze(config)
            self.assertEqual(analysis.provider_counts["ads"], 3)
            self.assertEqual(analysis.expanded_total, 9 + 3)

    def test_missing_provider_file_not_counted(self):
        config = parse_config(CONFIG)
        load_provider_counts(config, Path("/nonexistent-dir"))
        analysis = analyze(config)
        self.assertIsNone(analysis.provider_counts["ads"])
        self.assertEqual(analysis.uncounted_providers, ["ads"])


class FindingsTests(unittest.TestCase):
    def setUp(self):
        self.analysis = analyze(parse_config(CONFIG))
        self.kinds = {(f.kind, f.rule_index) for f in self.analysis.findings}

    def test_duplicate_detected(self):
        self.assertIn(("duplicate", 5), self.kinds)

    def test_suffix_shadow_detected(self):
        self.assertIn(("shadowed", 2), self.kinds)

    def test_keyword_shadow_detected(self):
        self.assertIn(("shadowed", 4), self.kinds)

    def test_match_position_and_unreachable(self):
        self.assertIn(("match-position", 8), self.kinds)
        self.assertIn(("unreachable", 9), self.kinds)

    def test_missing_provider_detected(self):
        self.assertIn(("missing-provider", 7), self.kinds)


class SafetyTests(unittest.TestCase):
    def test_no_secrets_in_output(self):
        config = parse_config(CONFIG)
        analysis = analyze(config)
        for output in (render_text(config, analysis), render_json(config, analysis)):
            self.assertNotIn("super-secret-value", output)
            self.assertNotIn("node-password-must-not-leak", output)
            self.assertNotIn("abc123", output)  # URL query tokens redacted

    def test_json_is_valid(self):
        config = parse_config(CONFIG)
        data = json.loads(render_json(config, analyze(config)))
        self.assertEqual(data["rules"]["total"], 9)
        self.assertTrue(data["secret_present"])

    def test_url_redaction(self):
        self.assertEqual(
            redact_url("https://user:pass@example.com/x.yaml?token=abc"),
            "https://***@example.com/x.yaml?***",
        )
        self.assertEqual(
            redact_url("https://example.com/x.yaml"), "https://example.com/x.yaml"
        )

    def test_jsdelivr_mirror(self):
        self.assertEqual(
            jsdelivr_mirror(
                "https://raw.githubusercontent.com/example-org/rules/main/ads.yaml"
            ),
            "https://cdn.jsdelivr.net/gh/example-org/rules@main/ads.yaml",
        )
        self.assertIsNone(jsdelivr_mirror("https://example.com/ads.yaml"))


if __name__ == "__main__":
    unittest.main()
