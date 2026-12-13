# mihomo-rule-doctor

[![CI](https://github.com/Caoxudeyou/mihomo-rule-doctor/actions/workflows/ci.yml/badge.svg)](https://github.com/Caoxudeyou/mihomo-rule-doctor/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

分析 Clash / Mihomo / Stash 配置：统计规则、展开规则集条数、找出重复和被遮蔽的规则、估算规则数据内存、检查规则集与 GeoIP 下载地址是否可达——全程不输出你的密钥、节点密码或订阅 token。

Analyze Clash / Mihomo / Stash configs: count and expand rules, find
shadowed or duplicate rules, estimate rule memory, and check
rule-provider / GeoIP download URLs — without ever printing your secrets.

## Why

If you run Stash on iOS or Mihomo anywhere, you have probably wondered:

- "My config shows 142 rules but the phone says 4,657 — which is it?"
  (Both: 142 hand-written rules plus expanded rule-provider entries.)
- "How much memory do my rules use?" Dashboards show `0 B` because the
  external-controller API does not report kernel memory. This tool
  gives an honest estimate range with the method spelled out, instead
  of a fake exact number.
- "GeoIP / rule-provider downloads keep failing." `--check-urls` tests
  each download URL and suggests a jsDelivr CDN mirror for
  GitHub-hosted files.
- "Are any of my rules dead?" Duplicate, shadowed (an earlier
  `DOMAIN-KEYWORD` / `DOMAIN-SUFFIX` / `IP-CIDR` matches first),
  unreachable-after-`MATCH`, and missing-provider rules are reported
  with their rule numbers.

## Features

- Rule counts by type (`DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `IP-CIDR`,
  `RULE-SET`, `MATCH`, ...) and by target policy
- Rule-provider expansion counting from local files
  (`classical` / `domain` / `ipcidr`, `payload:` YAML or plain text);
  providers without a local file are explicitly marked *not counted*,
  never guessed
- Duplicate, shadowed, unreachable, `MATCH`-not-last, and
  missing-provider detection
- Rule-data memory estimate (range + method, clearly labeled estimate)
- `--check-urls`: reachability of provider and `geox-url` URLs, with
  jsDelivr mirror suggestions (suggestions only; files are never modified)
- `--json` output for scripting
- Zero third-party dependencies; Python 3.10+ standard library only.
  A small YAML-subset parser reads only `rules`, `rule-providers`,
  `geox-url`, `external-controller`, and whether `secret` is set.
  Unsupported YAML shapes fail loudly with a line number.

## Safety

- The `secret` value is never stored or printed — only whether it is set.
- `proxies:` and other sections are skipped entirely, so node servers
  and passwords are never read.
- URLs are printed with credentials and query strings redacted
  (`https://example.com/rules.yaml?***`), so subscription tokens
  cannot leak into a report you paste somewhere.
- The tool never modifies your config. Mirror suggestions are text only.

## Install

Run directly from a clone (no dependencies to install):

```bash
git clone https://github.com/Caoxudeyou/mihomo-rule-doctor.git
cd mihomo-rule-doctor
python3 -m mihomo_rule_doctor examples/config.yaml
```

Or install with pip:

```bash
pip install .
mihomo-rule-doctor path/to/config.yaml
```

## Usage

```bash
# Basic report; provider files are resolved from each provider's `path:`
python3 -m mihomo_rule_doctor config.yaml

# Point at the directory where your client downloaded provider files
python3 -m mihomo_rule_doctor config.yaml --provider-dir ./ruleset

# Also check provider / GeoIP download URLs (network access)
python3 -m mihomo_rule_doctor config.yaml --check-urls

# Machine-readable output
python3 -m mihomo_rule_doctor config.yaml --json
```

## Example output

Real output from the synthetic example in `examples/`:

```text
$ python3 -m mihomo_rule_doctor examples/config.yaml
mihomo-rule-doctor report
============================================================
Rules: 12
  by type:   DOMAIN-SUFFIX 4, RULE-SET 3, IP-CIDR 1, DOMAIN-KEYWORD 1, DOMAIN 1, GEOIP 1, MATCH 1
  by target: DIRECT 7, Proxy 4, REJECT 1

Rule providers:
  ads [domain]: 5 entries (examples/ruleset/ads.yaml)
    url: https://raw.githubusercontent.com/example-org/rules/main/ads.yaml?***
  cn-ip [ipcidr]: 3 entries (examples/ruleset/cn-ip.yaml)
    url: https://raw.githubusercontent.com/example-org/rules/main/cn-ip.yaml
  not-downloaded [classical]: entries not counted (no local file found)
    url: https://example.invalid/rules.yaml

Expanded total (rules + counted provider entries): 20  [excludes uncounted: not-downloaded]
Rule-data memory estimate: 1.7 KiB - 3.0 KiB for 20 entries
  (estimate only: entry text + 64-128 bytes/entry index overhead; not a measured kernel RSS (the external-controller API does not report kernel memory))
External controller: 127.0.0.1:9090 (secret set)

Findings (4):
  [shadowed] rule #5 (DOMAIN-SUFFIX,video.example.com,Proxy) is shadowed: DOMAIN-KEYWORD 'video' (rule #4) matches first
  [shadowed] rule #7 (DOMAIN,www.example.com,DIRECT) is shadowed: DOMAIN-SUFFIX 'example.com' (rule #6) matches first
  [duplicate] rule #8 duplicates rule #6: DOMAIN-SUFFIX,example.com,DIRECT
  [missing-provider] rule #10 references RULE-SET 'missing-provider', which is not defined in rule-providers
```

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## Roadmap

- [ ] `DOMAIN-WILDCARD` / `DOMAIN-REGEX` shadow checks
- [ ] Provider entry-level duplicate detection across providers
- [ ] Optional download-and-count for providers without a local file
- [ ] Stash-specific config quirks (override scripts, `script` rules)

## License

MIT. See [LICENSE](LICENSE).
