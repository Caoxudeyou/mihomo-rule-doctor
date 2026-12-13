# Changelog

## 0.1.0 - 2026-12-14

Initial release.

- Count rules by type and target policy
- Expand rule-provider entry counts from local files
  (`classical` / `domain` / `ipcidr`, `payload:` YAML or plain text);
  missing files are reported as not counted
- Detect duplicate, shadowed, unreachable-after-`MATCH`,
  `MATCH`-not-last, and missing-provider rules
- Rule-data memory estimate with stated method (not a measured RSS)
- `--check-urls` reachability checks for provider and `geox-url` URLs
  with jsDelivr mirror suggestions
- `--json` output
- Secret-safe by design: `secret` value never stored, `proxies:`
  never read, URL credentials/query strings redacted
- Zero third-party dependencies (Python 3.10+ standard library)
