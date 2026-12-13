"""URL redaction, reachability checks, and CDN mirror suggestions."""

from __future__ import annotations

import re
import urllib.error
import urllib.request
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

_RAW_GITHUB = re.compile(
    r"^https://raw\.githubusercontent\.com/([^/]+)/([^/]+)/([^/]+)/(.+)$"
)
_GITHUB_RAW_PATH = re.compile(
    r"^https://github\.com/([^/]+)/([^/]+)/(?:raw|blob)/([^/]+)/(.+)$"
)


def redact_url(url: str) -> str:
    """Return ``url`` with credentials and the query string hidden.

    Subscription and provider URLs often carry tokens in the query
    string, so reports must never print them verbatim.
    """
    if not url:
        return url
    parts = urlsplit(url)
    netloc = parts.netloc
    if "@" in netloc:  # userinfo
        netloc = "***@" + netloc.rsplit("@", 1)[1]
    query = "***" if parts.query else ""
    return urlunsplit((parts.scheme, netloc, parts.path, query, ""))


def jsdelivr_mirror(url: str) -> str | None:
    """Suggest a jsDelivr mirror for a GitHub-hosted file, if possible.

    Only plain repository files can be mirrored this way; release
    assets and other hosts return ``None``.
    """
    for pattern in (_RAW_GITHUB, _GITHUB_RAW_PATH):
        match = pattern.match(urlsplit(url)._replace(query="", fragment="").geturl())
        if match:
            owner, repo, branch, path = match.groups()
            return f"https://cdn.jsdelivr.net/gh/{owner}/{repo}@{branch}/{path}"
    return None


@dataclass
class UrlCheck:
    """Result of one reachability check (URL already redacted)."""

    label: str
    url: str
    ok: bool
    status: int | None
    error: str = ""
    mirror: str | None = None


def check_url(label: str, url: str, timeout: float = 5.0) -> UrlCheck:
    """Check whether ``url`` answers a HEAD (falling back to GET)."""
    mirror = jsdelivr_mirror(url)
    for method in ("HEAD", "GET"):
        request = urllib.request.Request(
            url, method=method, headers={"User-Agent": "mihomo-rule-doctor/0.1"}
        )
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                status = response.status
            return UrlCheck(label, redact_url(url), status < 400, status, mirror=mirror)
        except urllib.error.HTTPError as exc:
            if method == "HEAD" and exc.code in (403, 405, 501):
                continue  # some CDNs reject HEAD; retry with GET
            return UrlCheck(
                label, redact_url(url), False, exc.code, f"HTTP {exc.code}", mirror
            )
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            return UrlCheck(label, redact_url(url), False, None, str(exc), mirror)
    return UrlCheck(label, redact_url(url), False, None, "unreachable", mirror)
