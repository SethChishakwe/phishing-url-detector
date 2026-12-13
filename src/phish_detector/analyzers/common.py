"""
common.py — shared config, helpers, and the schema-compliant result builder
used by the three static analyzers.
"""

from __future__ import annotations

import ipaddress
import re
import time
import unicodedata
import urllib.parse
from typing import Any, Dict, List, Optional, Tuple

import idna
import tldextract

# ---------------------------------------------------------------------------
# Configuration: weights & confidence
# ---------------------------------------------------------------------------

WEIGHTS: Dict[str, float] = {
    "ssl": 0.20,
    "domain_age": 0.20,
    "typosquat": 0.20,
    "ip_host": 0.15,
    "keywords": 0.15,
    "reputation": 0.10,
}

CONFIDENCE: Dict[str, float] = {
    "ip_host": 0.95,
    "keywords": 0.70,
    "typosquat": 0.85,
}

# Top-50 most-targeted brands (lowercase, no TLD).
TOP_TARGET_BRANDS = (
    "paypal", "apple", "microsoft", "google", "amazon", "facebook", "netflix",
    "instagram", "linkedin", "twitter", "whatsapp", "dropbox", "adobe",
    "coinbase", "binance", "blockchain", "metamask", "chase", "wellsfargo",
    "bankofamerica", "citibank", "hsbc", "barclays", "santander", "revolut",
    "dhl", "fedex", "ups", "usps", "royalmail", "outlook", "office365",
    "icloud", "steam", "roblox", "epicgames", "discord", "telegram", "spotify",
    "youtube", "gmail", "yahoo", "protonmail", "sberbank", "alipay", "visa",
    "mastercard", "americanexpress", "docusign", "godaddy",
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def now_ms() -> float:
    return time.perf_counter() * 1000.0


MAX_URL_LEN = 2048

# Defang notations seen in analyst tickets / threat-intel feeds. Longer tokens first.
_DEFANG = (
    ("[://]", "://"), ("(://)", "://"), ("[:]//", "://"), ("[:]", ":"), ("(:)", ":"),
    ("[.]", "."), ("(.)", "."), ("{.}", "."), ("[dot]", "."), ("(dot)", "."),
    ("[@]", "@"), ("(@)", "@"), ("[at]", "@"), ("[/]", "/"),
)
_DEFANG_MAP = {k: v for k, v in _DEFANG}
_DEFANG_RE = re.compile("|".join(re.escape(k) for k, _ in _DEFANG), re.I)


def refang(raw: str) -> str:
    """hxxps://paypa1[.]com -> https://paypa1.com"""
    s = re.sub(r"^\s*hxxp", "http", raw.strip(), flags=re.I)
    return _DEFANG_RE.sub(lambda m: _DEFANG_MAP[m.group(0).lower()], s)


def normalize_url(raw: str) -> str:
    """Analyst-pasted text -> the URL a browser would actually load.

    Refangs, drops tab/CR/LF and invisible/format/control characters (bidi
    overrides, zero-width, ESC), and applies the WHATWG rule that '\\' is '/'
    before the query/fragment, so ``https://evil.com\\@paypal.com`` resolves to
    evil.com here exactly as it does in the victim's browser.
    """
    if not isinstance(raw, str):
        raise ValueError("URL must be a string")
    s = "".join(c for c in refang(raw) if unicodedata.category(c) not in ("Cc", "Cf"))
    if not s:
        raise ValueError("empty URL")
    if len(s) > MAX_URL_LEN:
        raise ValueError(f"URL longer than {MAX_URL_LEN} characters")
    m = re.match(r"(?i)(https?):[/\\]*", s)
    if m:
        s = m.group(1).lower() + "://" + s[m.end():]
    elif "://" not in s:
        s = "http://" + s.lstrip("/\\")
    cut = min((i for i in (s.find("?"), s.find("#")) if i != -1), default=len(s))
    return s[:cut].replace("\\", "/") + s[cut:]


def split_url(url: str) -> urllib.parse.SplitResult:
    return urllib.parse.urlsplit(normalize_url(url))


def to_ascii_host(host: str) -> str:
    """Wire form of a hostname per UTS #46 (what browsers send), not IDNA2003.
    The stdlib 'idna' codec turns faß.de into fass.de; browsers use xn--fa-hia.de."""
    host = host.strip().rstrip(".").lower()
    if not host:
        raise ValueError("empty host")
    if host.isascii() and "xn--" not in host:
        return host
    try:
        return idna.encode(host, uts46=True, transitional=False).decode("ascii")
    except idna.IDNAError as exc:
        raise ValueError(f"invalid IDN host: {exc}") from exc


def to_unicode_host(host: str) -> str:
    """Display/analysis form: xn--pypal-4ve.com -> p\u0430ypal.com. Best effort."""
    try:
        return idna.decode(host.rstrip("."), uts46=True)
    except idna.IDNAError:
        return host


# One offline extractor for every analyzer: no PSL download / cache write from
# worker threads, and keyword/typosquat/whois can no longer disagree.
_EXTRACT = tldextract.TLDExtract(suffix_list_urls=())


def registered_parts(url: str) -> Tuple[str, Any]:
    """-> (unicode_hostname, tldextract.ExtractResult) for the refanged URL."""
    host = to_unicode_host(split_url(url).hostname or "")
    return host, _EXTRACT(host)


def is_public_ip(addr: str) -> bool:
    """True only for globally routable unicast addresses (SSRF guard)."""
    ip = ipaddress.ip_address(addr.split("%", 1)[0])
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip.is_global and not ip.is_multicast


def printable(text: str) -> str:
    """Escape control/non-ASCII characters before writing untrusted text to a terminal."""
    return ascii(text)[1:-1]


def make_result(
    *,
    analyzer: str,
    vector: str,
    score: int,
    status: str = "complete",
    findings: Optional[List[Dict[str, str]]] = None,
    evidence: Optional[Dict[str, Any]] = None,
    confidence: Optional[float] = None,
    error: Optional[str] = None,
    duration_ms: int = 0,
) -> Dict[str, Any]:
    """Build a schema-compliant AnalyzerResult dict."""
    weight = WEIGHTS[vector]
    conf = CONFIDENCE[vector] if confidence is None else confidence

    if status in ("error", "skipped"):
        weighted_contribution: Optional[float] = None
    else:
        contribution = round(score * weight, 4)
        if status == "partial":
            contribution = round(contribution * conf, 4)
        weighted_contribution = contribution

    return {
        "analyzer": analyzer,
        "vector": vector,
        "status": status,
        "score": max(0, min(100, int(score))),
        "weight": weight,
        "weighted_contribution": weighted_contribution,
        "confidence": conf,
        "findings": findings or [],
        "evidence": evidence or {},
        "metadata": {
            "duration_ms": duration_ms,
            "cached": False,
            "error": error,
        },
    }


def finding(code: str, severity: str, message: str) -> Dict[str, str]:
    return {"code": code, "severity": severity, "message": message}


def levenshtein(a: str, b: str) -> int:
    """Try rapidfuzz, fall back to pure-Python implementation."""
    try:
        from rapidfuzz.distance import Levenshtein as _L
        return _L.distance(a, b)
    except ImportError:
        pass
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]
