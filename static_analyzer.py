"""
static_analyzer.py

Standalone static phishing checks over a URL:
  1. check_ip_url(url)          -> vector "ip_host"
  2. check_keywords(url)        -> vector "keywords"
  3. check_typosquatting(...)   -> vector "typosquat"

Each check returns an AnalyzerResult-shaped dict that validates against
schema.json (draft-07) and uses the configured weights below.
"""

from __future__ import annotations

import ipaddress
import re
import time
import urllib.parse
from typing import Any, Dict, Iterable, List, Optional, Tuple

try:
    import tldextract
except ImportError as exc:  # pragma: no cover
    raise ImportError(
        "tldextract is required. Install with: pip install tldextract"
    ) from exc

try:
    from rapidfuzz.distance import Levenshtein as _RFLevenshtein
    def _levenshtein(a: str, b: str) -> int:
        return _RFLevenshtein.distance(a, b)
except ImportError:  # pragma: no cover
    def _levenshtein(a: str, b: str) -> int:
        """Pure-Python fallback Levenshtein distance."""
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
                cur.append(min(
                    prev[j] + 1,
                    cur[j - 1] + 1,
                    prev[j - 1] + (ca != cb),
                ))
            prev = cur
        return prev[-1]


# ---------------------------------------------------------------------------
# Configuration: weights & thresholds
# ---------------------------------------------------------------------------

# Weights (0.0–1.0). Orchestrator uses these for the weighted sum.
WEIGHTS: Dict[str, float] = {
    "ssl": 0.20,
    "domain_age": 0.20,
    "typosquat": 0.20,
    "ip_host": 0.15,
    "keywords": 0.15,
    "reputation": 0.10,
}

# Static-analysis confidence per vector (how reliable the signal is).
CONFIDENCE: Dict[str, float] = {
    "ip_host": 0.95,
    "keywords": 0.70,
    "typosquat": 0.85,
}

# Top-50 most-targeted brands for typosquatting (lowercase, no TLD).
TOP_TARGET_BRANDS: Tuple[str, ...] = (
    "paypal", "apple", "microsoft", "google", "amazon", "facebook", "netflix",
    "instagram", "linkedin", "twitter", "whatsapp", "dropbox", "adobe",
    "coinbase", "binance", "blockchain", "metamask", "chase", "wellsfargo",
    "bankofamerica", "citibank", "hsbc", "barclays", "santander", "revolut",
    "dhl", "fedex", "ups", "usps", "royalmail", "outlook", "office365",
    "icloud", "steam", "roblox", "epicgames", "discord", "telegram", "spotify",
    "youtube", "gmail", "yahoo", "protonmail", "sberbank", "alipay", "visa",
    "mastercard", "americanexpress", "docusign", "godaddy",
)

# High-risk keyword tiers.
KEYWORD_TIER1: Tuple[str, ...] = (
    "login", "signin", "sign-in", "verify", "verification", "validate",
    "account", "update-billing", "billing-update", "secure", "security",
    "password", "credential", "confirm", "unlock", "recovery", "reset",
    "wallet", "seed-phrase", "seedphrase", "private-key", "reauthenticate",
)

KEYWORD_TIER2: Tuple[str, ...] = (
    "webscr", "cmd", "auth", "session", "token", "invoice", "payment",
    "refund", "billing", "support", "helpdesk", "customer", "alert",
    "notification", "limited", "suspended", "urgent", "action-required",
)

# Character-substitution normalization used before Levenshtein comparison.
HOMOGRAPH_MAP: Tuple[Tuple[str, str], ...] = (
    ("rn", "m"),
    ("0", "o"),
    ("1", "l"),
    ("1", "i"),
    ("3", "e"),
    ("4", "a"),
    ("5", "s"),
    ("7", "t"),
    ("@", "a"),
    ("$", "s"),
    ("vv", "w"),
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _now_ms() -> float:
    return time.perf_counter() * 1000.0


def _split_url(url: str) -> urllib.parse.SplitResult:
    if "://" not in url:
        url = "http://" + url
    return urllib.parse.urlsplit(url)


def _make_result(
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
        # "soften" partial results by confidence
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


def _finding(code: str, severity: str, message: str) -> Dict[str, str]:
    return {"code": code, "severity": severity, "message": message}


# ---------------------------------------------------------------------------
# 1) IP / numeric-host detection
# ---------------------------------------------------------------------------

_DECIMAL_HOST_RE = re.compile(r"^(?:0x[0-9a-fA-F]+|[0-9]+)$")
_HEX_HOST_RE = re.compile(r"^0x[0-9a-fA-F]+$")


def _decode_numeric_host(host: str) -> Optional[str]:
    """
    Decode hex (0x...) or decimal (dotted or single integer) host to dotted quad.
    Returns IPv4 string, or None if not a numeric host / out of range.
    Handles forms like:
      0x7f000001, 2130706433, 127.1, 0x7f.0.0.1, 0177.0.0.1 (octal-ish)
    """
    host = host.strip().lower().rstrip(".")
    if not host:
        return None

    parts = host.split(".")
    try:
        if len(parts) == 4:
            octets: List[int] = []
            for p in parts:
                if p.startswith("0x"):
                    octets.append(int(p, 16))
                elif p.startswith("0") and len(p) > 1 and p[1:].isdigit():
                    octets.append(int(p, 8))
                else:
                    octets.append(int(p, 10))
            if all(0 <= o <= 255 for o in octets):
                return ".".join(str(o) for o in octets)
            return None

        if len(parts) == 1 and _DECIMAL_HOST_RE.match(parts[0]):
            val = int(parts[0], 16) if parts[0].startswith("0x") else int(parts[0], 10)
            if 0 <= val <= 0xFFFFFFFF:
                return str(ipaddress.IPv4Address(val))
            return None

        # Partial forms like 127.1 or 0x7f.1 — resolve per inet_aton semantics
        if 1 < len(parts) <= 3 and all(
            re.match(r"^(0x[0-9a-f]+|[0-9]+)$", p) for p in parts
        ):
            vals = [int(p, 16) if p.startswith("0x") else int(p, 10) for p in parts]
            if len(vals) == 2:
                a, b = vals
                if 0 <= a <= 255 and 0 <= b <= 0xFFFFFF:
                    ip = (a << 24) | b
                    return str(ipaddress.IPv4Address(ip))
            if len(vals) == 3:
                a, b, c = vals
                if 0 <= a <= 255 and 0 <= b <= 255 and 0 <= c <= 0xFFFF:
                    ip = (a << 24) | (b << 16) | c
                    return str(ipaddress.IPv4Address(ip))
    except (ValueError, ipaddress.AddressValueError):
        return None
    return None


def _strip_brackets(host: str) -> str:
    if host.startswith("[") and host.endswith("]"):
        return host[1:-1]
    return host


def check_ip_url(url: str) -> Dict[str, Any]:
    """
    Detect raw IPv4/IPv6 or hex/decimal-encoded IPs in the URL netloc.
    Returns a schema-compliant result for vector 'ip_host'.
    """
    t0 = _now_ms()
    findings: List[Dict[str, str]] = []
    evidence: Dict[str, Any] = {}
    score = 0

    try:
        parts = _split_url(url)
    except ValueError as exc:
        return _make_result(
            analyzer="static_analyzer.check_ip_url",
            vector="ip_host",
            status="error",
            score=0,
            error=str(exc),
            duration_ms=int(_now_ms() - t0),
        )

    host = (parts.hostname or "").lower()
    netloc = parts.netloc
    evidence["netloc"] = netloc
    evidence["hostname"] = host

    if not host:
        return _make_result(
            analyzer="static_analyzer.check_ip_url",
            vector="ip_host",
            status="partial",
            score=0,
            evidence=evidence,
            duration_ms=int(_now_ms() - t0),
        )

    raw_host = _strip_brackets(host)

    # --- IPv4 literal ---
    try:
        addr = ipaddress.ip_address(raw_host)
    except ValueError:
        addr = None

    if isinstance(addr, ipaddress.IPv4Address):
        evidence["parsed_ip"] = str(addr)
        evidence["ip_version"] = 4
        if addr.is_private or addr.is_loopback or addr.is_link_local:
            findings.append(_finding(
                "PRIVATE_IP_HOST", "high",
                f"URL host is a private/loopback IPv4 address ({addr})",
            ))
            score = max(score, 75)
        else:
            findings.append(_finding(
                "RAW_IPV4_HOST", "high",
                f"URL host is a raw IPv4 address ({addr}) instead of a domain",
            ))
            score = max(score, 70)
    elif isinstance(addr, ipaddress.IPv6Address):
        evidence["parsed_ip"] = str(addr)
        evidence["ip_version"] = 6
        if addr.is_private or addr.is_loopback or addr.is_link_local:
            findings.append(_finding(
                "PRIVATE_IP_HOST", "high",
                f"URL host is a private/loopback IPv6 address ({addr})",
            ))
            score = max(score, 75)
        else:
            findings.append(_finding(
                "RAW_IPV6_HOST", "high",
                f"URL host is a raw IPv6 address ({addr}) instead of a domain",
            ))
            score = max(score, 70)
    else:
        # Not a canonical IP — try numeric/hex decoding.
        decoded = _decode_numeric_host(raw_host)
        if decoded:
            evidence["decoded_from"] = raw_host
            evidence["parsed_ip"] = decoded
            evidence["ip_version"] = 4
            try:
                d_addr = ipaddress.ip_address(decoded)
                private = d_addr.is_private or d_addr.is_loopback or d_addr.is_link_local
            except ValueError:
                private = False
            if private:
                findings.append(_finding(
                    "PRIVATE_IP_HOST", "high",
                    f"Numeric/hex-encoded host decodes to private IP ({decoded})",
                ))
                score = max(score, 80)
            else:
                findings.append(_finding(
                    "RAW_IPV4_HOST", "high",
                    f"Hex/decimal-encoded host {raw_host!r} decodes to raw IPv4 {decoded}",
                ))
                score = max(score, 75)
        elif _DECIMAL_HOST_RE.match(raw_host) or _HEX_HOST_RE.match(raw_host):
            # Looks numeric but out of range — still suspicious.
            evidence["numeric_host"] = raw_host
            findings.append(_finding(
                "RAW_IPV4_HOST", "medium",
                f"Numeric host {raw_host!r} is not a resolvable IP but mimics one",
            ))
            score = max(score, 50)

    # Bonus signal: userinfo with '@' can hide the true host.
    if "@" in netloc:
        userinfo, _, _ = netloc.rpartition("@")
        evidence["userinfo"] = userinfo
        findings.append(_finding(
            "RAW_IPV4_HOST", "low",
            "URL contains '@' in authority — verify true destination host",
        ))
        score = min(100, score + 5)

    status = "complete"
    if score == 0 and not findings:
        status = "complete"

    return _make_result(
        analyzer="static_analyzer.check_ip_url",
        vector="ip_host",
        status=status,
        score=score,
        findings=findings,
        evidence=evidence,
        duration_ms=int(_now_ms() - t0),
    )


# ---------------------------------------------------------------------------
# 2) Keyword / structural heuristics
# ---------------------------------------------------------------------------

_SUBDOMAIN_DEPTH_THRESHOLD = 3  # > 3 labels before the registered domain
_HYPHEN_THRESHOLD = 4


def _iter_tokens(text: str) -> Iterable[str]:
    """Split on non-alphanumerics, keep hyphenated compounds too."""
    text = text.lower()
    yield from re.split(r"[^a-z0-9\-]+", text)
    # also emit joined segments for hyphenated chunks
    for chunk in re.split(r"[^a-z0-9]+", text):
        if chunk:
            yield chunk


def check_keywords(url: str) -> Dict[str, Any]:
    """
    Scan path, subdomain, and query for high-risk phishing tokens while
    reducing false positives on legitimate root domains.
    Returns a schema-compliant result for vector 'keywords'.
    """
    t0 = _now_ms()
    findings: List[Dict[str, str]] = []
    evidence: Dict[str, Any] = {}
    score = 0

    try:
        parts = _split_url(url)
    except ValueError as exc:
        return _make_result(
            analyzer="static_analyzer.check_keywords",
            vector="keywords",
            status="error",
            score=0,
            error=str(exc),
            duration_ms=int(_now_ms() - t0),
        )

    host = (parts.hostname or "").lower()
    ext = tldextract.extract(url)
    registered = ".".join(p for p in (ext.domain, ext.suffix) if p).lower()
    subdomain = ext.subdomain.lower()
    path = parts.path or ""
    query = parts.query or ""
    netloc = parts.netloc

    evidence.update({
        "hostname": host,
        "registered_domain": registered,
        "subdomain": subdomain,
        "path": path,
        "query": query,
    })

    # --- '@' in netloc (credential/redirect trick) ---
    if "@" in netloc:
        findings.append(_finding(
            "RAW_IPV4_HOST", "high",
            "URL authority contains '@' — the visible prefix is not the real host",
        ))
        evidence["userinfo_present"] = True
        score += 35

    # --- Excessive subdomains ---
    sub_labels = [lbl for lbl in subdomain.split(".") if lbl]
    evidence["subdomain_depth"] = len(sub_labels)
    if len(sub_labels) > _SUBDOMAIN_DEPTH_THRESHOLD:
        findings.append(_finding(
            "KEYWORD_TIER2", "medium",
            f"Excessive subdomain depth ({len(sub_labels)} labels) — common in "
            f"brand-impersonation hosts",
        ))
        score += 15

    # --- Keyword scan over subdomain + path + query ---
    haystack = " ".join([subdomain, path, query])
    tokens = list(_iter_tokens(haystack))
    token_set = set(tokens)
    # joined forms, e.g. "update-billing" -> "updatebilling"
    joined_tokens = {re.sub(r"[^a-z0-9]", "", t) for t in tokens if t}
    joined_haystack = re.sub(r"[^a-z0-9]", "", haystack.lower())

    tier1_hits = sorted({
        kw for kw in KEYWORD_TIER1
        if kw in token_set or kw.replace("-", "") in joined_tokens
        or kw.replace("-", "") in joined_haystack
    })
    tier2_hits = sorted({
        kw for kw in KEYWORD_TIER2
        if kw in token_set or kw.replace("-", "") in joined_tokens
        or kw.replace("-", "") in joined_haystack
    })

    # Reduce false positives: ignore tier hits that are part of the
    # registered-domain label itself (e.g. "secure.com").
    reg_label = ext.domain.lower()
    if reg_label:
        tier1_hits = [k for k in tier1_hits if k.replace("-", "") not in reg_label]
        tier2_hits = [k for k in tier2_hits if k.replace("-", "") not in reg_label]

    evidence["tier1_hits"] = tier1_hits
    evidence["tier2_hits"] = tier2_hits

    if tier1_hits:
        findings.append(_finding(
            "KEYWORD_TIER1", "high",
            "High-risk phishing tokens present: " + ", ".join(tier1_hits),
        ))
        score += min(45, 15 * len(tier1_hits))

    if tier2_hits:
        findings.append(_finding(
            "KEYWORD_TIER2", "medium",
            "Secondary phishing tokens present: " + ", ".join(tier2_hits),
        ))
        score += min(25, 8 * len(tier2_hits))

    # --- Hyphen-bombing in subdomain / host ---
    hyphen_count = host.count("-")
    evidence["hyphen_count"] = hyphen_count
    if hyphen_count >= _HYPHEN_THRESHOLD and registered not in host:
        findings.append(_finding(
            "KEYWORD_TIER2", "low",
            f"Unusually many hyphens in host ({hyphen_count})",
        ))
        score += 5

    # --- Long query strings (credential harvesting often appends params) ---
    if len(query) > 200:
        evidence["query_length"] = len(query)
        findings.append(_finding(
            "KEYWORD_TIER2", "low",
            "Unusually long query string",
        ))
        score += 5

    # --- Legit root domain discount: if the *registered domain* is a
    #     well-known brand and path/query are clean, soften score. ---
    if ext.domain.lower() in TOP_TARGET_BRANDS and score < 20:
        score = max(0, score - 5)
        evidence["legit_root_discount"] = True

    score = max(0, min(100, score))
    status = "complete" if (host or path or query) else "partial"

    return _make_result(
        analyzer="static_analyzer.check_keywords",
        vector="keywords",
        status=status,
        score=score,
        findings=findings,
        evidence=evidence,
        duration_ms=int(_now_ms() - t0),
    )


# ---------------------------------------------------------------------------
# 3) Typosquatting
# ---------------------------------------------------------------------------

def _normalize_for_match(s: str) -> str:
    s = s.lower()
    for src, dst in HOMOGRAPH_MAP:
        s = s.replace(src, dst)
    return s


def _closest_brand(domain_label: str, brands: Iterable[str]) -> Tuple[Optional[str], int, float, str]:
    """Return (brand, distance, similarity, normalized_input)."""
    norm = _normalize_for_match(domain_label)
    best_brand: Optional[str] = None
    best_dist = 10**9
    for brand in brands:
        d = _levenshtein(norm, brand)
        if d < best_dist:
            best_dist = d
            best_brand = brand
    if not best_brand:
        return None, best_dist, 0.0, norm
    denom = max(len(norm), len(best_brand), 1)
    similarity = 1.0 - best_dist / denom
    return best_brand, best_dist, round(similarity, 4), norm


def check_typosquatting(
    domain: str,
    target_brands: Optional[Iterable[str]] = None,
) -> Dict[str, Any]:
    """
    Compare the registered domain (via tldextract) against top targeted brands
    using Levenshtein distance + common char substitutions.
    Returns a schema-compliant result for vector 'typosquat'.
    """
    t0 = _now_ms()
    findings: List[Dict[str, str]] = []
    evidence: Dict[str, Any] = {}
    score = 0

    brands = tuple(b.lower() for b in (target_brands or TOP_TARGET_BRANDS))

    try:
        ext = tldextract.extract(domain if "://" in domain else "http://" + domain)
    except Exception as exc:  # pragma: no cover
        return _make_result(
            analyzer="static_analyzer.check_typosquatting",
            vector="typosquat",
            status="error",
            score=0,
            error=str(exc),
            duration_ms=int(_now_ms() - t0),
        )

    label = ext.domain.lower()
    registered = ".".join(p for p in (ext.domain, ext.suffix) if p).lower()
    evidence.update({
        "input": domain,
        "registered_domain": registered,
        "domain_label": label,
    })

    if not label:
        return _make_result(
            analyzer="static_analyzer.check_typosquatting",
            vector="typosquat",
            status="partial",
            score=0,
            evidence=evidence,
            duration_ms=int(_now_ms() - t0),
        )

    # Exact brand match -> not typosquatting.
    if label in brands:
        evidence["exact_brand"] = label
        return _make_result(
            analyzer="static_analyzer.check_typosquatting",
            vector="typosquat",
            status="complete",
            score=0,
            findings=findings,
            evidence=evidence,
            duration_ms=int(_now_ms() - t0),
        )

    brand, dist, sim, norm = _closest_brand(label, brands)
    evidence.update({
        "normalized_input": norm,
        "matched_brand": brand,
        "levenshtein_distance": dist,
        "similarity": sim,
    })

    if brand is None:
        return _make_result(
            analyzer="static_analyzer.check_typosquatting",
            vector="typosquat",
            status="complete",
            score=0,
            evidence=evidence,
            duration_ms=int(_now_ms() - t0),
        )

    # Homograph indicator: normalization changed the label.
    if norm != label:
        findings.append(_finding(
            "HOMOGRAPH", "high",
            f"Domain label {label!r} normalizes to {norm!r} "
            f"(common homograph substitutions)",
        ))
        score = max(score, 80)

    if dist == 1:
        findings.append(_finding(
            "TYPO_DISTANCE_1", "high",
            f"Domain label {label!r} is edit-distance 1 from brand {brand!r}",
        ))
        score = max(score, 85)
    elif dist == 2:
        findings.append(_finding(
            "TYPO_DISTANCE_2", "medium",
            f"Domain label {label!r} is edit-distance 2 from brand {brand!r}",
        ))
        score = max(score, 55)
    elif sim >= 0.85 and dist > 2:
        # Close-but-far: still notable.
        findings.append(_finding(
            "TYPO_DISTANCE_2", "low",
            f"Domain label {label!r} is highly similar to brand {brand!r} "
            f"(similarity {sim:.2f})",
        ))
        score = max(score, 35)

    # Brand embedded as substring (e.g. "paypal-secure").
    if brand and brand in label and label != brand:
        evidence["brand_embedded"] = brand
        findings.append(_finding(
            "TYPO_DISTANCE_1", "medium",
            f"Brand {brand!r} is embedded in domain label {label!r}",
        ))
        score = max(score, 60)

    score = max(0, min(100, score))
    return _make_result(
        analyzer="static_analyzer.check_typosquatting",
        vector="typosquat",
        status="complete",
        score=score,
        findings=findings,
        evidence=evidence,
        duration_ms=int(_now_ms() - t0),
    )


# ---------------------------------------------------------------------------
# Convenience: aggregate the three static checks
# ---------------------------------------------------------------------------

def analyze_static(
    url: str,
    target_brands: Optional[Iterable[str]] = None,
) -> Dict[str, Any]:
    """
    Run all three static checks and return:
      { "results": { vector: AnalyzerResult, ... }, "summary": {...} }
    """
    ip_res = check_ip_url(url)
    kw_res = check_keywords(url)
    ts_res = check_typosquatting(url, target_brands)

    results = {
        "ip_host": ip_res,
        "keywords": kw_res,
        "typosquat": ts_res,
    }

    contributions = [
        r["weighted_contribution"]
        for r in results.values()
        if r["weighted_contribution"] is not None
    ]
    static_score = round(sum(contributions), 2) if contributions else 0.0

    return {
        "results": results,
        "summary": {
            "static_weighted_score": static_score,
            "vectors_evaluated": list(results.keys()),
            "any_high_severity": any(
                f["severity"] in ("high", "critical")
                for r in results.values()
                for f in r["findings"]
            ),
        },
    }


if __name__ == "__main__":
    import json
    import sys

    target = sys.argv[1] if len(sys.argv) > 1 else "http://paypa1-secure.login.example.com/verify?token=abc"
    out = analyze_static(target)
    print(json.dumps(out, indent=2))