"""
keyword_analyzer.py — check_keywords(url)

Scans path, subdomain, and query for high-risk phishing tokens while
reducing false positives on legitimate root domains.
Returns a schema-compliant AnalyzerResult dict (vector "keywords").

Usage:
    python keyword_analyzer.py "http://login.example.com/verify?token=abc"
"""

from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List

from .common import (
    TOP_TARGET_BRANDS,
    registered_parts,
    finding,
    make_result,
    now_ms,
    split_url,
)

KEYWORD_TIER1 = (
    "login", "signin", "sign-in", "verify", "verification", "validate",
    "account", "update-billing", "billing-update", "secure", "security",
    "password", "credential", "confirm", "unlock", "recovery", "reset",
    "wallet", "seed-phrase", "seedphrase", "private-key", "reauthenticate",
)

KEYWORD_TIER2 = (
    "webscr", "cmd", "auth", "session", "token", "invoice", "payment",
    "refund", "billing", "support", "helpdesk", "customer", "alert",
    "notification", "limited", "suspended", "urgent", "action-required",
)

_SUBDOMAIN_DEPTH_THRESHOLD = 3
_HYPHEN_THRESHOLD = 4


def _iter_tokens(text: str) -> Iterable[str]:
    text = text.lower()
    yield from re.split(r"[^a-z0-9\-]+", text)
    for chunk in re.split(r"[^a-z0-9]+", text):
        if chunk:
            yield chunk


def check_keywords(url: str) -> Dict[str, Any]:
    t0 = now_ms()
    findings: List[Dict[str, str]] = []
    evidence: Dict[str, Any] = {}
    score = 0

    try:
        parts = split_url(url)
    except ValueError as exc:
        return make_result(
            analyzer="keyword_analyzer.check_keywords",
            vector="keywords",
            status="error",
            score=0,
            error=str(exc),
            duration_ms=int(now_ms() - t0),
        )

    host = (parts.hostname or "").lower()
    _uhost, ext = registered_parts(url)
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

    if "@" in netloc:
        findings.append(finding(
            "RAW_IPV4_HOST", "high",
            "URL authority contains '@' — the visible prefix is not the real host",
        ))
        evidence["userinfo_present"] = True
        score += 35

    sub_labels = [lbl for lbl in subdomain.split(".") if lbl]
    evidence["subdomain_depth"] = len(sub_labels)
    if len(sub_labels) > _SUBDOMAIN_DEPTH_THRESHOLD:
        findings.append(finding(
            "KEYWORD_TIER2", "medium",
            f"Excessive subdomain depth ({len(sub_labels)} labels) — common in "
            f"brand-impersonation hosts",
        ))
        score += 15

    haystack = " ".join([subdomain, path, query])
    tokens = list(_iter_tokens(haystack))
    token_set = set(tokens)
    joined_tokens = {re.sub(r"[^a-z0-9]", "", t) for t in tokens if t}
    joined_haystack = re.sub(r"[^a-z0-9]", "", haystack.lower())

    tier1_hits = sorted({
        kw for kw in KEYWORD_TIER1
        if kw in token_set
        or kw.replace("-", "") in joined_tokens
        or kw.replace("-", "") in joined_haystack
    })
    tier2_hits = sorted({
        kw for kw in KEYWORD_TIER2
        if kw in token_set
        or kw.replace("-", "") in joined_tokens
        or kw.replace("-", "") in joined_haystack
    })

    # Reduce false positives: ignore tokens present in the registered label.
    reg_label = ext.domain.lower()
    if reg_label:
        tier1_hits = [k for k in tier1_hits if k.replace("-", "") not in reg_label]
        tier2_hits = [k for k in tier2_hits if k.replace("-", "") not in reg_label]

    evidence["tier1_hits"] = tier1_hits
    evidence["tier2_hits"] = tier2_hits

    if tier1_hits:
        findings.append(finding(
            "KEYWORD_TIER1", "high",
            "High-risk phishing tokens present: " + ", ".join(tier1_hits),
        ))
        score += min(45, 15 * len(tier1_hits))

    if tier2_hits:
        findings.append(finding(
            "KEYWORD_TIER2", "medium",
            "Secondary phishing tokens present: " + ", ".join(tier2_hits),
        ))
        score += min(25, 8 * len(tier2_hits))

    hyphen_count = host.count("-")
    evidence["hyphen_count"] = hyphen_count
    if hyphen_count >= _HYPHEN_THRESHOLD and registered not in host:
        findings.append(finding(
            "KEYWORD_TIER2", "low",
            f"Unusually many hyphens in host ({hyphen_count})",
        ))
        score += 5

    if len(query) > 200:
        evidence["query_length"] = len(query)
        findings.append(finding(
            "KEYWORD_TIER2", "low",
            "Unusually long query string",
        ))
        score += 5

    if ext.domain.lower() in TOP_TARGET_BRANDS and score < 20:
        score = max(0, score - 5)
        evidence["legit_root_discount"] = True

    score = max(0, min(100, score))
    status = "complete" if (host or path or query) else "partial"

    return make_result(
        analyzer="keyword_analyzer.check_keywords",
        vector="keywords",
        status=status,
        score=score,
        findings=findings,
        evidence=evidence,
        duration_ms=int(now_ms() - t0),
    )


if __name__ == "__main__":
    import json
    import sys

    target = sys.argv[1] if len(sys.argv) > 1 else "http://login.secure.example.com/verify?token=abc"
    print(json.dumps(check_keywords(target), indent=2))
