"""
typosquat_analyzer.py — check_typosquatting(domain, target_brands=None)

Compares the registered domain (via tldextract) against top targeted brands
using Levenshtein distance + common character substitutions.
Returns a schema-compliant AnalyzerResult dict (vector "typosquat").

Usage:
    python typosquat_analyzer.py paypa1.com
"""

from __future__ import annotations

import re
import unicodedata
from typing import Any, Dict, Iterable, List, Optional, Tuple

from .common import (
    TOP_TARGET_BRANDS,
    finding,
    levenshtein,
    make_result,
    now_ms,
    registered_parts,
)

# Cyrillic / Greek / Latin-extended look-alikes -> ASCII (codepoints, not glyphs, so they are reviewable).
_CONFUSABLES = {
    0x0430: "a", 0x0435: "e", 0x043E: "o", 0x0440: "p", 0x0441: "c", 0x0443: "y",
    0x0445: "x", 0x0456: "i", 0x0458: "j", 0x0455: "s", 0x04BB: "h", 0x0501: "d",
    0x051B: "q", 0x051D: "w", 0x04CF: "l", 0x03BF: "o", 0x03B1: "a", 0x03BD: "v",
    0x03C1: "p", 0x0131: "i", 0x0261: "g",
}
_ABUSED_TLDS = {"xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "support",
                "icu", "buzz", "rest", "zip", "mov", "shop", "site", "online", "link"}


def _scripts(label: str) -> set:
    return {unicodedata.name(c, "?").split()[0] for c in label if c.isalpha()}

HOMOGRAPH_MAP = (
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


def _normalize_for_match(s: str) -> str:
    s = unicodedata.normalize("NFKC", s).lower().translate(_CONFUSABLES)
    for src, dst in HOMOGRAPH_MAP:
        s = s.replace(src, dst)
    return s


def _closest_brand(
    domain_label: str, brands: Iterable[str]
) -> Tuple[Optional[str], int, float, str]:
    norm = _normalize_for_match(domain_label)
    best_brand: Optional[str] = None
    best_dist = 10**9
    for brand in brands:
        d = levenshtein(norm, brand)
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
    t0 = now_ms()
    findings: List[Dict[str, str]] = []
    evidence: Dict[str, Any] = {}
    score = 0

    brands = tuple(b.lower() for b in (target_brands or TOP_TARGET_BRANDS))

    try:
        _uhost, ext = registered_parts(domain)   # refang + IDN decode + offline PSL
    except Exception as exc:
        return make_result(
            analyzer="typosquat_analyzer.check_typosquatting",
            vector="typosquat",
            status="error",
            score=0,
            error=str(exc),
            duration_ms=int(now_ms() - t0),
        )

    label = ext.domain.lower()
    registered = ".".join(p for p in (ext.domain, ext.suffix) if p).lower()
    evidence.update({
        "input": domain,
        "registered_domain": registered,
        "domain_label": label,
    })

    if not label:
        return make_result(
            analyzer="typosquat_analyzer.check_typosquatting",
            vector="typosquat",
            status="partial",
            score=0,
            evidence=evidence,
            duration_ms=int(now_ms() - t0),
        )

    if label in brands and ext.suffix.rsplit(".", 1)[-1] in _ABUSED_TLDS:
        findings.append(finding(
            "BRAND_ON_ABUSED_TLD", "high",
            f"Brand label {label!r} registered under abused suffix .{ext.suffix}",
        ))
        score = 75
    if score == 0 and label in brands:
        evidence["exact_brand"] = label
        return make_result(
            analyzer="typosquat_analyzer.check_typosquatting",
            vector="typosquat",
            status="complete",
            score=0,
            evidence=evidence,
            duration_ms=int(now_ms() - t0),
        )

    brand, dist, sim, norm = _closest_brand(label, brands)
    evidence.update({
        "normalized_input": norm,
        "matched_brand": brand,
        "levenshtein_distance": dist,
        "similarity": sim,
    })

    if brand is None:
        return make_result(
            analyzer="typosquat_analyzer.check_typosquatting",
            vector="typosquat",
            status="complete",
            score=0,
            evidence=evidence,
            duration_ms=int(now_ms() - t0),
        )

    # Only when the substitution lands on/next to a real brand (learn.com, 4chan.org are not homographs).
    if norm != label and dist <= 1:
        findings.append(finding(
            "HOMOGRAPH", "high",
            f"Domain label {label!r} normalizes to {norm!r} "
            f"(confusable characters / substitutions) ~ brand {brand!r}",
        ))
        score = max(score, 90 if dist == 0 else 80)

    if len(_scripts(label)) > 1:
        findings.append(finding("MIXED_SCRIPT", "high", f"Label {label!r} mixes scripts: {sorted(_scripts(label))}"))
        score = max(score, 75)

    if brand_in_sub := next((b for b in brands if b in re.split(r"[.\-_]", ext.subdomain.lower())), None):
        if label not in brands:
            findings.append(finding("BRAND_IN_SUBDOMAIN", "high",
                                    f"Brand {brand_in_sub!r} appears in the subdomain of unrelated domain {registered!r}"))
            score = max(score, 70)

    if dist == 1:
        findings.append(finding(
            "TYPO_DISTANCE_1", "high",
            f"Domain label {label!r} is edit-distance 1 from brand {brand!r}",
        ))
        score = max(score, 85)
    elif dist == 2:
        findings.append(finding(
            "TYPO_DISTANCE_2", "medium",
            f"Domain label {label!r} is edit-distance 2 from brand {brand!r}",
        ))
        score = max(score, 55)
    elif sim >= 0.85 and dist > 2:
        findings.append(finding(
            "TYPO_DISTANCE_2", "low",
            f"Domain label {label!r} is highly similar to brand {brand!r} "
            f"(similarity {sim:.2f})",
        ))
        score = max(score, 35)

    if brand and brand in label and label != brand:
        evidence["brand_embedded"] = brand
        findings.append(finding(
            "TYPO_DISTANCE_1", "medium",
            f"Brand {brand!r} is embedded in domain label {label!r}",
        ))
        score = max(score, 60)

    score = max(0, min(100, score))
    return make_result(
        analyzer="typosquat_analyzer.check_typosquatting",
        vector="typosquat",
        status="complete",
        score=score,
        findings=findings,
        evidence=evidence,
        duration_ms=int(now_ms() - t0),
    )


if __name__ == "__main__":
    import json
    import sys

    target = sys.argv[1] if len(sys.argv) > 1 else "paypa1.com"
    print(json.dumps(check_typosquatting(target), indent=2))
