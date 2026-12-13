"""
static_analyzer.py — runs all three static analyzers and aggregates results.

Usage:
    python static_analyzer.py "http://paypa1-secure.login.example.com/verify?token=abc"
"""

from __future__ import annotations

from typing import Any, Dict, Iterable, Optional

from ip_host_analyzer import check_ip_url
from keyword_analyzer import check_keywords
from typosquat_analyzer import check_typosquatting


def analyze_static(
    url: str,
    target_brands: Optional[Iterable[str]] = None,
) -> Dict[str, Any]:
    results = {
        "ip_host": check_ip_url(url),
        "keywords": check_keywords(url),
        "typosquat": check_typosquatting(url, target_brands),
    }
    contributions = [
        r["weighted_contribution"]
        for r in results.values()
        if r["weighted_contribution"] is not None
    ]
    return {
        "results": results,
        "summary": {
            "static_weighted_score": round(sum(contributions), 2) if contributions else 0.0,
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
    print(json.dumps(analyze_static(target), indent=2))
