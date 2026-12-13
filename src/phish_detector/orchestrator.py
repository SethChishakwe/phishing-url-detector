"""Orchestrator: runs all analyzer modules in parallel and aggregates results."""

from __future__ import annotations

import logging
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Any, Callable

from .analyzers import (
    ssl_analyzer,
    whois_analyzer,
    typosquat_analyzer,
    ip_host_analyzer,
    keyword_analyzer,
    virustotal_analyzer,
)
from .analyzers.common import make_result

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Analyzer registry: (vector_name, weight, callable)
# ---------------------------------------------------------------------------
ANALYZERS: list[tuple[str, float, Callable[[str], dict[str, Any]]]] = [
    ("ssl", 0.20, ssl_analyzer.check_ssl),
    ("domain_age", 0.20, whois_analyzer.check_domain_age),
    ("typosquat", 0.20, typosquat_analyzer.check_typosquatting),
    ("ip_host", 0.15, ip_host_analyzer.check_ip_url),
    ("keywords", 0.15, keyword_analyzer.check_keywords),
    ("reputation", 0.10, virustotal_analyzer.check_virustotal),
]

# A vector is considered "active" (contributes weight) unless its status is
# one of these. Skips/errors get re-normalized out so a missing API key
# (e.g. VirusTotal) does NOT artificially cap the maximum achievable score.
INACTIVE_STATUSES = {"skipped", "error", "unavailable"}

VERDICT_SAFE = "Safe"
VERDICT_SUSPICIOUS = "Suspicious"
VERDICT_HIGH_RISK = "High-Risk Phishing"


@dataclass
class VectorResult:
    vector: str
    weight: float
    status: str
    score: float | None
    weighted_contribution: float
    details: dict[str, Any] = field(default_factory=dict)
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "vector": self.vector,
            "weight": self.weight,
            "status": self.status,
            "score": self.score,
            "weighted_contribution": self.weighted_contribution,
            "details": self.details,
            "error": self.error,
        }


@dataclass
class OrchestrationResult:
    url: str
    risk_score: float
    verdict: str
    vectors: list[VectorResult]
    active_weight: float
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "risk_score": round(self.risk_score, 2),
            "verdict": self.verdict,
            "active_weight": round(self.active_weight, 4),
            "vectors": [v.to_dict() for v in self.vectors],
            "errors": self.errors,
        }


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _classify(score: float) -> str:
    if score < 30:
        return VERDICT_SAFE
    if score < 65:
        return VERDICT_SUSPICIOUS
    return VERDICT_HIGH_RISK


def _extract_score(raw: Any) -> float | None:
    """Pull a 0-100 numeric score out of a make_result() dict."""
    if not isinstance(raw, dict):
        return None
    for key in ("score", "risk_score", "value"):
        val = raw.get(key)
        if isinstance(val, (int, float)):
            return float(val)
    return None


def _extract_status(raw: Any) -> str:
    if not isinstance(raw, dict):
        return "error"
    status = raw.get("status")
    if isinstance(status, str) and status:
        return status.lower()
    # Fall back: if a score exists treat as completed, else unavailable.
    return "completed" if _extract_score(raw) is not None else "unavailable"


def _run_one(
    vector: str,
    weight: float,
    func: Callable[[str], dict[str, Any]],
    url: str,
) -> VectorResult:
    """Execute a single analyzer, normalizing failures into a VectorResult."""
    try:
        raw = func(url)
    except Exception as exc:  # noqa: BLE001 - analyzers are third-party-ish
        logger.warning("Analyzer %s raised: %s", vector, exc)
        return VectorResult(
            vector=vector,
            weight=weight,
            status="error",
            score=None,
            weighted_contribution=0.0,
            details={},
            error=f"{type(exc).__name__}: {exc}",
        )

    status = _extract_status(raw)
    score = _extract_score(raw)

    # If the analyzer says it completed but we cannot find a score, treat as
    # partial/errored so it doesn't skew the math.
    if status == "completed" and score is None:
        status = "error"

    if status in INACTIVE_STATUSES or score is None:
        return VectorResult(
            vector=vector,
            weight=weight,
            status=status,
            score=score,
            weighted_contribution=0.0,
            details=raw.get("details", raw) if isinstance(raw, dict) else {},
            error=raw.get("error") if isinstance(raw, dict) else None,
        )

    # Clamp score into [0, 100] defensively.
    score = max(0.0, min(100.0, score))
    return VectorResult(
        vector=vector,
        weight=weight,
        status=status,
        score=score,
        weighted_contribution=weight * score,
        details=raw.get("details", raw) if isinstance(raw, dict) else {},
        error=None,
    )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------
def run_all_analyzers(url: str, max_workers: int = 6) -> OrchestrationResult:
    """Run every analyzer in parallel and aggregate a normalized risk score."""
    results: dict[str, VectorResult] = {}
    errors: list[str] = []

    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        future_map = {
            pool.submit(_run_one, vector, weight, func, url): (vector, weight)
            for vector, weight, func in ANALYZERS
        }
        for future in as_completed(future_map):
            vector, weight = future_map[future]
            try:
                results[vector] = future.result()
            except Exception as exc:  # noqa: BLE001 - belt-and-suspenders
                logger.exception("Unhandled failure for %s", vector)
                results[vector] = VectorResult(
                    vector=vector,
                    weight=weight,
                    status="error",
                    score=None,
                    weighted_contribution=0.0,
                    error=f"{type(exc).__name__}: {exc}",
                )
                errors.append(f"{vector}: {exc}")

    # Preserve declared order for stable reporting.
    ordered = [results[v] for v, _, _ in ANALYZERS if v in results]

    # Re-normalize weights across *active* vectors only.
    active_weight = sum(r.weight for r in ordered if r.status not in INACTIVE_STATUSES)
    raw_weighted = sum(r.weighted_contribution for r in ordered)

    if active_weight > 0:
        risk_score = raw_weighted / active_weight  # already on 0-100 scale
    else:
        # Nothing usable -> unknown; treat as maximally suspicious rather
        # than falsely "safe".
        risk_score = 100.0
        errors.append("All analyzers skipped or errored; verdict defaults to high-risk.")

    risk_score = max(0.0, min(100.0, risk_score))
    verdict = _classify(risk_score)

    return OrchestrationResult(
        url=url,
        risk_score=risk_score,
        verdict=verdict,
        vectors=ordered,
        active_weight=active_weight,
        errors=errors,
    )
