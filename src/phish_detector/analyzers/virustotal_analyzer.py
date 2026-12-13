"""
virustotal_analyzer.py — URL reputation analyzer backed by VirusTotal API v3.

Vector : ``reputation`` (weight comes from ``common.WEIGHTS``)
Entry  : ``check_virustotal(url) -> AnalyzerResult dict``

Scoring convention: 0 = no risk, 100 = maximum phishing risk.

Engine verdicts are combined as ``malicious + 0.5 * suspicious``:

    >= 5  -> 100 (high)      >= 3 -> 80 (high)      >= 1 -> 55 (medium)
    > 0   -> 25  (low, a lone "suspicious")         0    -> 0

Outcomes
--------
* 200 with analysis results  -> ``complete``
* 200 without results / 404  -> ``partial`` (URL unknown or not analysed yet)
* no ``VT_API_KEY``          -> ``skipped``
* 401/403, 429, 5xx, network -> ``error``

Requirements: ``pip install requests python-dotenv``

Design notes
------------
* Read-only: the URL is looked up by id (GET /urls/{id}). It is never
  submitted for scanning, so a 404 means "VirusTotal has not seen it".
* The API key lives only in a local variable and a per-request header. It is
  never logged, never stored in evidence/metadata, and every error string is
  scrubbed of it before it leaves this module.
* Redirects are disabled: ``requests`` only strips the ``Authorization``
  header on a cross-host redirect, not custom headers like ``x-apikey``.
* No retries: the free tier allows only a handful of requests per minute, and
  retrying burns the quota. The caller decides when to try again.
* ``check_virustotal`` never raises.
"""

from __future__ import annotations

import base64
import logging
import os
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import requests
from dotenv import load_dotenv

from .common import WEIGHTS, finding, make_result, now_ms, split_url

logger = logging.getLogger(__name__)

ANALYZER = "virustotal_analyzer"
VECTOR = "reputation"

API_KEY_ENV = "VT_API_KEY"
API_BASE = "https://www.virustotal.com/api/v3"
GUI_BASE = "https://www.virustotal.com/gui/url"
TIMEOUT_S = 10  # applied by requests to connect and read separately

# make_result() looks confidence up in common.CONFIDENCE, which has no
# 'reputation' entry, so we always pass it explicitly.
_CONF_COMPLETE = 0.90
_CONF_PARTIAL = 0.30

# Fail fast at import time if the vector is missing from the shared config.
logger.debug("reputation analyzer weight: %s", WEIGHTS[VECTOR])

_dotenv_loaded = False


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def check_virustotal(url: str, *, session: Optional[requests.Session] = None) -> Dict[str, Any]:
    """Look up ``url`` on VirusTotal and score it by engine verdicts. Never raises.

    ``session`` is optional (useful for tests / connection reuse). A session
    created here is closed before returning; an injected one is left open.
    """
    start = now_ms()
    try:
        return _check_virustotal(url, session, start)
    except Exception as exc:  # last-resort guard: an analyzer must not crash the pipeline
        # Log only the exception type: a traceback or message could echo request
        # details, and the API key must never reach logs or results.
        logger.error("virustotal_analyzer crashed: %s", type(exc).__name__)
        return _error(start, "UNEXPECTED_ERROR", f"Unexpected error: {type(exc).__name__}")


# ---------------------------------------------------------------------------
# Core flow
# ---------------------------------------------------------------------------

def _check_virustotal(url: str, session: Optional[requests.Session], start: float) -> Dict[str, Any]:
    if not isinstance(url, str) or not url.strip():
        return _error(start, "INVALID_URL", "URL must be a non-empty string")

    api_key = _get_api_key()
    if api_key is None:
        msg = f"{API_KEY_ENV} is not set; VirusTotal reputation check skipped"
        return _build(start, "skipped", 0, [finding("VT_API_KEY_MISSING", "info", msg)], None, 0.0, error=msg)

    try:
        normalized = split_url(url.strip()).geturl()
        url_id = _url_id(normalized)
    except ValueError as exc:  # includes UnicodeError
        return _error(start, "INVALID_URL", f"Could not parse URL: {exc}")

    evidence: Dict[str, Any] = {"url_id": url_id, "permalink": f"{GUI_BASE}/{url_id}"}

    owns_session = session is None
    sess = requests.Session() if session is None else session
    try:
        resp = sess.get(
            f"{API_BASE}/urls/{url_id}",
            headers={"x-apikey": api_key, "accept": "application/json"},
            timeout=TIMEOUT_S,
            allow_redirects=False,
        )
    except requests.exceptions.Timeout as exc:
        return _error(start, "VT_TIMEOUT", f"VirusTotal did not respond within {TIMEOUT_S}s ({_safe(exc, api_key)})", evidence)
    except requests.exceptions.RequestException as exc:
        return _error(start, "VT_CONNECTION_ERROR", f"Could not reach VirusTotal ({_safe(exc, api_key)})", evidence)
    finally:
        if owns_session:
            sess.close()

    status = resp.status_code
    logger.debug("VirusTotal %s -> HTTP %s", url_id, status)
    evidence["http_status"] = status
    vt_code = _vt_error_code(resp)
    if vt_code:
        evidence["vt_error_code"] = vt_code

    if status == 200:
        return _analysis_result(resp, start=start, evidence=evidence)
    if status == 404:
        return _build(
            start, "partial", 10,
            [finding("VT_URL_NOT_FOUND", "low", "URL is not in the VirusTotal database yet; reputation unknown")],
            evidence, _CONF_PARTIAL, error="URL not found in VirusTotal (HTTP 404)",
        )
    if status in (401, 403):
        detail = f" [{vt_code}]" if vt_code else ""
        msg = f"VirusTotal rejected the request (HTTP {status}){detail}; check {API_KEY_ENV} and its permissions"
        return _error(start, "VT_AUTH_ERROR", msg, evidence)
    if status == 429:
        evidence["retry_after_s"] = _retry_after(resp)
        evidence = {k: v for k, v in evidence.items() if v is not None}
        detail = f" [{vt_code}]" if vt_code else ""
        return _error(start, "VT_RATE_LIMITED", f"VirusTotal rate limit or quota exceeded (HTTP 429){detail}", evidence)
    if 300 <= status < 400:
        return _error(start, "VT_UNEXPECTED_REDIRECT", f"VirusTotal returned an unexpected redirect (HTTP {status})", evidence)
    return _error(start, "VT_HTTP_ERROR", f"VirusTotal returned HTTP {status}", evidence)


def _analysis_result(resp: Any, *, start: float, evidence: Dict[str, Any]) -> Dict[str, Any]:
    try:
        payload = resp.json()
    except ValueError:
        return _error(start, "VT_BAD_RESPONSE", "VirusTotal returned a non-JSON response", evidence)

    attrs = _dig(payload, "data", "attributes")
    stats = attrs.get("last_analysis_stats") if isinstance(attrs.get("last_analysis_stats"), dict) else {}
    malicious = _as_int(stats.get("malicious"))
    suspicious = _as_int(stats.get("suspicious"))
    harmless = _as_int(stats.get("harmless"))
    undetected = _as_int(stats.get("undetected"))
    total = malicious + suspicious + harmless + undetected

    evidence = {**evidence, **_attr_evidence(attrs)}

    if total == 0:
        return _build(
            start, "partial", 10,
            [finding("VT_NO_ANALYSIS", "low", "VirusTotal has the URL but no completed engine analysis yet")],
            evidence, _CONF_PARTIAL, error="no analysis results available",
        )

    evidence.update({
        "malicious": malicious, "suspicious": suspicious,
        "harmless": harmless, "undetected": undetected, "engines_total": total,
    })

    verdict = malicious + 0.5 * suspicious
    if verdict >= 5:
        score, severity = 100, "high"
    elif verdict >= 3:
        score, severity = 80, "high"
    elif verdict >= 1:
        score, severity = 55, "medium"
    elif verdict > 0:
        score, severity = 25, "low"
    else:
        score, severity = 0, "info"

    if score == 0:
        findings = [finding("VT_CLEAN", "info", f"No engine flagged this URL ({total} engines checked)")]
    else:
        names = [f["engine"] for f in evidence.get("flagged_engines", [])][:5]
        suffix = f": {', '.join(names)}" if names else ""
        findings = [finding(
            "VT_DETECTIONS", severity,
            f"{malicious} engine(s) flagged the URL malicious and {suspicious} suspicious out of {total}{suffix}",
        )]

    return _build(start, "complete", score, findings, evidence, _CONF_COMPLETE)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _get_api_key() -> Optional[str]:
    """Return the key from the environment (``.env`` is loaded once, without overriding)."""
    global _dotenv_loaded
    if not _dotenv_loaded:
        load_dotenv()
        _dotenv_loaded = True
    key = (os.getenv(API_KEY_ENV) or "").strip()
    return key or None


def _url_id(url: str) -> str:
    """VirusTotal URL identifier: URL-safe base64 of the URL, '=' padding stripped."""
    return base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")


def _safe(exc: BaseException, api_key: str) -> str:
    """Exception text with the API key (if it ever appears) scrubbed out."""
    text = f"{type(exc).__name__}: {exc}"
    if api_key:
        text = text.replace(api_key, "***")
    return text[:300]


def _vt_error_code(resp: Any) -> Optional[str]:
    try:
        code = (resp.json().get("error") or {}).get("code")
    except (ValueError, AttributeError):
        return None
    return code[:80] if isinstance(code, str) else None


def _retry_after(resp: Any) -> Optional[int]:
    try:
        return max(0, int(resp.headers.get("Retry-After")))
    except (TypeError, ValueError):
        return None


def _dig(obj: Any, *keys: str) -> Dict[str, Any]:
    for key in keys:
        obj = obj.get(key) if isinstance(obj, dict) else None
    return obj if isinstance(obj, dict) else {}


def _as_int(value: Any) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else 0


def _attr_evidence(attrs: Dict[str, Any]) -> Dict[str, Any]:
    ev: Dict[str, Any] = {}

    reputation = attrs.get("reputation")
    if isinstance(reputation, int) and not isinstance(reputation, bool):
        ev["community_reputation"] = reputation

    submitted = attrs.get("times_submitted")
    if isinstance(submitted, int) and not isinstance(submitted, bool):
        ev["times_submitted"] = submitted

    ts = attrs.get("last_analysis_date")
    if isinstance(ts, int) and not isinstance(ts, bool) and ts > 0:
        ev["last_analysis_date"] = datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()
        ev["analysis_age_days"] = max(0, int((time.time() - ts) // 86400))

    categories = attrs.get("categories")
    if isinstance(categories, dict):
        labels = sorted({str(v) for v in categories.values() if isinstance(v, str)})[:5]
        if labels:
            ev["categories"] = labels

    results = attrs.get("last_analysis_results")
    if isinstance(results, dict):
        flagged: List[Dict[str, str]] = []
        for engine, res in results.items():
            if isinstance(res, dict) and res.get("category") in ("malicious", "suspicious"):
                flagged.append({
                    "engine": str(engine)[:60],
                    "category": res["category"],
                    "result": str(res.get("result") or "")[:60],
                })
        if flagged:
            ev["flagged_engines"] = flagged[:10]
    return ev


def _error(
    start: float,
    code: str,
    message: str,
    evidence: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    return _build(start, "error", 0, [finding(code, "info", message)], evidence, 0.0, error=message)


def _build(
    start: float,
    status: str,
    score: int,
    findings: List[Dict[str, str]],
    evidence: Optional[Dict[str, Any]],
    confidence: float,
    error: Optional[str] = None,
) -> Dict[str, Any]:
    return make_result(
        analyzer=ANALYZER,
        vector=VECTOR,
        score=score,
        status=status,
        findings=findings,
        evidence=evidence,
        confidence=confidence,
        error=error,
        duration_ms=int(now_ms() - start),
    )

