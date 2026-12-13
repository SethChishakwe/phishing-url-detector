"""
whois_analyzer.py — domain-age analyzer for the phishing URL detector.

Vector : ``domain_age`` (weight comes from ``common.WEIGHTS``)
Entry  : ``check_domain_age(url) -> AnalyzerResult dict``

Scoring convention: 0 = no risk, 100 = maximum phishing risk.

    age < 30 days   -> HIGH risk    (score 90, or 100 if < 7 days)
    age < 90 days   -> MEDIUM risk  (score 60)
    age < 365 days  -> LOW risk     (score 20)
    older           -> no risk      (score 0)

Requirements: ``pip install tldextract python-whois``
(the PyPI package is ``python-whois``; the unrelated ``whois`` package
exposes a different API and will not work).

Design notes
------------
* ``tldextract`` runs from its bundled public-suffix snapshot
  (``suffix_list_urls=()``): no network fetch, no first-call latency.
* The WHOIS query goes through a daemon thread with a hard timeout, because
  WHOIS servers can stall past the library's own socket timeout.
* Library exception classes differ between python-whois versions, so errors
  are classified by name/message (rate limit, not found, unsupported TLD,
  transient network error). Only transient errors are retried.
* A privacy-redacted record is not a failure: registries still publish the
  creation date, so the age is computed and the redaction is reported as info.
* ``creation_date`` may be a datetime, a list of datetimes, a string, a list of
  strings or None. The earliest plausible value wins.
* ``check_domain_age`` never raises.
"""

from __future__ import annotations

import inspect
import logging
import threading
import time
from datetime import date, datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

import tldextract
import whois  # PyPI: python-whois

import re

from .common import WEIGHTS, finding, make_result, now_ms, registered_parts, to_ascii_host

try:  # python-whois depends on python-dateutil, but don't hard-require it here
    from dateutil import parser as _dateutil_parser
except ImportError:  # pragma: no cover
    _dateutil_parser = None

logger = logging.getLogger(__name__)

ANALYZER = "whois_analyzer"
VECTOR = "domain_age"

HIGH_RISK_DAYS = 30
MEDIUM_RISK_DAYS = 90
YOUNG_DAYS = 365           # optional low-risk tier; set equal to MEDIUM_RISK_DAYS to disable

WHOIS_TIMEOUT_S = 10.0
MAX_ATTEMPTS = 2           # total tries, only for transient network errors
RETRY_DELAY_S = 1.0

# make_result() looks confidence up in common.CONFIDENCE, which has no
# 'domain_age' entry, so we always pass it explicitly.
_CONF_COMPLETE = 0.90
_CONF_PARTIAL = 0.40

# Fail fast at import time if the vector is missing from the shared config.
logger.debug("domain_age analyzer weight: %s", WEIGHTS[VECTOR])

# Offline public-suffix snapshot: no network access on first use.
_EXTRACT = tldextract.TLDExtract(suffix_list_urls=())

# Registries started in 1985; anything earlier is a placeholder (e.g. 1970-01-01).
_MIN_PLAUSIBLE = datetime(1985, 1, 1, tzinfo=timezone.utc)

_REDACTION_FIELDS = (
    "name", "org", "registrant", "registrant_name", "registrant_org",
    "registrant_organization", "emails", "email", "address", "city", "state",
)
_REDACTION_MARKERS = (
    "redacted", "privacy", "private registration", "whoisguard",
    "domains by proxy", "domainsbyproxy", "withheld", "not disclosed",
    "data protected", "gdpr", "identity protect", "anonymi",
)

_RATE_LIMIT_HINTS = (
    "quota", "rate limit", "ratelimit", "too many", "query limit",
    "limit exceeded", "exceeded", "throttl", "try again later", "blocked", "banned",
)
_NOT_FOUND_HINTS = (
    "no match", "not found", "notfound", "no entries found", "no data found",
    "no object found", "nodomain",
)
_UNSUPPORTED_HINTS = ("unknowntld", "unknown tld", "no whois server", "no whois")


def _build_whois_kwargs() -> Dict[str, Any]:
    """Pass only the keyword arguments this python-whois version understands."""
    try:
        params = inspect.signature(whois.whois).parameters
    except (AttributeError, TypeError, ValueError):
        return {}
    kwargs: Dict[str, Any] = {}
    if "timeout" in params:
        kwargs["timeout"] = WHOIS_TIMEOUT_S
    if "ignore_socket_errors" in params:
        # Default (True) swallows socket errors and returns an empty record,
        # which would look like "domain not found". We want to see them.
        kwargs["ignore_socket_errors"] = False
    return kwargs


_WHOIS_KWARGS = _build_whois_kwargs()


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def check_domain_age(url: str) -> Dict[str, Any]:
    """Look up the registered domain of ``url`` and score it by age. Never raises."""
    start = now_ms()
    try:
        return _check_domain_age(url, start)
    except Exception as exc:  # last-resort guard: an analyzer must not crash the pipeline
        logger.exception("whois_analyzer crashed for %r", url)
        return _error(start, "UNEXPECTED_ERROR", f"Unexpected error: {type(exc).__name__}: {exc}")


# ---------------------------------------------------------------------------
# Core flow
# ---------------------------------------------------------------------------

def _check_domain_age(url: str, start: float) -> Dict[str, Any]:
    if not isinstance(url, str) or not url.strip():
        return _error(start, "INVALID_URL", "URL must be a non-empty string")

    registered = _registered_domain(url.strip())
    if not registered:
        return _build(
            start, "skipped", 0,
            [finding("DOMAIN_AGE_SKIPPED", "info",
                     "No registrable domain (IP address, localhost or unknown suffix); WHOIS does not apply")],
            {"input": url.strip()[:200]}, 0.0,
        )

    try:
        query = to_ascii_host(registered)
    except ValueError:
        query = ""
    if not _LDH.fullmatch(query):            # nothing but a strict LDH name ever reaches port 43
        return _error(start, "INVALID_DOMAIN", "Registered domain is not a valid hostname; WHOIS not attempted")
    evidence: Dict[str, Any] = {"registered_domain": registered}

    data: Any = None
    last_exc: Optional[BaseException] = None
    attempts = 0
    for attempts in range(1, MAX_ATTEMPTS + 1):
        try:
            data = _whois_lookup(query)
            last_exc = None
            break
        except Exception as exc:
            last_exc = exc
            logger.debug("whois attempt %d/%d for %s failed: %r", attempts, MAX_ATTEMPTS, query, exc)
            if _classify_error(exc) != "transient" or attempts == MAX_ATTEMPTS:
                break
            time.sleep(RETRY_DELAY_S)
    evidence["attempts"] = attempts

    if last_exc is not None:
        return _lookup_failure_result(last_exc, start=start, evidence=evidence)

    return _record_result(data, start=start, evidence=evidence)


def _record_result(data: Any, *, start: float, evidence: Dict[str, Any]) -> Dict[str, Any]:
    now = datetime.now(timezone.utc)
    candidates = _to_datetimes(_field(data, "creation_date"))
    plausible = [d for d in candidates if _MIN_PLAUSIBLE <= d <= now + timedelta(days=1)]
    redacted = _is_redacted(data)
    registrar = _first_str(_field(data, "registrar"))

    evidence = {
        **evidence,
        "registrar": registrar,
        "privacy_redacted": redacted,
        "creation_date_candidates": len(candidates),
    }

    has_record = bool(
        _field(data, "domain_name") or registrar or candidates or _field(data, "expiration_date")
    )
    if not has_record:
        return _not_found_result(start, evidence)

    findings: List[Dict[str, str]] = []
    if redacted:
        findings.append(finding(
            "WHOIS_PRIVACY_REDACTED", "info",
            "Registrant details are privacy-redacted (common for legitimate domains too)",
        ))

    if not plausible:
        reason = (
            "creation date is a placeholder or in the future"
            if candidates else "record has no creation date"
        )
        findings.insert(0, finding(
            "WHOIS_NO_CREATION_DATE", "medium",
            f"Domain age could not be determined: {reason}",
        ))
        return _build(start, "partial", 40, findings, evidence, _CONF_PARTIAL,
                      error="creation date unavailable")

    created = min(plausible)
    age_days = max(0, (now - created).days)
    evidence.update({"creation_date": created.isoformat(), "age_days": age_days})

    code, severity, score, message = _score_age(age_days)
    findings.insert(0, finding(code, severity, message))
    return _build(start, "complete", score, findings, evidence, _CONF_COMPLETE)


def _score_age(age_days: int) -> tuple:
    if age_days < HIGH_RISK_DAYS:
        score = 100 if age_days < 7 else 90
        return ("DOMAIN_AGE_HIGH_RISK", "high", score,
                f"Domain registered only {age_days} day(s) ago (< {HIGH_RISK_DAYS} days)")
    if age_days < MEDIUM_RISK_DAYS:
        return ("DOMAIN_AGE_MEDIUM_RISK", "medium", 60,
                f"Domain registered {age_days} days ago (< {MEDIUM_RISK_DAYS} days)")
    if age_days < YOUNG_DAYS:
        return ("DOMAIN_AGE_LOW_RISK", "low", 20,
                f"Domain registered {age_days} days ago (< 1 year)")
    return ("DOMAIN_AGE_ESTABLISHED", "info", 0,
            f"Domain registered {age_days // 365} year(s) ago")


# ---------------------------------------------------------------------------
# Failure handling
# ---------------------------------------------------------------------------

def _classify_error(exc: BaseException) -> str:
    """-> 'rate_limited' | 'not_found' | 'unsupported' | 'transient' | 'other'."""
    text = f"{type(exc).__name__} {exc}".lower()
    if any(h in text for h in _RATE_LIMIT_HINTS):
        return "rate_limited"
    if any(h in text for h in _NOT_FOUND_HINTS):
        return "not_found"
    if any(h in text for h in _UNSUPPORTED_HINTS):
        return "unsupported"
    if isinstance(exc, (OSError, TimeoutError)) or "timed out" in text or "timeout" in text:
        return "transient"
    return "other"


def _lookup_failure_result(exc: BaseException, *, start: float, evidence: Dict[str, Any]) -> Dict[str, Any]:
    err = f"{type(exc).__name__}: {exc}"
    kind = _classify_error(exc)
    evidence = {**evidence, "lookup_error": err[:300]}

    if kind == "not_found":
        return _not_found_result(start, evidence)
    if kind == "rate_limited":
        return _build(
            start, "error", 0,
            [finding("WHOIS_RATE_LIMITED", "info",
                     "WHOIS server throttled the request; domain age unavailable (retry later or use a cache)")],
            evidence, 0.0, error=err,
        )
    if kind == "unsupported":
        return _build(
            start, "skipped", 0,
            [finding("WHOIS_TLD_UNSUPPORTED", "info", "No WHOIS server available for this TLD")],
            evidence, 0.0, error=err,
        )
    return _build(
        start, "error", 0,
        [finding("WHOIS_LOOKUP_FAILED", "info", f"WHOIS lookup failed: {err[:200]}")],
        evidence, 0.0, error=err,
    )


def _not_found_result(start: float, evidence: Dict[str, Any]) -> Dict[str, Any]:
    domain = evidence.get("registered_domain")
    return _build(
        start, "partial", 50,
        [finding("WHOIS_NOT_FOUND", "medium",
                 f"WHOIS has no record for {domain} (unregistered, expired or taken down)")],
        evidence, _CONF_PARTIAL, error="no WHOIS record",
    )


def _error(start: float, code: str, message: str, evidence: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    return _build(start, "error", 0, [finding(code, "info", message)], evidence, 0.0, error=message)


# ---------------------------------------------------------------------------
# WHOIS / domain helpers
# ---------------------------------------------------------------------------

_LDH = re.compile(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}")


def _registered_domain(url: str) -> str:
    _host, ext = registered_parts(url)
    if hasattr(ext, "top_domain_under_public_suffix"):  # tldextract >= 5.3
        return ext.top_domain_under_public_suffix
    return ext.registered_domain


def _to_ascii(domain: str) -> str:
    try:
        return domain.encode("idna").decode("ascii")
    except UnicodeError:
        return domain


def _whois_lookup(domain: str) -> Any:
    """Run python-whois in a daemon thread so a stalled server can't hang us."""
    box: Dict[str, Any] = {}

    def worker() -> None:
        try:
            box["data"] = whois.whois(domain, **_WHOIS_KWARGS)
        except Exception as exc:  # re-raised in the caller's thread
            box["exc"] = exc

    thread = threading.Thread(target=worker, name="whois-lookup", daemon=True)
    thread.start()
    thread.join(WHOIS_TIMEOUT_S + 2)
    if thread.is_alive():
        raise TimeoutError(f"WHOIS lookup for {domain} timed out after {WHOIS_TIMEOUT_S:g}s")
    if "exc" in box:
        raise box["exc"]
    return box["data"]


def _field(data: Any, name: str) -> Any:
    try:
        return data.get(name)
    except AttributeError:
        return getattr(data, name, None)


def _first_str(value: Any) -> Optional[str]:
    if isinstance(value, (list, tuple)):
        value = next((v for v in value if isinstance(v, str) and v.strip()), None)
    return value.strip()[:200] if isinstance(value, str) and value.strip() else None


def _flatten_strings(value: Any) -> List[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, (list, tuple, set)):
        return [s for v in value for s in _flatten_strings(v)]
    return []


def _is_redacted(data: Any) -> bool:
    text = " ".join(
        s for name in _REDACTION_FIELDS for s in _flatten_strings(_field(data, name))
    ).lower()
    return any(marker in text for marker in _REDACTION_MARKERS)


# ---------------------------------------------------------------------------
# Date handling
# ---------------------------------------------------------------------------

def _to_datetimes(value: Any) -> List[datetime]:
    """Normalise datetime | str | list of either | None into UTC-aware datetimes."""
    items = value if isinstance(value, (list, tuple, set)) else [value]
    out: List[datetime] = []
    for item in items:
        dt = _coerce_datetime(item)
        if dt is not None:
            out.append(dt)
    return out


def _coerce_datetime(value: Any) -> Optional[datetime]:
    if isinstance(value, datetime):
        dt: Optional[datetime] = value
    elif isinstance(value, date):
        dt = datetime(value.year, value.month, value.day)
    elif isinstance(value, str):
        dt = _parse_date_string(value.strip())
    else:
        return None
    if dt is None:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


_DATE_FORMATS = ("%d-%b-%Y", "%Y.%m.%d", "%d.%m.%Y", "%Y/%m/%d", "%d/%m/%Y", "%Y-%m-%d")


def _parse_date_string(text: str) -> Optional[datetime]:
    if not text:
        return None
    if _dateutil_parser is not None:
        try:
            return _dateutil_parser.parse(text)
        except (ValueError, OverflowError, TypeError):
            return None
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        pass
    for fmt in _DATE_FORMATS:
        try:
            return datetime.strptime(text, fmt)
        except ValueError:
            continue
    return None


# ---------------------------------------------------------------------------
# Result builder
# ---------------------------------------------------------------------------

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

