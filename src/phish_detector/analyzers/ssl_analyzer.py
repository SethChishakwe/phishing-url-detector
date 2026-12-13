"""
ssl_analyzer.py — TLS certificate analyzer for the phishing URL detector.

Vector : ``ssl`` (weight comes from ``common.WEIGHTS``)
Entry  : ``check_ssl(url, port=443) -> AnalyzerResult dict``

Scoring convention: 0 = no risk, 100 = maximum phishing risk.

What it checks
--------------
* Is there a TLS service at all (HTTP-only / plaintext on the TLS port)?
* Certificate validity: expired, not yet valid, self-signed, untrusted chain.
* Hostname mismatch (certificate issued for a different domain).
* Certificates that are about to expire.

Design notes
------------
* Standard library only (``ssl``, ``socket``, ``threading``).
* One hard 5-second budget covers DNS + TCP connect + TLS handshake together.
  ``getaddrinfo`` ignores socket timeouts, so DNS runs in a helper thread.
* Verification is done by OpenSSL via the default context (system trust store).
  Failures are classified from ``SSLCertVerificationError.verify_code``.
* On a hostname mismatch we re-handshake with only the name check disabled.
  That separates "wrong name" from "bad chain" and exposes the names the
  certificate does cover.
* ``check_ssl`` never raises; every failure becomes a schema-compliant result.
"""

from __future__ import annotations

import logging
import socket
import ssl
import threading
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from .common import WEIGHTS, finding, is_public_ip, make_result, now_ms, split_url, to_ascii_host

logger = logging.getLogger(__name__)

ANALYZER = "ssl_analyzer"
VECTOR = "ssl"

TIMEOUT_S = 5.0            # total budget: DNS + connect + handshake
EXPIRY_WARN_DAYS = 14      # "expiring soon" threshold for otherwise valid certs

# make_result() looks confidence up in common.CONFIDENCE, which has no 'ssl'
# entry, so we always pass it explicitly.
_CONF_COMPLETE = 0.95
_CONF_PARTIAL = 0.50

# Fail fast at import time if the vector is missing from the shared config.
logger.debug("ssl analyzer weight: %s", WEIGHTS[VECTOR])

# OpenSSL reasons that mean "the port is not speaking TLS" (plain HTTP etc.).
_PLAINTEXT_REASONS = {"WRONG_VERSION_NUMBER", "HTTP_REQUEST", "UNKNOWN_PROTOCOL"}

# (finding code, severity, score, message)
_Issue = Tuple[str, str, int, str]

_SELF_SIGNED: _Issue = ("CERT_SELF_SIGNED", "high", 90, "Self-signed certificate (no trusted CA vouches for it)")
_EXPIRED: _Issue = ("CERT_EXPIRED", "high", 85, "Certificate has expired")
_NOT_YET_VALID: _Issue = ("CERT_NOT_YET_VALID", "high", 80, "Certificate is not yet valid")
_UNTRUSTED: _Issue = ("CERT_UNTRUSTED_ISSUER", "medium", 65, "Certificate chain does not lead to a trusted CA")
_MISMATCH: _Issue = ("CERT_HOSTNAME_MISMATCH", "high", 85, "Certificate was not issued for this hostname")
_REVOKED: _Issue = ("CERT_REVOKED", "high", 90, "Certificate has been revoked")
_GENERIC: _Issue = ("CERT_VERIFY_FAILED", "high", 70, "Certificate verification failed")

# OpenSSL X509_V_ERR_* codes -> issue
_VERIFY_ISSUES: Dict[int, _Issue] = {
    2: _UNTRUSTED,       # UNABLE_TO_GET_ISSUER_CERT
    9: _NOT_YET_VALID,   # CERT_NOT_YET_VALID
    10: _EXPIRED,        # CERT_HAS_EXPIRED
    18: _SELF_SIGNED,    # DEPTH_ZERO_SELF_SIGNED_CERT
    19: _SELF_SIGNED,    # SELF_SIGNED_CERT_IN_CHAIN
    20: _UNTRUSTED,      # UNABLE_TO_GET_ISSUER_CERT_LOCALLY
    21: _UNTRUSTED,      # UNABLE_TO_VERIFY_LEAF_SIGNATURE
    23: _REVOKED,        # CERT_REVOKED
    27: _UNTRUSTED,      # CERT_UNTRUSTED
    62: _MISMATCH,       # HOSTNAME_MISMATCH
    64: _MISMATCH,       # IP_ADDRESS_MISMATCH
}


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def check_ssl(url: str, port: int = 443) -> Dict[str, Any]:
    """Inspect the TLS certificate served for ``url`` and return an AnalyzerResult dict.

    ``port`` is the TLS port to probe (default 443). Never raises.
    """
    start = now_ms()
    try:
        return _check_ssl(url, port, start)
    except Exception as exc:  # last-resort guard: an analyzer must not crash the pipeline
        logger.exception("ssl_analyzer crashed for %r", url)
        return _error(start, "UNEXPECTED_ERROR", f"Unexpected error: {type(exc).__name__}: {exc}")


# ---------------------------------------------------------------------------
# Core flow
# ---------------------------------------------------------------------------

def _check_ssl(url: str, port: int, start: float) -> Dict[str, Any]:
    if not isinstance(url, str) or not url.strip():
        return _error(start, "INVALID_URL", "URL must be a non-empty string")
    if isinstance(port, bool) or not isinstance(port, int) or not 0 < port < 65536:
        return _error(start, "INVALID_PORT", f"Invalid port: {port!r}")

    url = url.strip()
    try:
        host = split_url(url).hostname
    except ValueError as exc:
        return _error(start, "INVALID_URL", f"Could not parse URL: {exc}")
    if not host:
        return _error(start, "INVALID_URL", "URL has no hostname")

    scheme = split_url(url).scheme
    try:
        sni = to_ascii_host(host)            # UTS #46, same wire form as a browser
    except ValueError as exc:
        return _error(start, "INVALID_URL", str(exc))
    evidence: Dict[str, Any] = {"host": host, "port": port, "url_scheme": scheme}

    deadline = time.monotonic() + TIMEOUT_S
    infos: List[Any] = []
    try:
        infos = _resolve(sni, port, deadline)
        # SSRF / rebinding guard: validate the exact addresses we will dial, then dial only those.
        blocked = sorted({i[4][0] for i in infos if not is_public_ip(i[4][0])})
        infos = [i for i in infos if is_public_ip(i[4][0])]
        if not infos:
            return _build(start, "complete", 50, [finding(
                "RESOLVES_TO_NON_PUBLIC_IP", "medium",
                f"Host resolves only to non-public address(es) {blocked[:4]}; TLS probe skipped")],
                {**evidence, "blocked_addresses": blocked[:4]}, _CONF_PARTIAL)
        cert, tls_version, cipher = _handshake(sni, infos, deadline, verify_hostname=True)
    except ssl.SSLCertVerificationError as exc:  # must precede ssl.SSLError
        return _verify_failure_result(
            exc, start=start, sni=sni, infos=infos, deadline=deadline, evidence=evidence
        )
    except Exception as exc:
        return _failure_result(exc, start=start, evidence=evidence)

    return _valid_result(
        start=start, evidence=evidence, cert=cert, tls_version=tls_version,
        cipher=cipher, explicit_http=(scheme == "http"),
    )


def _valid_result(
    *,
    start: float,
    evidence: Dict[str, Any],
    cert: Dict[str, Any],
    tls_version: Optional[str],
    cipher: Optional[Tuple[str, str, int]],
    explicit_http: bool,
) -> Dict[str, Any]:
    evidence = {**evidence, "tls_available": True, **_cert_evidence(cert, tls_version, cipher)}
    issuer = evidence.get("issuer_org") or evidence.get("issuer_cn") or "unknown issuer"
    days = evidence.get("days_until_expiry")

    summary = f"Valid certificate from {issuer}"
    if days is not None:
        summary += f", expires in {days} day(s)"
    findings = [finding("CERT_VALID", "info", summary)]
    score = 0

    if days is not None and days < EXPIRY_WARN_DAYS:
        findings.append(finding("CERT_EXPIRING_SOON", "low", f"Certificate expires in {days} day(s)"))
        score = max(score, 15)

    if explicit_http:
        findings.append(finding(
            "HTTP_SCHEME", "low",
            "URL uses http:// even though HTTPS is available; victims would be sent over plaintext",
        ))
        score = max(score, 25)

    return _build(start, "complete", score, findings, evidence, _CONF_COMPLETE)


# ---------------------------------------------------------------------------
# Failure handling
# ---------------------------------------------------------------------------

def _verify_failure_result(
    exc: ssl.SSLCertVerificationError,
    *,
    start: float,
    sni: str,
    infos: List[Any],
    deadline: float,
    evidence: Dict[str, Any],
) -> Dict[str, Any]:
    code, severity, score, message = _classify_verify_error(exc)
    detail = getattr(exc, "verify_message", None) or str(exc)
    evidence = {
        **evidence,
        "tls_available": True,
        "verify_code": getattr(exc, "verify_code", None),
        "verify_message": detail,
    }
    findings = [finding(code, severity, f"{message} ({detail})")]

    if code == _MISMATCH[0] and infos and time.monotonic() < deadline:
        # Retry with only the name check off: is the chain otherwise sound,
        # and which names does the certificate actually cover?
        try:
            cert, tls_version, cipher = _handshake(sni, infos, deadline, verify_hostname=False)
            evidence.update(_cert_evidence(cert, tls_version, cipher))
            names = evidence.get("san_dns") or [evidence.get("subject_cn")]
            names = [n for n in names if n]
            if names:
                findings[0] = finding(
                    code, severity, f"{message}; certificate covers: {', '.join(names[:5])}"
                )
        except ssl.SSLCertVerificationError as exc2:
            code2, sev2, score2, msg2 = _classify_verify_error(exc2)
            if code2 != code:
                findings.append(finding(code2, sev2, f"{msg2} ({getattr(exc2, 'verify_message', exc2)})"))
                score = max(score, score2)
        except Exception as exc2:  # best-effort enrichment only
            logger.debug("second-pass handshake failed for %s: %r", sni, exc2)

    return _build(start, "complete", score, findings, evidence, _CONF_COMPLETE)


def _classify_verify_error(exc: ssl.SSLCertVerificationError) -> _Issue:
    issue = _VERIFY_ISSUES.get(getattr(exc, "verify_code", None))  # type: ignore[arg-type]
    if issue is not None:
        return issue
    text = str(getattr(exc, "verify_message", "") or exc).lower()
    if "self-signed" in text or "self signed" in text:
        return _SELF_SIGNED
    if "expired" in text:
        return _EXPIRED
    if "not yet valid" in text:
        return _NOT_YET_VALID
    if "mismatch" in text or "doesn't match" in text:
        return _MISMATCH
    return _GENERIC


def _failure_result(exc: BaseException, *, start: float, evidence: Dict[str, Any]) -> Dict[str, Any]:
    """Map a network / TLS exception (other than cert-verification) to a result."""
    err = f"{type(exc).__name__}: {exc}"
    logger.debug("ssl probe failed for %s:%s -> %s", evidence.get("host"), evidence.get("port"), err)

    if _is_timeout(exc):
        return _error(
            start, "SSL_TIMEOUT",
            f"No TLS response within {TIMEOUT_S:g}s ({err})", evidence,
        )

    if isinstance(exc, ssl.SSLError):
        reason = (getattr(exc, "reason", None) or "").upper()
        if reason in _PLAINTEXT_REASONS:
            return _no_https_result(start, evidence, "port answers with plaintext, not TLS")
        return _handshake_failed_result(start, evidence, err)

    if isinstance(exc, socket.gaierror):
        return _error(start, "DNS_FAILURE", f"Hostname did not resolve ({err})", evidence)

    if isinstance(exc, ConnectionRefusedError):
        return _no_https_result(start, evidence, "connection refused")

    if isinstance(exc, (ConnectionResetError, ConnectionAbortedError, BrokenPipeError)):
        return _handshake_failed_result(start, evidence, err)

    if isinstance(exc, OSError):
        return _error(start, "CONNECTION_ERROR", f"Could not connect ({err})", evidence)

    return _error(start, "UNEXPECTED_ERROR", f"Unexpected error: {err}", evidence)


def _no_https_result(start: float, evidence: Dict[str, Any], why: str) -> Dict[str, Any]:
    port = evidence.get("port")
    return _build(
        start, "complete", 75,
        [finding("NO_HTTPS", "high", f"No usable HTTPS/TLS service on port {port}: {why}")],
        {**evidence, "tls_available": False, "reason": why},
        _CONF_COMPLETE,
    )


def _handshake_failed_result(start: float, evidence: Dict[str, Any], err: str) -> Dict[str, Any]:
    # Could be the server's fault or an incompatibility with our client policy
    # (e.g. legacy TLS only), so report it as a partial result.
    return _build(
        start, "partial", 60,
        [finding("TLS_HANDSHAKE_FAILED", "medium", f"TLS handshake failed ({err})")],
        {**evidence, "tls_available": True, "reason": err},
        _CONF_PARTIAL,
        error=err,
    )


def _error(
    start: float,
    code: str,
    message: str,
    evidence: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    return _build(start, "error", 0, [finding(code, "info", message)], evidence, 0.0, error=message)


def _is_timeout(exc: BaseException) -> bool:
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return True
    # Some Python versions surface handshake timeouts as a plain SSLError.
    return isinstance(exc, ssl.SSLError) and "timed out" in str(exc).lower()


# ---------------------------------------------------------------------------
# Network primitives (all bounded by a single deadline)
# ---------------------------------------------------------------------------

def _remaining(deadline: float) -> float:
    left = deadline - time.monotonic()
    if left <= 0:
        raise socket.timeout(f"{TIMEOUT_S:g}s budget exhausted")
    return left


def _resolve(host: str, port: int, deadline: float) -> List[Any]:
    """getaddrinfo with a real timeout (the socket timeout does not cover DNS)."""
    box: Dict[str, Any] = {}

    def worker() -> None:
        try:
            box["infos"] = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except Exception as exc:  # re-raised in the caller's thread
            box["exc"] = exc

    thread = threading.Thread(target=worker, name="ssl-analyzer-dns", daemon=True)
    thread.start()
    thread.join(_remaining(deadline))
    if thread.is_alive():
        raise socket.timeout("DNS resolution exceeded the time budget")
    if "exc" in box:
        raise box["exc"]
    return box["infos"]


def _handshake(
    sni: str,
    infos: List[Any],
    deadline: float,
    *,
    verify_hostname: bool,
) -> Tuple[Dict[str, Any], Optional[str], Optional[Tuple[str, str, int]]]:
    """Connect + TLS handshake with full chain verification.

    Returns ``(peer_cert_dict, tls_version, cipher)``. Raises on any failure.
    """
    ctx = ssl.create_default_context()
    ctx.check_hostname = verify_hostname  # verify_mode stays CERT_REQUIRED

    last_exc: Optional[BaseException] = None
    for family, socktype, proto, _canon, sockaddr in infos:
        sock = socket.socket(family, socktype, proto)
        try:
            sock.settimeout(_remaining(deadline))
            sock.connect(sockaddr)
            sock.settimeout(_remaining(deadline))
            with ctx.wrap_socket(sock, server_hostname=sni) as tls:
                return tls.getpeercert() or {}, tls.version(), tls.cipher()
        except ssl.SSLError:
            raise  # the server answered; trying another address won't change the verdict
        except OSError as exc:  # refused / unreachable / timeout -> try next address
            last_exc = exc
            if time.monotonic() >= deadline:
                break
        finally:
            sock.close()

    if last_exc is not None:
        raise last_exc
    raise OSError("DNS returned no usable addresses")


# ---------------------------------------------------------------------------
# Certificate helpers
# ---------------------------------------------------------------------------

def _to_ascii_host(host: str) -> str:
    try:
        return host.encode("idna").decode("ascii")
    except UnicodeError:
        return host


def _name_dict(rdns: Any) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for rdn in rdns or ():
        for key, value in rdn:
            out.setdefault(key, value)
    return out


def _cert_ts(value: Any) -> Optional[int]:
    try:
        return ssl.cert_time_to_seconds(value)
    except (ValueError, TypeError):
        return None


def _iso(ts: Optional[int]) -> Optional[str]:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat() if ts is not None else None


def _cert_evidence(
    cert: Dict[str, Any],
    tls_version: Optional[str] = None,
    cipher: Optional[Tuple[str, str, int]] = None,
) -> Dict[str, Any]:
    ev: Dict[str, Any] = {"tls_version": tls_version, "cipher": cipher[0] if cipher else None}
    if cert:
        subject = _name_dict(cert.get("subject"))
        issuer = _name_dict(cert.get("issuer"))
        sans = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"]
        not_before = _cert_ts(cert.get("notBefore"))
        not_after = _cert_ts(cert.get("notAfter"))
        ev.update({
            "subject_cn": subject.get("commonName"),
            "issuer_cn": issuer.get("commonName"),
            "issuer_org": issuer.get("organizationName"),
            "san_dns": sans[:10],
            "san_count": len(sans),
            "not_before": _iso(not_before),
            "not_after": _iso(not_after),
            "days_until_expiry": (
                int((not_after - time.time()) // 86400) if not_after is not None else None
            ),
        })
    return {k: v for k, v in ev.items() if v is not None}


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

