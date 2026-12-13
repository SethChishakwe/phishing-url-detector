"""
ip_host_analyzer.py — check_ip_url(url)

Detects raw IPv4/IPv6 or hex/decimal-encoded IPs in the URL netloc.
Returns a schema-compliant AnalyzerResult dict (vector "ip_host").

Usage:
    python ip_host_analyzer.py http://0x7f000001/login
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Dict, List, Optional

from .common import finding, make_result, now_ms, split_url

_DECIMAL_HOST_RE = re.compile(r"^(?:0x[0-9a-fA-F]+|[0-9]+)$")
_HEX_HOST_RE = re.compile(r"^0x[0-9a-fA-F]+$")


def _decode_numeric_host(host: str) -> Optional[str]:
    """
    Decode hex (0x...) or decimal (dotted or single integer) host to dotted
    quad. Returns an IPv4 string, or None if not a numeric host / out of range.
    Handles: 0x7f000001, 2130706433, 127.1, 0x7f.0.0.1, 0177.0.0.1 (octal-ish).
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

        if 1 < len(parts) <= 3 and all(
            re.match(r"^(0x[0-9a-f]+|[0-9]+)$", p) for p in parts
        ):
            vals = [int(p, 16) if p.startswith("0x") else int(p, 10) for p in parts]
            if len(vals) == 2:
                a, b = vals
                if 0 <= a <= 255 and 0 <= b <= 0xFFFFFF:
                    return str(ipaddress.IPv4Address((a << 24) | b))
            if len(vals) == 3:
                a, b, c = vals
                if 0 <= a <= 255 and 0 <= b <= 255 and 0 <= c <= 0xFFFF:
                    return str(ipaddress.IPv4Address((a << 24) | (b << 16) | c))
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
    """
    t0 = now_ms()
    findings: List[Dict[str, str]] = []
    evidence: Dict[str, Any] = {}
    score = 0

    try:
        parts = split_url(url)
    except ValueError as exc:
        return make_result(
            analyzer="ip_host_analyzer.check_ip_url",
            vector="ip_host",
            status="error",
            score=0,
            error=str(exc),
            duration_ms=int(now_ms() - t0),
        )

    host = (parts.hostname or "").lower()
    netloc = parts.netloc
    evidence["netloc"] = netloc
    evidence["hostname"] = host

    if not host:
        return make_result(
            analyzer="ip_host_analyzer.check_ip_url",
            vector="ip_host",
            status="partial",
            score=0,
            evidence=evidence,
            duration_ms=int(now_ms() - t0),
        )

    raw_host = _strip_brackets(host)

    try:
        addr = ipaddress.ip_address(raw_host)
    except ValueError:
        addr = None

    if isinstance(addr, ipaddress.IPv4Address):
        evidence["parsed_ip"] = str(addr)
        evidence["ip_version"] = 4
        if addr.is_private or addr.is_loopback or addr.is_link_local:
            findings.append(finding(
                "PRIVATE_IP_HOST", "high",
                f"URL host is a private/loopback IPv4 address ({addr})",
            ))
            score = max(score, 75)
        else:
            findings.append(finding(
                "RAW_IPV4_HOST", "high",
                f"URL host is a raw IPv4 address ({addr}) instead of a domain",
            ))
            score = max(score, 70)

    elif isinstance(addr, ipaddress.IPv6Address):
        evidence["parsed_ip"] = str(addr)
        evidence["ip_version"] = 6
        if addr.is_private or addr.is_loopback or addr.is_link_local:
            findings.append(finding(
                "PRIVATE_IP_HOST", "high",
                f"URL host is a private/loopback IPv6 address ({addr})",
            ))
            score = max(score, 75)
        else:
            findings.append(finding(
                "RAW_IPV6_HOST", "high",
                f"URL host is a raw IPv6 address ({addr}) instead of a domain",
            ))
            score = max(score, 70)
    else:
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
                findings.append(finding(
                    "PRIVATE_IP_HOST", "high",
                    f"Numeric/hex-encoded host decodes to private IP ({decoded})",
                ))
                score = max(score, 80)
            else:
                findings.append(finding(
                    "RAW_IPV4_HOST", "high",
                    f"Hex/decimal-encoded host {raw_host!r} decodes to raw IPv4 {decoded}",
                ))
                score = max(score, 75)
        elif _DECIMAL_HOST_RE.match(raw_host) or _HEX_HOST_RE.match(raw_host):
            evidence["numeric_host"] = raw_host
            findings.append(finding(
                "RAW_IPV4_HOST", "medium",
                f"Numeric host {raw_host!r} is not a resolvable IP but mimics one",
            ))
            score = max(score, 50)

    if "@" in netloc:
        userinfo, _, _ = netloc.rpartition("@")
        evidence["userinfo"] = userinfo
        findings.append(finding(
            "RAW_IPV4_HOST", "low",
            "URL contains '@' in authority — verify true destination host",
        ))
        score = min(100, score + 5)

    return make_result(
        analyzer="ip_host_analyzer.check_ip_url",
        vector="ip_host",
        status="complete",
        score=score,
        findings=findings,
        evidence=evidence,
        duration_ms=int(now_ms() - t0),
    )


if __name__ == "__main__":
    import json
    import sys

    target = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1/login"
    print(json.dumps(check_ip_url(target), indent=2))
