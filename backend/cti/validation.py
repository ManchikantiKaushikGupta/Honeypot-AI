"""Local, offline validation and canonicalization for observed CTI artifacts.

Validation describes syntax and network scope. It never asserts that an IOC is
malicious or externally verified.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Any, Dict
from urllib.parse import urlsplit, urlunsplit


_DOMAIN_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$", re.I)


def ip_scope(value: str) -> str:
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return "invalid"
    if address.is_loopback:
        return "loopback"
    if address.is_link_local:
        return "link_local"
    private_networks = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
    if address.version == 4 and any(address in ipaddress.ip_network(network) for network in private_networks):
        return "private"
    if address.is_reserved or not address.is_global:
        return "reserved"
    return "public"


def valid_domain(value: str) -> bool:
    domain = value.rstrip(".")
    if len(domain) > 253 or "." not in domain:
        return False
    labels = domain.split(".")
    return len(labels[-1]) >= 2 and all(_DOMAIN_LABEL.fullmatch(label) for label in labels)


def normalize_ioc(ioc_type: str, value: str) -> str:
    value = value.strip()
    if ioc_type in {"ip", "domain", "url"}:
        value = value.lower()
    if ioc_type == "domain":
        return value.rstrip(".")
    if ioc_type == "url":
        try:
            parts = urlsplit(value)
            host = (parts.hostname or "").lower().rstrip(".")
            if not host:
                return value
            netloc = host
            if parts.port:
                netloc += f":{parts.port}"
            return urlunsplit((parts.scheme.lower(), netloc, parts.path or "", parts.query, ""))
        except ValueError:
            return value
    if ioc_type == "hash":
        return value.lower()
    return value


def validate_indicator(ioc_type: str, value: str) -> Dict[str, Any]:
    """Return normalized value, syntax/scope status, and validity metadata."""
    normalized = normalize_ioc(ioc_type, value)
    result: Dict[str, Any] = {
        "normalized_value": normalized,
        "is_valid": True,
        "validation_status": "valid_syntax",
        "scope": None,
    }
    if ioc_type == "ip":
        scope = ip_scope(normalized)
        result["scope"] = scope
        result["is_valid"] = scope != "invalid"
        result["validation_status"] = "invalid" if scope == "invalid" else f"valid_{scope}"
    elif ioc_type == "domain":
        result["is_valid"] = valid_domain(normalized)
        result["validation_status"] = "valid_syntax" if result["is_valid"] else "invalid"
    elif ioc_type == "url":
        try:
            parts = urlsplit(normalized)
            result["is_valid"] = parts.scheme in {"http", "https", "ftp", "sftp"} and bool(parts.hostname)
            if parts.hostname:
                result["scope"] = ip_scope(parts.hostname) if _looks_like_ip(parts.hostname) else None
        except ValueError:
            result["is_valid"] = False
        result["validation_status"] = "valid_syntax" if result["is_valid"] else "invalid"
    elif ioc_type == "hash":
        result["is_valid"] = bool(re.fullmatch(r"(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})", normalized))
        result["validation_status"] = "valid_syntax" if result["is_valid"] else "invalid"
    return result


def _looks_like_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False
