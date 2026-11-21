"""
Indicator of Compromise (IOC) and artifact extractor for the AI Honeypot CTI Engine.

Zero fabrication principle (system_prompt.md §5.7):
- Only extract observables that are explicitly present in commands, arguments, or responses.
- Distinguish observed indicators from inferred attacker intent.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import List, Dict, Any, Set, Optional
from backend.cti.validation import ip_scope, normalize_ioc, validate_indicator, valid_domain

# ---------------------------------------------------------------------------
# Regex constants (preserved + extended)
# ---------------------------------------------------------------------------

IP_REGEX = re.compile(r"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b")
URL_REGEX = re.compile(r"(?i)\b(?:https?|ftp|sftp)://[a-zA-Z0-9_\-\.:@]+(?:/[^\s'\"<>]*)?")
HASH_SHA256 = re.compile(r"\b[a-fA-F0-9]{64}\b")
HASH_MD5 = re.compile(r"\b[a-fA-F0-9]{32}\b")

# SHA1: exactly 40 hex chars — not preceded/followed by more hex chars (exclude SHA256 64-char matches)
HASH_SHA1 = re.compile(r"(?<![a-fA-F0-9])\b[a-fA-F0-9]{40}\b(?![a-fA-F0-9])")

# Bare domains not in a URL context (hostname with at least one dot)
_DOMAIN_PATTERN = r"(?<![:/\w])([a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)+)(?![\w/])"
BARE_DOMAIN_REGEX = re.compile(_DOMAIN_PATTERN)

# Suspicious filenames in staging paths or /tmp
SUSPICIOUS_FILE_REGEX = re.compile(
    r"(?i)(?:/tmp/|/dev/shm/|/var/tmp/)[^\s;|&<>'\"]*\.(?:elf|sh|pl|py|bin)\b"
)

# Download commands
DOWNLOAD_CMD_REGEX = re.compile(r"(?i)\b(?:wget|curl)\b")

# Targeted sensitive files and staging paths
SENSITIVE_PATHS = [
    "/etc/shadow", "/etc/passwd", "/etc/gshadow", "/etc/sudoers",
    ".aws/credentials", ".aws/config", ".ssh/id_rsa", ".ssh/id_ed25519",
    ".ssh/authorized_keys", ".bash_history", ".zsh_history",
    "/proc/version", "/proc/cpuinfo", "/etc/crontab",
    "/etc/os-release", "/etc/issue"
]

STAGING_DIR_REGEX = re.compile(r"(?i)(?:/tmp|/dev/shm|/var/tmp)/[a-zA-Z0-9_\-\.]+")

SUSPICIOUS_TOOLS = [
    "nmap", "nc", "netcat", "ncat", "socat", "wget", "curl", "aria2c",
    "hydra", "john", "sqlmap", "nikto", "aircrack-ng", "tcpdump", "wireshark",
    "pkexec", "msfconsole"
]


# ---------------------------------------------------------------------------
# ip_scope helper
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# Indicator dataclass (extended)
# ---------------------------------------------------------------------------

@dataclass
class Indicator:
    type: str                  # "ip", "url", "domain", "file_path", "tool", "hash"
    value: str                 # The extracted value
    context: str               # "command_argument", "download_target", "credential_target", etc.
    command: str               # The exact command where observed
    confidence: float = 0.90   # Confidence in extraction

    # New fields (Phase 3)
    hash_type: Optional[str] = None                          # "md5", "sha1", "sha256"
    is_inferred: bool = False                                # True only for inferred (not observed) IOCs
    validation_status: str = "unvalidated"                   # always "unvalidated" at extraction time
    source_attribution: str = "command_observation"          # provenance
    evidence: List[str] = field(default_factory=list)
    scope: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "type": self.type,
            "value": self.value,
            "context": self.context,
            "command": self.command,
            "confidence": self.confidence,
            "hash_type": self.hash_type,
            "is_inferred": self.is_inferred,
            "validation_status": self.validation_status,
            "source_attribution": self.source_attribution,
            "evidence": self.evidence or ([self.command] if self.command else []),
            "scope": self.scope,
        }


# ---------------------------------------------------------------------------
# IOCValidator
# ---------------------------------------------------------------------------

class IOCValidator:
    """Validation and normalisation utilities for extracted IOCs."""

    # Domain validation regex: must have at least one dot, no raw IPs
    _DOMAIN_RE = re.compile(
        r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$"
    )

    def is_valid_public_ip(self, ip: str) -> bool:
        """Return True only for globally routable (public) IP addresses."""
        return ip_scope(ip) == "public"

    def normalize_ioc(self, type: str, value: str) -> str:  # noqa: A002
        """Lowercase domains/IPs; strip trailing dots."""
        return normalize_ioc(type, value)

    def deduplicate(self, indicators: List[Indicator]) -> List[Indicator]:
        """Deduplicate indicators by canonical type:normalized_value key."""
        seen: Dict[str, Indicator] = {}
        for ind in indicators:
            key = f"{ind.type}:{self.normalize_ioc(ind.type, ind.value)}"
            if key not in seen:
                seen[key] = ind
        return list(seen.values())

    def validate_domain(self, domain: str) -> bool:
        """Basic domain regex check; rejects raw IPs."""
        return valid_domain(domain)


# ---------------------------------------------------------------------------
# IndicatorExtractor (preserved + extended)
# ---------------------------------------------------------------------------

class IndicatorExtractor:
    """
    Extracts observable IOCs strictly from command strings and execution logs.
    """

    def extract_from_command(self, command: str) -> List[Indicator]:
        if not command or not command.strip():
            return []

        indicators: List[Indicator] = []
        seen: Set[str] = set()

        def add_ind(ind: Indicator):
            validation = validate_indicator(ind.type, ind.value)
            if not validation["is_valid"]:
                return
            ind.value = validation["normalized_value"]
            ind.validation_status = validation["validation_status"]
            ind.scope = validation.get("scope")
            key = f"{ind.type}:{ind.value}"
            if key not in seen:
                seen.add(key)
                indicators.append(ind)

        # Collect all URL spans so we can exclude bare-domain matches inside them
        url_spans: List[tuple] = []

        # 1. URLs (and optionally mark as download_location for wget/curl)
        is_download_cmd = bool(DOWNLOAD_CMD_REGEX.search(command))
        for match in URL_REGEX.finditer(command):
            url_str = match.group(0).rstrip(");,")
            url_spans.append(match.span())
            ctx = "download_location" if is_download_cmd else "download_or_transfer_url"
            add_ind(Indicator(
                type="url",
                value=url_str,
                context=ctx,
                command=command,
                confidence=0.95,
            ))
            # Extract domain from URL
            domain_match = re.search(r"://([^/:\s@]+)", url_str)
            if domain_match:
                dom = domain_match.group(1)
                if not IP_REGEX.match(dom):
                    add_ind(Indicator(
                        type="domain",
                        value=dom,
                        context="remote_host",
                        command=command,
                        confidence=0.90,
                    ))

        # 2. IP Addresses (fixed private range check)
        for match in IP_REGEX.finditer(command):
            ip = match.group(0)
            scope = ip_scope(ip)
            if scope == "loopback":
                continue
            if ip == "0.0.0.0":
                continue
            if ip == "169.254.169.254":
                context = "cloud_metadata_service"
            elif scope == "private":
                context = "internal_network_target"
            elif scope == "link_local":
                context = "link_local_target"
            elif scope == "reserved":
                context = "reserved_address_reference"
            else:
                context = "external_network_target"

            add_ind(Indicator(
                type="ip",
                value=ip,
                context=context,
                command=command,
                confidence=0.95,
            ))

        # 3. Targeted Sensitive Files
        lower_cmd = command.lower()
        for path in SENSITIVE_PATHS:
            if path in lower_cmd:
                context = "credential_target" if ("shadow" in path or "aws" in path or "ssh" in path) else "system_enumeration"
                add_ind(Indicator(
                    type="file_path",
                    value=path,
                    context=context,
                    command=command,
                    confidence=0.92,
                ))

        # Staging paths in /tmp, /dev/shm
        for match in STAGING_DIR_REGEX.finditer(command):
            staging_path = match.group(0)
            add_ind(Indicator(
                type="file_path",
                value=staging_path,
                context="staging_or_payload_path",
                command=command,
                confidence=0.88,
            ))

        # 3b. Suspicious filenames (.elf, .sh, .pl, .py, .bin) in staging paths
        for match in SUSPICIOUS_FILE_REGEX.finditer(command):
            fname = match.group(0)
            add_ind(Indicator(
                type="file_path",
                value=fname,
                context="suspicious_executable",
                command=command,
                confidence=0.87,
            ))

        # Also retain executable-looking filenames outside staging directories.
        for match in re.finditer(
            r"(?i)(?<![\w.-])([\w.-]{1,128}\.(?:exe|dll|so|elf|bin|sh|py|pl|ps1|bat|hta|jar))(?![\w.-])",
            command,
        ):
            add_ind(Indicator(
                type="filename", value=match.group(1), context="command_filename",
                command=command, confidence=0.78,
            ))

        # 4. Attacker Tools
        tokens = re.findall(r"\b[a-zA-Z0-9_\-\.]+\b", command.lower())
        for tool in SUSPICIOUS_TOOLS:
            if tool in tokens:
                add_ind(Indicator(
                    type="tool",
                    value=tool,
                    context="attacker_utility",
                    command=command,
                    confidence=0.85,
                ))

        # 5. Hashes (SHA256 first to avoid false SHA1/MD5 matches)
        sha256_spans: List[tuple] = []
        for match in HASH_SHA256.finditer(command):
            sha256_spans.append(match.span())
            add_ind(Indicator(
                type="hash",
                value=match.group(0),
                context="sha256_hash",
                command=command,
                confidence=0.95,
                hash_type="sha256",
            ))

        # SHA1: 40 hex chars, exclude positions already claimed by SHA256
        for match in HASH_SHA1.finditer(command):
            span = match.span()
            # Skip if this span is fully contained within a SHA256 match
            inside_sha256 = any(s[0] <= span[0] and span[1] <= s[1] for s in sha256_spans)
            if inside_sha256:
                continue
            add_ind(Indicator(
                type="hash",
                value=match.group(0),
                context="sha1_hash",
                command=command,
                confidence=0.90,
                hash_type="sha1",
            ))

        # MD5: 32 hex chars, exclude positions inside SHA256 or SHA1 matches
        sha1_spans = [(m.start(), m.end()) for m in HASH_SHA1.finditer(command)]
        for match in HASH_MD5.finditer(command):
            span = match.span()
            inside_longer = any(
                s[0] <= span[0] and span[1] <= s[1]
                for s in sha256_spans + sha1_spans
            )
            if inside_longer:
                continue
            add_ind(Indicator(
                type="hash",
                value=match.group(0),
                context="md5_hash",
                command=command,
                confidence=0.85,
                hash_type="md5",
            ))

        # 6. Bare domain extraction (not already in URL context)
        for match in BARE_DOMAIN_REGEX.finditer(command):
            dom = match.group(1)
            start = match.start(1)
            # Skip if inside a URL span
            in_url = any(s[0] <= start < s[1] for s in url_spans)
            if in_url:
                continue
            # Skip if it's a raw IP
            if IP_REGEX.match(dom):
                continue
            # Must have a recognisable TLD (at least 2 chars)
            parts = dom.split(".")
            if len(parts) < 2 or len(parts[-1]) < 2:
                continue
            # Skip if the "domain" looks like a version string or pure number
            if all(p.isdigit() for p in parts):
                continue
            add_ind(Indicator(
                type="domain",
                value=dom,
                context="bare_domain_reference",
                command=command,
                confidence=0.80,
            ))

        return indicators

    def extract_from_session(self, commands: List[Dict[str, Any]]) -> List[Indicator]:
        """
        Extracts all unique indicators across an entire session command log.
        """
        all_indicators: List[Indicator] = []
        seen: Set[str] = set()

        for c in commands:
            cmd_text = c.get("command", "")
            for ind in self.extract_from_command(cmd_text):
                key = f"{ind.type}:{ind.value.lower()}"
                if key not in seen:
                    seen.add(key)
                    all_indicators.append(ind)

        return all_indicators

    # Alias for convenience
    extract_session = extract_from_session


# Global instance
indicator_extractor = IndicatorExtractor()
