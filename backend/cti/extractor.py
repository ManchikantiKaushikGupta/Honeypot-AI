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

IP_REGEX = re.compile(r"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b")
URL_REGEX = re.compile(r"(?i)\b(?:https?|ftp|sftp)://[a-zA-Z0-9_\-\.:@]+(?:/[^\s'\"<>]*)?")
HASH_SHA256 = re.compile(r"\b[a-fA-F0-9]{64}\b")
HASH_MD5 = re.compile(r"\b[a-fA-F0-9]{32}\b")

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


@dataclass
class Indicator:
    type: str                  # "ip", "url", "domain", "file_path", "tool", "hash"
    value: str                 # The extracted value
    context: str               # "command_argument", "download_target", "credential_target", etc.
    command: str               # The exact command where observed
    confidence: float = 0.90   # Confidence in extraction

    def to_dict(self) -> Dict[str, Any]:
        return {
            "type": self.type,
            "value": self.value,
            "context": self.context,
            "command": self.command,
            "confidence": self.confidence
        }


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
            key = f"{ind.type}:{ind.value.lower()}"
            if key not in seen:
                seen.add(key)
                indicators.append(ind)

        # 1. URLs
        for match in URL_REGEX.finditer(command):
            url_str = match.group(0).rstrip(");,")
            add_ind(Indicator(
                type="url",
                value=url_str,
                context="download_or_transfer_url",
                command=command,
                confidence=0.95
            ))
            # Extract domain from URL
            domain_match = re.search(r"://([^/:\s]+)", url_str)
            if domain_match:
                dom = domain_match.group(1)
                # Ignore raw IPs as domains
                if not IP_REGEX.match(dom):
                    add_ind(Indicator(
                        type="domain",
                        value=dom,
                        context="remote_host",
                        command=command,
                        confidence=0.90
                    ))

        # 2. IP Addresses (filter out localhost loopbacks)
        for match in IP_REGEX.finditer(command):
            ip = match.group(0)
            if ip in ("127.0.0.1", "0.0.0.0"):
                continue
            if ip == "169.254.169.254":
                context = "cloud_metadata_service"
            elif ip.startswith("10.") or ip.startswith("192.168.") or ip.startswith("172.16."):
                context = "internal_network_target"
            else:
                context = "external_network_target"

            add_ind(Indicator(
                type="ip",
                value=ip,
                context=context,
                command=command,
                confidence=0.95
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
                    confidence=0.92
                ))

        # Staging paths in /tmp, /dev/shm
        for match in STAGING_DIR_REGEX.finditer(command):
            staging_path = match.group(0)
            add_ind(Indicator(
                type="file_path",
                value=staging_path,
                context="staging_or_payload_path",
                command=command,
                confidence=0.88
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
                    confidence=0.85
                ))

        # 5. Hashes
        for match in HASH_SHA256.finditer(command):
            add_ind(Indicator(
                type="hash",
                value=match.group(0),
                context="sha256_hash",
                command=command,
                confidence=0.95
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
