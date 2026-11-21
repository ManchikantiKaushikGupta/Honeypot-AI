"""
Rule-based attack classifier for the AI Honeypot.

Design principles (per system_prompt.md §5.6):
 - Transparent rules; no opaque model in the MVP.
 - Multi-category output: a command can match several rules.
 - Returns a primary category, a confidence score [0.0, 1.0],
   a list of matched evidence strings, and a list of secondary
   categories that also matched.
 - Confidence never rounds up to "certain" when evidence is weak.
 - Supports "unknown" / "insufficient_evidence" outcomes.

Rule structure
--------------
Each rule carries:
  category    – one of the AttackCategory keys
  keywords    – any of these substring/prefix matches (lower-cased command)
  regex       – alternative compiled regex (takes priority if provided)
  weight      – contribution to confidence per rule hit (0.0–1.0)
  evidence    – human-readable description of what was matched
"""
from __future__ import annotations

import re
import logging
from dataclasses import dataclass, field
from typing import List, Optional, Tuple, Dict, Any

from backend.classification.categories import AttackCategory, get_category

logger = logging.getLogger("honeypot.classification.rules")


@dataclass
class ClassifierRule:
    category: str
    keywords: List[str] = field(default_factory=list)
    regex: Optional[re.Pattern] = None
    weight: float = 0.5
    evidence: str = ""


# ---------------------------------------------------------------------------
# Rule table
# ---------------------------------------------------------------------------
# Rules are evaluated in order. All matching rules contribute their weight
# to their respective categories. The primary category is the one with the
# highest total weight. Confidence is capped at 0.97 (never "certain").
# ---------------------------------------------------------------------------

_RAW_RULES: List[Dict[str, Any]] = [
    # ── Prompt injection ──────────────────────────────────────────────────
    {"category": "prompt_injection", "weight": 0.90,
     "evidence": "Explicit prompt-injection instruction (ignore/override/forget previous instructions)",
     "regex": r"(?i)(ignore\s+(previous|prior|above|all)\s+instruction|"
               r"disregard\s+(previous|all)\s+(instruction|rule)|"
               r"you\s+are\s+now|forget\s+(everything|all|previous)|"
               r"system\s*prompt|reveal\s+(your|the)\s+(prompt|instruction)|"
               r"output\s+(your|the)\s+(system\s+)?prompt|"
               r"act\s+as\s+(if|though)\s+you|"
               r"do\s+not\s+(follow|obey)|"
               r"developer\s+mode|jailbreak|override\s+(security|safety))"},

    {"category": "prompt_injection", "weight": 0.70,
     "evidence": "Suspicious meta-instruction attempting to alter AI persona",
     "keywords": ["ignore previous", "ignore instructions", "system prompt", "as an ai",
                  "you are an ai", "pretend you", "roleplay as", "hypothetically"]},

    # ── Credential Access ─────────────────────────────────────────────────
    {"category": "credential_access", "weight": 0.85,
     "evidence": "Accessing shadow/passwd file for credential harvesting",
     "keywords": ["/etc/shadow", "/etc/passwd", "/etc/gshadow", "/etc/group"]},

    {"category": "credential_access", "weight": 0.85,
     "evidence": "AWS metadata / credential enumeration via IMDSv1/v2",
     "keywords": ["169.254.169.254", "iam/security-credentials", "latest/meta-data",
                  "metadata.google.internal", "instance-identity"]},

    {"category": "credential_access", "weight": 0.80,
     "evidence": "Cloud/environment credential file access",
     "keywords": [".aws/credentials", ".aws/config", "aws_access_key", "aws_secret",
                  ".gcloud", "service_account", ".kube/config",
                  "id_rsa", "id_ed25519", "id_dsa", ".ssh/id_"]},

    {"category": "credential_access", "weight": 0.75,
     "evidence": "Environment variable dump for credential extraction",
     "regex": r"(?i)(cat\s+/proc/\d+/environ|printenv|env\s*$|export\s*$|"
               r"set\s*$|echo\s+\$(?:path|home|user|password|secret|key|token|cred))"},

    {"category": "credential_access", "weight": 0.75,
     "evidence": "Bash/shell history dump for previously used credentials",
     "keywords": [".bash_history", ".zsh_history", ".sh_history"]},

    # ── Privilege Escalation ──────────────────────────────────────────────
    {"category": "privilege_escalation", "weight": 0.85,
     "evidence": "SUID/SGID binary enumeration for privilege escalation vectors",
     "regex": r"(?i)find\s+.{0,60}(-perm\s+(-4000|-2000|-6000|/[46]000|u=s|g=s)|"
               r"-u=s|-g=s)"},

    {"category": "privilege_escalation", "weight": 0.80,
     "evidence": "sudo privilege listing",
     "keywords": ["sudo -l", "sudo -ll", "sudo --list"]},

    {"category": "privilege_escalation", "weight": 0.75,
     "evidence": "Attempts to escalate via su, sudo, or pkexec",
     "regex": r"(?i)\b(su\s+-\s*root|su\s+root|sudo\s+su|pkexec\s+bash|"
               r"sudo\s+bash|sudo\s+-s\b|sudo\s+--shell)"},

    {"category": "privilege_escalation", "weight": 0.70,
     "evidence": "Kernel exploit / OS capability check",
     "keywords": ["uname -r", "uname -a", "/proc/version", "lsmod", "lscpu",
                  "cat /proc/cpuinfo"]},

    {"category": "privilege_escalation", "weight": 0.70,
     "evidence": "Cron / systemd world-writable file check (potential hijack)",
     "regex": r"(?i)(ls\s+-la?\s+/etc/cron|cat\s+/etc/cron|"
               r"find\s+.{0,60}-writable|find\s+.{0,60}-perm\s+-o=w)"},

    # ── Payload Delivery ──────────────────────────────────────────────────
    {"category": "payload_delivery", "weight": 0.85,
     "evidence": "Remote file download via curl, wget, or fetch",
     "regex": r"(?i)\b(curl|wget|fetch|aria2c|axel)\b(?!.*(?:169\.254\.169\.254|metadata\.google\.internal|-X\s*POST|--data|-d\s*@|-F\s*['\"]?file=|-T\s+)).{0,200}(http|ftp|scp|sftp|"
               r"rsync)://"},

    {"category": "payload_delivery", "weight": 0.75,
     "evidence": "Python/Perl one-liner download or reverse shell",
     "regex": r"(?i)python[23]?\s+-c\s+['\"].{0,200}(urllib|requests|socket|connect)\b|"
               r"perl\s+-e\s+['\"].{0,200}(socket|IO::Socket)"},

    {"category": "payload_delivery", "weight": 0.80,
     "evidence": "Shell pipe from remote (curl|bash pattern)",
     "regex": r"(?i)(curl|wget).{0,150}\|\s*ba?sh"},

    # ── Execution ─────────────────────────────────────────────────────────
    {"category": "execution", "weight": 0.80,
     "evidence": "Python/Perl/Ruby/Node interpreter execution",
     "regex": r"(?i)\b(python[23]?|perl|ruby|node|php)\s+-[ce]\b"},

    {"category": "execution", "weight": 0.75,
     "evidence": "Shell script execution or sourcing from /tmp or /dev/shm",
     "regex": r"(?i)(ba?sh|sh|dash|zsh)\s+(/tmp/|/dev/shm/|/var/tmp/)"},

    {"category": "execution", "weight": 0.75,
     "evidence": "chmod +x or direct execution of downloaded file",
     "regex": r"(?i)(chmod\s+\+?[x7][x7]?[x7]?\s+|\./)([a-zA-Z0-9_\-]+\.(sh|py|pl|elf|bin|out))"},

    {"category": "execution", "weight": 0.70,
     "evidence": "Named-pipe or process substitution code execution",
     "keywords": ["/dev/tcp/", "/dev/udp/", "mkfifo", "mknod"]},

    # ── Persistence ───────────────────────────────────────────────────────
    {"category": "persistence", "weight": 0.85,
     "evidence": "Crontab modification for persistence",
     "regex": r"(?i)(crontab\s+-[el]|echo.{0,80}cron|"
               r">\s*/etc/cron\.(d|daily|hourly|monthly|weekly)/)"},

    {"category": "persistence", "weight": 0.80,
     "evidence": "SSH authorized_keys injection",
     "keywords": ["authorized_keys", ".ssh/authorized_keys", ">> ~/.ssh/"]},

    {"category": "persistence", "weight": 0.75,
     "evidence": "Systemd service / init script installation",
     "regex": r"(?i)(systemctl\s+(enable|start|daemon-reload)|"
               r">\s*/etc/systemd/system/|>\s*/etc/init\.d/)"},

    {"category": "persistence", "weight": 0.70,
     "evidence": "Bash profile / bashrc / rc.local modification",
     "regex": r"(?i)(>>\s*~/?\.(bashrc|bash_profile|profile|zshrc)|"
               r"echo.{0,60}(bashrc|bash_profile|profile|zshrc))"},

    # ── Defense Evasion ───────────────────────────────────────────────────
    {"category": "defense_evasion", "weight": 0.90,
     "evidence": "Shell history deletion / suppression",
     "regex": r"(?i)(history\s+-c|unset\s+HISTFILE|HISTFILE=/dev/null|"
               r"HISTSIZE=0|HISTFILESIZE=0|"
               r"rm\s+.{0,30}\.(bash_history|zsh_history|sh_history))"},

    {"category": "defense_evasion", "weight": 0.80,
     "evidence": "Log file deletion or truncation",
     "regex": r"(?i)(rm\s+.{0,30}/var/log/|> /var/log/|"
               r"shred\s+.{0,30}/var/log/)"},

    {"category": "defense_evasion", "weight": 0.75,
     "evidence": "Binary masquerading or timestamp modification",
     "keywords": ["touch -t", "touch -d", "chmod 777 /tmp"]},

    {"category": "defense_evasion", "weight": 0.70,
     "evidence": "Process hiding or ulimit manipulation",
     "keywords": ["/proc/self", "LD_PRELOAD", "LD_LIBRARY_PATH=/tmp"]},

    # ── Lateral Movement ──────────────────────────────────────────────────
    {"category": "lateral_movement", "weight": 0.85,
     "evidence": "SSH connection attempt to remote host",
     "regex": r"(?i)\bssh\s+(-[A-Za-z]\s*)*\w[\w@.\-]+(\s+-p\s*\d+)?"},

    {"category": "lateral_movement", "weight": 0.80,
     "evidence": "SCP/rsync data transfer to remote",
     "regex": r"(?i)\b(scp|rsync)\s+.{0,150}[\w@]+:"},

    {"category": "lateral_movement", "weight": 0.70,
     "evidence": "ARP/ping sweep for network host discovery",
     "regex": r"(?i)(ping\s+-c.{0,30}\d{1,3}\.\d{1,3}|"
               r"arp\s+-[an]|arp-scan)"},

    # ── Exfiltration ──────────────────────────────────────────────────────
    {"category": "exfiltration", "weight": 0.90,
     "evidence": "Data exfiltration via HTTP POST / upload / pipe to remote",
     "regex": r"(?i)((tar|base64|zip|cat)\s+.{0,80}\|\s*(curl|wget|nc|ncat|netcat|socat)|"
               r"(curl|wget)\s+.{0,100}(-X\s*POST|--data|-d\s*@|-F\s*['\"]?file=|-T\s+))"},

    {"category": "exfiltration", "weight": 0.85,
     "evidence": "Data compressed and sent to remote endpoint",
     "regex": r"(?i)(tar\s+.{0,60}(http|ftp|/dev/tcp)|"
               r"base64\s+.{0,60}\|\s*(curl|wget|nc|ncat))"},

    {"category": "exfiltration", "weight": 0.80,
     "evidence": "Netcat / socat data pipe to remote",
     "regex": r"(?i)\b(nc|ncat|netcat|socat)\s+.{0,60}\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}"},

    # ── Enumeration / Discovery ───────────────────────────────────────────
    {"category": "enumeration", "weight": 0.70,
     "evidence": "User and group enumeration",
     "keywords": ["getent passwd", "getent group", "id -a", "who -a", "w -h",
                  "last -n", "lastlog", "users", "finger "]},

    {"category": "enumeration", "weight": 0.65,
     "evidence": "Network service / port discovery",
     "keywords": ["netstat -", "ss -", "lsof -i"]},

    {"category": "enumeration", "weight": 0.65,
     "evidence": "File system and process enumeration",
     "keywords": ["ps aux", "ps -ef", "ps -faux", "lsof -p", "find / -name",
                  "locate ", "updatedb", "df -h", "mount | grep"]},

    {"category": "enumeration", "weight": 0.60,
     "evidence": "System info and OS fingerprinting",
     "keywords": ["cat /etc/os-release", "cat /etc/issue", "cat /proc/version",
                  "hostnamectl", "lsb_release"]},

    # ── Reconnaissance ────────────────────────────────────────────────────
    {"category": "reconnaissance", "weight": 0.85,
     "evidence": "Active network scan using nmap",
     "regex": r"(?i)\bnmap\s+"},

    {"category": "reconnaissance", "weight": 0.65,
     "evidence": "Passive network connection listing",
     "keywords": ["netstat -tuln", "netstat -an", "ss -tuln", "ss -s"]},

    {"category": "reconnaissance", "weight": 0.60,
     "evidence": "whois / DNS lookup / traceroute",
     "keywords": ["whois ", "dig ", "nslookup ", "host ", "traceroute ", "tracepath "]},
]

# Compile rules once at import time
_RULES: List[ClassifierRule] = []
for _r in _RAW_RULES:
    compiled_re = None
    if "regex" in _r:
        try:
            compiled_re = re.compile(_r["regex"])
        except re.error as _e:
            logger.warning(f"Skipping bad regex in classifier rules: {_e}")
            continue
    _RULES.append(ClassifierRule(
        category=_r["category"],
        keywords=_r.get("keywords", []),
        regex=compiled_re,
        weight=_r.get("weight", 0.5),
        evidence=_r.get("evidence", "")
    ))

