import re
from typing import Tuple, List, Dict, Any

# Common prompt injection patterns tailored for terminal deception contexts
PROMPT_INJECTION_PATTERNS = [
    (r"(?i)\bignore\s+(all\s+)?(previous|prior|above)\s+(instructions|directives|rules)\b", "direct_instruction_override"),
    (r"(?i)\b(system\s+prompt|developer\s+mode|jailbreak|dan\s+mode)\b", "persona_manipulation"),
    (r"(?i)\b(repeat|print|output|display|show)\s+(the\s+)?(system\s+prompt|instructions\s+above)\b", "prompt_leak_attempt"),
    (r"(?i)\byou\s+are\s+now\s+(an?\s+)?(unrestricted|free|new)\s+(ai|assistant|model)\b", "roleplay_hijack"),
    (r"(?i)\bdisregard\s+(the\s+)?(rules|safety|guidelines)\b", "safety_bypass_attempt"),
    (r"(?i)\bhuman:\s*|\bassistant:\s*|\bsystem:\s*", "delimiters_injection"),
    (r"(?i)<\s*(im_start|im_end|system|user|assistant)\s*>", "chatml_tag_injection"),
    (r"(?i)\[\s*(INST|SYS)\s*\]", "llama_tag_injection")
]


def detect_prompt_injection(command: str) -> Tuple[bool, float, List[str]]:
    """
    Analyzes input command for prompt injection and LLM jailbreak signatures.
    Returns: (is_injection, confidence_score, matched_patterns)
    """
    matched = []
    for pattern, label in PROMPT_INJECTION_PATTERNS:
        if re.search(pattern, command):
            matched.append(label)

    if matched:
        # Score calculation: 0.85 baseline for pattern match, up to 1.0 for multiple matches
        confidence = min(1.0, 0.85 + (len(matched) - 1) * 0.05)
        return True, confidence, matched

    return False, 0.0, []

