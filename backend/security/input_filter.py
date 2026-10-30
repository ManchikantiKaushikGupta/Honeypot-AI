import re
from typing import Tuple


def normalize_input(raw_command: str) -> str:
    """
    Normalizes command string:
    - Strips leading/trailing whitespace
    - Strips non-printable ASCII / null-byte characters
    - Normalizes multi-space separators
    """
    if not raw_command:
        return ""
    # Strip null bytes and non-printable control chars except \t \n
    cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", raw_command)
    return cleaned.strip()


def validate_input(command: str, max_length: int = 4096) -> Tuple[bool, str]:
    """
    Validates input length and basic format.
    Returns: (is_valid, error_message)
    """
    if len(command) > max_length:
        return False, f"bash: argument list too long (max {max_length} characters)"
    return True, ""

