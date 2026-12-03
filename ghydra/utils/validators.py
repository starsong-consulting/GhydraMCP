"""Input validation utilities."""

import re

from ..client.exceptions import GhidraValidationError


def validate_address(addr: str) -> str:
    """Validate and normalize hex address.

    Accepts formats: 0x401000, 401000, 401000h, and an optional address-space prefix
    ("runtime::0x1000") which the plugin resolves to that space or overlay.

    Args:
        addr: Address string to validate

    Returns:
        Normalized address string (bare hex, no prefix/suffix; a "<space>::" prefix is
        preserved)

    Raises:
        GhidraValidationError: If address format is invalid
    """
    if not addr:
        raise GhidraValidationError("Address cannot be empty")

    raw = addr.strip()
    space_prefix = ""
    if "::" in raw:
        space, raw = raw.split("::", 1)
        space = space.strip()
        if not space:
            raise GhidraValidationError(f"Invalid address space in address: {addr}")
        space_prefix = f"{space}::"

    normalized = raw.strip().lower()
    if normalized.startswith("0x"):
        normalized = normalized[2:]
    elif normalized.endswith("h"):
        normalized = normalized[:-1]

    if not re.match(r'^[0-9a-f]+$', normalized):
        raise GhidraValidationError(f"Invalid hex address format: {addr}")

    return space_prefix + normalized


def normalize_hex_address(addr: str) -> str:
    """Normalize hex address to standard format (with 0x prefix).

    Args:
        addr: Address string

    Returns:
        Normalized address with 0x prefix
    """
    validated = validate_address(addr)
    return f"0x{validated}"


def validate_port(port: int) -> int:
    """Validate port number.

    Args:
        port: Port number to validate

    Returns:
        Validated port number

    Raises:
        GhidraValidationError: If port is out of valid range
    """
    if not isinstance(port, int):
        raise GhidraValidationError(f"Port must be an integer, got {type(port)}")

    if port < 1 or port > 65535:
        raise GhidraValidationError(f"Port must be between 1 and 65535, got {port}")

    return port


def validate_hex_bytes(data: str) -> str:
    """Validate hex byte string.

    Args:
        data: Hex byte string to validate

    Returns:
        Validated hex string

    Raises:
        GhidraValidationError: If hex format is invalid
    """
    if not data:
        raise GhidraValidationError("Hex data cannot be empty")

    # Remove spaces and 0x prefixes
    normalized = data.replace(" ", "").replace("0x", "").lower()

    # Validate hex format
    if not re.match(r'^[0-9a-f]+$', normalized):
        raise GhidraValidationError(f"Invalid hex data format: {data}")

    # Ensure even number of characters (full bytes)
    if len(normalized) % 2 != 0:
        raise GhidraValidationError(f"Hex data must have even number of characters: {data}")

    return normalized
