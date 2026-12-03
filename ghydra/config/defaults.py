"""Default configuration values for GhydraMCP CLI."""

import os
from dataclasses import dataclass, asdict
from typing import Dict, Any, Optional


def _env_int(name: str, fallback: int) -> int:
    """Read a positive integer from the environment, falling back on bad input.

    The README documents GHYDRA_TIMEOUT for the CLI and the bridge; the bridge already
    honoured it, the CLI did not. The name was misspelled as GHIDRA_TIMEOUT, so the
    documented variable was ignored; both spellings are accepted now.
    """
    raw = os.environ.get(name)
    if not raw:
        # Accept the historical misspelling as well.
        raw = os.environ.get(name.replace('GHYDRA', 'GHIDRA'))
    if not raw:
        return fallback
    try:
        value = int(raw)
    except ValueError:
        return fallback
    return value if value > 0 else fallback


@dataclass
class GhidraConfig:
    """Configuration for GhydraMCP CLI.

    Attributes:
        default_host: Default Ghidra host
        default_port: Default Ghidra port
        timeout: HTTP request timeout in seconds
        use_colors: Enable colored output
        page_output: Enable paging for long output
        max_pagination: Maximum items per page
        auth_token: Bearer token for a plugin that requires authentication. The
            GHYDRA_AUTH_TOKEN environment variable overrides this value.
    """

    default_host: str = "localhost"
    default_port: int = 8192
    timeout: int = _env_int("GHYDRA_TIMEOUT", 900)
    use_colors: bool = True
    page_output: bool = True
    max_pagination: int = 100
    auth_token: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        """Convert config to dictionary."""
        data = asdict(self)
        # Keep the config file free of empty secrets, but never drop a token that is
        # actually set: saving the config (e.g. 'ghydra instances use') would
        # otherwise silently log the CLI out of an authenticated plugin.
        if not data.get("auth_token"):
            data.pop("auth_token", None)
        return data

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "GhidraConfig":
        """Create config from dictionary."""
        return cls(**data)
