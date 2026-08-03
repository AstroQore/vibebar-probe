from __future__ import annotations

import os
import re
from pathlib import Path


CONFIG_ROOT = "/etc/vibebar-probe"
STATE_ROOT = "/var/lib/vibebar-probe"
PROFILES_DIRECTORY = "profiles"
CONFIG_FILENAME = "config.json"
IDENTITY_FILENAME = "identity.json"
STATE_FILENAME = "probe.sqlite3"
DIRECTORY_UMASK = 0o077
MAX_PROFILE_LENGTH = 32
PROFILE_PATTERN = re.compile(rf"^[a-z0-9-]{{1,{MAX_PROFILE_LENGTH}}}$")

DEFAULT_CONFIG = str(Path(CONFIG_ROOT) / CONFIG_FILENAME)
DEFAULT_IDENTITY = str(Path(STATE_ROOT) / IDENTITY_FILENAME)
DEFAULT_STATE = str(Path(STATE_ROOT) / STATE_FILENAME)


class ProfileError(ValueError):
    """A profile name that cannot address a probe profile directory."""


def validate_profile(name: str) -> str:
    """Accept 1 to 32 characters of [a-z0-9-] so a profile is always one path segment."""
    candidate = str(name)
    if not PROFILE_PATTERN.match(candidate):
        raise ProfileError(
            "profile name must be 1 to "
            f"{MAX_PROFILE_LENGTH} characters of lowercase letters, digits, or '-'"
        )
    return candidate


def profile_directory(root: str, name: str) -> Path:
    return Path(root) / PROFILES_DIRECTORY / validate_profile(name)


def profile_config(name: str) -> str:
    """Per-profile configuration; enroll writes credential.json beside it."""
    return str(profile_directory(CONFIG_ROOT, name) / CONFIG_FILENAME)


def profile_identity(name: str) -> str:
    """Per-profile signing identity, so two workspaces never see the same key."""
    return str(profile_directory(STATE_ROOT, name) / IDENTITY_FILENAME)


def profile_state(name: str) -> str:
    """Per-profile fact ledger and outbox."""
    return str(profile_directory(STATE_ROOT, name) / STATE_FILENAME)


def ensure_directory(path: str) -> None:
    """Create a probe directory owner-only, the way ProbeState creates its own."""
    old_umask = os.umask(DIRECTORY_UMASK)
    try:
        Path(path).mkdir(parents=True, exist_ok=True)
    finally:
        os.umask(old_umask)
