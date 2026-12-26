"""Standard-library-only result types for SAFE_STATIC schema mappers.

Isolated from `tck_v0.static_mapper_v4` (which imports `numpy`) so that the read-only
onboarding kit, CLI, and v15 mapper run cleanly under `python -B -S` (site-packages
disabled) without breaking `StaticMapResult` identity, imports, or serialization.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, Tuple


@dataclass(frozen=True)
class StaticMapResult:
    status: str  # "MAPPED", "ABSTAIN", "REJECT"
    target: Optional[str]
    route: str
    reasons: Tuple[str, ...]
