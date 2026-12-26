"""Context-isolated regex evaluator dispatch (100% stdlib, zero global mutation).

Supports two complementary isolation mechanisms:
1. Explicit functional injection via `regex_evaluator` parameter (highest precedence).
2. `contextvars.ContextVar` scoped dispatch with guaranteed token reset in `finally`
   for callers invoking legacy v6/v9/v17 entry points without passing an explicit evaluator.

Neither mechanism mutates module globals (`semantic_contract_v6` or `semantic_contract_v9`).
"""

from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from typing import Callable, Iterator, Optional, Tuple

RegexEvaluator = Callable[[str, str], Tuple[bool, bool]]

_REGEX_EVALUATOR_OVERRIDE: ContextVar[Optional[RegexEvaluator]] = ContextVar(
    "tck_regex_evaluator_override",
    default=None,
)


def resolve_regex_evaluator(
    explicit: Optional[RegexEvaluator],
    default: RegexEvaluator,
) -> RegexEvaluator:
    """Resolve active regex evaluator: explicit arg > ContextVar > module default."""
    if explicit is not None:
        return explicit
    scoped = _REGEX_EVALUATOR_OVERRIDE.get()
    if scoped is not None:
        return scoped
    return default


@contextmanager
def scoped_regex_evaluator(evaluator: RegexEvaluator) -> Iterator[None]:
    """Bind a regex evaluator to the current execution context with token reset in finally."""
    token = _REGEX_EVALUATOR_OVERRIDE.set(evaluator)
    try:
        yield
    finally:
        _REGEX_EVALUATOR_OVERRIDE.reset(token)
