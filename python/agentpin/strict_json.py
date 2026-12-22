"""Strict JSON parsing for untrusted input.

Python's :func:`json.loads` accepts the non-standard literals ``NaN``,
``Infinity`` and ``-Infinity``. A ``NaN`` in a numeric field compares false
against every bound, so limits such as ``max_delegation_depth`` would never
trip. Every document or token parsed from untrusted input goes through
:func:`loads`, which rejects them.
"""

import json
from typing import Any, Union


def _reject_constant(name: str) -> Any:
    raise ValueError(f"Invalid JSON constant '{name}'")


def loads(data: Union[str, bytes, bytearray]) -> Any:
    """Parse JSON, raising ``ValueError`` on ``NaN``/``Infinity`` literals."""
    return json.loads(data, parse_constant=_reject_constant)
