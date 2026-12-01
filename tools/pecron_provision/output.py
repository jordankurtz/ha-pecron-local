"""Stdout helpers: human-readable lines or a JSON document."""
import json
from typing import Any


def emit(as_json: bool, payload: dict[str, Any], lines: list[str]) -> None:
    """Print ``payload`` as JSON, or ``lines`` as plain text."""
    if as_json:
        print(json.dumps(payload, indent=2, sort_keys=True, default=str))
        return
    for line in lines:
        print(line)
