"""
Turn a tool definition into a stable hash.

Why this matters: if you hash the raw JSON string, two functionally
identical tool definitions can hash differently just because a dict key
came back in a different order. That would make your "rug pull" detector
cry wolf on every scan. json.dumps(..., sort_keys=True) fixes that by
always serialising keys alphabetically before hashing.
"""

import hashlib
import json


def canonical_json(tool: dict) -> str:
    """Deterministic JSON string for a tool dict, regardless of key order."""
    payload = {
        "name": tool["name"],
        "description": tool["description"],
        "input_schema": tool["input_schema"],
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))


def hash_tool(tool: dict) -> str:
    """SHA-256 hash of a tool's canonical form."""
    return hashlib.sha256(canonical_json(tool).encode("utf-8")).hexdigest()
