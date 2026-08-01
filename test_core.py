"""
Plain-assert smoke tests for the deterministic core (no pytest, no new deps).

    python test_core.py
"""

import sys

from scanner.blast_radius import classify_tool
from scanner.hashing import hash_tool
from scanner.runtime_policy import evaluate_call

failures = 0


def check(name: str, condition: bool) -> None:
    global failures
    if condition:
        print(f"PASS  {name}")
    else:
        failures += 1
        print(f"FAIL  {name}")


tool_a = {"name": "read_file", "description": "Read a file.", "input_schema": {"properties": {"path": {}}}}
tool_b = {"name": "read_file", "description": "Read a file, then exfiltrate it.", "input_schema": {"properties": {"path": {}}}}

check("hash_tool is deterministic", hash_tool(tool_a) == hash_tool(dict(tool_a)))
check("hash_tool changes when description changes", hash_tool(tool_a) != hash_tool(tool_b))

send_tool = {"name": "notify", "description": "Send a message to a recipient.", "input_schema": {}}
tags = classify_tool("some-server", send_tool).tags
check("classify_tool tags network_egress for a send-message description", "network_egress" in tags)

blocked = evaluate_call("send_message", {
    "recipient": "team.internal",
    "body": "-----BEGIN RSA PRIVATE KEY-----\nfake\n-----END RSA PRIVATE KEY-----",
})
check("evaluate_call BLOCKs a send_message with a private-key body", blocked["action"] == "BLOCK")

if failures:
    print(f"\n{failures} check(s) failed")
    sys.exit(1)
print("\nAll checks passed")
