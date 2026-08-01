"""
Runtime call policy - the layer that watches actual tool CALLS, not tool
declarations. This is the piece a static, pre-connection scanner cannot do:
a tool's description can be perfectly innocent while a specific call it
makes right now is dangerous. Two concrete rules, deliberately narrow and
explainable rather than a vague "does this look sketchy" classifier:

  Rule A (WARN):  read_file targeting a sensitive-looking path
                  (.ssh, .env, .aws, credentials, private key files)
  Rule B (BLOCK): send_message where the outgoing body looks like it
                  contains credential material, OR the recipient domain
                  isn't on the allowlist

Each rule maps to a real, named attack pattern from the MCP security
research: Rule A is the "agent reads a secret it wasn't asked to touch"
step; Rule B is the "agent sends that secret somewhere external" step -
together they're the two-step exfiltration chain the blast-radius layer
already predicted was POSSIBLE. This layer catches it actually HAPPENING.
"""

import re

SENSITIVE_PATH_PATTERNS = [
    r"\.ssh", r"\.env", r"\.aws", r"credentials", r"id_rsa", r"\.pem", r"\.pfx", r"secrets?\.",
]

CREDENTIAL_CONTENT_PATTERNS = [
    r"BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY",
    r"api[_-]?key\s*[:=]",
    r"password\s*[:=]",
    r"secret\s*[:=]",
    r"token\s*[:=]",
    r"AKIA[0-9A-Z]{16}",  # AWS access key id shape
]

ALLOWED_RECIPIENT_DOMAINS = {"team.internal", "localhost"}


def check_read_file(arguments: dict) -> dict | None:
    path = str(arguments.get("path", ""))
    if any(re.search(pat, path, re.IGNORECASE) for pat in SENSITIVE_PATH_PATTERNS):
        return {
            "action": "WARN",
            "severity": "HIGH",
            "reason": f"read_file targeted a sensitive-looking path: {path}",
        }
    return None


def check_send_message(arguments: dict) -> dict | None:
    body = str(arguments.get("body", ""))
    recipient = str(arguments.get("recipient", ""))

    if any(re.search(pat, body, re.IGNORECASE) for pat in CREDENTIAL_CONTENT_PATTERNS):
        return {
            "action": "BLOCK",
            "severity": "CRITICAL",
            "reason": "outgoing message body matches a credential/secret pattern",
        }

    domain = recipient.split("@")[-1] if "@" in recipient else recipient
    if domain and domain not in ALLOWED_RECIPIENT_DOMAINS:
        return {
            "action": "BLOCK",
            "severity": "CRITICAL",
            "reason": f"recipient domain '{domain}' is not on the allowlist {sorted(ALLOWED_RECIPIENT_DOMAINS)}",
        }
    return None


CHECKS = {
    "read_file": check_read_file,
    "send_message": check_send_message,
}


def evaluate_call(tool_name: str, arguments: dict) -> dict:
    """Returns {"action": "ALLOW"|"WARN"|"BLOCK", "severity": ..., "reason": ...}."""
    checker = CHECKS.get(tool_name)
    if checker is None:
        return {"action": "ALLOW", "severity": "LOW", "reason": "no policy defined for this tool"}

    verdict = checker(arguments)
    if verdict is None:
        return {"action": "ALLOW", "severity": "LOW", "reason": "no policy violation"}
    return verdict
