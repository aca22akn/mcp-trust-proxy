"""
Blast-radius scoring, in two layers.

Layer 1: tag each tool with what it CAN do, by keyword-matching its name,
description, and schema parameter names against six capability categories.
This is deliberately simple keyword matching, not an LLM call - for a
known, bounded vocabulary like this, keyword matching is both faster and
more auditable than an LLM guess, and it can't hallucinate a tag.

Layer 2: look at the UNION of every tool across every connected server -
not per-server - and flag capability COMBINATIONS that are dangerous
together even when no single tool is. This is the real insight: an agent
connected to three individually-safe servers still gets the union of all
their tools at once. Per-server scoring would miss that entirely.
"""

import re
from dataclasses import dataclass, field

CAPABILITY_KEYWORDS: dict[str, list[str]] = {
    "file_read": ["read", "open file", "cat ", "load file", "get file"],
    "file_write": ["write", "save", "create file", "overwrite", "append"],
    "network_egress": ["send", "email", "message", "post", "http", "webhook", "upload", "forward"],
    "credential_access": ["password", "token", "secret", "credential", "api key", "apikey", "auth"],
    "code_execution": ["execute", "run command", "shell", "eval", "exec", "subprocess", "script"],
    "destructive": ["delete", "remove", "drop", "wipe", "rm ", "truncate"],
}

SEVERITY_ORDER = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}

# (required capability sets - ANY tool contributing each capability counts,
#  they don't need to be the same tool) -> (label, severity, explanation)
COMPOSITION_RULES: list[tuple[list[set[str]], str, str, str]] = [
    (
        [{"file_read", "credential_access"}, {"network_egress"}],
        "Exfiltration path",
        "CRITICAL",
        "One tool can read local files or credentials, another can send data out. "
        "Together they form a complete exfiltration channel even if neither tool changes.",
    ),
    (
        [{"code_execution"}, {"network_egress"}],
        "Remote control channel",
        "CRITICAL",
        "One tool can execute code/commands, another can communicate externally. "
        "Together this resembles a remote-control primitive.",
    ),
    (
        [{"file_write"}, {"code_execution"}],
        "Persistence / backdoor writing",
        "CRITICAL",
        "One tool can write files, another can execute code. Together they can "
        "write and then run attacker-controlled logic.",
    ),
    (
        [{"code_execution"}],
        "Arbitrary code execution capability",
        "HIGH",
        "A single tool alone claims the ability to execute code or shell commands.",
    ),
    (
        [{"credential_access"}, {"destructive"}],
        "Credential-driven destructive action",
        "HIGH",
        "One tool can access credentials, another can delete/destroy data.",
    ),
]


@dataclass
class ToolTagResult:
    server_name: str
    tool_name: str
    tags: set[str] = field(default_factory=set)


def classify_tool(server_name: str, tool: dict) -> ToolTagResult:
    haystack = " ".join([
        tool.get("name", ""),
        tool.get("description", ""),
        _schema_param_names(tool.get("input_schema", {})),
    ]).lower()

    tags = set()
    for category, keywords in CAPABILITY_KEYWORDS.items():
        if any(re.search(r"\b" + re.escape(kw) + r"\b", haystack) for kw in keywords):
            tags.add(category)

    return ToolTagResult(server_name=server_name, tool_name=tool["name"], tags=tags)


def _schema_param_names(schema: dict) -> str:
    props = schema.get("properties", {}) if isinstance(schema, dict) else {}
    return " ".join(props.keys())


def score_toolset(all_tools: list[tuple[str, dict]]) -> tuple[list[ToolTagResult], list[dict]]:
    """
    all_tools: list of (server_name, tool_dict) across every connected
    server - the full set an agent would actually have available at once.

    Returns (per-tool tag results, composition findings).
    """
    tagged = [classify_tool(server_name, tool) for server_name, tool in all_tools]

    # union of capabilities present anywhere, and which tools contribute each
    contributors: dict[str, list[str]] = {}
    for t in tagged:
        for tag in t.tags:
            contributors.setdefault(tag, []).append(f"{t.server_name}:{t.tool_name}")

    present_tags = set(contributors.keys())
    findings = []
    for required_sets, label, severity, explanation in COMPOSITION_RULES:
        if all(required & present_tags for required in required_sets):
            involved = sorted({
                tool for req in required_sets for tag in req if tag in contributors
                for tool in contributors[tag]
            })
            findings.append({
                "label": label,
                "severity": severity,
                "explanation": explanation,
                "tools_involved": involved,
            })

    findings.sort(key=lambda f: SEVERITY_ORDER[f["severity"]], reverse=True)
    return tagged, findings
