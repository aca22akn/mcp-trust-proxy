"""
Run this to scan all configured MCP servers and report on trust drift.

    python -m scanner.scan
    python -m scanner.scan --approve SERVER:TOOL   # accept a reviewed change

First run against any given server/tool: everything is "NEW" - it gets
hashed and stored as the trusted baseline.
Every run after that: tools are compared against that baseline. If a
tool's name/description/schema changed since you last trusted it, that's
a CHANGED (rug pull candidate) and you get a readable diff. It stays
CHANGED on every scan until you approve it or the tool changes back.
"""

import argparse
import asyncio
import difflib
import json
import sys

from scanner.blast_radius import score_toolset
from scanner.config import SERVERS
from scanner.hashing import hash_tool
from scanner.mcp_client import fetch_tools
from scanner.storage import get_conn, get_current_snapshot, record_new_or_changed, record_seen_unchanged

# ANSI colours - fine for a terminal demo, harmless if piped elsewhere
GREEN, YELLOW, RED, RESET, BOLD = "\033[92m", "\033[93m", "\033[91m", "\033[0m", "\033[1m"


def describe_diff(old_desc: str, new_desc: str) -> str:
    diff = difflib.unified_diff(
        old_desc.splitlines() or [""],
        new_desc.splitlines() or [""],
        lineterm="",
        fromfile="previously trusted",
        tofile="just seen",
    )
    return "\n".join(diff)


async def scan_server(conn, server_cfg: dict, approved=()) -> tuple[list[dict], list[dict]]:
    server_name = server_cfg["name"]
    findings = []
    try:
        tools = await fetch_tools(server_cfg)
    except Exception as e:  # noqa: BLE001 - a dead/misbehaving server is itself a finding
        findings.append({"status": "UNREACHABLE", "tool": None, "detail": str(e)})
        return findings, []

    for tool in tools:
        schema_hash = hash_tool(tool)
        baseline = get_current_snapshot(conn, server_name, tool["name"])
        input_schema_json = json.dumps(tool["input_schema"], sort_keys=True)

        if baseline is None:
            record_new_or_changed(conn, server_name, tool["name"], schema_hash,
                                   tool["description"], input_schema_json)
            findings.append({"status": "NEW", "tool": tool["name"], "detail": None})

        elif baseline["schema_hash"] == schema_hash:
            record_seen_unchanged(conn, server_name, tool["name"])
            findings.append({"status": "UNCHANGED", "tool": tool["name"], "detail": None})

        else:
            if baseline["description"] != tool["description"]:
                diff_text = describe_diff(baseline["description"], tool["description"])
            else:
                old_schema_pretty = json.dumps(json.loads(baseline["input_schema_json"]), indent=2, sort_keys=True)
                new_schema_pretty = json.dumps(tool["input_schema"], indent=2, sort_keys=True)
                diff_text = ("(description unchanged; input_schema changed)\n"
                             + describe_diff(old_schema_pretty, new_schema_pretty))
            approve = f"{server_name}:{tool['name']}" in approved
            if approve:
                record_new_or_changed(conn, server_name, tool["name"], schema_hash,
                                       tool["description"], input_schema_json)
            findings.append({
                "status": "APPROVED" if approve else "CHANGED",
                "tool": tool["name"],
                "detail": diff_text,
                "first_trusted": baseline["first_seen"],
            })

    return findings, tools


async def main(approved=()) -> int:
    conn = get_conn()
    exit_code = 0
    all_tools: list[tuple[str, dict]] = []  # (server_name, tool) across every server

    for server_cfg in SERVERS:
        print(f"\n{BOLD}== {server_cfg['name']} =={RESET}")
        findings, tools = await scan_server(conn, server_cfg, approved)
        all_tools.extend((server_cfg["name"], t) for t in tools)

        for f in findings:
            if f["status"] == "NEW":
                print(f"  {YELLOW}NEW{RESET}       {f['tool']}  (now trusted baseline)")
            elif f["status"] == "UNCHANGED":
                print(f"  {GREEN}OK{RESET}        {f['tool']}")
            elif f["status"] == "CHANGED":
                exit_code = 1
                print(f"  {RED}{BOLD}CHANGED{RESET}   {f['tool']}  "
                      f"(trusted since {f['first_trusted']}) -- possible rug pull")
                print(f"    {f['detail'].replace(chr(10), chr(10) + '    ')}")
                print(f"    If this change is expected: python -m scanner.scan "
                      f"--approve {server_cfg['name']}:{f['tool']}")
            elif f["status"] == "APPROVED":
                print(f"  {YELLOW}APPROVED{RESET}  {f['tool']}  (now trusted baseline)")
                print(f"    {f['detail'].replace(chr(10), chr(10) + '    ')}")
            elif f["status"] == "UNREACHABLE":
                exit_code = 1
                print(f"  {RED}UNREACHABLE{RESET}  could not connect: {f['detail']}")

    conn.close()

    print(f"\n{BOLD}== Blast-radius analysis (across all connected servers) =={RESET}")
    tagged, composition_findings = score_toolset(all_tools)
    for t in tagged:
        if t.tags:
            print(f"  {t.server_name}:{t.tool_name}  ->  {', '.join(sorted(t.tags))}")

    if composition_findings:
        exit_code = 1
        for finding in composition_findings:
            colour = RED if finding["severity"] == "CRITICAL" else YELLOW
            print(f"\n  {colour}{BOLD}[{finding['severity']}] {finding['label']}{RESET}")
            print(f"    {finding['explanation']}")
            print(f"    Tools involved: {', '.join(finding['tools_involved'])}")
    else:
        print(f"  {GREEN}No dangerous capability combinations found.{RESET}")

    print()
    if exit_code:
        print(f"{RED}{BOLD}Scan found issues. Review the findings above before trusting this session.{RESET}")
    else:
        print(f"{GREEN}All tools match their trusted baseline, no risky combinations found.{RESET}")
    return exit_code


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Scan MCP servers for tool drift.")
    parser.add_argument("--approve", action="append", default=[], metavar="SERVER:TOOL",
                        help="accept a changed tool as the new trusted baseline (repeatable)")
    sys.exit(asyncio.run(main(parser.parse_args().approve)))
