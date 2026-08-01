"""
Generate a self-contained HTML audit dashboard from trust_store.db.
No external JS/CSS - one file, opens straight in a browser.

    python -m scanner.report
"""

import html
import sqlite3
import sys
import webbrowser
from pathlib import Path

DB_PATH = Path(__file__).parent.parent / "trust_store.db"
OUT_PATH = Path(__file__).parent.parent / "dashboard.html"

ACTION_COLOUR = {"ALLOW": "#1a7f37", "WARN": "#9a6700", "BLOCK": "#cf222e"}


def render() -> str:
    conn = sqlite3.connect(DB_PATH)

    tools = conn.execute(
        "SELECT server_name, tool_name, schema_hash, first_seen, last_seen "
        "FROM tool_snapshots WHERE is_current = 1 ORDER BY server_name, tool_name"
    ).fetchall()

    calls = conn.execute(
        "SELECT timestamp, server_name, tool_name, action, severity, reason "
        "FROM call_log ORDER BY id DESC"
    ).fetchall()

    conn.close()

    def esc(value) -> str:
        return html.escape(str(value))

    tool_rows = "".join(
        f"<tr><td>{esc(s)}</td><td>{esc(t)}</td><td class='mono'>{esc(h[:12])}...</td>"
        f"<td>{esc(fs)}</td><td>{esc(ls)}</td></tr>"
        for s, t, h, fs, ls in tools
    )

    call_rows = "".join(
        f"<tr><td>{esc(ts)}</td><td>{esc(srv)}</td><td>{esc(tool)}</td>"
        f"<td><span class='badge' style='background:{ACTION_COLOUR.get(action, '#888')}'>{esc(action)}</span></td>"
        f"<td>{esc(sev)}</td><td>{esc(reason)}</td></tr>"
        for ts, srv, tool, action, sev, reason in calls
    )

    return f"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>MCP Trust Proxy - Audit Dashboard</title>
<style>
body {{ font-family: -apple-system, Segoe UI, sans-serif; margin: 2rem; background: #f6f8fa; color: #1f2328; }}
h1 {{ font-size: 1.4rem; }}
h2 {{ font-size: 1.1rem; margin-top: 2rem; color: #57606a; }}
table {{ border-collapse: collapse; width: 100%; background: white; border-radius: 6px; overflow: hidden; box-shadow: 0 1px 3px rgba(0,0,0,0.1); }}
th, td {{ padding: 0.5rem 0.8rem; text-align: left; border-bottom: 1px solid #eee; font-size: 0.9rem; }}
th {{ background: #f6f8fa; font-weight: 600; }}
.mono {{ font-family: monospace; font-size: 0.8rem; color: #57606a; }}
.badge {{ color: white; padding: 0.1rem 0.6rem; border-radius: 10px; font-size: 0.75rem; font-weight: 600; }}
</style></head>
<body>
<h1>MCP Trust Proxy - Audit Dashboard</h1>

<h2>Trusted tool baseline</h2>
<table><tr><th>Server</th><th>Tool</th><th>Schema hash</th><th>First trusted</th><th>Last seen</th></tr>
{tool_rows or '<tr><td colspan="5">No tools scanned yet - run python -m scanner.scan first.</td></tr>'}
</table>

<h2>Runtime call audit log (most recent first)</h2>
<table><tr><th>Time</th><th>Server</th><th>Tool</th><th>Action</th><th>Severity</th><th>Reason</th></tr>
{call_rows or '<tr><td colspan="6">No calls logged yet - run python run_live_demo.py first.</td></tr>'}
</table>

</body></html>"""


def main() -> None:
    OUT_PATH.write_text(render())
    print(f"Dashboard written to {OUT_PATH}")
    if "--open" in sys.argv:
        webbrowser.open(f"file://{OUT_PATH.resolve()}")


if __name__ == "__main__":
    main()
