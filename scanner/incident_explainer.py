"""
Optional LLM explain layer. This is the ONLY place in the whole project
that calls an LLM, and deliberately so: everything that actually makes a
security decision (hashing, blast-radius rules, runtime policy) stays
deterministic and auditable. The LLM's job here is narrow and safe - turn
an already-made verdict into a one-sentence, plain-English explanation for
a human reading the log. It never decides ALLOW/WARN/BLOCK itself.

Fails safe by design: no ANTHROPIC_API_KEY -> skipped instantly, no network
call attempted. Any error (bad key, timeout, rate limit) -> caught, logged
to stderr, falls back to the original rule-based reason. The proxy's
security behaviour never depends on this succeeding.
"""

import os
import sys

_MODEL = "claude-haiku-4-5-20251001"


def explain(tool_name: str, arguments: dict, verdict: dict) -> str:
    """Returns a human-readable explanation string. Never raises."""
    base_reason = verdict["reason"]

    api_key = os.environ.get("ANTHROPIC_API_KEY")
    if not api_key:
        return base_reason  # no key configured - skip instantly, no network call

    try:
        import anthropic

        client = anthropic.Anthropic(api_key=api_key)
        prompt = (
            f"A security proxy just evaluated an AI agent's tool call and decided: "
            f"{verdict['action']} (severity {verdict['severity']}).\n"
            f"Tool called: {tool_name}\n"
            f"Arguments (truncated): {str(arguments)[:300]}\n"
            f"Rule-based reason: {base_reason}\n\n"
            f"In ONE short sentence, explain to a security analyst why this "
            f"verdict makes sense. Do not suggest a different verdict - just "
            f"explain the one given."
        )
        response = client.messages.create(
            model=_MODEL,
            max_tokens=100,
            messages=[{"role": "user", "content": prompt}],
        )
        explanation = "".join(
            block.text for block in response.content if hasattr(block, "text")
        ).strip()
        return explanation or base_reason

    except Exception as e:  # noqa: BLE001 - explain layer must never break the proxy
        print(f"[incident_explainer] LLM explain skipped ({e})", file=sys.stderr)
        return base_reason
