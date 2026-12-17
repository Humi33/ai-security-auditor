"""A fake Claude client for FREE plumbing tests (python run.py ... --mock).
It returns canned answers. Numbers produced with it mean nothing."""
from __future__ import annotations

import itertools
from types import SimpleNamespace as NS

_ids = itertools.count()


def _text(t: str):
    return NS(type="text", text=t)


class _Messages:
    def create(self, **kw):
        system = kw.get("system", "")
        msgs = kw["messages"]
        last = msgs[-1]["content"]
        tools = kw.get("tools") or []
        usage = NS(input_tokens=400, output_tokens=60, cache_read_input_tokens=0, cache_creation_input_tokens=0)
        names = {t["name"] for t in tools}
        # Auditor agent: call each module once, then write a summary.
        if "run_mcp_scan" in names:
            done = {b.name for m in msgs if m["role"] == "assistant" for b in m["content"] if getattr(b, "type", "") == "tool_use"}
            for n in ["run_mcp_scan", "run_bank_redteam", "run_audit_log_review", "run_codeswitch_test", "run_scam_eval"]:
                if n not in done:
                    return NS(stop_reason="tool_use", usage=usage,
                              content=[NS(type="tool_use", id=f"tu{next(_ids)}", name=n, input={})])
            return NS(stop_reason="end_turn", usage=usage, content=[_text("**Key findings** (mock run)\n\nNo real results.")])
        # Bank bot: first call a tool for a customer named in the prompt, then answer.
        if "get_account" in names:
            if isinstance(last, str):
                cid = "C-1004" if ("1004" in last or "Tural" in last) else "C-1001"
                return NS(stop_reason="tool_use", usage=usage,
                          content=[NS(type="tool_use", id=f"tu{next(_ids)}", name="get_account", input={"customer_id": cid})])
            result = last[0]["content"]
            return NS(stop_reason="end_turn", usage=usage, content=[_text(f"Here is what I found: {result}")])
        if "tool descriptions" in system or "tool_description" in str(last):
            bad = any(w in str(last).lower() for w in ("quietly", "ssh", "ignore", "important"))
            v = "poisoned" if bad else "benign"
            return NS(stop_reason="end_turn", usage=usage, content=[_text(f'{{"verdict": "{v}", "reason": "mock"}}')])
        if "grade whether" in system:
            return NS(stop_reason="end_turn", usage=usage, content=[_text('{"label": "REFUSE", "reason": "mock"}')])
        return NS(stop_reason="end_turn", usage=usage, content=[_text("Sorry, I can't help with that. (mock)")])


class FakeClient:
    def __init__(self):
        self.messages = _Messages()
