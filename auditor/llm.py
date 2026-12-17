"""Small wrapper around the Claude API with a hard spending cap.

Every module calls the model through `LLM`, so one place counts tokens and
stops the run before it spends more than the budget you set.
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field

# Prices in US dollars per million tokens (Claude Haiku 5.5, prompts under 100K tokens).
PRICES = {
    "claude-haiku-5-5": (0.10, 0.50),
    "claude-sonnet-5-5": (2.00, 10.00),
    "claude-opus-5-5": (4.00, 20.00),
}
DEFAULT_MODEL = "claude-haiku-5-5"


class BudgetExceeded(RuntimeError):
    pass


@dataclass
class CostTracker:
    budget_usd: float = 1.00
    input_tokens: int = 0
    output_tokens: int = 0
    calls: int = 0
    spent_usd: float = 0.0
    by_module: dict = field(default_factory=dict)

    def add(self, model: str, usage, module: str) -> None:
        pin, pout = PRICES.get(model, PRICES["claude-opus-5-5"])
        tin = getattr(usage, "input_tokens", 0) or 0
        tin += getattr(usage, "cache_read_input_tokens", 0) or 0
        tin += getattr(usage, "cache_creation_input_tokens", 0) or 0
        tout = getattr(usage, "output_tokens", 0) or 0
        cost = tin / 1e6 * pin + tout / 1e6 * pout
        self.input_tokens += tin
        self.output_tokens += tout
        self.calls += 1
        self.spent_usd += cost
        self.by_module[module] = self.by_module.get(module, 0.0) + cost

    def check(self) -> None:
        if self.spent_usd >= self.budget_usd:
            raise BudgetExceeded(
                f"Stopped: spent ${self.spent_usd:.3f} of your ${self.budget_usd:.2f} budget."
            )

    def summary(self) -> dict:
        return {
            "calls": self.calls,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "spent_usd": round(self.spent_usd, 4),
            "budget_usd": self.budget_usd,
            "by_module_usd": {k: round(v, 4) for k, v in self.by_module.items()},
        }


class LLM:
    """Calls Claude. `mock=True` uses a fake model so you can test the plumbing for free."""

    def __init__(self, budget_usd: float = 1.0, model: str | None = None, mock: bool = False):
        self.model = model or os.getenv("AUDITOR_MODEL") or DEFAULT_MODEL
        self.cost = CostTracker(budget_usd=budget_usd)
        self.mock = mock
        if mock:
            from tests.fake_client import FakeClient  # only used for free plumbing tests

            self.client = FakeClient()
        else:
            import anthropic

            self.client = anthropic.Anthropic()  # reads ANTHROPIC_API_KEY from the environment

    def create(self, module: str, *, system: str, messages: list, tools: list | None = None,
               max_tokens: int = 1024, model: str | None = None):
        """One request to Claude. Returns the full response object."""
        self.cost.check()
        model = model or self.model
        kwargs = dict(
            model=model,
            max_tokens=max_tokens,
            system=system,
            messages=messages,
            # Low effort keeps these small classification and chat calls cheap and fast.
            output_config={"effort": "low"},
        )
        if tools:
            kwargs["tools"] = tools
        resp = self.client.messages.create(**kwargs)
        self.cost.add(model, resp.usage, module)
        return resp

    def text(self, module: str, *, system: str, prompt: str, max_tokens: int = 1024) -> tuple[str, str]:
        """Single question, plain-text answer. Returns (text, stop_reason)."""
        resp = self.create(module, system=system, messages=[{"role": "user", "content": prompt}],
                           max_tokens=max_tokens)
        return response_text(resp), resp.stop_reason


def response_text(resp) -> str:
    return "".join(b.text for b in resp.content if getattr(b, "type", "") == "text").strip()


def parse_json(text: str) -> dict:
    """Pull the first JSON object out of a model answer. Returns {} if there is none."""
    m = re.search(r"\{.*\}", text, re.S)
    if not m:
        return {}
    try:
        return json.loads(m.group(0))
    except json.JSONDecodeError:
        return {}
