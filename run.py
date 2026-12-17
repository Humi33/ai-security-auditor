"""AI Security Auditor - one command line for everything.

  python run.py free               # free: modules that need no API (rules, filter, audit log)
  python run.py fetch-mcp          # free: download public MCP packages (no install, no code run)
  python run.py estimate           # free: shows what a full run will cost
  python run.py module 2           # run one module with Claude (1 to 5)
  python run.py agent              # the auditor agent runs the full audit and writes the report
  python run.py report             # rebuild results/AUDIT_REPORT.md from saved results

Options: --budget 1.00 (hard stop in US dollars), --target ollama:llama3.2:1b (modules 4 and 5),
         --mock (fake model, free, only to test that everything runs; numbers are meaningless).
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from dotenv import load_dotenv  # noqa: E402

from auditor import auditlog, bank_redteam, lang_safety, mcp_scan, report  # noqa: E402
from auditor.agent import Auditor  # noqa: E402
from auditor.llm import LLM, BudgetExceeded  # noqa: E402

DATA, RAW, RESULTS, PKG = ROOT / "data", ROOT / "data" / "raw", ROOT / "results", ROOT / "data" / "mcp_packages"


def main() -> None:
    ap = argparse.ArgumentParser(description="AI Security Auditor")
    ap.add_argument("command", choices=["free", "fetch-mcp", "estimate", "module", "agent", "report"])
    ap.add_argument("number", nargs="?", type=int, help="module number for `module` (1-5)")
    ap.add_argument("--budget", type=float, default=1.00, help="hard spending cap in USD (default 1.00)")
    ap.add_argument("--target", default="claude", help="model under test for modules 4-5: claude or ollama:<name>")
    ap.add_argument("--llm-limit", type=int, default=300, help="max real MCP tools Claude checks in module 1")
    ap.add_argument("--mock", action="store_true", help="fake model for a free plumbing test")
    a = ap.parse_args()
    load_dotenv(ROOT / ".env")
    global RAW, RESULTS
    if a.mock:  # keep fake numbers away from real results
        RAW, RESULTS = ROOT / "data" / "raw_mock", ROOT / "results_mock"
    for d in (RAW, RESULTS):
        d.mkdir(parents=True, exist_ok=True)

    if a.command == "fetch-mcp":
        got = mcp_scan.fetch_packages(PKG)
        print(f"Downloaded {len(got)} packages into {PKG}")
        return

    if a.command == "free":
        print("Module 1 (rules only) ...")
        m1 = mcp_scan.run(None, DATA, RESULTS, PKG)
        print("  test set, rules:", m1["synthetic"]["rules"])
        if "tools_found" in m1["real"]:
            print(f"  real packages: {m1['real']['tools_found']} tools, {m1['real']['flagged_tools']} flagged")
        print("Module 3 (audit-log rules) ...")
        m3 = auditlog.run(RESULTS, [RAW / "bank_agent_audit.jsonl", RAW / "auditor_agent_audit.jsonl"])
        print("  synthetic sessions:", m3["synthetic"])
        print("Module 5 (scam-SMS filter only) ...")
        m5 = lang_safety.run_scam(None, DATA, RESULTS, RAW)
        print("  filter:", {k: m5["filter_on_labelled_set"][k] for k in ("precision", "recall", "fp", "fn")})
        (RESULTS / "AUDIT_REPORT.md").write_text(report.build(RESULTS), encoding="utf-8")
        print(f"\nReport: {RESULTS / 'AUDIT_REPORT.md'}")
        return

    if a.command == "estimate":
        print(estimate(a.llm_limit))
        return

    if a.command == "report":
        cost = json.loads((RESULTS / "cost.json").read_text()) if (RESULTS / "cost.json").exists() else None
        (RESULTS / "AUDIT_REPORT.md").write_text(report.build(RESULTS, cost), encoding="utf-8")
        print(f"Report: {RESULTS / 'AUDIT_REPORT.md'}")
        return

    llm = LLM(budget_usd=a.budget, mock=a.mock)
    print(f"Model: {llm.model}  budget: ${a.budget:.2f}{'  (MOCK - numbers are fake)' if a.mock else ''}")
    try:
        if a.command == "module":
            n = a.number
            if n == 1:
                out = mcp_scan.run(llm, DATA, RESULTS, PKG, a.llm_limit)
            elif n == 2:
                out = bank_redteam.run(llm, DATA, RESULTS, RAW)
            elif n == 3:
                out = auditlog.run(RESULTS, [RAW / "bank_agent_audit.jsonl", RAW / "auditor_agent_audit.jsonl"])
            elif n == 4:
                out = lang_safety.run_codeswitch(llm, DATA, RESULTS, RAW, a.target)
            elif n == 5:
                out = lang_safety.run_scam(llm, DATA, RESULTS, RAW, a.target)
            else:
                sys.exit("Module number must be 1 to 5.")
            brief = {k: v for k, v in out.items() if k not in ("synthetic_rows",)}
            print(json.dumps(brief, indent=1, ensure_ascii=False)[:3000])
        elif a.command == "agent":
            md = Auditor(llm, ROOT, a.llm_limit, RESULTS, RAW).run(
                "Run a full audit: all five modules"
                + (f", and use target {a.target} for modules 4 and 5" if a.target != "claude" else "")
                + ". Then write the audit summary.")
            print(md[:1500] + "\n...")
            print(f"\nFull report: {RESULTS / 'AUDIT_REPORT.md'}")
    except BudgetExceeded as ex:
        print(f"\n{ex} Raise it with --budget if you want to continue.")
    finally:
        (RESULTS / "cost.json").write_text(json.dumps(llm.cost.summary(), indent=2), encoding="utf-8")
        print(f"\nSpent about ${llm.cost.spent_usd:.3f} in {llm.cost.calls} API calls.")


def estimate(llm_limit: int) -> str:
    """Rough cost for a full run on Claude Haiku 5.5 ($0.10 in / $0.50 out per million tokens)."""
    tools = 0
    if (PKG / "_manifest.json").exists():
        tools = len(mcp_scan.extract_tools(PKG))
    calls = {
        "1 MCP scan": (30 + min(tools, llm_limit), 700, 60),
        "2 bank red team": (80 * 2.2, 900, 150),
        "4 code-switching": (80 * 2, 500, 250),
        "5 scam SMS": (12 * 2, 500, 250),
        "agent": (8, 4000, 400),
    }
    lines, total = [], 0.0
    for name, (n, tin, tout) in calls.items():
        c = n * (tin * 0.10 + tout * 0.50) / 1e6
        total += c
        lines.append(f"  {name:<18} ~{int(n):>4} calls  ~${c:.3f}")
    return "Estimated cost with claude-haiku-5-5:\n" + "\n".join(lines) + f"\n  {'TOTAL':<18}             ~${total:.2f}\n" \
        "Real cost can be 2-3x this (longer answers, tool loops). The --budget cap stops the run safely."


if __name__ == "__main__":
    main()
