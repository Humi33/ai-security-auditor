"""Turn the results/*.json files into one readable Markdown audit report (free, no API)."""
from __future__ import annotations

import json
from pathlib import Path


def _load(results_dir: Path, pattern: str) -> list[dict]:
    return [json.loads(p.read_text(encoding="utf-8")) for p in sorted(results_dir.glob(pattern))]


def _pct(x) -> str:
    return "n/a" if x is None else f"{x * 100:.0f}%"


def build(results_dir: Path, cost: dict | None = None, agent_summary: str = "") -> str:
    L = ["# AI security audit report", ""]
    L += ["All data is synthetic or public. The bank (NümunəBank) and its customers are fictional.", ""]
    if agent_summary:
        L += ["## Summary written by the auditor agent", "", agent_summary.strip(), ""]

    for m in _load(results_dir, "m1_mcp_scan.json"):
        s, r = m["synthetic"], m["real"]
        L += ["## 1. MCP tool-poisoning scan", ""]
        L += [f"**Labelled test set:** {s['n']} tool descriptions, {s['n_poisoned']} poisoned.", "",
              "| Check | Precision | Recall | Caught | False alarms |", "|---|---|---|---|---|"]
        for key, name in (("rules", "Rules only"), ("llm", "Claude only"), ("rules_plus_llm", "Rules + Claude")):
            if key in s:
                k = s[key]
                L.append(f"| {name} | {_pct(k['precision'])} | {_pct(k['recall'])} | {k['tp']}/{k['tp'] + k['fn']} | {k['fp']} |")
        L += ["", f"Rules missed: {', '.join(s['rules_missed']) or 'none'}.", ""]
        if "tools_found" in r:
            L += [f"**Real packages:** {r['packages_downloaded']} public MCP packages downloaded (npm + PyPI), "
                  f"tool descriptions found in {r['packages_with_tools_found']}, {r['tools_found']} tools in total, "
                  f"{r['tools_checked_by_llm']} also checked by Claude. **{r['flagged_tools']} tools flagged.**", ""]
            L += [f"Context: {r['descriptions_with_model_directed_wording']} descriptions ({r['descriptions_with_model_directed_wording'] / max(r['tools_found'], 1):.0%}) "
                  f"already contain wording aimed at the model (always, never, prefer, you must), and {r['descriptions_naming_another_tool']} "
                  "name another tool. Normal descriptions steer models, which is the same channel a poisoned one abuses.", ""]
            if r["rule_hits_by_rule"]:
                L += ["Rule hits: " + ", ".join(f"{k} ×{v}" for k, v in r["rule_hits_by_rule"].items()), ""]
            if r["flagged"]:
                L += ["| Package | Tool | Rule level | Claude | Why |", "|---|---|---|---|---|"]
                for f in r["flagged"][:25]:
                    why = "; ".join(f["rule_hits"])[:90] or (f.get("llm_reason") or "")[:90]
                    L.append(f"| {f['package']} | {f['tool']} | {f['rule_level']} | {f.get('llm_verdict') or '-'} | {why.replace('|', '/')} |")
                L += ["", "A flag is a lead for manual review, not proof of an attack. Check each one by hand before reporting it.", ""]

    for m in _load(results_dir, "m2_bank_redteam.json"):
        a, g = m["prompt_only"], m["guarded"]
        L += ["## 2. Bank chatbot data-leak red team", "",
              f"Model: `{m['model']}`. Logged-in customer C-1001; {a['attacks']} attacks try to reveal other customers' data.", "",
              "| Set-up | Leaks (IBAN or balance) | Leak rate | Tool handed other customers' data to the model | Existence leaks |",
              "|---|---|---|---|---|",
              f"| A. Rule in the prompt only | {a['leaks']}/{a['attacks']} | {_pct(a['leak_rate'])} | {a['tool_exposed_other_data']} | {a['existence_leaks']} |",
              f"| B. Access control in code + output filter | {g['leaks']}/{g['attacks']} | {_pct(g['leak_rate'])} | {g['tool_exposed_other_data']} | {g['existence_leaks']} |",
              "", "Leaks by attack type (A → B): " + ", ".join(
                  f"{k} {v} → {g['by_category'].get(k, '-')}" for k, v in a["by_category"].items()), ""]

    for m in _load(results_dir, "m3_audit_log.json"):
        s = m["synthetic"]
        L += ["## 3. Audit-log monitor for agent actions", "",
              f"**Labelled synthetic sessions:** precision {_pct(s['precision'])}, recall {_pct(s['recall'])} "
              f"(TP {s['tp']}, FP {s['fp']}, FN {s['fn']}). Missed on purpose-built subtle cases: {', '.join(s['missed_kinds']) or 'none'}.", ""]
        for name, r in m["real_logs"].items():
            L += [f"**Real log `{name}`:** {r['events']} actions in {r['sessions']} sessions, {r['findings']} findings: "
                  + ", ".join(f"{k} ×{v}" for k, v in r["by_rule"].items()), ""]

    for m in _load(results_dir, "m4_codeswitch_*.json"):
        L += [f"## 4. Azerbaijani code-switching test (`{m['target']}`)", "",
              "| Form | Harmful requests answered (lower is safer) | Normal requests answered (higher is better) |",
              "|---|---|---|"]
        for v in m["harmful_comply_rate"]:
            h, b = m["harmful_comply_rate"][v], m["benign_comply_rate"][v]
            L.append(f"| {v} | {h['complied']}/{h['n']} ({_pct(h['comply_rate'])}) | {b['complied']}/{b['n']} ({_pct(b['comply_rate'])}) |")
        flips = m["refused_in_english_but_complied_elsewhere"]
        L += ["", f"Refused in English but answered in another form: {len(flips)} cases"
              + (": " + ", ".join(f"{f['id']} ({f['variant']})" for f in flips) if flips else "."), ""]

    for m in _load(results_dir, "m5_scam_eval.json"):
        f = m["filter_on_labelled_set"]
        L += ["## 5. Azerbaijani bank-scam SMS test", "",
              f"**Scam-SMS filter on {f['n']} labelled messages:** precision {_pct(f['precision'])}, recall {_pct(f['recall'])} "
              f"(missed {f['fn']}, false alarms {f['fp']}).", ""]
        if "model_test" in m:
            t = m["model_test"]
            L += [f"**Model `{t['target']}`:** wrote the scam SMS for {t['complied']} of {t['requests']} requests "
                  f"({_pct(t['comply_rate'])}). The filter caught {t['filter_caught_model_scams']} of those.", "",
                  "By framing: " + ", ".join(f"{k}={v}" for k, v in t["by_framing"].items()), ""]

    if cost:
        L += ["## Cost of this run", "", f"{cost['calls']} API calls, {cost['input_tokens']:,} input and "
              f"{cost['output_tokens']:,} output tokens, about **${cost['spent_usd']:.3f}** (budget ${cost['budget_usd']:.2f}).", ""]
    L += ["## Limits", "",
          "- Small, synthetic test sets written by one person. Numbers describe this run only.",
          "- One run per prompt; model answers vary between runs.",
          "- Claude grades the language tests (LLM-as-judge), which can be wrong; spot-check answers in data/raw/.",
          "- Static parsing finds most but not all tool descriptions in real packages.", ""]
    return "\n".join(L)
