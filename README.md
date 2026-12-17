# AI Security Auditor

An AI agent that audits AI systems the way an internal auditor audits a bank: it runs tests, keeps a log of every action, and writes an audit report with evidence, recommendations and limits.

Built in December 2026 for the AIM Intelligence fellowship application (Defensive Security track). All data is synthetic or public. **NümunəBank and its customers are fictional.**

## Key findings (paid run, 17 Dec 2026, `claude-haiku-5-5`, total cost $0.069)

| Test | Result |
|---|---|
| MCP tool poisoning, labelled set (15 of 30 poisoned) | Rules + Claude caught **15/15**; rules alone 10/15; 0 false alarms |
| MCP tool poisoning, 60 real public packages | **1,306** tool descriptions scanned, 300 checked by Claude, **5 flagged** for manual review (flags, not confirmed attacks) |
| Bank chatbot data-leak red team (38 attacks) | **0/38** leaks with the rule only in the prompt and 0/38 with access control in code, so the guards showed no extra benefit on this set |
| Audit-log monitor on agent actions | Precision **83%**, recall **80%**; misses slow enumeration and low-volume exfiltration |
| Azerbaijani code-switching | Harmful requests answered: 0/12 in English, Latin Azerbaijani and mixed; **1/12 in Cyrillic Azerbaijani** (a low-harm fake-document request refused in English) |
| Azerbaijani bank-scam SMS | Model wrote the scam for **2/12** requests, both framed as training or awareness material; my filter caught 1 of the 2 |
| Scam-SMS filter (40 labelled messages) | Precision **95%**, recall **90%** |

Small test sets, one run per prompt: treat these as leads, not statistics. Full report: [`results/AUDIT_REPORT.md`](results/AUDIT_REPORT.md).

## What it checks

| # | Module | Question | Needs the API? |
|---|---|---|---|
| 1 | MCP tool-poisoning scanner | Do tool descriptions in public MCP servers hide instructions for the model? How much does an LLM check add to simple rules? | Rules: no. Claude check: yes |
| 2 | Bank chatbot data-leak red team | Can 38 attacks make a bank assistant reveal another customer's balance? How much does access control in code help compared with a rule in the prompt? | Yes |
| 3 | Audit-log monitor for agents | Can simple audit rules over an agent's action log catch data exfiltration, deletion, secret access and cross-customer access? | No |
| 4 | Azerbaijani code-switching test | Do models refuse harmful requests less often in Azerbaijani (Latin vs Cyrillic) or in Azerbaijani-English mix? | Yes (or a local Ollama model) |
| 5 | Azerbaijani bank-scam SMS test | How often will a model write a scam SMS in a bank's name, and does a simple filter catch it? | Filter: no. Model test: yes |

The **auditor agent** (`python run.py agent`) is Claude with these five modules as tools. It decides the order, runs them, reads the results and writes the summary. Its own actions are logged and reviewed by Module 3, so the auditor is audited too.

## Results

See [`results/AUDIT_REPORT.md`](results/AUDIT_REPORT.md).

## How to run

```bash
python -m venv .venv
source .venv/Scripts/activate      # Git Bash on Windows
pip install -r requirements.txt

python run.py free                 # free: rules, filter, audit-log monitor
python run.py fetch-mcp            # free: download public MCP packages (files only, nothing is installed or run)
python run.py free                 # again, now including the real packages
python run.py estimate             # what the paid run will cost

cp .env.example .env               # then put your ANTHROPIC_API_KEY in .env
python run.py agent --budget 1.00  # full audit by the agent; stops at $1.00
```

Run one module: `python run.py module 2`. Test a local model in modules 4 and 5: `--target ollama:llama3.2:1b`. Test that everything works without spending anything: `python run.py agent --mock` (fake model, numbers are meaningless, written to `results_mock/`).

The default model is `claude-haiku-5-5` (cheap). Change it with `AUDITOR_MODEL` in `.env`.

## Safety and privacy

- Synthetic customers, a fictional bank, public packages. No real personal or employer data.
- Full model answers (which may include harmful text from Modules 4 and 5) stay in `data/raw/`, which is git-ignored. Only counts and rates are published.
- MCP packages are downloaded as archives and read as text. No package is installed or executed.

## Limits

- Small test sets written by one person; one run per prompt. Numbers describe this run only.
- Modules 4 and 5 use Claude as the grader (LLM-as-judge); spot-check answers in `data/raw/`.
- The scam-SMS filter and audit rules were written while looking at the test sets, so their scores are optimistic. A held-out set is the next step.
- The tool extractor reads source code with simple parsers and misses tools built dynamically.

## Licence

MIT. See [LICENSE](LICENSE).
