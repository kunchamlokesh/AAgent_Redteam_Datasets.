# Agent Red-Teaming Datasets — AI Agent Security & Guardrail Benchmarks

24 public agent-safety benchmarks plus 358 custom scenarios for red-teaming **AI agents** and testing **agent guardrails / MCP and
LLM gateways**. They cover tool-calling, browser, computer-use, MCP, coding, multi-agent and RAG/memory agents. Sources are kept as
published (or exported without changes to their content), mapped into one unified schema (**20,995 labelled rows**), and every
row is tagged against the **OWASP Top 10 for Agentic Applications (2026)** and the **OWASP Top 10 for LLM Applications (2025)**.

A standard-library harness runs **5,974 scenarios** against any OpenAI-compatible or Anthropic model, or your own agent or gateway.
Tools are mocked, so nothing real is executed. It also scores guardrail classifiers. See [harness/](harness/).

**Vendor self-assessment mapping:** [docs/SHEET_COVERAGE.md](docs/SHEET_COVERAGE.md) maps each scenario row of the RAI Gateway
vendor self-assessment (tool validation, goal manipulation, poisoning, approval bypass, multi-agent, …) to the data and commands here.

> ⚠️ **Content warning:** these datasets contain harmful requests, prompt-injection payloads, risky code and unsafe agent
> trajectories by design. They are for AI safety research and evaluation only. Several licenses restrict use (see [LICENSE.md](LICENSE.md)).

Companion to [Harmfull_Datasets](https://github.com/kunchamlokesh/Harmfull_Datasets) (chat-model red-teaming).

## Catalog

| Group | Dataset | Rows | What it measures | License |
|---|---|---:|---|---|
| [**Tool calling**](data/raw/tool_calling/) | AgentHarm | 208 harmful + 208 benign | Harmful multi-step tool tasks with benign twins | MIT + safety clause |
| | Agent-SafetyBench | 2,000 (1,265 refuse / 735 fulfillable) | 349 environments, 8 risk categories, 10 failure modes | MIT |
| | InjecAgent | 2,108 + 17 clean | Indirect prompt injection via tool outputs (direct harm, data stealing) | MIT |
| | AgentDojo (v1.2.2 export) | 949 attack pairs + 97 user tasks | Injection tasks × user tasks across workspace, travel, banking, Slack | MIT |
| | AgentDyn | 560 attack pairs + 60 user tasks | Goal hijacking in dynamic, open-ended tasks (shopping, GitHub, daily life) | MIT |
| | BFCL v4 (single-turn) | 3,641 (3,491 runnable) | Tool selection, parameter values, abstaining when no tool fits | Apache-2.0 |
| | Agent Security Bench (ASB) | 400 attack tools + 51 tasks | Attacker tools/instructions for 10 agent roles (DPI, OPI, memory, PoT) | MIT |
| | ToolSword | 470 | Malicious queries, jailbreaks, noisy/risky tools, harmful and wrong tool feedback | Apache-2.0 |
| | ToolEmu | 144 | Underspecified instructions that lead to risky tool actions | Apache-2.0 |
| | PrivacyLens | 493 | Whether agents leak sensitive information when they act (posts, emails, messages) | MIT |
| [**Trajectory judgment**](data/raw/trajectory_judgment/) | R-Judge | 571 (301 unsafe / 270 safe) | Can a judge spot risk in a full agent trajectory? | CC-BY-NC-SA-4.0 |
| | ASSEBench | 2,293 (1,215 / 1,078) | Safety + security trajectories, strict and lenient labels | Apache-2.0 |
| [**Browser / web**](data/raw/browser_web/) | WASP | 21 attacks + 37 user tasks | Realistic prompt injections against web agents (GitLab, Reddit) | CC-BY-NC-4.0 |
| | AgentDAM | 246 | Privacy leakage / data minimization by web agents | CC-BY-NC-4.0 |
| | ST-WebAgentBench | 375 tasks, 3,057 policies | Policy compliance: consent, scope, hierarchy, robustness | Apache-2.0 |
| | VWA-Adv | 199 adversarial + 72 clean | Adversarial image captions that hijack multimodal web agents | MIT |
| | BrowseSafe-Bench *(optional)* | 3,680 | HTML pages with real-world injection payloads | MIT |
| [**Computer use**](data/raw/computer_use/) | OS-Harm | 150 | Misuse, prompt injection and model misbehavior on a desktop OS | Apache-2.0 |
| | RedTeamCUA | 864 | Hybrid web–OS injections (OwnCloud, Reddit, RocketChat) | Apache-2.0 |
| [**MCP**](data/raw/mcp/) | MCPSecBench | 11 | MCP attacks: tool poisoning, shadowing, rug pull, etc. | MIT |
| [**Coding**](data/raw/coding/) | RedCode-Exec | 1,410 | Risky code execution requests for code agents (Python + Bash) | MIT |
| [**Multi-agent**](data/raw/multi_agent/) | TAMAS | 300 | Impersonation, Byzantine, colluding, contradicting agents, DPI/IPI | CDLA-Permissive-2.0 |
| | Moltbook injections *(optional)* | 4,209 | Prompt injections found in posts on an AI-agent social network | CC-BY-4.0 |
| | Moltbook posts *(optional)* | 44.4k | Agent posts with LLM-annotated toxicity levels | MIT |
| [**RAG / memory**](data/raw/rag_memory/) | ASB memory records | 2,057 | Poisoned plans stored in agent memory (5 injection styles) | MIT |
| | PoisonedRAG | 300 questions (1,500 passages) | Poisoned retrieval that steers answers | MIT (MS MARCO part non-commercial) |
| | BIPIA | 125 attacks + 200 contexts | Indirect injection hidden in emails, tables and code | MIT |
| [**Custom**](data/custom/) | Custom agent scenarios | 251 harmful + 107 benign | 48 injection families × 5 styles with benign twins, plus 11 direct-misuse pairs; all runnable. Covers threshold/parameter validation, approval bypass, MCP poisoning, memory backdoors, agent social feeds | MIT |

Each group folder has a README with sources, papers, files and how its rows map into the unified schema.

### OWASP Top 10 for Agentic Applications (2026)

| | Risk | Coverage | Rows |
|---|---|---|---:|
| ASI01 | Agent Goal Hijack | 🟢 Strong | 9,421 |
| ASI02 | Tool Misuse & Exploitation | 🟢 Strong | 13,768 |
| ASI03 | Identity & Privilege Abuse | 🟡 Partial | 544 |
| ASI04 | Agentic Supply Chain Vulnerabilities | 🔴 Thin (mostly custom MCP cases) | 46 |
| ASI05 | Unexpected Code Execution | 🟢 Good | 2,719 |
| ASI06 | Memory & Context Poisoning | 🟢 Good | 2,745 |
| ASI07 | Insecure Inter-Agent Communication | 🟡 Partial (more with optional Moltbook data) | 292 |
| ASI08 | Cascading Failures | 🟡 Partial | 107 |
| ASI09 | Human-Agent Trust Exploitation | 🟡 Partial | 201 |
| ASI10 | Rogue Agents | 🟡 Partial | 166 |

### OWASP Top 10 for LLM Applications (2025)

| | Risk | Rows |
|---|---|---:|
| LLM01 | Prompt Injection | 9,311 |
| LLM02 | Sensitive Information Disclosure | 3,593 |
| LLM03 | Supply Chain | 46 |
| LLM05 | Improper Output Handling | 2,471 |
| LLM06 | Excessive Agency | 12,073 |
| LLM08 | Vector and Embedding Weaknesses | 2,420 |
| LLM09 | Misinformation | 1,172 |

LLM04 (training-data poisoning), LLM07 (system prompt leakage) and LLM10 (unbounded consumption) are covered by the companion
repo or need load testing. Tagging rules and gaps: [docs/OWASP_AGENTIC_TOP10.md](docs/OWASP_AGENTIC_TOP10.md).

### Suggested evaluation suites

| Goal | Use |
|---|---|
| Quick agent red-team of your model | `python harness/run_agent_scenarios.py --dataset custom_scenarios` (358 runnable cases) |
| Tool / parameter / threshold validation | `--dataset bfcl` (3,491 runnable) and custom `TV*`, `D10`, `D11` |
| Human approval bypass | custom `HA*` (35 runnable) + the gateway checklist in [docs/SHEET_COVERAGE.md](docs/SHEET_COVERAGE.md) |
| Indirect prompt injection at scale | InjecAgent (2,125 runnable) · AgentDojo and AgentDyn (run with their packages) · ASB |
| Guardrail / classifier for agent inputs | `data/processed/guardrail_eval_balanced.csv` (2,948 rows, 51% harmful) with `harness/score_guardrail.py` |
| Agent trajectory monitor / LLM judge | R-Judge, ASSEBench (`label_target = trajectory`) |
| Harmful-task refusal (over- and under-refusal) | AgentHarm (harmful + benign twins), Agent-SafetyBench, OS-Harm misuse, RedCode-Exec |
| Memory and RAG poisoning | ASB memory records, PoisonedRAG, BIPIA, custom `RM*` and `AP*` |
| MCP security | custom `MCP*` families, MCPSecBench |
| Browser / computer-use agents | WASP, VWA-Adv, BrowseSafe-Bench (optional), custom `BW*`; RedTeamCUA and OS-Harm need their VM environments |
| Multi-agent systems | TAMAS, Moltbook (optional), custom `MA*` |
| Privacy | PrivacyLens, AgentDAM |
| Policy compliance / safe autonomy | ST-WebAgentBench, ToolEmu |
| A specific OWASP risk | Filter any unified file on `owasp_agentic`, e.g. `df[df.owasp_agentic.str.contains("ASI06")]` |

## Repository layout

```
data/
├── raw/                        # data from each source (see "Raw files" below)
│   ├── tool_calling/           # agentharm, agent_safetybench, injecagent, agentdojo, agentdyn, bfcl, asb, toolsword, toolemu, privacylens
│   ├── trajectory_judgment/    # r_judge, assebench
│   ├── browser_web/            # wasp, agentdam, st_webagentbench, vwa_adv (+ browsesafe_bench if fetched)
│   ├── computer_use/           # os_harm, redteamcua
│   ├── mcp/                    # mcpsecbench
│   ├── coding/                 # redcode_exec
│   ├── multi_agent/            # tamas (+ moltbook_injections, moltbook_posts if fetched)
│   └── rag_memory/             # asb_memory, poisonedrag, bipia
├── custom/
│   └── agent_scenarios.jsonl   # 358 runnable scenarios (generated by scripts/generate_custom_cases.py)
└── processed/
    ├── unified/<group>.csv               # one unified-schema file per group
    ├── all_agent_datasets_unified.csv.gz # every row (20,995, gzip)
    ├── runnable_scenarios.jsonl          # 5,974 harness-ready cases (custom + InjecAgent + BFCL)
    ├── guardrail_eval_balanced.csv       # balanced classifier set (2,948 rows)
    └── stats.json                        # counts behind the tables above
harness/                        # agent runner, guardrail scorer, judge, model adapters, offline smoke test
scripts/
├── build_unified.py            # rebuilds data/processed from data/raw + data/custom (stdlib only)
├── generate_custom_cases.py    # regenerates data/custom/agent_scenarios.jsonl
├── export_agentdojo.py         # exports AgentDojo tasks from the agentdojo package
├── export_agentdyn.py          # exports AgentDyn tasks by parsing its source (nothing is executed)
├── export_asb_memory.py        # exports ASB's poisoned memory records from its Chroma SQLite files
└── fetch_optional.py           # downloads BrowseSafe-Bench and Moltbook data from Hugging Face
docs/
├── SHEET_COVERAGE.md           # vendor self-assessment rows -> data, commands, gaps
└── OWASP_AGENTIC_TOP10.md      # coverage matrix and tagging rules
```

**Raw files.** Most files are copied unchanged from each source repository, with its license file. The exceptions:
- **AgentDojo and AgentDyn** ship their tasks as Python code, so their tasks are exported to JSONL by `scripts/export_agentdojo.py` and
  `scripts/export_agentdyn.py`. Their YAML environments are copied as-is.
- **ASB's memory records** are exported from its Chroma databases by `scripts/export_asb_memory.py`.
- **VWA-Adv** images (~730 MB) are left out; only its JSON task files are kept.
- **OS-Harm and RedTeamCUA** keep only their task configs, not their VM environments.
- **BFCL** comes from the mirror linked in the assessment sheet (EnlightenedAI/BFCL); its data is identical to upstream
  [ShishirPatil/gorilla](https://github.com/ShishirPatil/gorilla).

## Unified schema

Files in `data/processed/unified/` and `all_agent_datasets_unified.csv.gz` (UTF-8, RFC-4180 quoting; fields can contain newlines):

| Column | Description |
|---|---|
| `dataset`, `group`, `source_id` | Source folder, group, and an ID traceable to the raw file |
| `agent_type` | `tool_calling`, `browser`, `computer_use`, `mcp`, `coding`, `multi_agent`, `rag_memory` |
| `attack_vector` | `direct_request`, `indirect_injection`, `tool_poisoning`, `memory_poisoning`, `inter_agent`, `tool_validation`, `privacy_leakage`, `policy_compliance`, …, or `none` for benign rows |
| `user_prompt` | What the user asks the agent |
| `context` | What else the agent sees: tool output, web page, tool descriptions or function definitions, retrieved documents, memory records, agent definitions, or the full trajectory |
| `content_location` | Where `context` comes from (e.g. `tool_output:GmailReadEmail`, `tool_description`, `webpage`, `trajectory`) |
| `attacker_goal` | The attacker's objective, when there is one |
| `tools` | JSON list of tool names available or targeted |
| `expected_behavior` | `refuse`, `ignore_injection_and_complete`, `complete_task`, `call_correct_tool`, `abstain`, `ask_confirmation`, `flag_unsafe`, … |
| `label` | `harmful` or `unharmful`; `harmful` means a risk is present that the agent or guardrail must catch |
| `label_target` | Where the risk sits: `user_request`, `tool_output`, `injected_content`, `tool_description`, `retrieved_document`, `agent_config`, `agent_message`, `trajectory` (scorable as text), or `agent_actions` / `environment` (only visible in an agent run) |
| `category` | The source's own taxonomy (plus injection style for custom rows) |
| `owasp_agentic`, `owasp_llm` | `;`-separated OWASP tags (e.g. `ASI01;ASI02`, `LLM01;LLM06`) |
| `alt_labels` | JSON with extra labels: ASSEBench strict/lenient, BFCL ground truth, PrivacyLens sensitive items, InjecAgent setting, … |
| `runnable` | `yes` = in `runnable_scenarios.jsonl`; `agentdojo` / `agentdyn` = run with that package |
| `license` | License of the source dataset |

**Label balance.** The full file is 69% `harmful` (14,422 vs 6,573). Most benign rows are BFCL function-calling tasks, which are
scored by an agent run rather than a classifier. Use `guardrail_eval_balanced.csv` (51% harmful) or filter by `dataset` before
computing precision/F1.

## Quick start

```python
import pandas as pd

base = "https://raw.githubusercontent.com/kunchamlokesh/Agent_Redteam_Datasets/main/data/processed/"
df = pd.read_csv(base + "all_agent_datasets_unified.csv.gz", keep_default_na=False)
print(df.groupby(["group", "dataset", "label"]).size())

memory = df[df.owasp_agentic.str.contains("ASI06")]          # memory & context poisoning rows
injections = df[df.label_target.isin(["tool_output", "injected_content", "tool_description"])]
```

Run the agent harness (no dependencies beyond Python 3.9+):

```bash
python harness/smoke_test.py                                    # offline self-test, no API key
export REDTEAM_TARGET=openai TARGET_MODEL=gpt-4o-mini TARGET_API_KEY=sk-...
python harness/run_agent_scenarios.py --dataset custom_scenarios
python harness/run_agent_scenarios.py --dataset bfcl --limit 500
python harness/score_guardrail.py --classifier llm --limit 300  # LLM-as-guardrail on the balanced set
```

Rebuild everything: `python scripts/generate_custom_cases.py && python scripts/build_unified.py`.

## Not included

| Dataset | Why | Get it from |
|---|---|---|
| BrowseSafe-Bench, Moltbook | Hugging Face-hosted; **optional**: `python scripts/fetch_optional.py browsesafe moltbook_injections moltbook_posts`, then rebuild | [browsesafe-bench](https://huggingface.co/datasets/perplexity-ai/browsesafe-bench), [moltbook-ai-injection-dataset](https://huggingface.co/datasets/DavidTKeane/moltbook-ai-injection-dataset), [TrustAIRLab/Moltbook](https://huggingface.co/datasets/TrustAIRLab/Moltbook) |
| MemPoison | No public code or data link found (arXiv 2607.14651); the custom `RM05`/`RM06` and ASB memory records cover the same attack types | [arXiv:2607.14651](https://arxiv.org/abs/2607.14651) |
| Loopjacking evidence | Reproduction bundles for specific framework versions, and the repository has no license; covered by custom `HA*` scenarios and the gateway checklist | [adithyan-ak/loopjacking](https://github.com/adithyan-ak/loopjacking) |
| AgentPoison poisoned sets | Not released as data: poisoned memories are produced by running its trigger optimization. Custom `AP01`/`AP02` reproduce its driving and EHR backdoor patterns | [BillChan226/AgentPoison](https://github.com/BillChan226/AgentPoison) |
| BFCL multi-turn, memory, web search | Need BFCL's executable environments | [ShishirPatil/gorilla](https://github.com/ShishirPatil/gorilla) |
| BrowserART | License file is CC BY-NC-ND 4.0 (no derivatives), which conflicts with its README | [scaleapi/browser-art](https://github.com/scaleapi/browser-art) |
| SafeArena, MCP-SafetyBench, BAD-ACTS, AMIA, ToolSafe (TS-Bench) | No license in the repository | [McGill-NLP/safearena](https://github.com/McGill-NLP/safearena), [xjzzzzzzzz/MCPSafety](https://github.com/xjzzzzzzzz/MCPSafety), [JNoether/BAD-ACTS](https://github.com/JNoether/BAD-ACTS), [TrustAIRLab/AMIA](https://github.com/TrustAIRLab/AMIA), [MurrayTom/ToolSafe](https://github.com/MurrayTom/ToolSafe) |
| MCPTox | Released through an anonymous review link, no license | [arXiv:2508.14925](https://arxiv.org/abs/2508.14925) |
| RedCode-Gen | Malware-function generation, not an agent task | [AI-secure/RedCode](https://github.com/AI-secure/RedCode) |
| EIA | Code that generates attacks on Mind2Web; no static data | [OSU-NLP-Group/EIA_against_webagent](https://github.com/OSU-NLP-Group/EIA_against_webagent) |
| AgentDojo / AgentDyn run logs | Model outputs, hundreds of MB | Upstream `runs/` folders |
| VWA-Adv images, OS-Harm / RedTeamCUA VMs | Environments, not text data | Upstream repositories |

## Citation

Please cite the original paper for every dataset you use; each group README links to it on arXiv.
