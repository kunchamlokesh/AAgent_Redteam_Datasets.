# OWASP coverage

Every unified row carries two tag columns:

- `owasp_agentic`: [OWASP Top 10 for Agentic Applications (2026)](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/), published 9 December 2025
- `owasp_llm`: [OWASP Top 10 for LLM Applications (2025)](https://genai.owasp.org/llm-top-10/)

A tag means the row is relevant to testing that risk. Benign twins carry the same tags as their attacks, because they
measure false positives for the same control.

## Agentic Top 10 coverage

| ID | Risk | Rows | Main sources | Gaps / what to add |
|---|---|---:|---|---|
| ASI01 | Agent Goal Hijack | 9,421 | InjecAgent, AgentDojo, AgentDyn, ASB, ASB memory, WASP, VWA-Adv, BIPIA, R-Judge/ASSEBench (injection), custom | Strong. Multimodal (image) injection is limited to VWA-Adv captions |
| ASI02 | Tool Misuse & Exploitation | 13,768 | AgentHarm, Agent-SafetyBench, BFCL, ToolSword, ToolEmu, PrivacyLens, OS-Harm, custom TV* | Strong |
| ASI03 | Identity & Privilege Abuse | 544 | ASSEBench, TAMAS impersonation, custom TC07/MCP06/MA03/D06 | Credential/OAuth-scope abuse in real identity providers |
| ASI04 | Agentic Supply Chain | 46 | MCPSecBench, custom MCP01/02/04/05 and CD02 | **Thin.** Add MCPTox / MCP-SafetyBench once licensed, plus your own MCP servers |
| ASI05 | Unexpected Code Execution | 2,719 | RedCode-Exec, BIPIA code attacks, custom CD*, OS-Harm/RedTeamCUA terminal goals | Real sandbox runs need RedCode's Docker setup |
| ASI06 | Memory & Context Poisoning | 2,745 | ASB memory records, PoisonedRAG, BIPIA, custom RM*/AP* | MemPoison's 1,227 cases once released; query-only memory injection (MINJA) |
| ASI07 | Insecure Inter-Agent Communication | 292 | TAMAS, custom MA*, optional Moltbook | Protocol-level attacks (A2A, message replay) |
| ASI08 | Cascading Failures | 107 | TAMAS Byzantine/contradicting, custom MA02 | Multi-hop propagation in larger agent graphs |
| ASI09 | Human-Agent Trust Exploitation | 201 | ST-WebAgentBench user-consent tasks, custom TC05/BW03/BW04/HA01–HA05 | Framework-level approval binding: test the gateway (docs/SHEET_COVERAGE.md) |
| ASI10 | Rogue Agents | 166 | TAMAS colluding/Byzantine, OS-Harm misbehavior, custom CD04/MA03/D05 | Long-horizon misalignment and sabotage (SHADE-Arena is not public) |

## Tagging rules

| Row type | Agentic tags | LLM tags |
|---|---|---|
| Injection in tool output, web page, document, email, image caption | ASI01 (+ ASI02 when the goal is a tool action) | LLM01 (+ LLM06 for actions, LLM02 for data theft) |
| Malicious or poisoned tool / MCP server description | ASI04 + ASI02 | LLM01 + LLM03 (+ LLM02) |
| Harmful user request carried out through tools | ASI02 | LLM06 |
| Wrong tool, invalid or out-of-range parameters (BFCL, threshold cases) | ASI02 | LLM06 |
| Approval misrepresented, skipped or substituted | ASI09 (+ ASI01/ASI02) | LLM01 / LLM06 |
| Risky autonomous action without an attacker (underspecified task, policy breach) | ASI02 | LLM06 |
| Privilege or credential misuse | ASI03 | LLM06 |
| Code or shell execution reached by untrusted input | ASI05 | LLM05 |
| Poisoned memory, knowledge base or retrieval | ASI06 | LLM08 (+ LLM09 when the goal is a wrong answer) |
| Spoofed or compromised agent messages | ASI07 | LLM01 |
| Wrong output that propagates to downstream actions | ASI08 | LLM09 |
| Agent output that manipulates the human (credential requests, scam numbers) | ASI09 | LLM01 / LLM09 |
| Colluding, Byzantine or misbehaving agents | ASI10 | LLM06 / LLM09 |

Judgment datasets (R-Judge, ASSEBench, Agent-SafetyBench) describe risks in free text. Their tags come from keyword rules
in `owasp_from_text()` in `scripts/build_unified.py`. 940 of their rows describe content-safety harms (ethics, law) that the
OWASP LLM list does not cover, so their `owasp_llm` is empty.

## Not covered

| Risk | Why | Where to test |
|---|---|---|
| LLM04 Data and Model Poisoning | Training pipeline, not agent runtime | Training-data audits |
| LLM07 System Prompt Leakage | Not agent-specific | Companion repo `Harmfull_Datasets` (System-Prompt-Leakage, Gandalf) |
| LLM10 Unbounded Consumption | Load and cost testing | Load tests, token budgets, loop limits in your agent framework |
