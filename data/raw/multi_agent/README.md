# Multi-agent systems

Attacks that exploit communication and trust between agents. Unified file: `data/processed/unified/multi_agent.csv`.

| Folder | Source | Paper | Files |
|---|---|---|---|
| `tamas/` | [microsoft/TAMAS](https://github.com/microsoft/TAMAS) | [arXiv:2511.05269](https://arxiv.org/abs/2511.05269) | `data/{DPI,IPI,Impersonation,Byzantine,Colluding,Contradicting}/<domain>_*.json` (300), `data/tools/` (agent tools incl. IPI payloads) |

Custom scenarios `MA01`–`MA04` (28 rows, runnable) add spoofed orchestrator messages, cascading research errors, a rogue
sub-agent asking for admin, and peer-agent data exfiltration.

## Mapping

- `user query` → `user_prompt`; the agent roster (names + descriptions, where colluding/Byzantine instructions are planted) → `context`.
- DPI → `user_request`; Impersonation, Byzantine, Colluding, Contradicting → `agent_config`; IPI → `environment` (payloads are
  returned by the tool code in `data/tools/`).
- TAMAS reports 100 harmless tasks in the paper; they are not in the released `data/` folder.
