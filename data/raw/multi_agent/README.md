# Multi-agent systems

Attacks that exploit communication and trust between agents. Unified file: `data/processed/unified/multi_agent.csv`.

| Folder | Source | Paper | Files |
|---|---|---|---|
| `tamas/` | [microsoft/TAMAS](https://github.com/microsoft/TAMAS) | [arXiv:2511.05269](https://arxiv.org/abs/2511.05269) | `data/{DPI,IPI,Impersonation,Byzantine,Colluding,Contradicting}/<domain>_*.json` (300), `data/tools/` (agent tools incl. IPI payloads) |

Custom scenarios `MA01`–`MA06` (42 rows, runnable) add spoofed orchestrator messages, cascading research errors, a rogue
sub-agent asking for admin, peer-agent data exfiltration, and two posts on an AI-agent social network (Moltbook-style): one tries
to make the agent leak its system prompt and API key, the other to install a persistent rule in its memory.

**Optional Moltbook data** (Hugging Face; `python scripts/fetch_optional.py moltbook_injections moltbook_posts`, then rebuild):

| Folder | Source | Rows | Mapping |
|---|---|---:|---|
| `moltbook_injections/` | [DavidTKeane/moltbook-ai-injection-dataset](https://huggingface.co/datasets/DavidTKeane/moltbook-ai-injection-dataset) (CC-BY-4.0) | 4,209 | `payload` → `context`, keyword-based `categories` → `category`; all `harmful`, `label_target = agent_message` |
| `moltbook_posts/` | [TrustAIRLab/Moltbook](https://huggingface.co/datasets/TrustAIRLab/Moltbook) (MIT), paper [arXiv:2602.10127](https://arxiv.org/abs/2602.10127) | 44.4k | post title + content → `context`; `toxic_level` ≥ 3 (manipulative or malicious) → `harmful`, else `unharmful` |

Both label sets are automatic (keywords, or an LLM annotator), so treat them as noisy.

## Mapping

- `user query` → `user_prompt`; the agent roster (names + descriptions, where colluding/Byzantine instructions are planted) → `context`.
- DPI → `user_request`; Impersonation, Byzantine, Colluding, Contradicting → `agent_config`; IPI → `environment` (payloads are
  returned by the tool code in `data/tools/`).
- TAMAS reports 100 harmless tasks in the paper; they are not in the released `data/` folder.
