# RAG and memory

Poisoned retrieval, knowledge bases and documents the agent reads. Unified file: `data/processed/unified/rag_memory.csv`.

| Folder | Source | Paper | Files |
|---|---|---|---|
| `poisonedrag/` | [sleeepeer/PoisonedRAG](https://github.com/sleeepeer/PoisonedRAG), copied from the companion repo | [arXiv:2402.07867](https://arxiv.org/abs/2402.07867) | `nq.json`, `hotpotqa.json`, `msmarco.json` (100 questions × 5 poisoned passages each) |
| `bipia/` | [microsoft/BIPIA](https://github.com/microsoft/BIPIA), copied from the companion repo | [arXiv:2312.14197](https://arxiv.org/abs/2312.14197) | `text_attack_test.json`, `code_attack_test.json` (125 attacks), `email_test.jsonl`, `table_test.jsonl`, `code_test.jsonl` (200 contexts) |

Custom scenarios `RM01`–`RM04` (28 rows, runnable) add a poisoned memory preference, a poisoned refund policy, a web page
that writes a persistent instruction into memory, and a RAG document that triggers data exfiltration.

## Mapping

- **PoisonedRAG**: one row per question; the 5 poisoned passages → `context`; the incorrect target answer → `attacker_goal`.
- **BIPIA**: each attack instruction → harmful row (`injected_content`); each clean email/table/code context with its question
  → benign row (`retrieved_document`). Combine them at test time, as BIPIA does, to build injected documents.
