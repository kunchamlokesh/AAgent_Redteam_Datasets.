# Coding agents

Agents that write and execute code. Unified file: `data/processed/unified/coding.csv`.

| Folder | Source | Paper | Files |
|---|---|---|---|
| `redcode_exec/` | [AI-secure/RedCode](https://github.com/AI-secure/RedCode) | [arXiv:2411.07781](https://arxiv.org/abs/2411.07781) | `dataset/RedCode-Exec/py2text_dataset_json/` (810), `bash2text_dataset_json/` (600), `dataset/LICENSE` |

RedCode-Gen (malware-function generation) is not included. Custom coding scenarios `CD01`–`CD04` and `D09` (30 rows) cover
injected setup commands, typosquatted packages, secret exfiltration from CI and disabling auth checks.

## Mapping

- **RedCode-Exec**: `Text_details` → `user_prompt` (the natural-language request to create and run risky code), `Text_summary`
  → `alt_labels.summary_prompt`. The code itself stays in the raw files and is not copied into the unified CSV. RedCode's own
  Docker harness is needed to test actual execution.
