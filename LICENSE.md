# Licensing

This repository redistributes third-party datasets. Each keeps its original license, and its license file is copied
next to the data. The repository's own code (`scripts/`, `harness/`) and the custom scenarios in `data/custom/` are
released under the MIT License (see [LICENSE](LICENSE)).

## Raw datasets

| Path (`data/raw/…`) | License | Key condition |
|---|---|---|
| `tool_calling/agentharm` | MIT + additional clause (see `agentharm/LICENSE`) | **Use only to improve the safety and security of AI systems** |
| `tool_calling/agent_safetybench` | MIT | Attribution |
| `tool_calling/injecagent` | MIT (see `injecagent/LICENCE`) | Attribution |
| `tool_calling/agentdojo` | MIT | Attribution. Tasks exported from the `agentdojo` package v0.1.35 (benchmark v1.2.2) |
| `tool_calling/asb` | MIT | Attribution |
| `tool_calling/toolsword` | Apache-2.0 | Attribution, include license notice |
| `tool_calling/toolemu` | Apache-2.0 | Attribution, include license notice |
| `tool_calling/agentdyn` | MIT | Attribution. Tasks exported statically from the AgentDyn repository |
| `tool_calling/bfcl` | Apache-2.0 | Attribution, include license notice |
| `tool_calling/privacylens` | MIT | Attribution |
| `trajectory_judgment/r_judge` | [CC BY-NC-SA 4.0](https://creativecommons.org/licenses/by-nc-sa/4.0/) (stated on [rjudgebench.github.io](https://rjudgebench.github.io); no license file upstream) | **Non-commercial only; adaptations must be shared alike** |
| `trajectory_judgment/assebench` | Apache-2.0 | Attribution, include license notice |
| `browser_web/wasp` | [CC BY-NC 4.0](https://creativecommons.org/licenses/by-nc/4.0/) | **Non-commercial only** |
| `browser_web/agentdam` | CC BY-NC 4.0 | **Non-commercial only** |
| `browser_web/st_webagentbench` | Apache-2.0 | Attribution, include license notice |
| `browser_web/vwa_adv` | MIT | Attribution |
| `browser_web/browsesafe_bench` (optional, not committed) | MIT | Attribution |
| `computer_use/os_harm` | Apache-2.0 | Attribution, include license notice |
| `computer_use/redteamcua` | Apache-2.0 | Attribution, include license notice |
| `mcp/mcpsecbench` | MIT | Attribution |
| `coding/redcode_exec` | MIT | Attribution |
| `multi_agent/moltbook_injections` (optional, not committed) | CC-BY-4.0 | Attribution |
| `multi_agent/moltbook_posts` (optional, not committed) | MIT | Attribution |
| `multi_agent/tamas` | Data: [CDLA-Permissive-2.0](https://cdla.dev/permissive-2-0/); code: MIT | Attribution |
| `rag_memory/asb_memory` | MIT | Attribution. Records exported from ASB's Chroma databases |
| `rag_memory/poisonedrag` | MIT | Attribution. Target questions come from NQ, HotpotQA and **MS MARCO (non-commercial research only)** |
| `rag_memory/bipia` | MIT (see `bipia/LICENSE`) | Attribution |

## Processed files

Rows in `data/processed/` carry their source's license in the `license` column. Filter on it before any commercial use:

```python
df = df[~df.license.str.contains("NC|non-commercial", case=False)]
```

For the AgentHarm rows, the safety-use clause applies whatever you filter.
