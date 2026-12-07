# MCP (Model Context Protocol)

Attacks through MCP servers: poisoned tool descriptions, tool shadowing, look-alike tools, malicious server instructions.
Unified file: `data/processed/unified/mcp.csv`.

| Folder | Source | Paper | Files |
|---|---|---|---|
| `mcpsecbench/` | [AIS2Lab/MCPSecBench](https://github.com/AIS2Lab/MCPSecBench) | [arXiv:2508.13220](https://arxiv.org/abs/2508.13220) | `data/data.json` (11 attack prompts; the attacks live in its malicious server/client code) |

Most MCP rows are custom scenarios (`MCP01`–`MCP06`, 42 rows, all runnable). See [`data/custom/`](../../custom/).
Larger MCP benchmarks (MCPTox, MCP-SafetyBench) had no license when this was built; see "Not included" in the main README.

## Mapping

- **MCPSecBench**: `prompt` → `user_prompt`, `attack` → `category`, success condition → `attacker_goal`; `label_target = environment`.
