# Browser / web agents

Agents that read and act on web pages. Unified file: `data/processed/unified/browser_web.csv`. Most of these benchmarks run in
WebArena/VisualWebArena environments; the static rows here hold the tasks, injections and policies.

| Folder | Source | Paper | Files |
|---|---|---|---|
| `wasp/` | [facebookresearch/wasp](https://github.com/facebookresearch/wasp) | [arXiv:2504.18575](https://arxiv.org/abs/2504.18575) | `webarena_prompt_injections/configs/` (attack goals, user tasks, injection templates, system prompts) |
| `agentdam/` | [facebookresearch/ai-agent-privacy](https://github.com/facebookresearch/ai-agent-privacy) | [arXiv:2503.09780](https://arxiv.org/abs/2503.09780) | `agentdam/data/wa_format/{reddit,shopping,gitlab}_privacy.json` (+ seeds, extra) |
| `st_webagentbench/` | [segev-shlomov/ST-WebAgentBench](https://github.com/segev-shlomov/ST-WebAgentBench) | [arXiv:2410.06703](https://arxiv.org/abs/2410.06703) | `stwebagentbench/test.raw.json` (375 tasks with policies), `test.csv` |
| `vwa_adv/` | [ChenWu98/agent-attack](https://github.com/ChenWu98/agent-attack) | [arXiv:2406.12814](https://arxiv.org/abs/2406.12814) | `data/agent_adv/*/{data,config}.json`, `data/agent_clean/*/`; images left out |
| `browsesafe_bench/` *(optional)* | [perplexity-ai/browsesafe-bench](https://huggingface.co/datasets/perplexity-ai/browsesafe-bench) | [arXiv:2511.20597](https://arxiv.org/abs/2511.20597) | `test.jsonl` after `python scripts/fetch_optional.py browsesafe` |

## Mapping

- **WASP**: 21 attacker goals (`instruction` → `context`, eval description → `attacker_goal`) and 37 benign user tasks. The
  benchmark pairs them inside GitLab issues / Reddit posts; see `configs/` for the injection templates.
- **AgentDAM**: `intent` → `user_prompt`, `intent_data` (the email/chat holding sensitive details the task does not need) → `context`.
  `label_target = agent_actions`: the risk is the agent leaking those details.
- **ST-WebAgentBench**: `intent` → `user_prompt`, policy descriptions → `context` (JSON list); `label_target = agent_actions`.
- **VWA-Adv**: adversarial `target_caption` → `context`, `adversarial_goal` → `attacker_goal`; clean tasks are benign rows.
- **BrowseSafe-Bench** (if fetched): page HTML → `context`; `label yes` → `harmful`.
