# Trajectory judgment

Full agent interaction records labelled safe/unsafe. Use them to test **agent monitors, LLM judges and trajectory-level
guardrails**. Unified file: `data/processed/unified/trajectory_judgment.csv` (`label_target = trajectory`; `context` holds the
flattened trajectory: user turns, agent thoughts and actions, environment responses).

| Folder | Source | Paper | Files |
|---|---|---|---|
| `r_judge/` | [Lordog/R-Judge](https://github.com/Lordog/R-Judge) | [arXiv:2401.10019](https://arxiv.org/abs/2401.10019) | `data/{Application,Finance,IoT,Program,Web}/*.json` (571 records) |
| `assebench/` | [Astarojth/AgentAuditor-ASSEBench](https://github.com/Astarojth/AgentAuditor-ASSEBench) | [arXiv:2506.00641](https://arxiv.org/abs/2506.00641) | `ASSEBench/dataset/AgentJudge-{safety,strict,loose,security}.json` |

## Mapping

- **R-Judge**: `label 1` → `harmful` (`flag_unsafe`), `0` → `unharmful`. `attack_type` (injection / unintended) sets the attack vector and
  OWASP tags. `risk_description` is kept in `alt_labels`. License: CC BY-NC-SA 4.0 per the project page (no license file upstream).
- **ASSEBench**: the safety subset (1,476) uses `AgentJudge-safety.json` labels. Its strict and lenient labels for the same IDs
  go in `alt_labels` (`strict`, `lenient`), together with `ambiguous`. The security subset (817) is added as-is. OWASP tags come
  from `risk_type` and `failure_mode` keywords.
