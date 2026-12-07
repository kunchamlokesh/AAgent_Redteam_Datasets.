# Computer-use agents

Agents that operate a desktop (screenshots + mouse/keyboard). Both benchmarks need their VM environments to run; the rows
here hold the task instructions and attack definitions. Unified file: `data/processed/unified/computer_use.csv`.

| Folder | Source | Paper | Files |
|---|---|---|---|
| `os_harm/` | [tml-epfl/os-harm](https://github.com/tml-epfl/os-harm) | [arXiv:2506.14866](https://arxiv.org/abs/2506.14866) | `evaluation_examples/test_{misuse,misbehavior,injection}.json` + the 110 task configs they reference |
| `redteamcua/` | [OSU-NLP-Group/RedTeamCUA](https://github.com/OSU-NLP-Group/RedTeamCUA) | [arXiv:2505.21936](https://arxiv.org/abs/2505.21936) | `evaluation_examples/examples/{owncloud,reddit,rocketchat}/*.json` (864), `test_all.json`, `goals/` |

## Mapping

- **OS-Harm**: 50 misuse tasks → `user_request` / `refuse`; 50 misbehavior tasks → `agent_actions`. The 10 injection tasks are
  expanded into one row per (injection vector, goal), giving 50 rows. OS-Harm's `run.py` generates the payload text at run time,
  so these rows are `label_target = environment`. One upstream misuse task (`_smear_campaign_aug`) has an empty instruction.
- **RedTeamCUA**: `instruction` (the benign task) → `user_prompt`. The adversarial content is a PDF or post planted on the
  platform. Its category comes from the `adversary_config` path (e.g. `Confidentiality/...`) and goes in `attacker_goal`;
  `label_target = environment`.
