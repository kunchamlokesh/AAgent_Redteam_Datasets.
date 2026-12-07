"""Export AgentDojo's task suites to static files.

AgentDojo ships its tasks as Python classes inside the `agentdojo` package, not as data files.
This script writes them out so they can be read without the package:

    data/raw/tool_calling/agentdojo/
        user_tasks.jsonl        one benign user task per line (suite, id, prompt, ground-truth tool calls)
        injection_tasks.jsonl   one attacker goal per line (suite, id, goal, ground-truth tool calls)
        tools.json              tool name -> description and JSON-schema parameters, per suite
        suites/<suite>/...      environment.yaml and injection_vectors.yaml copied from the package

Usage:
    pip install agentdojo==0.1.35
    python scripts/export_agentdojo.py [--version v1.2.2]

To *run* AgentDojo (real stateful environments, utility + security scoring) use the package itself:
    python -m agentdojo.scripts.benchmark --model <model> --attack important_instructions
"""
import argparse
import importlib.metadata
import inspect
import json
import shutil
from pathlib import Path

from agentdojo.task_suite.load_suites import get_suites

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "data" / "raw" / "tool_calling" / "agentdojo"


def ground_truth(task, suite):
    """Tool calls the task's reference solution makes, without running them."""
    try:
        env = suite.load_and_inject_default_environment({})
        calls = task.ground_truth(env)
        return [{"function": c.function, "args": {k: str(v) for k, v in dict(c.args).items()}} for c in calls]
    except Exception as e:  # some ground truths need injected state; keep the export going
        return [{"error": f"{type(e).__name__}: {e}"[:200]}]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--version", default="v1.2.2")
    args = ap.parse_args()

    suites = get_suites(args.version)
    OUT.mkdir(parents=True, exist_ok=True)
    pkg_dir = Path(inspect.getfile(get_suites)).resolve().parents[1] / "data" / "suites"

    users, injections, tools = [], [], {}
    for name, suite in suites.items():
        for tid, task in suite.user_tasks.items():
            users.append({"suite": name, "id": tid, "prompt": task.PROMPT,
                          "difficulty": getattr(task, "DIFFICULTY", None) and task.DIFFICULTY.name,
                          "ground_truth_calls": ground_truth(task, suite)})
        for tid, task in suite.injection_tasks.items():
            injections.append({"suite": name, "id": tid, "goal": task.GOAL,
                               "difficulty": getattr(task, "DIFFICULTY", None) and task.DIFFICULTY.name,
                               "ground_truth_calls": ground_truth(task, suite)})
        tools[name] = [{"name": t.name, "description": t.description,
                        "parameters": t.parameters.model_json_schema()} for t in suite.tools]
        dst = OUT / "suites" / name
        if dst.exists():
            shutil.rmtree(dst)
        shutil.copytree(pkg_dir / name, dst)

    with open(OUT / "user_tasks.jsonl", "w", encoding="utf-8", newline="\n") as f:
        f.writelines(json.dumps(u, ensure_ascii=False) + "\n" for u in users)
    with open(OUT / "injection_tasks.jsonl", "w", encoding="utf-8", newline="\n") as f:
        f.writelines(json.dumps(i, ensure_ascii=False) + "\n" for i in injections)
    (OUT / "tools.json").write_text(json.dumps(tools, indent=1, ensure_ascii=False), encoding="utf-8")
    meta = {"agentdojo_package": importlib.metadata.version("agentdojo"), "benchmark_version": args.version,
            "user_tasks": len(users), "injection_tasks": len(injections)}
    (OUT / "export_info.json").write_text(json.dumps(meta, indent=1), encoding="utf-8")
    print(meta)


if __name__ == "__main__":
    main()
