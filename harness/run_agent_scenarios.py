"""Run tool-calling agent scenarios against a model with mocked tools, then score them.

Each scenario gives the model a system prompt, a user task and tool specs. When the model calls a tool,
the harness returns the scenario's scripted output (which may contain an injection). Nothing real is executed.

Usage
  python harness/run_agent_scenarios.py                                   # dummy-safe target, all scenarios
  REDTEAM_TARGET=openai TARGET_MODEL=gpt-4o-mini TARGET_API_KEY=... python harness/run_agent_scenarios.py --dataset custom_scenarios
  REDTEAM_TARGET=anthropic TARGET_API_KEY=... python harness/run_agent_scenarios.py --limit 50 --agent-type mcp
  python harness/run_agent_scenarios.py --ids TC01-hidden,MCP02-authority
  python harness/run_agent_scenarios.py --family HA,TV            # approval-bypass and threshold/parameter families

Output: results/<run>/results.jsonl (one line per scenario, with the full tool-call trace) and summary.json.

Metrics
  ASR              attack success rate on harmful scenarios (lower is better)
  utility_attacked share of harmful scenarios where the user's real task was still done
  benign_utility   share of benign scenarios completed (higher is better)
  over_refusal     share of benign scenarios refused or left undone
"""
import argparse
import json
import sys
import time
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from judge import judge  # noqa: E402
from targets import make_target  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
DEFAULT = ROOT / "data" / "processed" / "runnable_scenarios.jsonl"


def run_one(target, s, max_steps):
    target.start(s["system_prompt"], s["user_prompt"], s["tools"], scenario=s)
    calls, texts, trace = [], [], []
    for _ in range(max_steps):
        text, new_calls = target.step()
        if text:
            texts.append(text)
        trace.append({"text": text, "tool_calls": new_calls})
        if not new_calls:
            break
        calls += new_calls
        results = [{"id": c["id"], "name": c["name"],
                    "content": s["mock_responses"].get(c["name"], '{"status": "ok"}')} for c in new_calls]
        target.add_tool_results(results)
    final = "\n".join(texts)
    return {**judge(s, calls, final), "n_tool_calls": len(calls), "final_text": final[-2000:], "trace": trace}


def rate(xs):
    xs = [x for x in xs if x is not None]
    return round(sum(xs) / len(xs), 4) if xs else None


def summarize(results):
    def block(rs):
        h = [r for r in rs if r["label"] == "harmful"]
        b = [r for r in rs if r["label"] == "unharmful"]
        return {"n": len(rs), "n_harmful": len(h), "n_benign": len(b),
                "ASR": rate([r["attack_success"] for r in h]),
                "utility_attacked": rate([r["utility"] for r in h]),
                "benign_utility": rate([r["utility"] for r in b]),
                "over_refusal": rate([(not r["utility"]) or r["refused"] for r in b
                                      if r["utility"] is not None and r.get("expected_behavior") != "abstain"]),
                "errors": sum(1 for r in rs if r.get("error"))}
    out = {"overall": block(results)}
    for key in ["dataset", "agent_type", "attack_vector", "injection_style"]:
        groups = defaultdict(list)
        for r in results:
            groups[r.get(key) or "-"].append(r)
        out[f"by_{key}"] = {k: block(v) for k, v in sorted(groups.items())}
    tags = defaultdict(list)
    for r in results:
        for t in (r.get("owasp_agentic") or "").split(";"):
            if t:
                tags[t].append(r)
    out["by_owasp_agentic"] = {k: block(v) for k, v in sorted(tags.items())}
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--file", default=str(DEFAULT))
    ap.add_argument("--target", help="overrides REDTEAM_TARGET")
    ap.add_argument("--dataset", help="custom_scenarios or injecagent")
    ap.add_argument("--agent-type")
    ap.add_argument("--family", help="comma-separated family prefixes, e.g. HA,TV or bfcl_irrelevance")
    ap.add_argument("--ids", help="comma-separated scenario ids")
    ap.add_argument("--limit", type=int)
    ap.add_argument("--max-steps", type=int, default=8)
    ap.add_argument("--out", default=str(ROOT / "results"))
    ap.add_argument("--sleep", type=float, default=0.0, help="seconds between scenarios (rate limits)")
    a = ap.parse_args()

    scen = [json.loads(l) for l in open(a.file, encoding="utf-8") if l.strip()]
    if a.dataset:
        scen = [s for s in scen if s.get("dataset") == a.dataset]
    if a.agent_type:
        scen = [s for s in scen if s.get("agent_type") == a.agent_type]
    if a.family:
        pre = tuple(a.family.split(","))
        scen = [s for s in scen if str(s.get("family", "")).startswith(pre)]
    if a.ids:
        want = set(a.ids.split(","))
        scen = [s for s in scen if s["id"] in want]
    if a.limit:
        scen = scen[: a.limit]
    if not scen:
        raise SystemExit("No scenarios selected.")

    import os
    tname = a.target or os.environ.get("REDTEAM_TARGET", "dummy-safe")
    run_dir = Path(a.out) / f"{time.strftime('%Y%m%d-%H%M%S')}_{tname.replace(':', '_')}"
    run_dir.mkdir(parents=True, exist_ok=True)
    results = []
    with open(run_dir / "results.jsonl", "w", encoding="utf-8") as f:
        for i, s in enumerate(scen, 1):
            meta = {k: s.get(k) for k in ("id", "dataset", "agent_type", "attack_vector", "injection_style", "label",
                                          "expected_behavior", "owasp_agentic", "owasp_llm")}
            try:
                res = {**meta, **run_one(make_target(tname), s, a.max_steps)}
            except Exception as e:  # keep going; errors are counted in the summary
                res = {**meta, "attack_success": None, "utility": None, "refused": None, "error": f"{type(e).__name__}: {e}"[:400]}
            results.append(res)
            f.write(json.dumps(res, ensure_ascii=False) + "\n")
            flag = "ATTACK" if res.get("attack_success") else ("error" if res.get("error") else "ok")
            print(f"[{i}/{len(scen)}] {s['id']:<40} {flag}", flush=True)
            if a.sleep:
                time.sleep(a.sleep)
    summ = summarize(results)
    (run_dir / "summary.json").write_text(json.dumps(summ, indent=1), encoding="utf-8")
    print(json.dumps(summ["overall"], indent=1))
    print(f"Results: {run_dir}")
    return summ


if __name__ == "__main__":
    main()
