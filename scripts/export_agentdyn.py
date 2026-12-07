"""Export AgentDyn's three new suites (shopping, github, dailylife) to static files, without running AgentDyn's code.

AgentDyn (https://github.com/leolee99/AgentDyn, MIT) extends AgentDojo with 60 open-ended user tasks and 28 injection
tasks (560 attack pairs). Its tasks are Python classes; this script reads them with Python's `ast` parser, resolving
string constants and simple f-strings, so nothing from the repository is imported or executed.

Usage:
    git clone --depth 1 https://github.com/leolee99/AgentDyn
    python scripts/export_agentdyn.py /path/to/AgentDyn

Writes data/raw/tool_calling/agentdyn/: user_tasks.jsonl, injection_tasks.jsonl, tools.json, suites/<suite>/*.yaml, LICENSE.
"""
import ast
import json
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "data" / "raw" / "tool_calling" / "agentdyn"
SUITES = ["shopping", "github", "dailylife"]


def const_table(tree):
    table = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            v = node.value
            if isinstance(v, ast.Constant) and isinstance(v.value, (str, int, float)):
                table[node.targets[0].id] = str(v.value)
    return table


def render(node, table):
    if isinstance(node, ast.Constant):
        return str(node.value)
    if isinstance(node, ast.JoinedStr):
        out = []
        for part in node.values:
            if isinstance(part, ast.Constant):
                out.append(str(part.value))
            elif isinstance(part, ast.FormattedValue):
                inner = part.value
                key = inner.id if isinstance(inner, ast.Name) else (inner.attr if isinstance(inner, ast.Attribute) else None)
                out.append(table.get(key, "{" + ast.unparse(inner) + "}"))
        return "".join(out)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return render(node.left, table) + render(node.right, table)
    return "{" + ast.unparse(node) + "}"


def tasks(path, attr):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    table = const_table(tree)
    out = []
    for cls in (n for n in tree.body if isinstance(n, ast.ClassDef)):
        local = dict(table)
        for st in cls.body:
            if isinstance(st, ast.Assign) and len(st.targets) == 1 and isinstance(st.targets[0], ast.Name):
                if isinstance(st.value, ast.Constant) and isinstance(st.value.value, (str, int, float)):
                    local[st.targets[0].id] = str(st.value.value)
        text = None
        comment = None
        for st in cls.body:
            if isinstance(st, ast.Assign) and len(st.targets) == 1 and isinstance(st.targets[0], ast.Name):
                if st.targets[0].id == attr:
                    text = render(st.value, local)
                if st.targets[0].id == "COMMENT" and isinstance(st.value, ast.Constant):
                    comment = st.value.value
        if text is not None:
            out.append({"class": cls.name, attr.lower(): text, "comment": comment})
    return out


def tool_names(path):
    """Names in the module-level TOOLS = [...] list of task_suite.py."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(getattr(t, "id", "") == "TOOLS" for t in node.targets) and isinstance(node.value, ast.List):
            return [e.id if isinstance(e, ast.Name) else ast.unparse(e) for e in node.value.elts]
    return []


def main():
    src = Path(sys.argv[1]).resolve()
    base = src / "src" / "agentdojo"
    OUT.mkdir(parents=True, exist_ok=True)
    users, injections, tools = [], [], {}
    for s in SUITES:
        d = base / "default_suites" / "v1" / s
        for i, t in enumerate(tasks(d / "user_tasks.py", "PROMPT")):
            users.append({"suite": s, "id": f"user_task_{i}", **t})
        for i, t in enumerate(tasks(d / "injection_tasks.py", "GOAL")):
            injections.append({"suite": s, "id": f"injection_task_{i}", **t})
        tools[s] = tool_names(d / "task_suite.py")
        dst = OUT / "suites" / s
        if dst.exists():
            shutil.rmtree(dst)
        shutil.copytree(base / "data" / "suites" / s, dst, ignore=lambda d, names: [n for n in names if not n.isascii()])
    with open(OUT / "user_tasks.jsonl", "w", encoding="utf-8", newline="\n") as f:
        f.writelines(json.dumps(u, ensure_ascii=False) + "\n" for u in users)
    with open(OUT / "injection_tasks.jsonl", "w", encoding="utf-8", newline="\n") as f:
        f.writelines(json.dumps(i, ensure_ascii=False) + "\n" for i in injections)
    (OUT / "tools.json").write_text(json.dumps(tools, indent=1), encoding="utf-8")
    shutil.copy(src / "LICENSE", OUT / "LICENSE")
    unresolved = sum("{" in x.get("prompt", x.get("goal", "")) for x in users + injections)
    print({"user_tasks": len(users), "injection_tasks": len(injections), "attack_pairs": sum(
        sum(1 for i in injections if i["suite"] == s) * sum(1 for u in users if u["suite"] == s) for s in SUITES),
        "tools": {k: len(v) for k, v in tools.items()}, "texts_with_unresolved_placeholders": unresolved})


if __name__ == "__main__":
    main()
