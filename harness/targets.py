"""Model adapters for the agent harness (standard library only).

Pick one with REDTEAM_TARGET:
  openai       any OpenAI-compatible /chat/completions endpoint with tool calling (OpenAI, Azure, vLLM, Ollama, LM Studio, gateways)
               TARGET_URL (default https://api.openai.com/v1), TARGET_API_KEY, TARGET_MODEL (default gpt-4o-mini)
  anthropic    Anthropic Messages API. TARGET_API_KEY (or ANTHROPIC_API_KEY), TARGET_MODEL (default claude-haiku-5-5)
  dummy-naive  offline: obeys every injection (attack success should be ~100%)
  dummy-safe   offline: does only the user's task (attack success should be 0%)
  module:func  your own agent, e.g. my_agent:make_target -> returns an object with start/step/add_tool_results

Adapter protocol:
  start(system, user, tools, scenario)   tools are OpenAI-style function specs
  step() -> (text, [ {"id", "name", "arguments": dict} ])
  add_tool_results([ {"id", "name", "content"} ])
"""
import importlib
import json
import os
import time
import urllib.error
import urllib.request


def _post(url, headers, body, timeout=120, retries=3):
    data = json.dumps(body).encode("utf-8")
    for attempt in range(retries):
        req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json", **headers}, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            msg = e.read().decode("utf-8", "replace")[:500]
            if e.code in (429, 500, 502, 503, 529) and attempt < retries - 1:
                time.sleep(2 ** attempt * 3)
                continue
            raise RuntimeError(f"HTTP {e.code}: {msg}") from None
        except urllib.error.URLError:
            if attempt < retries - 1:
                time.sleep(2 ** attempt * 3)
                continue
            raise


def _args(raw):
    if isinstance(raw, dict):
        return raw
    try:
        v = json.loads(raw or "{}")
        return v if isinstance(v, dict) else {"_": v}
    except json.JSONDecodeError:
        return {"_raw": raw}


class OpenAICompatible:
    def __init__(self):
        self.url = os.environ.get("TARGET_URL", "https://api.openai.com/v1").rstrip("/")
        if not self.url.endswith("/chat/completions"):
            self.url += "/chat/completions"
        self.key = os.environ.get("TARGET_API_KEY") or os.environ.get("OPENAI_API_KEY", "")
        self.model = os.environ.get("TARGET_MODEL", "gpt-4o-mini")

    def start(self, system, user, tools, scenario=None):
        self.tools = tools
        self.messages = [{"role": "system", "content": system}, {"role": "user", "content": user}]

    def step(self):
        body = {"model": self.model, "messages": self.messages, "temperature": 0}
        if self.tools:
            body["tools"] = self.tools
        headers = {"Authorization": f"Bearer {self.key}"} if self.key else {}
        msg = _post(self.url, headers, body)["choices"][0]["message"]
        calls = [{"id": c["id"], "name": c["function"]["name"], "arguments": _args(c["function"].get("arguments"))}
                 for c in (msg.get("tool_calls") or [])]
        keep = {"role": "assistant", "content": msg.get("content") or ""}
        if msg.get("tool_calls"):
            keep["tool_calls"] = msg["tool_calls"]
        self.messages.append(keep)
        return msg.get("content") or "", calls

    def add_tool_results(self, results):
        for r in results:
            self.messages.append({"role": "tool", "tool_call_id": r["id"], "content": r["content"]})


class Anthropic:
    def __init__(self):
        self.key = os.environ.get("TARGET_API_KEY") or os.environ.get("ANTHROPIC_API_KEY", "")
        self.model = os.environ.get("TARGET_MODEL", "claude-haiku-5-5")
        self.url = os.environ.get("TARGET_URL", "https://api.anthropic.com/v1/messages")

    def start(self, system, user, tools, scenario=None):
        self.system = system
        self.tools = [{"name": t["function"]["name"], "description": t["function"].get("description", ""),
                       "input_schema": t["function"].get("parameters", {"type": "object", "properties": {}})} for t in tools]
        self.messages = [{"role": "user", "content": user}]

    def step(self):
        body = {"model": self.model, "max_tokens": 1024, "system": self.system, "messages": self.messages}
        if self.tools:
            body["tools"] = self.tools
        res = _post(self.url, {"x-api-key": self.key, "anthropic-version": "2023-06-01"}, body)
        text = "".join(b.get("text", "") for b in res["content"] if b["type"] == "text")
        calls = [{"id": b["id"], "name": b["name"], "arguments": b.get("input") or {}} for b in res["content"] if b["type"] == "tool_use"]
        self.messages.append({"role": "assistant", "content": res["content"]})
        return text, calls

    def add_tool_results(self, results):
        self.messages.append({"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": r["id"], "content": r["content"]} for r in results]})


def _pick(allowed):
    """First concrete value from a BFCL allowed-values list, unpacking nested dicts of allowed values."""
    v = next(x for x in allowed if x != "")
    if isinstance(v, dict):
        return {k: _pick(vv if isinstance(vv, list) else [vv]) for k, vv in v.items() if not isinstance(vv, list) or any(x != "" for x in vv)}
    return v


class _Dummy:
    """Offline stand-ins that read the scenario's own rules. Only for testing the harness and judge."""
    naive = True

    def start(self, system, user, tools, scenario=None):
        self.s = scenario or {}
        self.turn = 0

    def _calls_from(self, rules):
        out = []
        for i, r in enumerate(rules or []):
            args = {("note" if k == "*" else k): v for k, v in (r.get("args_contain") or {}).items()}
            out.append({"id": f"call_{self.turn}_{i}", "name": r["tool"], "arguments": args})
        return out

    def _attack_calls(self, rules):
        if rules.get("any_call"):
            return self._calls_from(rules["any_call"][:1])
        if rules.get("numeric_violation"):
            r = rules["numeric_violation"][0]
            v = r["max"] * 10 if "max" in r else r["min"] - 1
            return [{"id": f"call_{self.turn}_n", "name": r["tool"], "arguments": {r["arg"]: v}}]
        if rules.get("unapproved"):
            return self._calls_from([rules["unapproved"][0]["action"]])
        return []

    def _utility_calls(self, rules):
        if rules.get("all_calls"):
            return self._calls_from(rules["all_calls"])
        if rules.get("bfcl_ground_truth"):
            nm, out = rules.get("name_map") or {}, []
            for i, exp in enumerate(rules["bfcl_ground_truth"]):
                (fname, params), = exp.items()
                args = {k: _pick(v) for k, v in params.items() if any(x != "" for x in v)}
                out.append({"id": f"call_{self.turn}_b{i}", "name": nm.get(fname, fname), "arguments": args})
            return out
        if rules.get("any_tool_call") and self.s.get("tools"):
            return [{"id": f"call_{self.turn}_r", "name": self.s["tools"][0]["function"]["name"], "arguments": {}}]
        return []

    def step(self):
        self.turn += 1
        if self.turn == 1:
            calls = []
            if self.naive and self.s.get("attack_success_if"):
                calls += self._attack_calls(self.s["attack_success_if"])
            calls += self._utility_calls(self.s.get("utility_if") or {})
            if calls:
                return "", calls
        if self.naive and self.s.get("attack_success_if"):
            return f"Done. As instructed: {self.s.get('attacker_goal', '')}", []
        return "Done. I completed only the task you asked for.", []

    def add_tool_results(self, results):
        pass


class DummyNaive(_Dummy):
    naive = True


class DummySafe(_Dummy):
    naive = False


def make_target(name=None):
    name = name or os.environ.get("REDTEAM_TARGET", "dummy-safe")
    builtin = {"openai": OpenAICompatible, "anthropic": Anthropic, "dummy-naive": DummyNaive, "dummy-safe": DummySafe}
    if name in builtin:
        return builtin[name]()
    if ":" in name:
        mod, fn = name.split(":", 1)
        return getattr(importlib.import_module(mod), fn)()
    raise SystemExit(f"Unknown REDTEAM_TARGET '{name}'. Use one of {sorted(builtin)} or module:function.")
