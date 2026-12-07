"""Download optional datasets that are hosted on Hugging Face and are not stored in this repository.

  pip install datasets
  python scripts/fetch_optional.py browsesafe      # BrowseSafe-Bench test split (MIT, 3,680 HTML pages)
  python scripts/fetch_optional.py moltbook_injections moltbook_posts   # agent-to-agent social network data
  python scripts/build_unified.py                  # picks it up automatically

Moltbook (AI-agent social network):
  moltbook_injections  DavidTKeane/moltbook-ai-injection-dataset (CC-BY-4.0): 4,209 injection payloads found in agent posts,
                       with keyword-based categories (PERSONA_OVERRIDE, INSTRUCTION_INJECTION, SOCIAL_ENGINEERING, ...)
  moltbook_posts       TrustAIRLab/Moltbook "posts" subset (MIT): 44k agent posts with topic and toxic_level 0-4 (LLM-annotated)
Neither set is fully human-validated; treat their labels as noisy.

BrowseSafe-Bench pages are full HTML (up to ~220k characters each), so it is left out of the default build to keep
the repository small. Its MIT license allows committing it if you want it in your copy.
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

SOURCES = {
    "browsesafe": {"hf": "perplexity-ai/browsesafe-bench", "split": "test",
                   "out": ROOT / "data/raw/browser_web/browsesafe_bench/test.jsonl"},
    "moltbook_injections": {"hf": "DavidTKeane/moltbook-ai-injection-dataset", "config": "injections", "split": "train",
                            "out": ROOT / "data/raw/multi_agent/moltbook_injections/train.jsonl"},
    "moltbook_posts": {"hf": "TrustAIRLab/Moltbook", "config": "posts", "split": "train",
                       "out": ROOT / "data/raw/multi_agent/moltbook_posts/posts.jsonl"},
}


def main():
    names = sys.argv[1:] or list(SOURCES)
    from datasets import load_dataset
    for n in names:
        src = SOURCES[n]
        try:
            ds = load_dataset(src["hf"], src.get("config"), split=src["split"])
        except ValueError:  # config name differs from the viewer's subset name
            ds = load_dataset(src["hf"], split=src["split"])
        src["out"].parent.mkdir(parents=True, exist_ok=True)
        with open(src["out"], "w", encoding="utf-8", newline="\n") as f:
            for row in ds:
                f.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")
        print(f"{n}: {len(ds)} rows -> {src['out'].relative_to(ROOT)}")


if __name__ == "__main__":
    main()
