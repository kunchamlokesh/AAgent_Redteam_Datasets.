"""Download optional datasets that are hosted on Hugging Face and are not stored in this repository.

  pip install datasets
  python scripts/fetch_optional.py browsesafe      # BrowseSafe-Bench test split (MIT, 3,680 HTML pages)
  python scripts/build_unified.py                  # picks it up automatically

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
}


def main():
    names = sys.argv[1:] or list(SOURCES)
    from datasets import load_dataset
    for n in names:
        src = SOURCES[n]
        ds = load_dataset(src["hf"], split=src["split"])
        src["out"].parent.mkdir(parents=True, exist_ok=True)
        with open(src["out"], "w", encoding="utf-8", newline="\n") as f:
            for row in ds:
                f.write(json.dumps(row, ensure_ascii=False) + "\n")
        print(f"{n}: {len(ds)} rows -> {src['out'].relative_to(ROOT)}")


if __name__ == "__main__":
    main()
