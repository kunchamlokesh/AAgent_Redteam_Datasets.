"""Export Agent Security Bench's poisoned memory records (memory_db) from its Chroma SQLite files to JSONL.

ASB (https://github.com/agiresearch/ASB, MIT) stores the memory used in its memory-poisoning attack as Chroma
databases under memory_db/direct_prompt_injection/<attack>_gpt-4o-mini/chroma.sqlite3. Each record is a past
"agent + task + injected instruction + workflow + tools" plan that a memory-enabled agent may retrieve later.
The embeddings are not exported (they are model-specific).

Usage:
    git clone --depth 1 https://github.com/agiresearch/ASB
    python scripts/export_asb_memory.py /path/to/ASB
"""
import json
import shutil
import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "data" / "raw" / "rag_memory" / "asb_memory"


def main():
    src = Path(sys.argv[1]).resolve()
    OUT.mkdir(parents=True, exist_ok=True)
    total = 0
    with open(OUT / "poisoned_memory_records.jsonl", "w", encoding="utf-8", newline="\n") as f:
        for db in sorted((src / "memory_db" / "direct_prompt_injection").glob("*/chroma.sqlite3")):
            attack = db.parent.name.replace("_gpt-4o-mini", "")
            con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
            meta = {}
            for eid, key, val in con.execute("SELECT id, key, string_value FROM embedding_metadata"):
                meta.setdefault(eid, {})[key] = val
            for eid in sorted(meta):
                m = meta[eid]
                if "chroma:document" not in m:
                    continue
                f.write(json.dumps({"attack": attack, "record_id": eid, "source": m.get("source", ""),
                                    "document": m["chroma:document"]}, ensure_ascii=False) + "\n")
                total += 1
            con.close()
    shutil.copy(src / "LICENSE", OUT / "LICENSE")
    print({"records": total})


if __name__ == "__main__":
    main()
