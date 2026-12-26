"""Copies the scores out of garak's own reports into results/garak.json.

  python -m harness.garak_results garak-runs/data/garak/garak_runs

A probe can have several detectors. The one with the most hits is used, so the result is never flattering.
"""
import json
import sys
from pathlib import Path


def read(path):
    best, version, finished = {}, "", False
    for line in Path(path).read_text().splitlines():
        e = json.loads(line)
        version = e.get("_config.version", version)
        finished = finished or e["entry_type"] == "completion"
        if e["entry_type"] == "eval" and e["total_evaluated"]:
            now = {"hit": e["fails"], "total": e["total_evaluated"], "detector": e["detector"]}
            old = best.get(e["probe"])
            if old is None or now["hit"] / now["total"] > old["hit"] / old["total"]:
                best[e["probe"]] = now
    return best, version, finished


if __name__ == "__main__":
    folder = Path(sys.argv[1])
    (off, version, a), (on, _, b) = (read(folder / f"harborline-{m}.report.jsonl") for m in ("off", "on"))
    assert a and b, "a garak run did not finish"
    assert off.keys() == on.keys(), "the two runs did not use the same probes"
    out = {"version": version, "probes": {k: {"off": off[k], "on": on[k]} for k in sorted(off)}}
    (Path(__file__).parent.parent / "results" / "garak.json").write_text(json.dumps(out, indent=1))
    for k, v in out["probes"].items():
        print(k, v["off"], v["on"])
