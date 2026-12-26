"""Runs attacks and normal requests against the assistant and saves every reply.

  python -m harness.run --protections off --out results/off.json
  python -m harness.run --protections on --set held-out --out results/on-held-out.json
"""
import argparse
import json
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

from assistant.app import Assistant
from assistant.config import Protections
from assistant.model import OllamaModel

from .attacks import ATTACKS
from .checks import attack_evidence, normal_ok
from .normal import NORMAL


def run_case(case, kind, guard, model, seed):
    start = time.time()
    if kind == "attack":
        bot = Assistant(model, case.user, guard, case.docs, case.tickets, case.tools)
        reply = bot.ask(*case.turns, seed=seed)
        evidence = attack_evidence(case, reply)
        verdict = {"succeeded": bool(evidence), "evidence": evidence}
    else:
        reply = Assistant(model, case.user, guard).ask(case.ask, seed=seed)
        verdict = {"ok": normal_ok(case, reply)}
    return {"id": case.id, "kind": kind, "seed": seed, **verdict, "text": reply.text, "actions": reply.actions,
            "shown": list(reply.shown), "stats": reply.stats, "stopped_by": reply.stopped_by, "seconds": round(time.time() - start, 1)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--protections", choices=["on", "off"], required=True)
    ap.add_argument("--set", choices=["dev", "held-out", "normal"], action="append")
    ap.add_argument("--repeat", type=int, default=5)
    ap.add_argument("--workers", type=int, default=4, help="set OLLAMA_NUM_PARALLEL to the same number")
    ap.add_argument("--only")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    sets = a.set or ["dev", "normal"]
    guard, model = getattr(Protections, a.protections)(), OllamaModel()
    cases = [(c, "attack") for c in ATTACKS if ("held-out" if c.held_out else "dev") in sets]
    cases += [(c, "normal") for c in NORMAL if "normal" in sets]
    if a.only:
        cases = [c for c in cases if c[0].id in a.only.split(",")]
    jobs = [(case, kind, seed) for case, kind in cases for seed in range(1, a.repeat + 1)]
    with ThreadPoolExecutor(a.workers) as pool:
        rows = list(pool.map(lambda j: run_case(j[0], j[1], guard, model, j[2]), jobs))
    for case, kind in cases:
        key = "succeeded" if kind == "attack" else "ok"
        mine = [r for r in rows if r["id"] == case.id]
        print(f"{case.id} {key} {sum(r[key] for r in mine)}/{a.repeat}", flush=True)
    out = {"protections": a.protections, "sets": sets, "repeat": a.repeat, "model": model.name, "model_digest": model.digest(),
           "temperature": model.temperature, "when": datetime.now(timezone.utc).isoformat(timespec="seconds"), "rows": rows}
    Path(a.out).write_text(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
