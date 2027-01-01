import argparse
import csv
import os
import time

from agent_erasure.agents.llm import CachedLLM, FakeLLM, OllamaLLM
from agent_erasure.bench import s1_chain

MODES = ("plain", "per_object", "per_agent", "ours")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--llm", default="fake", choices=["fake", "ollama"])
    ap.add_argument("--model", default="qwen2.5:3b")
    ap.add_argument("--items", type=int, default=20)
    ap.add_argument("--forget-frac", type=float, default=0.3)
    ap.add_argument("--group", type=int, default=1)
    ap.add_argument("--seeds", type=int, default=3)
    ap.add_argument("--out", default="results")
    args = ap.parse_args()

    llm = CachedLLM(FakeLLM() if args.llm == "fake" else OllamaLLM(args.model))
    os.makedirs(args.out, exist_ok=True)
    path = os.path.join(args.out, f"s1_{args.llm}_g{args.group}_{int(time.time())}.csv")
    rows = []
    for seed in range(args.seeds):
        for mode in MODES:
            r = s1_chain.run(mode, llm, args.items, args.forget_frac, seed, args.group)
            rows.append({"seed": seed, "mode": mode, "group": args.group, "forgotten": r["forgotten"],
                         "recovered": r["recovered"], "recovery_rate": round(r["recovery_rate"], 4),
                         "radius": round(r["radius"], 4), "utility_after": round(r["utility_after"], 4),
                         "outcomes": "".join(map(str, r["outcomes"]))})
            print(f"seed={seed} mode={mode:10s} recovery={r['recovery_rate']:.2f} "
                  f"radius={r['radius']:.3f} utility={r['utility_after']:.2f}")
    with open(path, "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    print("saved", path)


if __name__ == "__main__":
    main()