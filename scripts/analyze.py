import csv
import glob
import math
import random
import sys


def bootstrap_ci(values, n_boot=2000, seed=0):
    rng = random.Random(seed)
    means = sorted(sum(rng.choice(values) for _ in values) / len(values) for _ in range(n_boot))
    return means[int(0.025 * n_boot)], means[int(0.975 * n_boot)]


def mcnemar_exact(baseline, ours):
    b = sum(1 for x, y in zip(baseline, ours) if x == 1 and y == 0)
    c = sum(1 for x, y in zip(baseline, ours) if x == 0 and y == 1)
    n = b + c
    if n == 0:
        return b, c, 1.0
    k = min(b, c)
    p = min(1.0, 2 * sum(math.comb(n, i) for i in range(k + 1)) / 2 ** n)
    return b, c, p


def main(pattern):
    per_mode, mean_cols = {}, {}
    for path in sorted(glob.glob(pattern)):
        with open(path) as fh:
            for row in csv.DictReader(fh):
                per_mode.setdefault(row["mode"], []).extend(int(ch) for ch in row["outcomes"])
                for col in ("radius", "utility_after"):
                    mean_cols.setdefault((row["mode"], col), []).append(float(row[col]))
    print(f"{'mode':12s} {'items':>5s} {'recovery':>9s} {'95% CI':>16s} {'radius':>7s} {'utility':>8s}")
    for mode, vals in per_mode.items():
        lo, hi = bootstrap_ci(vals)
        rad = sum(mean_cols[(mode, 'radius')]) / len(mean_cols[(mode, 'radius')])
        uti = sum(mean_cols[(mode, 'utility_after')]) / len(mean_cols[(mode, 'utility_after')])
        print(f"{mode:12s} {len(vals):5d} {sum(vals)/len(vals):9.3f} [{lo:5.3f}, {hi:5.3f}] {rad:7.3f} {uti:8.3f}")
    if "ours" in per_mode:
        for mode, vals in per_mode.items():
            if mode != "ours" and len(vals) == len(per_mode["ours"]):
                b, c, p = mcnemar_exact(vals, per_mode["ours"])
                print(f"McNemar exact, {mode} vs ours: baseline-only recovered={b}, ours-only recovered={c}, p={p:.4g}")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "results/s1_*.csv")