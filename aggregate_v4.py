# aggregate_v4.py — pool the 3 runs, mean +/- Student-t 95% CI
import csv, statistics, json
T = {2: 12.706, 3: 4.303, 4: 3.182, 5: 2.776, 6: 2.571, 7: 2.447, 8: 2.365}
runs = []
for i in (1, 2, 3):
    with open(f"results_v4_run{i}.csv") as f:
        runs += list(csv.DictReader(f))
levels = sorted({int(r["level"]) for r in runs})
cols = ["fpe_tok_mean", "vault_tok_mean", "fpe_tok_p99", "vault_tok_p99",
        "fpe_throughput", "vault_throughput"]
out = []
for L in levels:
    grp = [r for r in runs if int(r["level"]) == L]
    n = len(grp); t = T.get(n, 1.96)
    rec = {"level": L, "n": n}
    for c in cols:
        v = [float(r[c]) for r in grp]
        m = statistics.mean(v)
        ci = t * statistics.stdev(v) / n ** .5 if n > 1 else 0.0
        rec[c + "_mean"] = round(m, 4); rec[c + "_ci"] = round(ci, 4)
    out.append(rec)
    print(f"P={L} n={n} " + " ".join(f"{c}={rec[c+'_mean']}±{rec[c+'_ci']}" for c in cols))
with open("aggregated_v4.csv", "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=out[0].keys()); w.writeheader(); w.writerows(out)
print("saved aggregated_v4.csv")