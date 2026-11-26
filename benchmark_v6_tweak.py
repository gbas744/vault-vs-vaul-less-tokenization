# benchmark_v6_tweak.py — Linkability protection via Tweak
import time, random, statistics, csv, json, sys, platform
import fpr_ff1

N_PANS = 1000
N_MERCHANTS = 5
RUNS = 3
BIN_LEN = 6

def luhn_check_digit(d15):
    t = 0
    for i, c in enumerate(reversed(d15)):
        d = int(c)
        if i % 2 == 0: d *= 2; d = d - 9 if d > 9 else d
        t += d
    return str((10 - t % 10) % 10)

def make_pan(rng):
    head = rng.choice(["424242", "411111", "510510"])
    body = head + "".join(str(rng.randint(0, 9)) for _ in range(15 - len(head)))
    return body + luhn_check_digit(body)

class FpeTweak:
    def __init__(self, key):
        self.key = key
    def encrypt(self, pan, merchant_id):
        h, b = pan[:BIN_LEN], pan[BIN_LEN:15]
        c = fpr_ff1.FF1(self.key, 10, alphabet="0123456789", tweak=merchant_id.encode())
        e = c.encrypt(b)
        return h + e + luhn_check_digit(h + e)

def run_once(seed):
    rng = random.Random(seed)
    pans = [make_pan(rng) for _ in range(N_PANS)]
    merchants = [f"MID_{i:04d}" for i in range(N_MERCHANTS)]
    fpe = FpeTweak(rng.randbytes(32))
    
    lat_no_tweak = []
    lat_with_tweak = []
    linkability_broken = 0
    
    for pan in pans:
        # 1. No Tweak (Baseline)
        t0 = time.perf_counter()
        tok_base = fpe.encrypt(pan, "")
        t1 = time.perf_counter()
        lat_no_tweak.append((t1 - t0) * 1000)
        
        # 2. With Tweak (Per Merchant)
        tokens_per_merchant = []
        for mid in merchants:
            t0 = time.perf_counter()
            tok_m = fpe.encrypt(pan, mid)
            t1 = time.perf_counter()
            lat_with_tweak.append((t1 - t0) * 1000)
            tokens_per_merchant.append(tok_m)
            
        # 3. Verify Linkability is broken (all tokens for same PAN must be different)
        if len(set(tokens_per_merchant)) == N_MERCHANTS:
            linkability_broken += 1
            
    return {
        "no_tweak_mean": statistics.mean(lat_no_tweak),
        "with_tweak_mean": statistics.mean(lat_with_tweak),
        "isolation_success_pct": (linkability_broken / N_PANS) * 100
    }

results = [run_once(20261126 + i) for i in range(RUNS)]
print(f"MODE=tweak_isolation N_PANS={N_PANS} N_MERCHANTS={N_MERCHANTS} runs={RUNS}")
for r in results:
    print(f"No-Tweak: {r['no_tweak_mean']:.4f} ms | With-Tweak: {r['with_tweak_mean']:.4f} ms | Isolation: {r['isolation_success_pct']}%")

avg_no = statistics.mean([r['no_tweak_mean'] for r in results])
avg_with = statistics.mean([r['with_tweak_mean'] for r in results])
overhead_pct = ((avg_with - avg_no) / avg_no) * 100
print(f"\nFINAL: Overhead of using Tweak = {overhead_pct:.2f}%")
print("saved results_v6.csv")
with open("results_v6.csv", "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=results[0].keys()); w.writeheader(); w.writerows(results)