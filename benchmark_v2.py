# benchmark_v2.py  —  corrected, reproducible benchmark (Phase 0 + 2.1)
# pip install pyffx cryptography
import time, json, random, secrets, statistics, platform, sys, csv
import pyffx
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

N_RECORDS, N_RUNS, SEED_BASE = 449, 30, 20261126
MODE = "bin_luhn"          # "bin_luhn" (recommended) | "prefix4"
BIN_LEN = 6

def luhn_check_digit(d15):
    t = 0
    for i, c in enumerate(reversed(d15)):
        d = int(c)
        if i % 2 == 0:
            d *= 2; d = d - 9 if d > 9 else d
        t += d
    return str((10 - t % 10) % 10)

def luhn_valid(pan):
    t = 0
    for i, c in enumerate(reversed(pan)):
        d = int(c)
        if i % 2 == 1:
            d *= 2; d = d - 9 if d > 9 else d
        return_ok = None
        t += d
    return t % 10 == 0

def make_pan(rng):
    head = "424242" if MODE == "bin_luhn" else "4"
    body = head + "".join(str(rng.randint(0, 9)) for _ in range(15 - len(head)))
    return body + luhn_check_digit(body)

class FpeTokenizer:
    # TODO(Phase 0.2): validate vs NIST CAVP FF1 vectors BEFORE claiming "NIST FF1"
    def __init__(self, key):
        self.fixed = BIN_LEN if MODE == "bin_luhn" else 1
        self.pay = 16 - self.fixed - (1 if MODE == "bin_luhn" else 0)
        self.c = pyffx.String(key, alphabet="0123456789", length=self.pay)
    def encrypt(self, pan):
        h, b = pan[:self.fixed], pan[self.fixed:self.fixed + self.pay]
        e = self.c.encrypt(b)
        return h + e + (luhn_check_digit(h + e) if MODE == "bin_luhn" else "")
    def decrypt(self, tok):
        h, e = tok[:self.fixed], tok[self.fixed:self.fixed + self.pay]
        b = self.c.decrypt(e)
        return h + b + (luhn_check_digit(h + b) if MODE == "bin_luhn" else "")

class MemoryVault:
    # in-memory LOWER BOUND only; real MySQL comes in Phase 1
    def __init__(self, key):
        self.p2t, self.t2c, self.aes = {}, {}, AESGCM(key)
    def tokenize(self, pan):
        if pan in self.p2t: return self.p2t[pan]          # dedup like Sugumar
        while True:
            tok = "".join(secrets.choice("0123456789") for _ in range(16))
            if tok not in self.t2c: break
        n = secrets.token_bytes(12)
        self.p2t[pan] = tok
        self.t2c[tok] = n + self.aes.encrypt(n, pan.encode(), None)  # AES-256 at rest
        return tok
    def detokenize(self, tok):
        blob = self.t2c[tok]
        return self.aes.decrypt(blob[:12], blob[12:], None).decode()

def pct(sorted_vals, p):
    return sorted_vals[min(len(sorted_vals) - 1, int(p * (len(sorted_vals) - 1)))]

def bench_once(seed):
    rng = random.Random(seed)
    pans = [make_pan(rng) for _ in range(N_RECORDS)]
    fpe = FpeTokenizer(rng.randbytes(32))
    vault = MemoryVault(rng.randbytes(32))
    for p in pans[:50]:                                   # warm-up, untimed
        fpe.encrypt(p); vault.tokenize(p)
    lat = {"fpe_tok": [], "fpe_det": [], "vault_tok": [], "vault_det": []}
    rev_ok = fmt_ok = True
    for pan in pans:
        t0 = time.perf_counter(); tok_f = fpe.encrypt(pan); t1 = time.perf_counter()
        lat["fpe_tok"].append((t1 - t0) * 1000)
        t0 = time.perf_counter(); back = fpe.decrypt(tok_f); t1 = time.perf_counter()
        lat["fpe_det"].append((t1 - t0) * 1000)
        rev_ok &= (back == pan)
        fmt_ok &= (len(tok_f) == 16 and tok_f.isdigit()
                and tok_f[:BIN_LEN if MODE == "bin_luhn" else 1] == pan[:BIN_LEN if MODE == "bin_luhn" else 1]
                and (luhn_valid(tok_f) if MODE == "bin_luhn" else True))
        t0 = time.perf_counter(); tok_v = vault.tokenize(pan); t1 = time.perf_counter()
        lat["vault_tok"].append((t1 - t0) * 1000)
        t0 = time.perf_counter(); backv = vault.detokenize(tok_v); t1 = time.perf_counter()
        lat["vault_det"].append((t1 - t0) * 1000)
        rev_ok &= (backv == pan)
    out = {"seed": seed, "reversibility_full": rev_ok, "format_full": fmt_ok}
    for k, v in lat.items():
        s = sorted(v)
        out[k + "_mean"] = statistics.mean(v)
        out[k + "_p95"] = pct(s, 0.95)
        out[k + "_p99"] = pct(s, 0.99)
    return out

runs = [bench_once(SEED_BASE + i) for i in range(N_RUNS)]
print(f"MODE={MODE}  N={N_RECORDS}  runs={N_RUNS}")
for k in ["fpe_tok_mean", "fpe_det_mean", "vault_tok_mean", "vault_det_mean",
        "fpe_tok_p95", "vault_tok_p95", "fpe_tok_p99", "vault_tok_p99"]:
    vals = [r[k] for r in runs]
    m = statistics.mean(vals)
    ci = 1.96 * statistics.stdev(vals) / len(vals) ** 0.5
    print(f"{k:18s} {m:.4f} +/- {ci:.4f} ms (95% CI)")
print("reversibility_full:", all(r["reversibility_full"] for r in runs))
print("format_full:", all(r["format_full"] for r in runs))
with open("results_v2.csv", "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=runs[0].keys()); w.writeheader(); w.writerows(runs)
json.dump({"python": sys.version, "platform": platform.platform(),
        "mode": MODE, "n": N_RECORDS, "runs": N_RUNS},
        open("env_v2.json", "w"), indent=2)
print("saved results_v2.csv + env_v2.json")