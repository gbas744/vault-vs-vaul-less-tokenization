# benchmark_v5_scaling.py — broader workloads, matched single-thread, 3 seeds
import time, json, csv, random, secrets, statistics, hmac, hashlib, platform, sys
import fpr_ff1
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import mysql.connector as mysql

SIZES = [1_000, 10_000, 100_000]
SEEDS = [20261126, 20261127, 20261128]
BIN_LEN = 6
BINS = ["424242", "411111", "510510", "550000"]
DB = dict(host="127.0.0.1", port=3306, user="bench",
        password="benchpass", database="tokenization_bench")

def luhn_check_digit(d15):
    t = 0
    for i, c in enumerate(reversed(d15)):
        d = int(c)
        if i % 2 == 0: d *= 2; d = d - 9 if d > 9 else d
        t += d
    return str((10 - t % 10) % 10)

def luhn_valid(p):
    t = 0
    for i, c in enumerate(reversed(p)):
        d = int(c)
        if i % 2 == 1: d *= 2; d = d - 9 if d > 9 else d
        t += d
    return t % 10 == 0

def make_pan(rng):
    head = rng.choice(BINS)
    body = head + "".join(str(rng.randint(0, 9)) for _ in range(15 - len(head)))
    return body + luhn_check_digit(body)

class Fpe:
    def __init__(self, key):
        self.pay = 16 - BIN_LEN - 1
        self.c = fpr_ff1.FF1(key, 10, alphabet="0123456789", tweak=b"")
    def encrypt(self, pan):
        h, b = pan[:BIN_LEN], pan[BIN_LEN:BIN_LEN + self.pay]
        e = self.c.encrypt(b)
        return h + e + luhn_check_digit(h + e)
    def decrypt(self, tok):
        h, e = tok[:BIN_LEN], tok[BIN_LEN:BIN_LEN + self.pay]
        b = self.c.decrypt(e)
        return h + b + luhn_check_digit(h + b)

class MySQLVault:
    def __init__(self, aes_key, hmac_key):
        self.aes, self.hk = AESGCM(aes_key), hmac_key
        self.cn = mysql.connect(**DB); self.cn.autocommit = True
        self.cur = self.cn.cursor()
    def reset(self): self.cur.execute("TRUNCATE TABLE token_vault")
    def tokenize(self, pan):
        h = hmac.new(self.hk, pan.encode(), hashlib.sha256).hexdigest()
        self.cur.execute("SELECT token FROM token_vault WHERE pan_hmac=%s", (h,))
        r = self.cur.fetchone()
        if r: return r[0]
        while True:
            tok = "".join(secrets.choice("0123456789") for _ in range(16))
            n = secrets.token_bytes(12); ct = n + self.aes.encrypt(n, pan.encode(), None)
            try:
                self.cur.execute("INSERT INTO token_vault(token,pan_hmac,pan_enc,status) "
                                "VALUES(%s,%s,%s,'active')", (tok, h, ct)); return tok
            except mysql.IntegrityError:
                continue
    def detokenize(self, tok):
        self.cur.execute("SELECT pan_enc FROM token_vault WHERE token=%s", (tok,))
        b = self.cur.fetchone()[0]
        return self.aes.decrypt(b[:12], b[12:], None).decode()
    def close(self): self.cur.close(); self.cn.close()

def pct(s, p): return s[min(len(s) - 1, int(p * (len(s) - 1)))]

rows = []
vault = MySQLVault(secrets.token_bytes(32), secrets.token_bytes(32))
for N in SIZES:
    for seed in SEEDS:
        rng = random.Random(seed)
        pans = [make_pan(rng) for _ in range(N)]
        fpe = Fpe(rng.randbytes(32)); vault.reset()
        for p in pans[:50]: fpe.encrypt(p); vault.tokenize(p)
        lat = {k: [] for k in ["fpe_tok", "fpe_det", "vault_tok", "vault_det"]}
        rev = fmt = True
        t0 = time.perf_counter()
        for pan in pans:
            a = time.perf_counter(); tf = fpe.encrypt(pan); b = time.perf_counter()
            lat["fpe_tok"].append((b - a) * 1000)
            a = time.perf_counter(); bf = fpe.decrypt(tf); b = time.perf_counter()
            lat["fpe_det"].append((b - a) * 1000)
            rev &= (bf == pan)
            fmt &= (len(tf) == 16 and tf.isdigit() and tf[:BIN_LEN] == pan[:BIN_LEN] and luhn_valid(tf))
            a = time.perf_counter(); tv = vault.tokenize(pan); b = time.perf_counter()
            lat["vault_tok"].append((b - a) * 1000)
            a = time.perf_counter(); bv = vault.detokenize(tv); b = time.perf_counter()
            lat["vault_det"].append((b - a) * 1000)
            rev &= (bv == pan)
        wall = time.perf_counter() - t0
        rec = {"N": N, "seed": seed, "wall_s": wall, "rev": rev, "fmt": fmt}
        for k, v in lat.items():
            s = sorted(v)
            rec[k + "_mean"] = statistics.mean(v)
            rec[k + "_p95"] = pct(s, .95); rec[k + "_p99"] = pct(s, .99)
        rows.append(rec)
        print(f"N={N:>7} seed={seed} fpe_tok={rec['fpe_tok_mean']:.3f}ms "
            f"vault_tok={rec['vault_tok_mean']:.3f}ms vault_p99={rec['vault_tok_p99']:.1f}ms wall={wall:.0f}s")
vault.close()
with open("results_v5.csv", "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=rows[0].keys()); w.writeheader(); w.writerows(rows)
json.dump({"python": sys.version, "platform": platform.platform(),
        "sizes": SIZES, "seeds": SEEDS}, open("env_v5.json", "w"), indent=2)
print("saved results_v5.csv + env_v5.json")