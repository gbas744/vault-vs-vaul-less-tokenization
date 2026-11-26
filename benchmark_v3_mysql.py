# benchmark_v3_mysql.py  —  matched comparison vs REAL MySQL (Phase 1)
# pip install pyffx cryptography mysql-connector-python
import time, json, random, secrets, statistics, platform, sys, csv, hmac, hashlib 
import fpr_ff1
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import mysql.connector as mysql

N_RECORDS, N_RUNS, SEED_BASE = 449, 30, 20261126
MODE, BIN_LEN = "bin_luhn", 6
BINS = ["424242", "411111", "510510", "550000"]   # varied Visa/MC BINs
DB = dict(host="127.0.0.1", port=3306, user="bench",
        password="benchpass", database="tokenization_bench")
CREATE = """CREATE TABLE IF NOT EXISTS token_vault(
token VARCHAR(16) PRIMARY KEY, pan_hmac CHAR(64) NOT NULL UNIQUE,
pan_enc VARBINARY(64) NOT NULL,
created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP, status VARCHAR(16) NOT NULL)"""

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
    head = rng.choice(BINS) if MODE == "bin_luhn" else "4"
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
        self.cur = self.cn.cursor(); self.cur.execute(CREATE)
    def reset(self): self.cur.execute("TRUNCATE TABLE token_vault")
    def tokenize(self, pan):
        h = hmac.new(self.hk, pan.encode(), hashlib.sha256).hexdigest()
        self.cur.execute("SELECT token FROM token_vault WHERE pan_hmac=%s", (h,))
        r = self.cur.fetchone()
        if r: return r[0]
        while True:
            tok = "".join(secrets.choice("0123456789") for _ in range(16))
            n = secrets.token_bytes(12)
            ct = n + self.aes.encrypt(n, pan.encode(), None)
            try:
                self.cur.execute("INSERT INTO token_vault(token,pan_hmac,pan_enc,status) "
                                "VALUES(%s,%s,%s,'active')", (tok, h, ct))
                return tok
            except mysql.IntegrityError:
                continue
    def detokenize(self, tok):
        self.cur.execute("SELECT pan_enc FROM token_vault WHERE token=%s", (tok,))
        b = self.cur.fetchone()[0]
        return self.aes.decrypt(b[:12], b[12:], None).decode()
    def close(self): self.cur.close(); self.cn.close()

def pct(s, p): return s[min(len(s) - 1, int(p * (len(s) - 1)))]

def bench_once(seed, vault):
    rng = random.Random(seed)
    pans = [make_pan(rng) for _ in range(N_RECORDS)]
    fpe = Fpe(rng.randbytes(32)); vault.reset()
    for p in pans[:50]: fpe.encrypt(p); vault.tokenize(p)   # warm-up
    lat = {k: [] for k in ["fpe_tok", "fpe_det", "vault_tok", "vault_det"]}
    rev = fmt = True
    for pan in pans:
        t0 = time.perf_counter(); tf = fpe.encrypt(pan); t1 = time.perf_counter()
        lat["fpe_tok"].append((t1 - t0) * 1000)
        t0 = time.perf_counter(); bf = fpe.decrypt(tf); t1 = time.perf_counter()
        lat["fpe_det"].append((t1 - t0) * 1000)
        rev &= (bf == pan)
        fmt &= (len(tf) == 16 and tf.isdigit() and tf[:BIN_LEN] == pan[:BIN_LEN] and luhn_valid(tf))
        t0 = time.perf_counter(); tv = vault.tokenize(pan); t1 = time.perf_counter()
        lat["vault_tok"].append((t1 - t0) * 1000)
        t0 = time.perf_counter(); bv = vault.detokenize(tv); t1 = time.perf_counter()
        lat["vault_det"].append((t1 - t0) * 1000)
        rev &= (bv == pan)
    out = {"seed": seed, "rev_full": rev, "fmt_full": fmt}
    for k, v in lat.items():
        s = sorted(v)
        out[k + "_mean"] = statistics.mean(v); out[k + "_p95"] = pct(s, .95); out[k + "_p99"] = pct(s, .99)
    return out

vault = MySQLVault(secrets.token_bytes(32), secrets.token_bytes(32))
runs = [bench_once(SEED_BASE + i, vault) for i in range(N_RUNS)]
vault.cur.execute("SELECT VERSION()"); ver = vault.cur.fetchone()[0]; vault.close()
print(f"MODE={MODE} N={N_RECORDS} runs={N_RUNS} MySQL={ver}")
for k in ["fpe_tok_mean", "vault_tok_mean", "fpe_det_mean", "vault_det_mean",
        "fpe_tok_p95", "vault_tok_p95", "fpe_tok_p99", "vault_tok_p99"]:
    vals = [r[k] for r in runs]; m = statistics.mean(vals)
    ci = 1.96 * statistics.stdev(vals) / len(vals) ** .5
    print(f"{k:16s} {m:.4f} +/- {ci:.4f} ms (95% CI)")
print("rev_full:", all(r["rev_full"] for r in runs), " fmt_full:", all(r["fmt_full"] for r in runs))
with open("results_v3.csv", "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=runs[0].keys()); w.writeheader(); w.writerows(runs)
json.dump({"python": sys.version, "platform": platform.platform(), "mysql": ver,
        "mode": MODE, "n": N_RECORDS, "runs": N_RUNS}, open("env_v3.json", "w"), indent=2)
print("saved results_v3.csv + env_v3.json")