# benchmark_v4_concurrency.py — real parallel load (no GIL), Windows-safe
import time, os, sys, json, csv, random, secrets, statistics, hmac, hashlib, platform
from multiprocessing import Pool, cpu_count
import fpr_ff1
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import mysql.connector as mysql
try:
    import psutil
except ImportError:
    psutil = None

MODE, BIN_LEN = "bin_luhn", 6
BINS = ["424242", "411111", "510510", "550000"]
DB = dict(host="127.0.0.1", port=3306, user="bench",
        password="benchpass", database="tokenization_bench")
REQ_PER_LEVEL, SEED = 4500, 20261126
LEVELS = [p for p in [1, 2, 4, 8, 12] if p <= cpu_count()] or [1]

def luhn_check_digit(d15):
    t = 0
    for i, c in enumerate(reversed(d15)):
        d = int(c)
        if i % 2 == 0: d *= 2; d = d - 9 if d > 9 else d
        t += d
    return str((10 - t % 10) % 10)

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

W = {}
def init_worker(aes_key, hmac_key, fpe_key):
    W["fpe"] = Fpe(fpe_key); W["aes"] = AESGCM(aes_key); W["hk"] = hmac_key
    W["cn"] = mysql.connect(**DB); W["cn"].autocommit = True
    W["cur"] = W["cn"].cursor()

def do_fpe(pan):
    f = W["fpe"]
    t0 = time.perf_counter(); tok = f.encrypt(pan); t1 = time.perf_counter()
    t2 = time.perf_counter(); back = f.decrypt(tok); t3 = time.perf_counter()
    return ((t1 - t0) * 1000, (t3 - t2) * 1000, back == pan)

def do_vault(pan):
    cur, aes = W["cur"], W["aes"]
    h = hmac.new(W["hk"], pan.encode(), hashlib.sha256).hexdigest()
    t0 = time.perf_counter()
    cur.execute("SELECT token FROM token_vault WHERE pan_hmac=%s", (h,))
    r = cur.fetchone()
    if r:
        tok = r[0]
    else:
        while True:
            tok = "".join(secrets.choice("0123456789") for _ in range(16))
            n = secrets.token_bytes(12); ct = n + aes.encrypt(n, pan.encode(), None)
            try:
                cur.execute("INSERT INTO token_vault(token,pan_hmac,pan_enc,status) "
                            "VALUES(%s,%s,%s,'active')", (tok, h, ct))
                break
            except mysql.IntegrityError:
                continue
    t1 = time.perf_counter()
    t2 = time.perf_counter()
    cur.execute("SELECT pan_enc FROM token_vault WHERE token=%s", (tok,))
    b = cur.fetchone()[0]; back = aes.decrypt(b[:12], b[12:], None).decode()
    t3 = time.perf_counter()
    return ((t1 - t0) * 1000, (t3 - t2) * 1000, back == pan)

def pct(s, p): return s[min(len(s) - 1, int(p * (len(s) - 1)))]

def summarize(rows, wall, n):
    tok = sorted(r[0] for r in rows); det = sorted(r[1] for r in rows)
    ok = sum(r[2] for r in rows) / n * 100
    return dict(tok_mean=statistics.mean(tok), tok_p95=pct(tok, .95), tok_p99=pct(tok, .99),
                det_mean=statistics.mean(det), success=ok, throughput=n / wall)

def run_level(P, pans, keys):
    if psutil: psutil.cpu_percent(interval=None)
    with Pool(P, initializer=init_worker, initargs=keys) as pool:
        t0 = time.perf_counter(); rf = pool.map(do_fpe, pans, chunksize=8); t1 = time.perf_counter()
        fpe_wall = t1 - t0
        cpu_f = psutil.cpu_percent(interval=None) if psutil else None
        cn = mysql.connect(**DB); cn.autocommit = True
        cu = cn.cursor(); cu.execute("TRUNCATE TABLE token_vault"); cu.close(); cn.close()
        t0 = time.perf_counter(); rv = pool.map(do_vault, pans, chunksize=8); t1 = time.perf_counter()
        vault_wall = t1 - t0
        cpu_v = psutil.cpu_percent(interval=None) if psutil else None
    return P, summarize(rf, fpe_wall, len(pans)), cpu_f, \
        summarize(rv, vault_wall, len(pans)), cpu_v

if __name__ == "__main__":
    rng = random.Random(SEED)
    pans = [make_pan(rng) for _ in range(REQ_PER_LEVEL)]
    keys = (secrets.token_bytes(32), secrets.token_bytes(32), secrets.token_bytes(32))
    print(f"cores={cpu_count()} levels={LEVELS} requests/level={REQ_PER_LEVEL}")
    out = []
    for P in LEVELS:
        p, sf, cf, sv, cv = run_level(P, pans, keys)
        print(f"P={p:2d} FPE  tok={sf['tok_mean']:.4f} p99={sf['tok_p99']:.4f} "
            f"ok={sf['success']:.1f}% thr={sf['throughput']:.0f}op/s cpu={cf}")
        print(f"P={p:2d} VAULT tok={sv['tok_mean']:.4f} p99={sv['tok_p99']:.4f} "
            f"ok={sv['success']:.1f}% thr={sv['throughput']:.0f}op/s cpu={cv}")
        out.append(dict(level=p, **{f"fpe_{k}": v for k, v in sf.items()}, fpe_cpu=cf,
                        **{f"vault_{k}": v for k, v in sv.items()}, vault_cpu=cv))
    with open("results_v4.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=out[0].keys()); w.writeheader(); w.writerows(out)
    json.dump({"python": sys.version, "platform": platform.platform(),
            "cores": cpu_count(), "levels": LEVELS}, open("env_v4.json", "w"), indent=2)
    print("saved results_v4.csv + env_v4.json")