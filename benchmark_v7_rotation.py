# benchmark_v7_rotation.py — Key Rotation Cost: FPE vs Vault (Fixed)
import time, random, statistics, csv, json, sys, hmac, hashlib, secrets
import fpr_ff1
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import mysql.connector as mysql

N_RECORDS = 10000
BIN_LEN = 6
DB = dict(host="127.0.0.1", port=3306, user="bench",
        password="benchpass", database="tokenization_bench")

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

class FpeTokenizer:
    def __init__(self, key):
        self.key = key
        self.pay = 16 - BIN_LEN - 1
    def encrypt(self, pan):
        h, b = pan[:BIN_LEN], pan[BIN_LEN:BIN_LEN + self.pay]
        c = fpr_ff1.FF1(self.key, 10, alphabet="0123456789", tweak=b"")
        e = c.encrypt(b)
        return h + e + luhn_check_digit(h + e)
    def decrypt(self, tok):
        h, e = tok[:BIN_LEN], tok[BIN_LEN:BIN_LEN + self.pay]
        c = fpr_ff1.FF1(self.key, 10, alphabet="0123456789", tweak=b"")
        b = c.decrypt(e)
        return h + b + luhn_check_digit(h + b)

class MySQLVault:
    def __init__(self, aes_key, hmac_key):
        self.aes, self.hk = AESGCM(aes_key), hmac_key
        self.cn = mysql.connect(**DB); self.cn.autocommit = True
        self.cur = self.cn.cursor()
    def reset(self): 
        self.cur.execute("TRUNCATE TABLE token_vault")
    def tokenize(self, pan):
        h = hmac.new(self.hk, pan.encode(), hashlib.sha256).hexdigest()
        self.cur.execute("SELECT token FROM token_vault WHERE pan_hmac=%s", (h,))
        r = self.cur.fetchone()
        if r: return r[0]
        tok = "".join(secrets.choice("0123456789") for _ in range(16))
        n = secrets.token_bytes(12)
        ct = n + self.aes.encrypt(n, pan.encode(), None)
        self.cur.execute("INSERT INTO token_vault(token,pan_hmac,pan_enc,status) "
                        "VALUES(%s,%s,%s,'active')", (tok, h, ct))
        return tok
    def detokenize(self, tok):
        self.cur.execute("SELECT pan_enc FROM token_vault WHERE token=%s", (tok,))
        b = self.cur.fetchone()[0]
        return self.aes.decrypt(b[:12], b[12:], None).decode()
    def re_encrypt_all(self, new_aes_key):
        """Re-encrypt all PANs with new key (simulates key rotation)"""
        new_aes = AESGCM(new_aes_key)
        self.cur.execute("SELECT token, pan_enc FROM token_vault")
        rows = self.cur.fetchall()
        t0 = time.perf_counter()
        for tok, old_ct in rows:
            # 1. Decrypt with OLD key (self.aes)
            pan = self.aes.decrypt(old_ct[:12], old_ct[12:], None).decode()
            # 2. Encrypt with NEW key
            n = secrets.token_bytes(12)
            new_ct = n + new_aes.encrypt(n, pan.encode(), None)
            # 3. Update DB (Token stays the same!)
            self.cur.execute("UPDATE token_vault SET pan_enc=%s WHERE token=%s", (new_ct, tok))
        return time.perf_counter() - t0
    def close(self): self.cur.close(); self.cn.close()

def measure_fpe_rotation(pans, old_key, new_key):
    """FPE rotation: re-tokenize all PANs with new key (all tokens change!)"""
    fpe_old = FpeTokenizer(old_key)
    fpe_new = FpeTokenizer(new_key)
    # Tokenize with old key
    tokens_old = [fpe_old.encrypt(pan) for pan in pans]
    # Decrypt with old key
    pans_decrypted = [fpe_old.decrypt(tok) for tok in tokens_old]
    # Re-encrypt with new key (THIS IS THE ROTATION COST)
    t0 = time.perf_counter()
    tokens_new = [fpe_new.encrypt(pan) for pan in pans_decrypted]
    rotation_time = time.perf_counter() - t0
    return rotation_time, tokens_new

if __name__ == "__main__":
    # Setup
    rng = random.Random(20261126)
    pans = [make_pan(rng) for _ in range(N_RECORDS)]
    old_key = rng.randbytes(32)
    new_key = rng.randbytes(32)

    # FPE Rotation
    print(f"Measuring FPE key rotation on {N_RECORDS} records...")
    fpe_time, fpe_tokens_new = measure_fpe_rotation(pans, old_key, new_key)

    # Vault Rotation
    print(f"Measuring Vault key rotation on {N_RECORDS} records...")
    vault = MySQLVault(old_key, rng.randbytes(32))
    
    # IMPORTANT: Reset table to ensure clean state with current old_key
    vault.reset() 
    
    # Initial tokenization
    for pan in pans: vault.tokenize(pan)
        
    # Rotation: re-encrypt PANs with new key (tokens stay the same!)
    vault_time = vault.re_encrypt_all(new_key)
    vault.close()

    # Results
    print(f"\n{'='*60}")
    print(f"Key Rotation Cost Comparison (N={N_RECORDS})")
    print(f"{'='*60}")
    print(f"FPE Rotation Time:   {fpe_time*1000:.2f} ms ({fpe_time:.4f} s)")
    print(f"Vault Rotation Time: {vault_time*1000:.2f} ms ({vault_time:.4f} s)")
    print(f"Ratio (FPE/Vault):   {fpe_time/vault_time:.2f}x")
    print(f"\nKey Insight:")
    print(f"- FPE: All {N_RECORDS} tokens CHANGED (breaks external references)")
    print(f"- Vault: All {N_RECORDS} tokens STAY THE SAME (zero downtime)")
    print(f"{'='*60}")

    with open("results_v7.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["system", "time_ms", "tokens_changed"])
        w.writeheader()
        w.writerow({"system": "FPE", "time_ms": fpe_time*1000, "tokens_changed": N_RECORDS})
        w.writerow({"system": "Vault", "time_ms": vault_time*1000, "tokens_changed": 0})
    print("saved results_v7.csv")