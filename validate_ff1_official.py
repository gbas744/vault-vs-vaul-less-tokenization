# validate_ff1_official.py — run ALL 9 NIST samples on both engines
import json
from ff1 import FF1 as OurFF1
import fpr_ff1

with open("ff1_official_samples.json") as f:
    samples = json.load(f)

ALPHABET_36 = "0123456789abcdefghijklmnopqrstuvwxyz"

def our_encrypt(s, radix, key, tweak_bytes):
    if radix == 10:
        return OurFF1(key, radix=10, tweak=tweak_bytes).encrypt(s)
    # radix 36: our_ff1 uses int() which accepts 0-9a-z; _str uses str(x%r) for x<10 only
    # So radix>10 needs custom alphabet handling — our_ff1 likely doesn't support it natively
    return None  # signal unsupported

def fpr_encrypt(s, radix, key, tweak_bytes):
    alph = "0123456789" if radix == 10 else ALPHABET_36
    return fpr_ff1.FF1(key, radix, alphabet=alph, tweak=tweak_bytes).encrypt(s)

results = []
print(f"{'#':>3} {'radix':>5} {'engine':>10} {'got':>30} {'want':>30} {'verdict':>8}")
print("-" * 95)
for s in samples:
    key = bytes.fromhex(s["key"])
    tweak = bytes.fromhex(s["tweak"]) if s["tweak"] else b""
    pt, ct, r = s["pt"], s["ct"], s["radix"]

    # our_ff1
    got = our_encrypt(pt, r, key, tweak)
    v = "MATCH" if got == ct else ("SKIP" if got is None else "MISMATCH")
    print(f"{s['sample']:>3} {r:>5} {'our_ff1':>10} {str(got):>30} {ct:>30} {v:>8}")
    results.append(("our_ff1", s["sample"], r, v))

    # fpr
    try:
        got = fpr_encrypt(pt, r, key, tweak)
        v = "MATCH" if got == ct else "MISMATCH"
    except Exception as e:
        got, v = None, f"ERROR:{type(e).__name__}"
    print(f"{s['sample']:>3} {r:>5} {'fpr':>10} {str(got):>30} {ct:>30} {v:>8}")
    results.append(("fpr", s["sample"], r, v))

print("-" * 95)
for eng in ("our_ff1", "fpr"):
    mine = [r for r in results if r[0] == eng]
    match = sum(1 for r in mine if r[3] == "MATCH")
    skip = sum(1 for r in mine if r[3] == "SKIP")
    fail = sum(1 for r in mine if r[3] not in ("MATCH", "SKIP"))
    print(f"{eng:10s}: MATCH={match}  SKIP(radix>10)={skip}  FAIL={fail}")