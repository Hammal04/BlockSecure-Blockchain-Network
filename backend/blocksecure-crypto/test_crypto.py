"""
BlockSecure security test suite (Ayesha Ahmer).
Run:  python test_crypto.py
Writes: Security_Test_Report.md (results table + timing) for the project report.
"""
import os
import statistics
import tempfile
import time
from datetime import datetime, timedelta, timezone

from cryptography.exceptions import InvalidTag

import blocksecure_crypto as bc
from blocksecure_security import ReplayGuard, verify_received, verify_submission
from user_registry import Registry

# ---- setup: registry with users of different roles ----
tmp = tempfile.mkdtemp()
reg = Registry(os.path.join(tmp, "users.json"))
keys = {}
for uid, role in [("alice", "user"), ("bob", "user"), ("admin", "admin"), ("auditor", "auditor")]:
    keys[uid] = bc.generate_keypair()
    reg.register(uid, role, keys[uid][1])
mallory_priv, mallory_pub = bc.generate_keypair()   # NOT registered
guard = ReplayGuard()

data = b"Quarterly report v1 - confidential"
h = bc.hash_data(data)

def new_signed(sender="alice", receiver="bob", signer=None, **kw):
    rec = bc.make_record(sender, receiver, h, **kw)
    return rec, bc.sign_record((signer or keys[sender][0]), rec)

rows = []
def case(tc, desc, expected, actual):
    ok = expected == actual
    rows.append((tc, desc, expected, actual, "PASS" if ok else "FAIL"))
    print(f"[{'PASS' if ok else 'FAIL'}] {tc}: {desc}")

# ---- Integrity ----
rec, sig = new_signed()
r = verify_submission(reg, guard, rec, sig, data)
case("TC1", "Valid record, original data", "VALID", r["status"])

r = verify_received(reg, "bob", rec, sig, data)
case("TC2", "Receiver verifies original data", "VALID", r["status"])

r = verify_received(reg, "bob", rec, sig, b"Quarterly report v2 - confidential")
case("TC3", "Data modified after sending", "TAMPERED", r["status"].split(":")[0])

h2 = bc.hash_data(b"Quarterly report v2 - confidential")
case("TC4", "Avalanche: 1-char change alters hash (>30/64 hex digits)", True,
     sum(a != b for a, b in zip(h, h2)) > 30)

with tempfile.NamedTemporaryFile(delete=False) as f:
    f.write(b"A" * 100000)
fh1 = bc.hash_file(f.name)
with open(f.name, "r+b") as g:
    g.seek(5000); g.write(b"B")
case("TC5", "File with one byte flipped gives different hash", True, fh1 != bc.hash_file(f.name))

# ---- Signature / authentication ----
rec, _ = new_signed()
forged = bc.sign_record(mallory_priv, rec)
case("TC6", "Attacker signs record claiming to be alice", "FORGED",
     verify_submission(reg, ReplayGuard(), rec, forged, data)["status"].split(":")[0])

rec, sig = new_signed()
rec["receiverID"] = "admin"          # redirect record to someone else
case("TC7", "Record field altered after signing (receiver changed)", "FORGED",
     verify_submission(reg, ReplayGuard(), rec, sig, data)["status"].split(":")[0])

rec, sig = new_signed()
case("TC8", "Corrupted signature string", False,
     bc.verify_record_signature(keys["alice"][1], rec, "AAAA"))

# ---- Unauthorized operations ----
rec, sig = new_signed(sender="mallory", signer=mallory_priv)
case("TC9", "Unregistered user tries to send", "UNAUTHORIZED",
     verify_submission(reg, ReplayGuard(), rec, sig, data)["status"].split(":")[0])

keys["auditor"] = keys["auditor"]
rec, sig = new_signed(sender="auditor")
case("TC10", "Auditor (read-only role) tries to send", "UNAUTHORIZED",
     verify_submission(reg, ReplayGuard(), rec, sig, data)["status"].split(":")[0])

reg.revoke("bob")
rec, sig = new_signed(sender="alice", receiver="bob")
case("TC11", "Send to revoked user", "UNAUTHORIZED",
     verify_submission(reg, ReplayGuard(), rec, sig, data)["status"].split(":")[0])
reg.register("bob", "user", keys["bob"][1])   # restore

case("TC12", "Auditor may verify but not send", (True, False),
     (reg.can("auditor", "verify"), reg.can("auditor", "send")))

# ---- Replay protection ----
g2 = ReplayGuard()
rec, sig = new_signed()
verify_submission(reg, g2, rec, sig, data)
case("TC13", "Same record submitted twice (replay)", "REPLAY",
     verify_submission(reg, g2, rec, sig, data)["status"].split(":")[0])

old = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
rec, sig = new_signed(timestamp=old)
case("TC14", "Record with old timestamp (1 hour)", "REPLAY",
     verify_submission(reg, ReplayGuard(), rec, sig, data)["status"].split(":")[0])

# ---- Confidentiality (optional AES-256-GCM via ECDH) ----
bundle = bc.encrypt_for(keys["alice"][0], keys["bob"][1], data)
case("TC15", "Encrypted message decrypts for intended receiver", data,
     bc.decrypt_from(keys["bob"][0], keys["alice"][1], bundle))
try:
    bc.decrypt_from(mallory_priv, keys["alice"][1], bundle); res = "decrypted"
except InvalidTag:
    res = "rejected"
case("TC16", "Wrong key cannot decrypt", "rejected", res)
bundle["ciphertext"] = bundle["ciphertext"][:-4] + ("AAAA" if not bundle["ciphertext"].endswith("AAAA") else "BBBB")
try:
    bc.decrypt_from(keys["bob"][0], keys["alice"][1], bundle); res = "decrypted"
except InvalidTag:
    res = "rejected"
case("TC17", "Ciphertext modified in transit is rejected", "rejected", res)

# ---- Timing (useful for Farah's performance section) ----
def timeit(fn, n=200):
    t = []
    for _ in range(n):
        s = time.perf_counter(); fn(); t.append((time.perf_counter() - s) * 1000)
    return statistics.mean(t)

rec, sig = new_signed()
mb = os.urandom(1024 * 1024)
timing = [
    ("SHA-256 hash of 1 MB", timeit(lambda: bc.hash_data(mb), 50)),
    ("ECDSA sign record", timeit(lambda: bc.sign_record(keys["alice"][0], rec))),
    ("ECDSA verify record", timeit(lambda: bc.verify_record_signature(keys["alice"][1], rec, sig))),
    ("AES-GCM encrypt 1 MB", timeit(lambda: bc.encrypt_for(keys["alice"][0], keys["bob"][1], mb), 20)),
]

passed = sum(r[4] == "PASS" for r in rows)
print(f"\n{passed}/{len(rows)} tests passed")
for n, ms in timing:
    print(f"  {n}: {ms:.3f} ms")

with open("Security_Test_Report.md", "w") as f:
    f.write("# BlockSecure - Security Test Results\n\n")
    f.write(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M')}  |  Result: **{passed}/{len(rows)} passed**\n\n")
    f.write("| ID | Test case | Expected | Actual | Result |\n|---|---|---|---|---|\n")
    for tc, d, e, a, s in rows:
        f.write(f"| {tc} | {d} | {str(e)[:40]} | {str(a)[:40]} | {s} |\n")
    f.write("\n## Cryptographic operation timing (average)\n\n| Operation | Time (ms) |\n|---|---|\n")
    for n, ms in timing:
        f.write(f"| {n} | {ms:.3f} |\n")