"""
Generate key pairs and register users.
Usage:  python keygen.py alice:user bob:user admin:admin auditor:auditor
Private keys -> keys/<id>_private.pem   (NEVER commit; see .gitignore)
Public keys  -> keys/<id>_public.pem + users.json registry
"""
import os
import sys

import blocksecure_crypto as bc
from user_registry import Registry

os.makedirs("keys", exist_ok=True)
reg = Registry("users.json")
for arg in sys.argv[1:] or ["alice:user", "bob:user", "admin:admin", "auditor:auditor"]:
    uid, role = arg.split(":")
    priv, pub = bc.generate_keypair()
    bc.save_private_key(priv, f"keys/{uid}_private.pem")
    bc.save_public_key(pub, f"keys/{uid}_public.pem")
    reg.register(uid, role, pub)
    print(f"created {uid} ({role})")