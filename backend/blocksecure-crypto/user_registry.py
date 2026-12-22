"""
User registry + role-based authorization (sender authentication support).
Maps user_id -> role + public key. Only PUBLIC keys are stored here.
In the integrated system the same mapping is enforced by Fabric identities;
this module is the application-level check.
"""
import json
from pathlib import Path

import blocksecure_crypto as bc

PERMISSIONS = {
    "admin":   {"send", "receive", "verify", "manage"},
    "user":    {"send", "receive", "verify"},
    "auditor": {"verify"},          # read-only role
}


class Registry:
    def __init__(self, path: str = "users.json"):
        self.path = Path(path)
        self.users = json.loads(self.path.read_text()) if self.path.exists() else {}

    def _save(self):
        self.path.write_text(json.dumps(self.users, indent=2))

    def register(self, user_id: str, role: str, public_key) -> None:
        if role not in PERMISSIONS:
            raise ValueError(f"unknown role: {role}")
        self.users[user_id] = {"role": role, "active": True,
                               "publicKey": bc.public_key_to_pem(public_key)}
        self._save()

    def revoke(self, user_id: str) -> None:
        if user_id in self.users:
            self.users[user_id]["active"] = False
            self._save()

    def is_active(self, user_id: str) -> bool:
        return bool(self.users.get(user_id, {}).get("active"))

    def get_public_key(self, user_id: str):
        u = self.users.get(user_id)
        return bc.public_key_from_pem(u["publicKey"]) if u else None

    def can(self, user_id: str, action: str) -> bool:
        u = self.users.get(user_id)
        return bool(u and u["active"] and action in PERMISSIONS[u["role"]])