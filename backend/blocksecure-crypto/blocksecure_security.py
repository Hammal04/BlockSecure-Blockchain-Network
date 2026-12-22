"""
Security pipeline: ties together authentication, authorization,
signature check, replay protection and integrity check.
Every result is a dict with ok (bool) and status (str) so Seema's UI
and Hammal's backend can show/log it directly.
"""
from datetime import datetime, timezone

import blocksecure_crypto as bc

MAX_AGE_SECONDS = 300  # reject records older than 5 minutes (replay window)


class ReplayGuard:
    """Remembers nonces already accepted. (Fabric would also reject duplicate IDs.)"""
    def __init__(self):
        self.seen = set()

    def check_and_store(self, nonce: str) -> bool:
        if nonce in self.seen:
            return False
        self.seen.add(nonce)
        return True


def _fail(status, **extra):
    return {"ok": False, "status": status, **extra}


def verify_submission(registry, guard, record: dict, signature: str,
                      data: bytes | None = None, check_replay: bool = True,
                      now: datetime | None = None) -> dict:
    """Sender-side submission check, run BEFORE writing to the ledger."""
    sender, receiver = record["senderID"], record["receiverID"]

    if sender not in registry.users or not registry.is_active(sender):
        return _fail("UNAUTHORIZED: sender not registered or revoked")
    if not registry.can(sender, "send"):
        return _fail("UNAUTHORIZED: role not permitted to send")
    if receiver not in registry.users or not registry.is_active(receiver):
        return _fail("UNAUTHORIZED: receiver not registered or revoked")

    if not bc.verify_record_signature(registry.get_public_key(sender), record, signature):
        return _fail("FORGED: signature invalid for claimed sender")

    if check_replay:
        now = now or datetime.now(timezone.utc)
        age = (now - datetime.fromisoformat(record["timestamp"])).total_seconds()
        if age > MAX_AGE_SECONDS or age < -60:
            return _fail("REPLAY: timestamp outside allowed window")
        if not guard.check_and_store(record["nonce"]):
            return _fail("REPLAY: nonce already used")

    if data is not None and not bc.verify_integrity(data, record["fileHash"]):
        return _fail("TAMPERED: data hash does not match record")

    return {"ok": True, "status": "VALID"}


def verify_received(registry, verifier_id: str, record: dict, signature: str,
                    data: bytes) -> dict:
    """Receiver-side / verification-page check against the ledger record."""
    if not registry.can(verifier_id, "verify"):
        return _fail("UNAUTHORIZED: verifier not allowed")
    return verify_submission(registry, None, record, signature, data, check_replay=False)