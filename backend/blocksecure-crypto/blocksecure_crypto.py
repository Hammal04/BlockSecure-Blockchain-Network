"""
BlockSecure - Cryptography & Security module (Ayesha Ahmer)
- SHA-256 hashing of messages/files
- ECDSA (P-256) key generation, signing, verification
- Integrity check: recomputed hash vs. hash stored on the ledger
"""
import base64
import hashlib
import hmac
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec


# ---------- Hashing ----------
def hash_data(data: bytes) -> str:
    """Return the SHA-256 hash (hex) of raw bytes."""
    return hashlib.sha256(data).hexdigest()


def hash_text(text: str) -> str:
    return hash_data(text.encode("utf-8"))


def hash_file(path: str, chunk_size: int = 65536) -> str:
    """Hash a file in chunks so large documents don't fill memory."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(chunk_size):
            h.update(chunk)
    return h.hexdigest()


# ---------- Keys ----------
def generate_keypair():
    private_key = ec.generate_private_key(ec.SECP256R1())
    return private_key, private_key.public_key()


def save_private_key(private_key, path: str, password: bytes | None = None):
    enc = (serialization.BestAvailableEncryption(password)
           if password else serialization.NoEncryption())
    Path(path).write_bytes(private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8, enc))


def save_public_key(public_key, path: str):
    Path(path).write_bytes(public_key.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo))


def load_private_key(path: str, password: bytes | None = None):
    return serialization.load_pem_private_key(Path(path).read_bytes(), password)


def load_public_key(path: str):
    return serialization.load_pem_public_key(Path(path).read_bytes())


# ---------- Signatures ----------
def sign(private_key, data_hash: str) -> str:
    """Sign a hash string; return base64 signature."""
    sig = private_key.sign(data_hash.encode(), ec.ECDSA(hashes.SHA256()))
    return base64.b64encode(sig).decode()


def verify_signature(public_key, data_hash: str, signature_b64: str) -> bool:
    """True only if the signature is valid for this hash and this key."""
    try:
        public_key.verify(base64.b64decode(signature_b64),
                          data_hash.encode(), ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError):
        return False


# ---------- Integrity check ----------
def verify_integrity(data: bytes, ledger_hash: str) -> bool:
    """Recompute hash of received data and compare with the ledger's hash."""
    return hmac.compare_digest(hash_data(data), ledger_hash)


def full_verify(data: bytes, ledger_hash: str, signature_b64: str, sender_public_key) -> dict:
    """Complete receiver-side check used by the backend/verify page."""
    integrity = verify_integrity(data, ledger_hash)
    sig_ok = verify_signature(sender_public_key, ledger_hash, signature_b64)
    if integrity and sig_ok:
        status = "VALID"
    elif not integrity:
        status = "TAMPERED: data hash does not match ledger"
    else:
        status = "FORGED: signature invalid for claimed sender"
    return {"integrity_ok": integrity, "signature_ok": sig_ok, "status": status}


# =====================================================================
# Part 2: Full signed record, replay protection fields, optional encryption
# =====================================================================
import json
import os
from datetime import datetime, timezone

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def public_key_to_pem(public_key) -> str:
    return public_key.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def public_key_from_pem(pem: str):
    return serialization.load_pem_public_key(pem.encode())


def canonical(record: dict) -> bytes:
    """Deterministic JSON so signer and verifier hash identical bytes."""
    return json.dumps(record, sort_keys=True, separators=(",", ":")).encode()


def make_record(sender_id: str, receiver_id: str, file_hash: str,
                timestamp: str | None = None, nonce: str | None = None) -> dict:
    """The record that is signed and stored on the ledger (never the data itself)."""
    return {
        "senderID": sender_id,
        "receiverID": receiver_id,
        "fileHash": file_hash,
        "timestamp": timestamp or datetime.now(timezone.utc).isoformat(),
        "nonce": nonce or os.urandom(16).hex(),
    }


def sign_record(private_key, record: dict) -> str:
    """Sign the WHOLE record (sender, receiver, hash, time, nonce)."""
    sig = private_key.sign(canonical(record), ec.ECDSA(hashes.SHA256()))
    return base64.b64encode(sig).decode()


def verify_record_signature(public_key, record: dict, signature_b64: str) -> bool:
    try:
        public_key.verify(base64.b64decode(signature_b64),
                          canonical(record), ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError):
        return False


# ---------- Optional confidentiality: ECDH + HKDF + AES-256-GCM ----------
def _derive_key(private_key, peer_public_key) -> bytes:
    shared = private_key.exchange(ec.ECDH(), peer_public_key)
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                info=b"blocksecure-v1").derive(shared)


def encrypt_for(sender_private_key, receiver_public_key, plaintext: bytes) -> dict:
    key = _derive_key(sender_private_key, receiver_public_key)
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, plaintext, None)
    return {"nonce": base64.b64encode(nonce).decode(),
            "ciphertext": base64.b64encode(ct).decode()}


def decrypt_from(receiver_private_key, sender_public_key, bundle: dict) -> bytes:
    """Raises cryptography.exceptions.InvalidTag if tampered or wrong key."""
    key = _derive_key(receiver_private_key, sender_public_key)
    return AESGCM(key).decrypt(base64.b64decode(bundle["nonce"]),
                               base64.b64decode(bundle["ciphertext"]), None)