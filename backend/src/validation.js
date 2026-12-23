export const SIGNATURE_ALGORITHMS = new Set([
  "ECDSA-SHA256",
  "RSA-PSS-SHA256",
  "RSA-PKCS1V15-SHA256",
  "ED25519",
]);

export function isValidMessageId(value) {
  return typeof value === "string" && /^[A-Za-z0-9._-]{1,128}$/.test(value.trim());
}

export function isValidSha256(value) {
  return typeof value === "string" && /^[a-fA-F0-9]{64}$/.test(value.trim());
}

export function isValidBase64(value) {
  if (typeof value !== "string" || value.length === 0 || value.length > 16384) {
    return false;
  }

  const normalized = value.trim();
  if (normalized.length === 0 || normalized.length % 4 !== 0) {
    return false;
  }

  return /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(normalized)
    && Buffer.from(normalized, "base64").length > 0;
}

export function isValidPublicKeyPEM(value) {
  return typeof value === "string"
    && value.length <= 16384
    && /-----BEGIN PUBLIC KEY-----[\s\S]+-----END PUBLIC KEY-----/.test(value.trim());
}

export function validateSigningKeyRegistration(body) {
  const errors = [];
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return ["Request body must be a JSON object."];
  }
  if (!isValidPublicKeyPEM(body.publicKeyPem)) {
    errors.push("publicKeyPem must be a PEM-encoded SubjectPublicKeyInfo public key.");
  }
  if (typeof body.signatureAlgorithm !== "string"
      || !SIGNATURE_ALGORITHMS.has(body.signatureAlgorithm.trim().toUpperCase())) {
    errors.push("signatureAlgorithm is not supported.");
  }
  if (!isValidBase64(body.proofSignature)) {
    errors.push("proofSignature must be valid Base64 data.");
  }
  return errors;
}

export function validateSigningKeyChallenge(body) {
  const errors = [];
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return ["Request body must be a JSON object."];
  }
  if (!isValidPublicKeyPEM(body.publicKeyPem)) {
    errors.push("publicKeyPem must be a PEM-encoded SubjectPublicKeyInfo public key.");
  }
  if (typeof body.signatureAlgorithm !== "string"
      || !SIGNATURE_ALGORITHMS.has(body.signatureAlgorithm.trim().toUpperCase())) {
    errors.push("signatureAlgorithm is not supported.");
  }
  return errors;
}

export function validateEncryptedSigningKeyBackup(backup) {
  if (!backup || typeof backup !== "object" || Array.isArray(backup)) return ["backup must be an object."];
  if (backup.version !== 1 || backup.kdf !== "PBKDF2-SHA256" || backup.cipher !== "AES-256-GCM") {
    return ["backup uses an unsupported encryption format."];
  }
  if (backup.iterations !== 310000) return ["backup uses an unsupported PBKDF2 work factor."];
  const base64 = (value) => typeof value === "string"
    && value.length > 0
    && value.length <= 24000
    && value.length % 4 === 0
    && /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value);
  if (!base64(backup.salt) || Buffer.from(backup.salt, "base64").length !== 16) {
    return ["backup salt must be a Base64-encoded 16-byte value."];
  }
  if (!base64(backup.iv) || Buffer.from(backup.iv, "base64").length !== 12) {
    return ["backup IV must be a Base64-encoded 12-byte value."];
  }
  if (!base64(backup.ciphertext) || Buffer.from(backup.ciphertext, "base64").length < 32) {
    return ["backup ciphertext is invalid."];
  }
  return [];
}

export function validateMessageEncryptionKeyRegistration(body) {
  const errors = [];
  if (!body || typeof body !== "object" || Array.isArray(body)) return ["Request body must be a JSON object."];
  if (!isValidPublicKeyPEM(body.publicKeyPem)) errors.push("publicKeyPem must be a PEM-encoded RSA public key.");
  if (!isValidSha256(body.publicKeySha256)) errors.push("publicKeySha256 must be a 64-character SHA-256 hexadecimal digest.");
  if (!isValidBase64(body.proofSignature)) errors.push("proofSignature must be valid Base64 data.");
  errors.push(...validateEncryptedSigningKeyBackup(body.backup));
  return errors;
}

function isBoundedBase64(value, maximumBytes, minimumBytes = 1) {
  if (typeof value !== "string" || value.length === 0 || value.length > Math.ceil(maximumBytes * 4 / 3) + 8) return false;
  const normalized = value.trim();
  if (!normalized || normalized.length % 4 !== 0
      || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(normalized)) return false;
  const decoded = Buffer.from(normalized, "base64");
  return decoded.length >= minimumBytes && decoded.length <= maximumBytes;
}

export function validateMessageDelivery(delivery, expectedUserIds = []) {
  const errors = [];
  if (!delivery || typeof delivery !== "object" || Array.isArray(delivery)) {
    return ["delivery must be an object containing encrypted message content."];
  }
  if (delivery.version !== 1 || delivery.algorithm !== "RSA-OAEP-256+A256GCM") {
    errors.push("delivery uses an unsupported encryption format.");
  }
  if (!isBoundedBase64(delivery.iv, 12, 12)) errors.push("delivery.iv must be a Base64-encoded 12-byte AES-GCM nonce.");
  if (!isBoundedBase64(delivery.ciphertext, 128 * 1024, 17)) {
    errors.push("delivery.ciphertext must be valid bounded Base64 AES-GCM ciphertext.");
  }
  if (!delivery.wrappedKeys || typeof delivery.wrappedKeys !== "object" || Array.isArray(delivery.wrappedKeys)) {
    errors.push("delivery.wrappedKeys must map account IDs to wrapped AES keys.");
  } else {
    const keys = Object.keys(delivery.wrappedKeys);
    if (expectedUserIds.length && (
      keys.length !== new Set(expectedUserIds).size
      || keys.some((id) => !expectedUserIds.includes(id))
      || expectedUserIds.some((id) => !Object.prototype.hasOwnProperty.call(delivery.wrappedKeys, id))
    )) errors.push("delivery.wrappedKeys must contain exactly the sender and recipient account IDs.");
    for (const id of keys) {
      if (!id || !isBoundedBase64(delivery.wrappedKeys[id], 512, 256)) {
        errors.push("Each wrapped AES key must be a Base64-encoded RSA ciphertext.");
        break;
      }
    }
  }
  return errors;
}

export function validateRecordMessage(body, expectedUserIds = []) {
  const errors = [];
  if (!body || typeof body !== "object" || Array.isArray(body)) return ["Request body must be a JSON object."];
  if (!isValidMessageId(body.messageId)) errors.push("messageId must be 1-128 letters, numbers, dots, underscores, or hyphens.");
  if (typeof body.receiver !== "string" || body.receiver.trim().length === 0 || body.receiver.length > 256) {
    errors.push("receiver is required and must be at most 256 characters.");
  }
  if (!isValidSha256(body.messageHash)) errors.push("messageHash must be a 64-character SHA-256 hexadecimal digest.");
  if (!isValidBase64(body.signature)) errors.push("signature must be valid Base64 data.");
  errors.push(...validateMessageDelivery(body.delivery, expectedUserIds));
  return errors;
}
