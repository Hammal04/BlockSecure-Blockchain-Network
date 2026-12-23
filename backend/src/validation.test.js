import test from "node:test";
import assert from "node:assert/strict";
import {
  isValidMessageId,
  isValidSha256,
  isValidBase64,
  validateMessageDelivery,
  validateMessageEncryptionKeyRegistration,
  validateRecordMessage,
  validateSigningKeyChallenge,
  validateSigningKeyRegistration,
  validateEncryptedSigningKeyBackup,
} from "./validation.js";

const publicKeyPem = "-----BEGIN PUBLIC KEY-----\nYWJj\n-----END PUBLIC KEY-----";

test("validates message identifiers", () => {
  assert.equal(isValidMessageId("message_01-v2"), true);
  assert.equal(isValidMessageId("../private"), false);
  assert.equal(isValidMessageId(""), false);
});

test("validates SHA-256 hex digests", () => {
  assert.equal(isValidSha256("a".repeat(64)), true);
  assert.equal(isValidSha256("g".repeat(64)), false);
  assert.equal(isValidSha256("a".repeat(63)), false);
});

test("validates Base64 signatures", () => {
  assert.equal(isValidBase64(Buffer.from("signature").toString("base64")), true);
  assert.equal(isValidBase64("not base64!"), false);
});

test("validates password-encrypted application signing-key backups", () => {
  const backup = {
    version: 1,
    kdf: "PBKDF2-SHA256",
    iterations: 310000,
    cipher: "AES-256-GCM",
    salt: Buffer.alloc(16, 1).toString("base64"),
    iv: Buffer.alloc(12, 2).toString("base64"),
    ciphertext: Buffer.alloc(64, 3).toString("base64"),
  };
  assert.deepEqual(validateEncryptedSigningKeyBackup(backup), []);
  assert.notDeepEqual(validateEncryptedSigningKeyBackup({ ...backup, iterations: 1 }), []);
  assert.notDeepEqual(validateEncryptedSigningKeyBackup({ ...backup, iv: "bad" }), []);
});

const validDelivery = {
  version: 1,
  algorithm: "RSA-OAEP-256+A256GCM",
  iv: Buffer.alloc(12, 1).toString("base64"),
  ciphertext: Buffer.alloc(17, 2).toString("base64"),
  wrappedKeys: {
    "sender-01": Buffer.alloc(256, 3).toString("base64"),
    "receiver-01": Buffer.alloc(256, 4).toString("base64"),
  },
};

test("validates encrypted message delivery for exactly the sender and recipient", () => {
  assert.deepEqual(validateMessageDelivery(validDelivery, ["sender-01", "receiver-01"]), []);
  assert.notDeepEqual(validateMessageDelivery(validDelivery, ["sender-01", "other-user"]), []);
  assert.notDeepEqual(validateMessageDelivery({ ...validDelivery, iv: "bad" }), []);
});

test("accepts a valid encrypted RecordMessage request", () => {
  const errors = validateRecordMessage({
    messageId: "message_01",
    receiver: "receiver-01",
    messageHash: "a".repeat(64),
    signature: Buffer.from("signature").toString("base64"),
    delivery: validDelivery,
  }, ["sender-01", "receiver-01"]);
  assert.deepEqual(errors, []);
});

test("rejects invalid RecordMessage input", () => {
  const errors = validateRecordMessage({
    messageId: "../bad",
    receiver: "",
    messageHash: "invalid",
    signature: "???",
  });
  assert.equal(errors.length, 5);
});

test("validates a password-encrypted message-encryption key registration", () => {
  const backup = {
    version: 1,
    kdf: "PBKDF2-SHA256",
    iterations: 310000,
    cipher: "AES-256-GCM",
    salt: Buffer.alloc(16, 1).toString("base64"),
    iv: Buffer.alloc(12, 2).toString("base64"),
    ciphertext: Buffer.alloc(64, 3).toString("base64"),
  };
  assert.deepEqual(validateMessageEncryptionKeyRegistration({
    publicKeyPem,
    publicKeySha256: "a".repeat(64),
    proofSignature: Buffer.from("proof").toString("base64"),
    backup,
  }), []);
});

test("validates signing-key challenge requests", () => {
  assert.deepEqual(validateSigningKeyChallenge({
    publicKeyPem,
    signatureAlgorithm: "ECDSA-SHA256",
  }), []);
});

test("validates signing-key proof-of-possession requests", () => {
  assert.deepEqual(validateSigningKeyRegistration({
    publicKeyPem,
    signatureAlgorithm: "ECDSA-SHA256",
    proofSignature: Buffer.from("proof").toString("base64"),
  }), []);
  assert.equal(validateSigningKeyRegistration({
    publicKeyPem,
    signatureAlgorithm: "MD5",
    proofSignature: "invalid",
  }).length, 2);
});
