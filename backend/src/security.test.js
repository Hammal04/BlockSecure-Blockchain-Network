import test from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import {
  createSessionToken,
  decryptPrivateKey,
  encryptPrivateKey,
  hashPassword,
  verifyPassword,
  verifySessionToken,
} from "./security.js";

process.env.BLOCKSECURE_JWT_SECRET = randomBytes(48).toString("base64url");
process.env.BLOCKSECURE_ENCRYPTION_KEY = randomBytes(32).toString("base64");

test("password hashes verify only the correct password", async () => {
  const record = await hashPassword("long-correct-password-123");
  assert.equal(await verifyPassword("long-correct-password-123", record.salt, record.hash), true);
  assert.equal(await verifyPassword("wrong-password", record.salt, record.hash), false);
});

test("Fabric private-key envelope encrypts and decrypts with AES-GCM", () => {
  const pem = "-----BEGIN PRIVATE KEY-----\ntest-private-material\n-----END PRIVATE KEY-----";
  const encrypted = encryptPrivateKey(pem);
  assert.notEqual(encrypted.ciphertext, Buffer.from(pem).toString("base64"));
  assert.equal(decryptPrivateKey(encrypted), pem);
  const tampered = { ...encrypted, ciphertext: Buffer.from("tampered").toString("base64") };
  assert.throws(() => decryptPrivateKey(tampered));
});

test("session tokens identify the account and reject tampering", () => {
  const user = { id: "account-1", username: "alice" };
  const token = createSessionToken(user);
  const claims = verifySessionToken(token);
  assert.equal(claims.sub, user.id);
  assert.equal(claims.username, user.username);
  assert.equal(verifySessionToken(token + "tampered"), null);
  assert.equal(verifySessionToken("not-a-token"), null);
});
