import {
  createCipheriv,
  createDecipheriv,
  createHmac,
  randomBytes,
  scrypt as scryptCallback,
  timingSafeEqual,
} from "node:crypto";
import { promisify } from "node:util";

const scrypt = promisify(scryptCallback);
const PASSWORD_COST = 32768;
const PASSWORD_BLOCK_SIZE = 8;
const PASSWORD_PARALLELIZATION = 1;
const PASSWORD_KEY_LENGTH = 64;
const TOKEN_LIFETIME_SECONDS = 8 * 60 * 60;

export function validateSecurityConfiguration() {
  const tokenSecret = process.env.BLOCKSECURE_JWT_SECRET || "";
  if (Buffer.byteLength(tokenSecret) < 32) {
    throw new Error("BLOCKSECURE_JWT_SECRET must contain at least 32 characters.");
  }
  const encryptionKey = Buffer.from(process.env.BLOCKSECURE_ENCRYPTION_KEY || "", "base64");
  if (encryptionKey.length !== 32) {
    throw new Error("BLOCKSECURE_ENCRYPTION_KEY must be a Base64-encoded 32-byte key.");
  }
}

export async function hashPassword(password) {
  const salt = randomBytes(16);
  const derived = await scrypt(password, salt, PASSWORD_KEY_LENGTH, {
    N: PASSWORD_COST,
    r: PASSWORD_BLOCK_SIZE,
    p: PASSWORD_PARALLELIZATION,
    maxmem: 128 * 1024 * 1024,
  });
  return { salt: salt.toString("base64"), hash: Buffer.from(derived).toString("base64") };
}

export async function verifyPassword(password, saltBase64, hashBase64) {
  try {
    const salt = Buffer.from(saltBase64, "base64");
    const expected = Buffer.from(hashBase64, "base64");
    if (salt.length !== 16 || expected.length !== PASSWORD_KEY_LENGTH) return false;
    const actual = Buffer.from(await scrypt(password, salt, PASSWORD_KEY_LENGTH, {
      N: PASSWORD_COST,
      r: PASSWORD_BLOCK_SIZE,
      p: PASSWORD_PARALLELIZATION,
      maxmem: 128 * 1024 * 1024,
    }));
    return timingSafeEqual(actual, expected);
  } catch {
    return false;
  }
}

function getEncryptionKey() {
  const key = Buffer.from(process.env.BLOCKSECURE_ENCRYPTION_KEY || "", "base64");
  if (key.length !== 32) throw new Error("The server encryption key is not configured correctly.");
  return key;
}

export function encryptPrivateKey(privateKeyPem) {
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", getEncryptionKey(), iv);
  const ciphertext = Buffer.concat([cipher.update(privateKeyPem, "utf8"), cipher.final()]);
  return {
    version: 1,
    algorithm: "aes-256-gcm",
    iv: iv.toString("base64"),
    tag: cipher.getAuthTag().toString("base64"),
    ciphertext: ciphertext.toString("base64"),
  };
}

export function decryptPrivateKey(envelope) {
  if (!envelope || envelope.version !== 1 || envelope.algorithm !== "aes-256-gcm") {
    throw new Error("Stored Fabric credential has an unsupported format.");
  }
  const decipher = createDecipheriv(
    "aes-256-gcm",
    getEncryptionKey(),
    Buffer.from(envelope.iv, "base64"),
  );
  decipher.setAuthTag(Buffer.from(envelope.tag, "base64"));
  return Buffer.concat([
    decipher.update(Buffer.from(envelope.ciphertext, "base64")),
    decipher.final(),
  ]).toString("utf8");
}

function tokenSecret() {
  const secret = process.env.BLOCKSECURE_JWT_SECRET || "";
  if (Buffer.byteLength(secret) < 32) throw new Error("Session signing secret is not configured.");
  return secret;
}

function encode(value) {
  return Buffer.from(JSON.stringify(value)).toString("base64url");
}

function sign(input) {
  return createHmac("sha256", tokenSecret()).update(input).digest("base64url");
}

export function createSessionToken(user) {
  const now = Math.floor(Date.now() / 1000);
  const header = encode({ alg: "HS256", typ: "JWT" });
  const payload = encode({
    sub: user.id,
    username: user.username,
    iat: now,
    exp: now + TOKEN_LIFETIME_SECONDS,
  });
  const input = header + "." + payload;
  return input + "." + sign(input);
}

export function verifySessionToken(token) {
  if (typeof token !== "string") return null;
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  const [headerPart, payloadPart, signaturePart] = parts;
  const input = headerPart + "." + payloadPart;
  const expected = Buffer.from(sign(input));
  const actual = Buffer.from(signaturePart);
  if (expected.length !== actual.length || !timingSafeEqual(expected, actual)) return null;

  try {
    const header = JSON.parse(Buffer.from(headerPart, "base64url").toString("utf8"));
    const payload = JSON.parse(Buffer.from(payloadPart, "base64url").toString("utf8"));
    const now = Math.floor(Date.now() / 1000);
    if (header.alg !== "HS256" || !payload.sub || !Number.isInteger(payload.exp) || payload.exp <= now) {
      return null;
    }
    return payload;
  } catch {
    return null;
  }
}

export const SESSION_TTL_SECONDS = TOKEN_LIFETIME_SECONDS;
