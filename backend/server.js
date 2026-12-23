import "dotenv/config";
import { createHash, createPublicKey, randomUUID, verify as verifySignature } from "node:crypto";
import express from "express";
import cors from "cors";
import helmet from "helmet";
import { connectFabric } from "./src/fabric.js";
import { provisionFabricIdentity } from "./src/fabric-ca.js";
import { UserStore } from "./src/user-store.js";
import { MessageStore } from "./src/message-store.js";
import {
  createSessionToken,
  decryptPrivateKey,
  encryptPrivateKey,
  hashPassword,
  validateSecurityConfiguration,
  verifyPassword,
  verifySessionToken,
} from "./src/security.js";
import {
  validateMessageEncryptionKeyRegistration,
  validateRecordMessage,
  validateSigningKeyChallenge,
  validateSigningKeyRegistration,
  validateEncryptedSigningKeyBackup,
} from "./src/validation.js";

const app = express();
const port = Number(process.env.PORT || 3000);
const host = process.env.HOST || "127.0.0.1";
const allowedOrigins = (process.env.CORS_ORIGIN || "http://localhost:5500,http://127.0.0.1:5500")
  .split(",").map((value) => value.trim()).filter(Boolean);

app.disable("x-powered-by");
app.use(helmet());
app.use(cors({
  origin(origin, callback) {
    if (!origin || allowedOrigins.includes(origin)) return callback(null, true);
    return callback(new Error("Origin is not allowed by CORS."));
  },
}));
app.use(express.json({ limit: "256kb", strict: true }));

const userStore = new UserStore();
const messageStore = new MessageStore();
const pendingUsernames = new Set();
const authWindows = new Map();

function decodeResult(result) {
  const text = Buffer.from(result).toString("utf8");
  if (text.length === 0) return null;
  try { return JSON.parse(text); } catch { return text; }
}

function publicUser(user) {
  return { id: user.id, username: user.username };
}

function authRateLimit(request, response, next) {
  const key = request.ip || request.socket.remoteAddress || "unknown";
  const now = Date.now();
  const window = authWindows.get(key);
  if (!window || now - window.startedAt > 60_000) {
    authWindows.set(key, { startedAt: now, count: 1 });
    return next();
  }
  window.count += 1;
  if (window.count > 12) return response.status(429).json({ error: "Too many account attempts. Try again in one minute." });
  return next();
}

function requireAuth(request, response, next) {
  const header = request.headers.authorization || "";
  const match = header.match(/^Bearer\s+(.+)$/i);
  const claims = match ? verifySessionToken(match[1]) : null;
  if (!claims) return response.status(401).json({ error: "Please log in again." });
  const user = userStore.getById(claims.sub);
  if (!user) return response.status(401).json({ error: "Account not found. Please register again." });
  request.user = user;
  return next();
}

async function withUserContract(user, operation) {
  const privateKeyPem = decryptPrivateKey(user.encryptedFabricPrivateKey);
  const connection = connectFabric({
    mspId: user.fabricMspId,
    certificatePem: user.fabricCertificatePem,
    privateKeyPem,
  });
  try {
    return await operation(connection.contract);
  } finally {
    connection.close();
  }
}

async function getIdentityForUser(user, contract) {
  const result = await contract.evaluateTransaction("GetMyIdentity");
  const identity = decodeResult(result);
  if (!identity?.sender || !identity?.senderMspId) {
    throw new Error("Fabric did not return the authenticated user identity.");
  }
  if (user.fabricIdentityId !== identity.sender) {
    await userStore.update({ ...user, fabricIdentityId: identity.sender });
    user.fabricIdentityId = identity.sender;
  }
  return identity;
}

app.get("/health", (_request, response) => {
  response.json({
    status: "ok",
    service: "blocksecure-api",
    channel: process.env.FABRIC_CHANNEL || "mychannel",
    chaincode: process.env.FABRIC_CHAINCODE || "blocksecure",
    authentication: "username-password",
    fabricIdentityMode: "one-enrolled-identity-per-user",
  });
});

// Account creation provisions an independent Fabric CA identity for each account.
app.post("/api/auth/register", authRateLimit, async (request, response) => {
  const username = typeof request.body?.username === "string" ? request.body.username.trim() : "";
  const normalizedUsername = username.toLowerCase();
  const password = request.body?.password;
  if (!/^[a-zA-Z0-9][a-zA-Z0-9._-]{2,31}$/.test(username)) {
    return response.status(400).json({ error: "Username must be 3-32 characters and use letters, numbers, dots, underscores, or hyphens." });
  }
  if (typeof password !== "string" || password.length < 12 || password.length > 128) {
    return response.status(400).json({ error: "Password must contain between 12 and 128 characters." });
  }
  if (userStore.getByUsername(normalizedUsername) || pendingUsernames.has(normalizedUsername)) {
    return response.status(409).json({ error: "That username is already registered." });
  }

  pendingUsernames.add(normalizedUsername);
  try {
    const fabricIdentity = await provisionFabricIdentity();
    const connection = connectFabric({
      mspId: fabricIdentity.mspId,
      certificatePem: fabricIdentity.certificatePem,
      privateKeyPem: fabricIdentity.privateKeyPem,
    });
    let fabricIdentityId;
    try {
      const identityResult = await connection.contract.evaluateTransaction("GetMyIdentity");
      fabricIdentityId = decodeResult(identityResult)?.sender;
    } finally {
      connection.close();
    }
    if (!fabricIdentityId) throw new Error("Fabric did not return the new enrollment identity.");

    const passwordRecord = await hashPassword(password);
    const user = {
      id: randomUUID(),
      username,
      normalizedUsername,
      passwordSalt: passwordRecord.salt,
      passwordHash: passwordRecord.hash,
      fabricEnrollmentId: fabricIdentity.enrollmentId,
      fabricMspId: fabricIdentity.mspId,
      fabricCertificatePem: fabricIdentity.certificatePem,
      encryptedFabricPrivateKey: encryptPrivateKey(fabricIdentity.privateKeyPem),
      fabricIdentityId,
      createdAt: new Date().toISOString(),
    };
    await userStore.create(user);
    return response.status(201).json({
      token: createSessionToken(user),
      user: publicUser(user),
      message: "Account created and a unique Fabric identity was enrolled.",
    });
  } catch (error) {
    if (error.code === "USERNAME_EXISTS") return response.status(409).json({ error: "That username is already registered." });
    console.error("Account registration failed:", String(error?.message || "Unknown error"));
    return response.status(503).json({ error: "Account provisioning failed. Check the Fabric CA setup and try again." });
  } finally {
    pendingUsernames.delete(normalizedUsername);
  }
});

app.post("/api/auth/login", authRateLimit, async (request, response) => {
  const username = typeof request.body?.username === "string" ? request.body.username.trim() : "";
  const password = request.body?.password;
  if (!username || typeof password !== "string") {
    return response.status(400).json({ error: "Username and password are required." });
  }
  const user = userStore.getByUsername(username);
  if (!user || !(await verifyPassword(password, user.passwordSalt, user.passwordHash))) {
    return response.status(401).json({ error: "Incorrect username or password." });
  }
  return response.json({ token: createSessionToken(user), user: publicUser(user) });
});

app.get("/api/auth/me", requireAuth, async (request, response) => {
  try {
    const identity = await withUserContract(request.user, (contract) => getIdentityForUser(request.user, contract));
    return response.json({ user: publicUser(request.user), fabricIdentity: identity });
  } catch (error) {
    console.error("Authenticated identity lookup failed:", String(error?.message || ""));
    return response.status(502).json({ error: "Unable to verify the authenticated Fabric identity." });
  }
});

app.get("/api/users", requireAuth, (_request, response) => {
  response.json(userStore.listPublic());
});

// The server stores only the browser's password-encrypted key backup. It
// cannot decrypt this bundle; the user password is never used as a server key.
app.get("/api/account/message-encryption-key", requireAuth, (request, response) => {
  const user = request.user;
  if (!user.messageEncryptionPublicKeyPem || !user.messageEncryptionPublicKeySha256) {
    return response.status(404).json({ error: "No message-encryption key is registered for this account yet." });
  }
  return response.json({
    publicKeyPem: user.messageEncryptionPublicKeyPem,
    publicKeySha256: user.messageEncryptionPublicKeySha256,
    backup: user.encryptedMessageEncryptionPrivateKeyBackup || null,
  });
});

function messageEncryptionKeyChallenge(userId, fingerprint) {
  return [
    "BlockSecure message-encryption-key registration v1",
    userId,
    fingerprint.toLowerCase(),
  ].join("\n");
}

app.put("/api/account/message-encryption-key", requireAuth, async (request, response) => {
  const errors = validateMessageEncryptionKeyRegistration(request.body);
  if (errors.length) return response.status(400).json({ error: "Invalid message-encryption key registration.", details: errors });

  let publicKey;
  let fingerprint;
  try {
    publicKey = createPublicKey(request.body.publicKeyPem);
    if (publicKey.asymmetricKeyType !== "rsa" || (publicKey.asymmetricKeyDetails?.modulusLength || 0) < 2048) {
      return response.status(400).json({ error: "Message-encryption keys must be RSA keys of at least 2048 bits." });
    }
    const der = publicKey.export({ type: "spki", format: "der" });
    fingerprint = createHash("sha256").update(der).digest("hex");
  } catch {
    return response.status(400).json({ error: "The message-encryption public key is invalid." });
  }

  if (fingerprint !== request.body.publicKeySha256.toLowerCase()) {
    return response.status(400).json({ error: "The public-key fingerprint does not match the submitted key." });
  }
  if (request.user.messageEncryptionPublicKeySha256
      && request.user.messageEncryptionPublicKeySha256 !== fingerprint) {
    return response.status(409).json({ error: "A message-encryption key is already registered. Key rotation is not supported by this prototype." });
  }

  try {
    const registered = await withUserContract(request.user, (contract) => contract.evaluateTransaction("GetSigningKey"));
    const signingKey = decodeResult(registered);
    if (!signingKey?.publicKeyPem || signingKey.signatureAlgorithm !== "RSA-PKCS1V15-SHA256") {
      return response.status(409).json({ error: "Register the account's RSA application signing key before its message-encryption key." });
    }
    const challenge = messageEncryptionKeyChallenge(request.user.id, fingerprint);
    const validProof = verifySignature(
      "sha256",
      Buffer.from(challenge, "utf8"),
      createPublicKey(signingKey.publicKeyPem),
      Buffer.from(request.body.proofSignature, "base64"),
    );
    if (!validProof) return response.status(403).json({ error: "Message-encryption key proof of possession failed." });

    await userStore.update({
      ...request.user,
      messageEncryptionPublicKeyPem: request.body.publicKeyPem.trim(),
      messageEncryptionPublicKeySha256: fingerprint,
      encryptedMessageEncryptionPrivateKeyBackup: request.body.backup,
      messageEncryptionKeyUpdatedAt: new Date().toISOString(),
    });
    return response.status(201).json({ message: "Message-encryption public key and encrypted private-key backup saved." });
  } catch (error) {
    console.error("Message-encryption key registration failed:", String(error?.message || ""));
    return response.status(502).json({ error: "Unable to register this account's message-encryption key." });
  }
});

app.get("/api/account/signing-key-backup", requireAuth, (request, response) => {
  if (!request.user.encryptedApplicationSigningKeyBackup) {
    return response.status(404).json({ error: "No encrypted application-key backup exists for this account." });
  }
  return response.json({
    backup: request.user.encryptedApplicationSigningKeyBackup,
    publicKeySha256: request.user.applicationPublicKeySha256,
  });
});

app.put("/api/account/signing-key-backup", requireAuth, async (request, response) => {
  const errors = validateEncryptedSigningKeyBackup(request.body?.backup);
  if (errors.length) return response.status(400).json({ error: "Invalid encrypted key backup.", details: errors });
  const fingerprint = request.body?.publicKeySha256;
  if (typeof fingerprint !== "string" || !/^[a-fA-F0-9]{64}$/.test(fingerprint)) {
    return response.status(400).json({ error: "publicKeySha256 must be a 64-character hexadecimal fingerprint." });
  }

  try {
    const registered = await withUserContract(request.user, (contract) => contract.evaluateTransaction("GetSigningKey"));
    const registeredKey = decodeResult(registered);
    if (registeredKey.publicKeySha256 !== fingerprint.toLowerCase()) {
      return response.status(409).json({ error: "The backup fingerprint does not match this account's registered Fabric signing key." });
    }
    const updated = {
      ...request.user,
      encryptedApplicationSigningKeyBackup: request.body.backup,
      applicationPublicKeySha256: fingerprint.toLowerCase(),
      applicationKeyBackupUpdatedAt: new Date().toISOString(),
    };
    await userStore.update(updated);
    return response.json({ message: "Encrypted signing-key backup saved for this account." });
  } catch (error) {
    const detail = String(error?.message || "");
    if (detail.includes("no signing key is registered")) {
      return response.status(409).json({ error: "Register this account's application signing key before backing it up." });
    }
    console.error("Encrypted signing-key backup update failed:", detail);
    return response.status(502).json({ error: "Unable to verify or save the encrypted signing-key backup." });
  }
});

// All signing-key operations use the Fabric identity belonging to the logged-in account.
app.post("/api/signing-key/challenge", requireAuth, async (request, response) => {
  const errors = validateSigningKeyChallenge(request.body);
  if (errors.length) return response.status(400).json({ error: "Invalid request", details: errors });
  try {
    const challenge = await withUserContract(request.user, (contract) => contract.evaluateTransaction(
      "GetSigningKeyChallenge",
      request.body.publicKeyPem,
      request.body.signatureAlgorithm.trim().toUpperCase(),
    ));
    return response.json({ challenge: decodeResult(challenge) });
  } catch (error) {
    console.error("Signing-key challenge failed:", String(error?.message || ""));
    return response.status(502).json({ error: "Unable to create a signing-key challenge for this account." });
  }
});

app.post("/api/signing-key", requireAuth, async (request, response) => {
  const errors = validateSigningKeyRegistration(request.body);
  if (errors.length) return response.status(400).json({ error: "Invalid request", details: errors });
  const { publicKeyPem, signatureAlgorithm, proofSignature } = request.body;
  try {
    await withUserContract(request.user, (contract) => contract.submitTransaction(
      "RegisterSigningKey",
      publicKeyPem,
      signatureAlgorithm.trim().toUpperCase(),
      proofSignature.trim(),
    ));
    return response.status(201).json({ message: "Signing key registered to this user's Fabric identity." });
  } catch (error) {
    const detail = String(error?.message || "");
    if (detail.includes("already registered")) {
      return response.status(409).json({ error: "A signing key is already registered for this account. Restore its encrypted browser key backup to continue." });
    }
    console.error("RegisterSigningKey transaction failed:", detail);
    return response.status(502).json({ error: "Signing-key registration failed." });
  }
});

app.get("/api/signing-key", requireAuth, async (request, response) => {
  try {
    const result = await withUserContract(request.user, (contract) => contract.evaluateTransaction("GetSigningKey"));
    return response.json(decodeResult(result));
  } catch (error) {
    const detail = String(error?.message || "");
    if (detail.includes("no signing key is registered")) {
      return response.status(404).json({ error: "No signing key is registered for this account yet." });
    }
    console.error("GetSigningKey query failed:", detail);
    return response.status(502).json({ error: "Unable to read this account's registered signing key." });
  }
});

app.post("/api/messages", requireAuth, async (request, response) => {
  const { messageId, receiver, messageHash, signature, delivery } = request.body || {};
  if (typeof receiver !== "string") return response.status(400).json({ error: "receiver is required." });
  const recipient = userStore.getById(receiver.trim());
  if (!recipient) return response.status(404).json({ error: "The selected recipient account does not exist." });
  if (!request.user.messageEncryptionPublicKeyPem || !recipient.messageEncryptionPublicKeyPem) {
    return response.status(409).json({ error: "Both sender and recipient must log in once after the secure-delivery update to register their message-encryption keys." });
  }
  const expectedWrappedKeyIds = [...new Set([request.user.id, recipient.id])];
  const errors = validateRecordMessage(request.body, expectedWrappedKeyIds);
  if (errors.length) return response.status(400).json({ error: "Invalid encrypted message delivery.", details: errors });

  const normalizedMessageId = messageId.trim();
  try {
    await messageStore.create({
      messageId: normalizedMessageId,
      senderUserId: request.user.id,
      receiverUserId: recipient.id,
      delivery,
      createdAt: new Date().toISOString(),
    });
    try {
      await withUserContract(request.user, (contract) => contract.submitTransaction(
        "RecordMessage", normalizedMessageId, recipient.id,
        messageHash.trim().toLowerCase(), signature.trim(),
      ));
    } catch (error) {
      await messageStore.delete(normalizedMessageId).catch((cleanupError) => {
        console.error("Failed to roll back pending encrypted message:", String(cleanupError?.message || ""));
      });
      throw error;
    }
    return response.status(201).json({
      message: "Encrypted message delivered and signed integrity metadata committed to Hyperledger Fabric.",
      messageId: normalizedMessageId,
    });
  } catch (error) {
    if (error.code === "MESSAGE_EXISTS" || String(error?.message || "").includes("already exists")) {
      return response.status(409).json({ error: "A message with this messageId already exists." });
    }
    if (String(error?.message || "").includes("no signing key is registered")) {
      return response.status(409).json({ error: "Register this account's signing key before sending messages." });
    }
    console.error("RecordMessage transaction failed:", String(error?.message || ""));
    return response.status(502).json({ error: "The message could not be committed and delivered." });
  }
});

app.get("/api/messages", requireAuth, async (request, response) => {
  try {
    const records = await withUserContract(request.user, async (contract) => {
      const identity = await getIdentityForUser(request.user, contract);
      const [sentResult, receivedResult] = await Promise.all([
        contract.evaluateTransaction("GetMessagesBySender", identity.sender),
        contract.evaluateTransaction("GetMessagesByReceiver", request.user.id),
      ]);
      const sent = decodeResult(sentResult) || [];
      const received = decodeResult(receivedResult) || [];
      const unique = new Map();
      for (const record of [...sent, ...received]) unique.set(record.messageId, record);
      return [...unique.values()]
        .sort((left, right) => left.createdAt.localeCompare(right.createdAt))
        .map((record) => ({
          ...record,
          delivery: messageStore.getDeliveryForUser(record.messageId, request.user.id),
        }));
    });
    return response.json(records);
  } catch (error) {
    console.error("Message query failed:", String(error?.message || ""));
    return response.status(502).json({ error: "Unable to query this account's message records." });
  }
});

app.get("/api/messages/:messageId", requireAuth, async (request, response) => {
  try {
    const record = await withUserContract(request.user, async (contract) => {
      const identity = await getIdentityForUser(request.user, contract);
      const result = await contract.evaluateTransaction("ReadMessage", request.params.messageId);
      const value = decodeResult(result);
      if (value.sender !== identity.sender && value.receiver !== request.user.id) {
        const error = new Error("Message not found.");
        error.code = "NOT_FOUND";
        throw error;
      }
      return value;
    });
    return response.json({
      ...record,
      delivery: messageStore.getDeliveryForUser(record.messageId, request.user.id),
    });
  } catch (error) {
    if (error.code === "NOT_FOUND" || String(error?.message || "").includes("does not exist")) {
      return response.status(404).json({ error: "Message record not found." });
    }
    console.error("ReadMessage query failed:", String(error?.message || ""));
    return response.status(502).json({ error: "Unable to read this message record." });
  }
});

app.get("/api/messages/:messageId/verify", requireAuth, async (request, response) => {
  const submittedHash = request.query.hash;
  if (typeof submittedHash !== "string" || !/^[a-fA-F0-9]{64}$/.test(submittedHash)) {
    return response.status(400).json({ error: "Supply hash as a 64-character SHA-256 hex digest." });
  }
  try {
    const valid = await withUserContract(request.user, async (contract) => {
      const identity = await getIdentityForUser(request.user, contract);
      const read = await contract.evaluateTransaction("ReadMessage", request.params.messageId);
      const record = decodeResult(read);
      if (record.sender !== identity.sender && record.receiver !== request.user.id) {
        const error = new Error("Message not found.");
        error.code = "NOT_FOUND";
        throw error;
      }
      const result = await contract.evaluateTransaction("VerifyMessageHash", request.params.messageId, submittedHash.toLowerCase());
      return decodeResult(result) === true;
    });
    return response.json({ messageId: request.params.messageId, valid });
  } catch (error) {
    if (error.code === "NOT_FOUND" || String(error?.message || "").includes("does not exist")) {
      return response.status(404).json({ error: "Message record not found." });
    }
    console.error("VerifyMessageHash query failed:", String(error?.message || ""));
    return response.status(502).json({ error: "Unable to verify the message hash." });
  }
});

app.use((error, _request, response, _next) => {
  if (error?.type === "entity.parse.failed") return response.status(400).json({ error: "Request body contains invalid JSON." });
  if (error?.type === "entity.too.large") return response.status(413).json({ error: "Request body is too large." });
  console.error("Unhandled API error:", String(error?.message || error));
  return response.status(500).json({ error: "Internal server error." });
});

let server;
try {
  validateSecurityConfiguration();
  await Promise.all([userStore.initialize(), messageStore.initialize()]);
  server = app.listen(port, host, () => {
    console.log("BlockSecure multi-user API listening on http://" + host + ":" + port);
  });
} catch (error) {
  console.error("Unable to start BlockSecure API:", error.message);
  process.exitCode = 1;
}

function shutdown() {
  server?.close();
}
process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);
