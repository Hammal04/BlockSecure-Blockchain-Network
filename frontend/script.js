// BlockSecure Option B: username/password accounts with a distinct Fabric
// enrollment identity and browser application-signing key for every account.
const API = (window.BLOCKSECURE_API_URL || "http://127.0.0.1:3000").replace(/\/$/, "");
const ALGO = "RSA-PKCS1V15-SHA256";
const PBKDF2_ITERATIONS = 310000;
const $ = (id) => document.getElementById(id);
const enc = (value) => new TextEncoder().encode(value);
const toB64 = (buffer) => btoa(String.fromCharCode(...new Uint8Array(buffer)));
const fromB64 = (value) => Uint8Array.from(atob(value), (character) => character.charCodeAt(0));
const normPem = (value) => value.replace(/\s/g, "");

let registerMode = false;
let activeUser = null;
let activeSigningKey = null;
let activeMessageEncryptionKey = null;
let activeMessageEncryptionPublicPem = null;
let userDirectory = [];

function setStatus(message, type = "") {
  const element = $("status");
  if (!element) return;
  element.textContent = message;
  element.className = "status " + type;
}

function storageKey(prefix, userId) {
  return "blocksecure:" + prefix + ":" + userId;
}

async function api(path, options = {}) {
  const headers = { ...(options.headers || {}) };
  if (options.body) headers["Content-Type"] = "application/json";
  const token = sessionStorage.getItem("bs_session_token");
  if (token && !path.startsWith("/api/auth/login") && !path.startsWith("/api/auth/register")) {
    headers.Authorization = "Bearer " + token;
  }
  const response = await fetch(API + path, { ...options, headers });
  const text = await response.text();
  let data;
  try { data = JSON.parse(text); } catch { data = text; }
  if (!response.ok) {
    const message = data && data.error ? data.error : "Request failed (" + response.status + ")";
    const error = new Error(message);
    error.status = response.status;
    throw error;
  }
  return data;
}

async function derivePasswordKey(password, salt) {
  const material = await crypto.subtle.importKey("raw", enc(password), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations: PBKDF2_ITERATIONS, hash: "SHA-256" },
    material,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

async function encryptPrivateJwk(privateJwk, password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await derivePasswordKey(password, salt);
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv }, key, enc(JSON.stringify(privateJwk)),
  );
  return {
    version: 1,
    kdf: "PBKDF2-SHA256",
    iterations: PBKDF2_ITERATIONS,
    cipher: "AES-256-GCM",
    salt: toB64(salt),
    iv: toB64(iv),
    ciphertext: toB64(ciphertext),
  };
}

async function decryptPrivateJwk(bundle, password) {
  if (!bundle || bundle.version !== 1 || bundle.kdf !== "PBKDF2-SHA256" || bundle.cipher !== "AES-256-GCM") {
    throw new Error("This account's encrypted private-key record is invalid.");
  }
  const salt = Uint8Array.from(atob(bundle.salt), (character) => character.charCodeAt(0));
  const iv = Uint8Array.from(atob(bundle.iv), (character) => character.charCodeAt(0));
  const ciphertext = Uint8Array.from(atob(bundle.ciphertext), (character) => character.charCodeAt(0));
  const key = await derivePasswordKey(password, salt);
  try {
    const plaintext = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, ciphertext);
    return JSON.parse(new TextDecoder().decode(plaintext));
  } catch {
    throw new Error("Your password could not unlock this account's signing key. Check your password or restore the encrypted key backup.");
  }
}

async function publicPemFromPrivateJwk(privateJwk) {
  const publicJwk = {
    kty: privateJwk.kty,
    n: privateJwk.n,
    e: privateJwk.e,
    alg: "RS256",
    ext: true,
    key_ops: ["verify"],
  };
  const publicKey = await crypto.subtle.importKey(
    "jwk", publicJwk,
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    true,
    ["verify"],
  );
  const spki = await crypto.subtle.exportKey("spki", publicKey);
  const lines = (toB64(spki).match(/.{1,64}/g) || []);
  return "-----BEGIN PUBLIC KEY-----\n" + lines.join("\n") + "\n-----END PUBLIC KEY-----";
}

async function importApplicationSigningKey(privateJwk) {
  activeSigningKey = await crypto.subtle.importKey(
    "jwk", privateJwk,
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["sign"],
  );
  // Session storage is cleared when the tab closes. The persistent copy is encrypted.
  sessionStorage.setItem("bs_active_private_jwk", JSON.stringify(privateJwk));
}

async function fingerprintPublicPem(pem) {
  const base64 = pem.replace(/-----[^-]+-----/g, "").replace(/\s/g, "");
  const der = Uint8Array.from(atob(base64), (character) => character.charCodeAt(0));
  const digest = await crypto.subtle.digest("SHA-256", der);
  return [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

async function createAccountSigningKey(password) {
  const pair = await crypto.subtle.generateKey(
    {
      name: "RSASSA-PKCS1-v1_5",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    },
    true,
    ["sign", "verify"],
  );
  const privateJwk = await crypto.subtle.exportKey("jwk", pair.privateKey);
  const publicPem = await publicPemFromPrivateJwk(privateJwk);
  const encryptedBundle = await encryptPrivateJwk(privateJwk, password);
  await importApplicationSigningKey(privateJwk);
  return { privateJwk, publicPem, encryptedBundle };
}

async function publicPemFromMessageEncryptionPrivateJwk(privateJwk) {
  const publicJwk = {
    kty: privateJwk.kty,
    n: privateJwk.n,
    e: privateJwk.e,
    alg: "RSA-OAEP-256",
    ext: true,
    key_ops: ["encrypt"],
  };
  const publicKey = await crypto.subtle.importKey(
    "jwk", publicJwk,
    { name: "RSA-OAEP", hash: "SHA-256" },
    true,
    ["encrypt"],
  );
  const spki = await crypto.subtle.exportKey("spki", publicKey);
  const lines = (toB64(spki).match(/.{1,64}/g) || []);
  return "-----BEGIN PUBLIC KEY-----\n" + lines.join("\n") + "\n-----END PUBLIC KEY-----";
}

async function importMessageEncryptionPrivateJwk(privateJwk) {
  activeMessageEncryptionKey = await crypto.subtle.importKey(
    "jwk", privateJwk,
    { name: "RSA-OAEP", hash: "SHA-256" },
    false,
    ["decrypt"],
  );
  sessionStorage.setItem("bs_active_message_encryption_private_jwk", JSON.stringify(privateJwk));
}

async function createMessageEncryptionKey(password) {
  const pair = await crypto.subtle.generateKey(
    {
      name: "RSA-OAEP",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    },
    true,
    ["encrypt", "decrypt"],
  );
  const privateJwk = await crypto.subtle.exportKey("jwk", pair.privateKey);
  const publicKeyPem = await publicPemFromMessageEncryptionPrivateJwk(privateJwk);
  const backup = await encryptPrivateJwk(privateJwk, password);
  await importMessageEncryptionPrivateJwk(privateJwk);
  return { privateJwk, publicKeyPem, backup };
}

async function ensureMessageEncryptionKey(password) {
  const localBundleValue = localStorage.getItem(storageKey("message-encryption-private-key-encrypted", activeUser.id));
  const localPublicPem = localStorage.getItem(storageKey("message-encryption-public-key", activeUser.id));
  let remote = null;
  try {
    remote = await api("/api/account/message-encryption-key");
  } catch (error) {
    if (error.status !== 404) throw error;
  }

  const candidates = [];
  const candidateErrors = [];
  if (localBundleValue) {
    try {
      candidates.push({ source: "this browser", bundle: JSON.parse(localBundleValue), expectedPem: localPublicPem });
    } catch {
      candidateErrors.push("this browser has an unreadable encrypted message-key backup");
    }
  }
  if (remote?.backup) {
    candidates.push({
      source: "account backup",
      bundle: remote.backup,
      expectedFingerprint: remote.publicKeySha256 || null,
    });
  }

  let selected = null;
  for (const candidate of candidates) {
    try {
      const privateJwk = await decryptPrivateJwk(candidate.bundle, password);
      const publicKeyPem = await publicPemFromMessageEncryptionPrivateJwk(privateJwk);
      const fingerprint = await fingerprintPublicPem(publicKeyPem);
      if (candidate.expectedPem && normPem(candidate.expectedPem) !== normPem(publicKeyPem)) {
        throw new Error("The browser's saved message-encryption public key does not match its private key.");
      }
      if (candidate.expectedFingerprint && candidate.expectedFingerprint.toLowerCase() !== fingerprint) {
        throw new Error("The account backup fingerprint does not match its encrypted private key.");
      }
      if (remote?.publicKeySha256 && remote.publicKeySha256.toLowerCase() !== fingerprint) {
        candidateErrors.push(candidate.source + " does not match the message-encryption key registered to this account");
        continue;
      }
      if (remote?.publicKeyPem && normPem(remote.publicKeyPem) !== normPem(publicKeyPem)) {
        candidateErrors.push(candidate.source + " does not match the message-encryption key registered to this account");
        continue;
      }
      selected = { bundle: candidate.bundle, privateJwk, publicKeyPem, fingerprint };
      break;
    } catch (error) {
      candidateErrors.push(candidate.source + ": " + error.message);
    }
  }

  if (!selected && remote?.publicKeyPem) {
    throw new Error(
      "This account already has a message-encryption key, but its encrypted private-key backup could not be unlocked. Restore the original backup; the key will not be replaced automatically."
      + (candidateErrors.length ? " " + candidateErrors.join("; ") : ""),
    );
  }
  if (!selected && candidates.length > 0) {
    throw new Error("An encrypted message-encryption key backup exists but could not be unlocked. Check the account password or restore a valid backup.");
  }

  if (!selected) {
    setStatus("Creating your private message-encryption key...");
    const created = await createMessageEncryptionKey(password);
    selected = {
      bundle: created.backup,
      privateJwk: created.privateJwk,
      publicKeyPem: created.publicKeyPem,
      fingerprint: await fingerprintPublicPem(created.publicKeyPem),
    };
  } else {
    await importMessageEncryptionPrivateJwk(selected.privateJwk);
  }

  activeMessageEncryptionPublicPem = selected.publicKeyPem;
  localStorage.setItem(storageKey("message-encryption-private-key-encrypted", activeUser.id), JSON.stringify(selected.bundle));
  localStorage.setItem(storageKey("message-encryption-public-key", activeUser.id), selected.publicKeyPem);

  if (!remote || !remote.backup) {
    setStatus("Registering your message-encryption public key...");
    const challenge = [
      "BlockSecure message-encryption-key registration v1",
      activeUser.id,
      selected.fingerprint,
    ].join("\n");
    const proofSignature = await sign(challenge);
    await api("/api/account/message-encryption-key", {
      method: "PUT",
      body: JSON.stringify({
        publicKeyPem: selected.publicKeyPem,
        publicKeySha256: selected.fingerprint,
        proofSignature,
        backup: selected.bundle,
      }),
    });
  }
}

async function importMessageEncryptionPublicKey(publicKeyPem) {
  const base64 = publicKeyPem.replace(/-----[^-]+-----/g, "").replace(/\s/g, "");
  const der = fromB64(base64);
  return crypto.subtle.importKey(
    "spki", der,
    { name: "RSA-OAEP", hash: "SHA-256" },
    false,
    ["encrypt"],
  );
}

async function encryptMessageDelivery(text, recipient) {
  if (!activeMessageEncryptionPublicPem) throw new Error("Your message-encryption key is not unlocked. Log in again.");
  if (!recipient?.messageEncryptionPublicKeyPem) {
    throw new Error("The recipient must log in once to set up secure message delivery.");
  }
  const aesKey = await crypto.subtle.generateKey(
    { name: "AES-GCM", length: 256 },
    true,
    ["encrypt", "decrypt"],
  );
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, aesKey, enc(text));
  const rawAesKey = await crypto.subtle.exportKey("raw", aesKey);
  const recipients = new Map([
    [activeUser.id, activeMessageEncryptionPublicPem],
    [recipient.id, recipient.messageEncryptionPublicKeyPem],
  ]);
  const wrappedKeys = {};
  for (const [userId, publicKeyPem] of recipients) {
    const publicKey = await importMessageEncryptionPublicKey(publicKeyPem);
    const wrappedKey = await crypto.subtle.encrypt({ name: "RSA-OAEP" }, publicKey, rawAesKey);
    wrappedKeys[userId] = toB64(wrappedKey);
  }
  return {
    version: 1,
    algorithm: "RSA-OAEP-256+A256GCM",
    iv: toB64(iv),
    ciphertext: toB64(ciphertext),
    wrappedKeys,
  };
}

async function decryptMessageDelivery(delivery) {
  if (!delivery || delivery.version !== 1 || delivery.algorithm !== "RSA-OAEP-256+A256GCM") {
    throw new Error("Encrypted message content is unavailable.");
  }
  if (!activeMessageEncryptionKey) throw new Error("Unlock your message-encryption key by logging in again.");
  const wrappedKey = delivery.wrappedKeys?.[activeUser.id];
  if (!wrappedKey) throw new Error("This message was not encrypted for the active account.");
  const rawAesKey = await crypto.subtle.decrypt(
    { name: "RSA-OAEP" },
    activeMessageEncryptionKey,
    fromB64(wrappedKey),
  );
  const aesKey = await crypto.subtle.importKey("raw", rawAesKey, { name: "AES-GCM" }, false, ["decrypt"]);
  const plaintext = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: fromB64(delivery.iv) },
    aesKey,
    fromB64(delivery.ciphertext),
  );
  return new TextDecoder().decode(plaintext);
}

async function sign(text) {
  if (!activeSigningKey) {
    const saved = sessionStorage.getItem("bs_active_private_jwk");
    if (!saved) throw new Error("Unlock your signing key by logging in again.");
    await importApplicationSigningKey(JSON.parse(saved));
  }
  return toB64(await crypto.subtle.sign("RSASSA-PKCS1-v1_5", activeSigningKey, enc(text)));
}

async function sha256Hex(text) {
  const digest = await crypto.subtle.digest("SHA-256", enc(text));
  return [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

function storeSession(token, user) {
  sessionStorage.setItem("bs_session_token", token);
  sessionStorage.setItem("bs_active_user", JSON.stringify(user));
  activeUser = user;
}

async function ensureApplicationKey(password) {
  const localBundleValue = localStorage.getItem(storageKey("private-key-encrypted", activeUser.id));
  const localPublicPem = localStorage.getItem(storageKey("public-key", activeUser.id));

  let remoteBackup = null;
  try {
    remoteBackup = await api("/api/account/signing-key-backup");
  } catch (error) {
    if (error.status !== 404) throw error;
  }

  let registered = null;
  try {
    registered = await api("/api/signing-key");
  } catch (error) {
    if (error.status !== 404) throw error;
  }

  const candidates = [];
  let candidateErrors = [];
  if (localBundleValue) {
    try {
      candidates.push({ source: "this browser", bundle: JSON.parse(localBundleValue), expectedPem: localPublicPem });
    } catch {
      candidateErrors.push("this browser has an unreadable encrypted key backup");
    }
  }
  if (remoteBackup?.backup) {
    candidates.push({
      source: "account backup",
      bundle: remoteBackup.backup,
      expectedFingerprint: remoteBackup.publicKeySha256 || null,
    });
  }

  let selected = null;
  for (const candidate of candidates) {
    try {
      const privateJwk = await decryptPrivateJwk(candidate.bundle, password);
      const publicPem = await publicPemFromPrivateJwk(privateJwk);
      const fingerprint = await fingerprintPublicPem(publicPem);
      if (candidate.expectedPem && normPem(candidate.expectedPem) !== normPem(publicPem)) {
        throw new Error("The browser's saved public key does not match its encrypted private key.");
      }
      if (candidate.expectedFingerprint && candidate.expectedFingerprint.toLowerCase() !== fingerprint) {
        throw new Error("The account backup fingerprint does not match its encrypted private key.");
      }
      if (registered && (
        fingerprint !== registered.publicKeySha256
        || normPem(registered.publicKeyPem) !== normPem(publicPem)
      )) {
        candidateErrors.push(candidate.source + " does not match the key registered on Fabric");
        continue;
      }
      selected = { ...candidate, privateJwk, publicPem, fingerprint };
      break;
    } catch (error) {
      candidateErrors.push(candidate.source + ": " + error.message);
    }
  }

  if (!selected && registered) {
    throw new Error(
      "A signing key is already registered for this Fabric account, but neither available encrypted backup matches it. Restore the original encrypted browser/account backup. The ledger key will not be replaced automatically."
      + (candidateErrors.length ? " " + candidateErrors.join("; ") : ""),
    );
  }

  if (!selected && candidates.length > 0 && !registered) {
    throw new Error("An encrypted signing-key backup exists but could not be unlocked. Check your password or restore a valid backup.");
  }

  if (!selected) {
    setStatus("Creating a unique application signing key for this account...");
    const created = await createAccountSigningKey(password);
    selected = {
      bundle: created.encryptedBundle,
      privateJwk: created.privateJwk,
      publicPem: created.publicPem,
      fingerprint: await fingerprintPublicPem(created.publicPem),
    };
  } else {
    await importApplicationSigningKey(selected.privateJwk);
  }

  localStorage.setItem(storageKey("private-key-encrypted", activeUser.id), JSON.stringify(selected.bundle));
  localStorage.setItem(storageKey("public-key", activeUser.id), selected.publicPem);

  if (!registered) {
    setStatus("Registering your unique signing key on Hyperledger Fabric...");
    const challengeResponse = await api("/api/signing-key/challenge", {
      method: "POST",
      body: JSON.stringify({ publicKeyPem: selected.publicPem, signatureAlgorithm: ALGO }),
    });
    const challenge = challengeResponse.challenge;
    if (typeof challenge !== "string" || !challenge) throw new Error("Fabric returned an invalid signing-key challenge.");
    const proofSignature = await sign(challenge);
    await api("/api/signing-key", {
      method: "POST",
      body: JSON.stringify({
        publicKeyPem: selected.publicPem,
        signatureAlgorithm: ALGO,
        proofSignature,
      }),
    });
  }

  // Upload only the password-encrypted bundle. The API checks its fingerprint
  // against the ledger before storing it, and never sees the plaintext JWK.
  await api("/api/account/signing-key-backup", {
    method: "PUT",
    body: JSON.stringify({
      backup: selected.bundle,
      publicKeySha256: selected.fingerprint,
    }),
  });
}

async function finishLogin(data, password) {
  storeSession(data.token, data.user);
  await ensureApplicationKey(password);
  await ensureMessageEncryptionKey(password);
  location.href = "dashboard.html";
}

async function login() {
  const username = $("username").value.trim();
  const password = $("password").value;
  if (!username || !password) return setStatus("Enter your username and password.", "error");
  $("loginBtn").disabled = true;
  try {
    setStatus("Authenticating your account...");
    const data = await api("/api/auth/login", {
      method: "POST",
      body: JSON.stringify({ username, password }),
    });
    await finishLogin(data, password);
  } catch (error) {
    setStatus(error.message, "error");
    $("loginBtn").disabled = false;
  }
}

async function register() {
  const username = $("username").value.trim();
  const password = $("password").value;
  const confirmation = $("confirmPassword").value;
  if (!username || !password) return setStatus("Enter a username and password.", "error");
  if (password !== confirmation) return setStatus("The passwords do not match.", "error");
  if (password.length < 12) return setStatus("Use a password with at least 12 characters.", "error");
  $("registerBtn").disabled = true;
  try {
    setStatus("Creating your account and provisioning an individual Fabric identity...");
    const data = await api("/api/auth/register", {
      method: "POST",
      body: JSON.stringify({ username, password }),
    });
    await finishLogin(data, password);
  } catch (error) {
    setStatus(error.message, "error");
    $("registerBtn").disabled = false;
  }
}

function toggleMode() {
  registerMode = !registerMode;
  $("confirmPasswordWrap").hidden = !registerMode;
  $("loginBtn").hidden = registerMode;
  $("registerBtn").hidden = !registerMode;
  $("toggleModeBtn").textContent = registerMode ? "Already have an account? Log in" : "New to BlockSecure? Create an account";
  $("password").autocomplete = registerMode ? "new-password" : "current-password";
  setStatus("");
}

function currentTextsKey() {
  return storageKey("message-texts", activeUser.id);
}

function getTexts() {
  return JSON.parse(localStorage.getItem(currentTextsKey()) || "{}");
}

function saveText(messageId, text) {
  localStorage.setItem(currentTextsKey(), JSON.stringify({ ...getTexts(), [messageId]: text }));
}

async function loadUsers() {
  const users = await api("/api/users");
  userDirectory = users;
  const select = $("receiver");
  select.textContent = "";
  const placeholder = document.createElement("option");
  placeholder.value = "";
  placeholder.textContent = "Choose a recipient";
  select.append(placeholder);
  users.filter((user) => user.id !== activeUser.id).forEach((user) => {
    const option = document.createElement("option");
    option.value = user.id;
    option.textContent = user.username;
    select.append(option);
  });
  if (select.options.length === 1) {
    const option = document.createElement("option");
    option.disabled = true;
    option.value = "";
    option.textContent = "No other accounts registered yet";
    select.append(option);
  }
}

async function sendMessage() {
  const receiver = $("receiver").value;
  const text = $("text").value.trim();
  if (!receiver || !text) return setStatus("Choose a recipient and enter a message.", "error");
  $("sendBtn").disabled = true;
  try {
    const messageId = "msg-" + crypto.randomUUID();
    const recipient = userDirectory.find((user) => user.id === receiver);
    if (!recipient) throw new Error("The selected recipient account is unavailable.");
    const delivery = await encryptMessageDelivery(text, recipient);
    const messageHash = await sha256Hex(text);
    const signature = await sign(text);
    await api("/api/messages", {
      method: "POST",
      body: JSON.stringify({ messageId, receiver, messageHash, signature, delivery }),
    });
    $("text").value = "";
    setStatus("Encrypted message delivered; its signed integrity proof was committed to Hyperledger Fabric.", "ok");
    await loadMessages();
  } catch (error) {
    setStatus("Send failed: " + error.message, "error");
  } finally {
    $("sendBtn").disabled = false;
  }
}

function displayNameForSender(sender) {
  const user = userDirectory.find((entry) => entry.fabricIdentityId === sender);
  return user ? user.username : sender;
}

async function renderMessages(records) {
  const box = $("messages");
  box.textContent = "";
  if (!records.length) {
    box.textContent = "No messages for this account yet.";
    return;
  }
  const localTexts = getTexts();
  const namesById = new Map(userDirectory.map((user) => [user.id, user.username]));
  for (const record of records) {
    const item = document.createElement("article");
    item.className = "msg";
    const meta = document.createElement("div");
    meta.className = "meta";
    meta.textContent = "From " + displayNameForSender(record.sender) + " to " + (namesById.get(record.receiver) || "unknown account") + " · " + record.messageId;
    const body = document.createElement("div");
    body.className = "body";
    if (record.delivery) {
      try {
        body.textContent = await decryptMessageDelivery(record.delivery);
      } catch {
        body.textContent = "Encrypted message is unavailable on this device. Check that you are logged into the intended account and have its original key backup.";
      }
    } else {
      body.textContent = localTexts[record.messageId]
        ?? "This is an older message. Its encrypted delivery content was not saved by the previous version; only its digest and signature metadata remain on the ledger.";
    }
    const hash = document.createElement("div");
    hash.className = "hash";
    hash.textContent = "SHA-256: " + record.messageHash;
    const verifyButton = document.createElement("button");
    verifyButton.className = "ghost";
    verifyButton.type = "button";
    verifyButton.textContent = "Verify";
    verifyButton.onclick = () => verifyMessage(record);
    item.append(meta, body, hash, verifyButton);
    box.append(item);
  }
}

async function loadMessages() {
  try {
    const records = await api("/api/messages");
    await renderMessages(Array.isArray(records) ? records : []);
  } catch (error) {
    setStatus("Could not load messages: " + error.message, "error");
  }
}

async function verifyMessage(record) {
  let message;
  if (record.delivery) {
    try {
      message = await decryptMessageDelivery(record.delivery);
    } catch (error) {
      setStatus("Cannot verify this encrypted message: " + error.message, "error");
      return;
    }
  } else {
    message = getTexts()[record.messageId];
  }
  if (message === undefined) message = prompt("Paste the original message text to verify this older message's SHA-256 digest:");
  if (message === null || message === undefined) return;
  try {
    const hash = await sha256Hex(message);
    const result = await api("/api/messages/" + encodeURIComponent(record.messageId) + "/verify?hash=" + hash);
    setStatus(result.valid ? "Verification successful: the message digest matches the ledger." : "Verification failed: the digest does not match.", result.valid ? "ok" : "error");
  } catch (error) {
    setStatus("Verification failed: " + error.message, "error");
  }
}

function logout() {
  sessionStorage.removeItem("bs_session_token");
  sessionStorage.removeItem("bs_active_user");
  sessionStorage.removeItem("bs_active_private_jwk");
  sessionStorage.removeItem("bs_active_message_encryption_private_jwk");
  activeSigningKey = null;
  activeMessageEncryptionKey = null;
  activeMessageEncryptionPublicPem = null;
  activeUser = null;
  location.href = "index.html";
}

async function startDashboard() {
  const token = sessionStorage.getItem("bs_session_token");
  const userJson = sessionStorage.getItem("bs_active_user");
  const privateJwkJson = sessionStorage.getItem("bs_active_private_jwk");
  const messageEncryptionPrivateJwkJson = sessionStorage.getItem("bs_active_message_encryption_private_jwk");
  if (!token || !userJson || !privateJwkJson || !messageEncryptionPrivateJwkJson) {
    location.href = "index.html";
    return;
  }
  try {
    activeUser = JSON.parse(userJson);
    await importApplicationSigningKey(JSON.parse(privateJwkJson));
    await importMessageEncryptionPrivateJwk(JSON.parse(messageEncryptionPrivateJwkJson));
    activeMessageEncryptionPublicPem = localStorage.getItem(storageKey("message-encryption-public-key", activeUser.id));
    $("who").textContent = activeUser.username;
    await api("/api/auth/me");
    await ensureMessageEncryptionKeyUnlocked();
    await loadUsers();
    await loadMessages();
    $("sendBtn").onclick = sendMessage;
    $("refreshBtn").onclick = loadMessages;
    $("logoutBtn").onclick = logout;
  } catch (error) {
    setStatus(error.message, "error");
    if (error.status === 401) logout();
  }
}

async function ensureMessageEncryptionKeyUnlocked() {
  if (activeMessageEncryptionPublicPem) return;
  const remote = await api("/api/account/message-encryption-key");
  if (!remote?.publicKeyPem || !remote?.publicKeySha256) {
    throw new Error("Your message-encryption key is not registered. Log in again to initialize secure messaging.");
  }
  const privateJwk = JSON.parse(sessionStorage.getItem("bs_active_message_encryption_private_jwk") || "null");
  if (!privateJwk) throw new Error("Unlock your message-encryption key by logging in again.");
  const publicKeyPem = await publicPemFromMessageEncryptionPrivateJwk(privateJwk);
  const fingerprint = await fingerprintPublicPem(publicKeyPem);
  if (fingerprint !== remote.publicKeySha256.toLowerCase() || normPem(publicKeyPem) !== normPem(remote.publicKeyPem)) {
    throw new Error("The active message-encryption private key does not match this account's registered public key.");
  }
  activeMessageEncryptionPublicPem = publicKeyPem;
}

if (document.body.dataset.page === "login") {
  $("loginBtn").onclick = login;
  $("registerBtn").onclick = register;
  $("toggleModeBtn").onclick = toggleMode;
  $("password").addEventListener("keydown", (event) => {
    if (event.key === "Enter") (registerMode ? register : login)();
  });
}

if (document.body.dataset.page === "dashboard") {
  startDashboard();
}
