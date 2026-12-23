import { execFile } from "node:child_process";
import fs from "node:fs/promises";
import path from "node:path";
import { promisify } from "node:util";
import { randomBytes } from "node:crypto";

const execFileAsync = promisify(execFile);

function requiredEnv(name) {
  const value = process.env[name];
  if (!value) throw new Error("Missing required environment variable: " + name);
  return value;
}

function resolvePath(value) {
  return path.resolve(process.cwd(), value);
}

function enrollmentUrl(enrollmentId, secret, caUrl) {
  const url = new URL(caUrl);

  // Fabric CA expects the CA base URL with HTTP Basic credentials. Build the
  // authority explicitly so WHATWG URL serialization cannot add a trailing
  // slash or retain an unexpected path/query from the configured base URL.
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    throw new Error("FABRIC_CA_URL must use HTTP or HTTPS.");
  }
  if (url.pathname !== "/" || url.search || url.hash) {
    throw new Error("FABRIC_CA_URL must be the CA origin only, for example https://localhost:7054.");
  }

  const credentials = encodeURIComponent(enrollmentId) + ":" + encodeURIComponent(secret);
  return url.protocol + "//" + credentials + "@" + url.host;
}

async function runCaClient(args) {
  const binary = process.env.FABRIC_CA_CLIENT_BIN || "fabric-ca-client";
  const command = path.isAbsolute(binary) || binary.includes(path.sep) ? resolvePath(binary) : binary;
  try {
    await execFileAsync(command, args, {
      cwd: process.cwd(),
      timeout: 60_000,
      maxBuffer: 2 * 1024 * 1024,
      windowsHide: true,
    });
  } catch {
    // Do not log argv: enrollment URLs contain one-time secrets.
    throw new Error("Fabric CA identity provisioning failed. Check the CA URL, TLS certificate, registrar credentials, and fabric-ca-client binary.");
  }
}

async function findPrivateKey(mspDirectory) {
  const keyDirectory = path.join(mspDirectory, "keystore");
  const entries = (await fs.readdir(keyDirectory)).filter((name) => name.endsWith("_sk") || name.endsWith(".pem"));
  if (entries.length !== 1) throw new Error("Fabric CA enrollment did not produce exactly one private key.");
  return fs.readFile(path.join(keyDirectory, entries[0]), "utf8");
}

async function ensureRegistrarMsp() {
  const caUrl = requiredEnv("FABRIC_CA_URL");
  const caName = requiredEnv("FABRIC_CA_NAME");
  const adminId = requiredEnv("FABRIC_CA_ADMIN_ID");
  const adminSecret = requiredEnv("FABRIC_CA_ADMIN_SECRET");
  const tlsCert = resolvePath(requiredEnv("FABRIC_CA_TLS_CERT_PATH"));
  const adminMsp = resolvePath(process.env.FABRIC_CA_ADMIN_MSP_DIR || "data/ca-admin-msp");
  const adminCertificate = path.join(adminMsp, "signcerts", "cert.pem");

  await fs.access(tlsCert);
  await fs.mkdir(path.dirname(adminMsp), { recursive: true, mode: 0o700 });
  if (process.platform !== "win32") await fs.chmod(path.dirname(adminMsp), 0o700);
  try {
    await fs.access(adminCertificate);
    await findPrivateKey(adminMsp);
  } catch {
    await fs.rm(adminMsp, { recursive: true, force: true });
    await fs.mkdir(adminMsp, { recursive: true, mode: 0o700 });
    await runCaClient([
      "enroll",
      "-u", enrollmentUrl(adminId, adminSecret, caUrl),
      "--caname", caName,
      "--mspdir", adminMsp,
      "--tls.certfiles", tlsCert,
    ]);
    await fs.chmod(adminMsp, 0o700);
    if (process.platform !== "win32") await fs.chmod(path.join(adminMsp, "keystore"), 0o700);
  }
  return { caUrl, caName, tlsCert, adminMsp };
}

export async function provisionFabricIdentity() {
  const mspId = process.env.FABRIC_MSP_ID || "Org1MSP";
  const affiliation = requiredEnv("FABRIC_CA_AFFILIATION");
  const { caUrl, caName, tlsCert, adminMsp } = await ensureRegistrarMsp();
  const enrollmentId = "bsu-" + randomBytes(12).toString("hex");
  const enrollmentSecret = randomBytes(32).toString("base64url");
  const dataDirectory = resolvePath(process.env.BLOCKSECURE_DATA_DIR || "data");
  await fs.mkdir(dataDirectory, { recursive: true, mode: 0o700 });
  if (process.platform !== "win32") await fs.chmod(dataDirectory, 0o700);
  const temporaryRoot = await fs.mkdtemp(path.join(dataDirectory, "enroll-"));
  const userMsp = path.join(temporaryRoot, "msp");

  try {
    await runCaClient([
      "register",
      "--id.name", enrollmentId,
      "--id.secret", enrollmentSecret,
      "--id.type", "client",
      "--id.affiliation", affiliation,
      "--mspdir", adminMsp,
      "-u", caUrl,
      "--caname", caName,
      "--tls.certfiles", tlsCert,
    ]);

    await runCaClient([
      "enroll",
      "-u", enrollmentUrl(enrollmentId, enrollmentSecret, caUrl),
      "--caname", caName,
      "--mspdir", userMsp,
      "--tls.certfiles", tlsCert,
    ]);

    const certificatePem = await fs.readFile(path.join(userMsp, "signcerts", "cert.pem"), "utf8");
    const privateKeyPem = await findPrivateKey(userMsp);
    return { enrollmentId, mspId, certificatePem, privateKeyPem };
  } finally {
    await fs.rm(temporaryRoot, { recursive: true, force: true });
  }
}
