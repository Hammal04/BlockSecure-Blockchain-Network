import fs from "node:fs/promises";
import path from "node:path";

// Stores ciphertext only. Plaintext and user private encryption keys never
// enter this store. A record is returned only to its authenticated sender
// or recipient.
export class MessageStore {
  constructor(filePath = path.resolve(process.cwd(), process.env.BLOCKSECURE_MESSAGES_FILE || "data/messages.json")) {
    this.filePath = filePath;
    this.messages = new Map();
    this.writeQueue = Promise.resolve();
  }

  async initialize() {
    await fs.mkdir(path.dirname(this.filePath), { recursive: true, mode: 0o700 });
    if (process.platform !== "win32") await fs.chmod(path.dirname(this.filePath), 0o700);
    let parsed = [];
    try {
      parsed = JSON.parse(await fs.readFile(this.filePath, "utf8"));
    } catch (error) {
      if (error.code !== "ENOENT") throw new Error("Unable to read the encrypted BlockSecure message store.");
    }
    if (!Array.isArray(parsed)) throw new Error("The encrypted BlockSecure message store has an invalid format.");
    for (const record of parsed) {
      if (record?.messageId && record?.senderUserId && record?.receiverUserId && record?.delivery) {
        this.messages.set(record.messageId, record);
      }
    }
    await this.persist();
  }

  async persist() {
    const snapshot = JSON.stringify([...this.messages.values()], null, 2);
    const temporaryPath = this.filePath + "." + process.pid + ".tmp";
    this.writeQueue = this.writeQueue.catch(() => {}).then(async () => {
      await fs.writeFile(temporaryPath, snapshot, { encoding: "utf8", mode: 0o600 });
      await fs.rename(temporaryPath, this.filePath);
      await fs.chmod(this.filePath, 0o600);
    });
    return this.writeQueue;
  }

  async create(record) {
    if (this.messages.has(record.messageId)) {
      const error = new Error("Encrypted message already exists.");
      error.code = "MESSAGE_EXISTS";
      throw error;
    }
    this.messages.set(record.messageId, record);
    try {
      await this.persist();
    } catch (error) {
      this.messages.delete(record.messageId);
      throw error;
    }
  }

  async delete(messageId) {
    const existing = this.messages.get(messageId);
    if (!existing) return;
    this.messages.delete(messageId);
    try {
      await this.persist();
    } catch (error) {
      this.messages.set(messageId, existing);
      throw error;
    }
  }

  getDeliveryForUser(messageId, userId) {
    const record = this.messages.get(messageId);
    if (!record || (record.senderUserId !== userId && record.receiverUserId !== userId)) return null;
    return record.delivery;
  }
}
