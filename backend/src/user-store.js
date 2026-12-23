import fs from "node:fs/promises";
import path from "node:path";

function normalizeUsername(username) {
  return username.trim().toLowerCase();
}

export class UserStore {
  constructor() {
    this.users = new Map();
    this.usernames = new Map();
    this.writeQueue = Promise.resolve();
    this.filePath = path.resolve(process.cwd(), process.env.BLOCKSECURE_USERS_FILE || "data/users.json");
  }

  async initialize() {
    await fs.mkdir(path.dirname(this.filePath), { recursive: true, mode: 0o700 });
    if (process.platform !== "win32") await fs.chmod(path.dirname(this.filePath), 0o700);
    let parsed = [];
    try {
      parsed = JSON.parse(await fs.readFile(this.filePath, "utf8"));
    } catch (error) {
      if (error.code !== "ENOENT") throw new Error("Unable to read the BlockSecure user database.");
    }
    if (!Array.isArray(parsed)) throw new Error("The BlockSecure user database has an invalid format.");
    for (const user of parsed) {
      if (!user?.id || !user?.normalizedUsername) continue;
      this.users.set(user.id, user);
      this.usernames.set(user.normalizedUsername, user.id);
    }
    await this.persist();
  }

  async persist() {
    const snapshot = JSON.stringify([...this.users.values()], null, 2);
    const temporaryPath = this.filePath + "." + process.pid + ".tmp";
    this.writeQueue = this.writeQueue.catch(() => {}).then(async () => {
      await fs.writeFile(temporaryPath, snapshot, { encoding: "utf8", mode: 0o600 });
      await fs.rename(temporaryPath, this.filePath);
      await fs.chmod(this.filePath, 0o600);
    });
    return this.writeQueue;
  }

  getById(id) {
    return this.users.get(id) || null;
  }

  getByUsername(username) {
    const id = this.usernames.get(normalizeUsername(username));
    return id ? this.getById(id) : null;
  }

  async create(user) {
    const normalized = normalizeUsername(user.username);
    if (this.usernames.has(normalized)) {
      const error = new Error("Username is already registered.");
      error.code = "USERNAME_EXISTS";
      throw error;
    }
    this.users.set(user.id, user);
    this.usernames.set(normalized, user.id);
    try {
      await this.persist();
    } catch (error) {
      this.users.delete(user.id);
      this.usernames.delete(normalized);
      throw error;
    }
    return user;
  }

  async update(user) {
    if (!this.users.has(user.id)) throw new Error("User account not found.");
    this.users.set(user.id, user);
    await this.persist();
    return user;
  }

  listPublic() {
    return [...this.users.values()]
      .map((user) => ({
        id: user.id,
        username: user.username,
        fabricIdentityId: user.fabricIdentityId || null,
        messageEncryptionPublicKeyPem: user.messageEncryptionPublicKeyPem || null,
        messageEncryptionPublicKeySha256: user.messageEncryptionPublicKeySha256 || null,
      }))
      .sort((a, b) => a.username.localeCompare(b.username));
  }
}
