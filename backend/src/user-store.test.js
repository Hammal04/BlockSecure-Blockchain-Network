import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { UserStore } from "./user-store.js";

test("user store persists accounts and only exposes public directory fields", async () => {
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), "blocksecure-user-store-"));
  const databasePath = path.join(directory, "users.json");
  process.env.BLOCKSECURE_USERS_FILE = databasePath;
  try {
    const first = new UserStore();
    await first.initialize();
    const user = {
      id: "account-1",
      username: "Alice",
      normalizedUsername: "alice",
      passwordSalt: "private-salt",
      passwordHash: "private-hash",
      encryptedFabricPrivateKey: { version: 1, ciphertext: "encrypted" },
      fabricCertificatePem: "public-certificate",
      fabricIdentityId: "x509::alice",
    };
    await first.create(user);
    assert.equal(first.getByUsername("ALICE").id, "account-1");

    const publicUsers = first.listPublic();
    assert.deepEqual(publicUsers, [{
      id: "account-1",
      username: "Alice",
      fabricIdentityId: "x509::alice",
    }]);

    const second = new UserStore();
    await second.initialize();
    assert.equal(second.getById("account-1").username, "Alice");
    await assert.rejects(
      () => second.create({ ...user, id: "account-2", username: "alice" }),
      /already registered/,
    );

    if (process.platform !== "win32") {
      const mode = (await fs.stat(databasePath)).mode & 0o777;
      assert.equal(mode, 0o600);
    }
  } finally {
    await fs.rm(directory, { recursive: true, force: true });
    delete process.env.BLOCKSECURE_USERS_FILE;
  }
});
