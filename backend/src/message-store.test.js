import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { MessageStore } from "./message-store.js";

test("persists encrypted messages and exposes delivery only to sender or recipient", async (context) => {
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), "blocksecure-message-store-"));
  context.after(async () => fs.rm(directory, { recursive: true, force: true }));
  const filePath = path.join(directory, "messages.json");
  const store = new MessageStore(filePath);
  await store.initialize();

  const delivery = {
    version: 1,
    algorithm: "RSA-OAEP-256+A256GCM",
    iv: "AAAAAAAAAAAAAAAA",
    ciphertext: "Y2lwaGVydGV4dC1vbmU=",
    wrappedKeys: {
      sender: "wrapped-sender-key",
      recipient: "wrapped-recipient-key",
    },
  };
  await store.create({
    messageId: "msg-01",
    senderUserId: "sender",
    receiverUserId: "recipient",
    delivery,
    createdAt: "2026-12-24T00:00:00.000Z",
  });

  assert.deepEqual(store.getDeliveryForUser("msg-01", "sender"), delivery);
  assert.deepEqual(store.getDeliveryForUser("msg-01", "recipient"), delivery);
  assert.equal(store.getDeliveryForUser("msg-01", "stranger"), null);

  const restarted = new MessageStore(filePath);
  await restarted.initialize();
  assert.deepEqual(restarted.getDeliveryForUser("msg-01", "recipient"), delivery);
  await assert.rejects(
    () => restarted.create({
      messageId: "msg-01",
      senderUserId: "sender",
      receiverUserId: "recipient",
      delivery,
    }),
    (error) => error.code === "MESSAGE_EXISTS",
  );
});
