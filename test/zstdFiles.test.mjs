/**
 * The files that the asset service wrote until November 2026: zstd with no
 * indicator byte, often with an empty frame at the end. Read for each place that the empty frame
 * can have in the cipher's blocks, and for several sizes of network chunk.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { createCipheriv, randomBytes } from "node:crypto";
import { Readable } from "node:stream";
import { buffer } from "node:stream/consumers";
import { zstdCompressSync } from "node:zlib";
import { fetchFile } from "../dist/src/core/fetchFile.js";

const KEY = "k".repeat(32);
const IV = "i".repeat(16);
const EMPTY = Buffer.from("28b52ffd2000010000", "hex");

/** A zstd frame that holds `file` as it is, so it ends with the file's end. */
const rawFrame = (file) => {
  const size = Buffer.alloc(4);
  size.writeUInt32LE(file.length);
  const block = Buffer.alloc(3);
  block.writeUIntLE((file.length << 3) | 1, 0, 3);
  return Buffer.concat([Buffer.from("28b52ffda0", "hex"), size, block, file]);
};

const read = (plain, size = plain.length + 16) => {
  const cipher = createCipheriv("aes-256-cbc", KEY, IV);
  const stored = Buffer.concat([cipher.update(plain), cipher.final()]);
  const chunks = [];
  for (let i = 0; i < stored.length; i += size)
    chunks.push(stored.subarray(i, i + size));
  return buffer(fetchFile(Readable.from(chunks), KEY, IV));
};

test("a zstd file is read wherever its empty last frame begins", async () => {
  const places = new Set();
  for (let length = 5000; length < 5016; length++) {
    const file = randomBytes(length);
    const plain = Buffer.concat([zstdCompressSync(file), EMPTY]);
    places.add((plain.length - EMPTY.length) % 16);
    for (const size of [undefined, 16, 1000])
      assert.ok((await read(plain, size)).equals(file), `${length}, ${size}`);
  }
  assert.equal(places.size, 16);
});

test("a zstd file without the empty frame is read to its end", async () => {
  for (const length of [0, 1, 8, 9, 5000, 300_000]) {
    const file = randomBytes(length);
    for (const size of [undefined, 16, 1000])
      assert.ok((await read(zstdCompressSync(file), size)).equals(file));
  }
});

test("a file that ends with the bytes of an empty frame keeps them", async () => {
  const file = Buffer.concat([randomBytes(5000), EMPTY]);
  assert.ok((await read(Buffer.concat([Buffer.from([0]), file]))).equals(file));
  for (const end of [EMPTY, Buffer.alloc(0)])
    for (const size of [undefined, 16, 1000])
      assert.ok(
        (await read(Buffer.concat([rawFrame(file), end]), size)).equals(file),
      );
});

test("a damaged zstd file still fails", async () => {
  const plain = Buffer.concat([zstdCompressSync(randomBytes(5000)), EMPTY]);
  plain[2] ^= 0xff;
  await assert.rejects(read(plain), { code: "ZSTD_error_prefix_unknown" });
});
