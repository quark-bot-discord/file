// What this library has ever stored must stay readable: assets are kept for as
// long as they are used, so files of every earlier format are still there.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createCipheriv, randomBytes } from "node:crypto";
import { Readable } from "node:stream";
import { buffer } from "node:stream/consumers";
import { brotliCompressSync, gzipSync, zstdCompressSync } from "node:zlib";
import { fetchFile } from "../dist/src/core/fetchFile.js";

const key = randomBytes(32);
const iv = randomBytes(16);
const picture = Buffer.concat([
  Buffer.from([0x89, 0x50, 0x4e, 0x47]),
  randomBytes(200_000),
]);

const stored = {
  "gzip, until July 2025": gzipSync(picture),
  "zstd, until February 2026": zstdCompressSync(picture),
  "brotli, with its indicator": Buffer.concat([
    Buffer.from([0x01]),
    brotliCompressSync(picture),
  ]),
  "not compressed, with its indicator": Buffer.concat([
    Buffer.from([0x00]),
    picture,
  ]),
};

const encrypt = (plain) => {
  const cipher = createCipheriv("aes-256-cbc", key, iv);
  return Buffer.concat([cipher.update(plain), cipher.final()]);
};

for (const [name, plain] of Object.entries(stored)) {
  for (const size of [16, 1000, 65_536, Infinity]) {
    test(`${name}: read in pieces of ${size} bytes`, async () => {
      const bytes = encrypt(plain);
      const pieces = [];
      for (let at = 0; at < bytes.length; at += size) {
        pieces.push(bytes.subarray(at, at + size));
        if (size === Infinity) break;
      }
      const read = await buffer(fetchFile(Readable.from(pieces), key, iv));
      assert.ok(read.equals(picture));
    });
  }
}
