/**
 * The hash program (native/pdq.c) against pdq-wasm, which is Meta's C++ code:
 * the hash and the quality must be the same for every picture, because the
 * hash databases were made with Meta's code.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { PDQ_SOURCE_SHA256 } from "../dist/src/scan/pdqBinary.js";
import { pdqOfPixels } from "../dist/src/scan/pdqWasm.js";

const { PDQ } = createRequire(import.meta.url)("pdq-wasm");
await PDQ.init();

let state = 20261222;
const random = () => {
  state = (Math.imul(state, 1103515245) + 12345) & 0x7fffffff;
  return state / 0x7fffffff;
};

const PATTERNS = {
  noise: () => () => random() * 256,
  waves: () => {
    const [fx, fy] = [random() * 0.2, random() * 0.2];
    return (x, y, c) => 128 + 127 * Math.sin(x * fx + c) * Math.cos(y * fy);
  },
  blocks: () => (x, y) => (((x >> 4) ^ (y >> 3)) & 1 ? 250 : 3),
  ramp: () => (x, y, c) => (x * 3 + y * 7 + c * 50) & 255,
  flat: () => (x, y, c) => 40 + c * 60,
};

function picture(width, height, channels, pattern) {
  const at = PATTERNS[pattern]();
  const data = new Uint8Array(width * height * channels);
  let i = 0;
  for (let y = 0; y < height; y++)
    for (let x = 0; x < width; x++)
      for (let c = 0; c < channels; c++) data[i++] = at(x, y, c);
  return { data, width, height, channels };
}

function meta(image) {
  const { hash, quality } = PDQ.hash(image);
  const words = Buffer.from(hash);
  const ordered = Buffer.alloc(32);
  for (let word = 0; word < 16; word++)
    words.copy(ordered, word * 2, (15 - word) * 2, (15 - word) * 2 + 2);
  return { hash: ordered.toString("hex"), quality };
}

function same(image, label) {
  const { hash, quality } = pdqOfPixels(image);
  assert.deepEqual(
    { hash: Buffer.from(hash).toString("hex"), quality },
    meta(image),
    `${label} ${image.width}x${image.height}x${image.channels}`,
  );
}

test("the hash and quality are Meta's for the sizes where the steps change", () => {
  const sizes = [
    [1, 1],
    [1, 500],
    [500, 1],
    [4, 90],
    [90, 4],
    [5, 5],
    [5, 9],
    [8, 8],
    [63, 63],
    [64, 64],
    [64, 65],
    [65, 64],
    [127, 129],
    [128, 128],
    [129, 127],
    [255, 257],
    [40, 4096],
    [4096, 40],
    [1920, 1080],
    [1080, 1920],
    [1449, 1449],
  ];
  for (const [width, height] of sizes)
    for (const channels of [1, 3])
      for (const pattern of ["noise", "waves"])
        same(picture(width, height, channels, pattern), pattern);
});

test("the hash and quality are Meta's for 500 pictures of any size", () => {
  const names = Object.keys(PATTERNS);
  for (let i = 0; i < 500; i++) {
    const largest = i % 10 === 0 ? 1300 : i % 2 ? 90 : 400;
    const side = () => 1 + Math.floor(random() * largest);
    const pattern = names[i % names.length];
    same(picture(side(), side(), i % 7 === 0 ? 1 : 3, pattern), pattern);
  }
});

test("64x64 pictures, which Meta's code does not blur, are the same too", () => {
  for (let i = 0; i < 400; i++) {
    const period = 1 + (i % 16);
    const [a, b] = [0, 1].map(() => [0, 1, 2].map(() => random() * 256));
    const down = i % 3 === 0;
    const data = new Uint8Array(64 * 64 * 3);
    for (let y = 0; y < 64; y++)
      for (let x = 0; x < 64; x++)
        data.set(
          Math.floor((down ? y : x) / period) % 2 ? a : b,
          (y * 64 + x) * 3,
        );
    same({ data, width: 64, height: 64, channels: 3 }, `stripes ${i}`);
  }
});

test("a large picture before a small one does not change the small one's hash", () => {
  const small = picture(200, 150, 3, "waves");
  const before = pdqOfPixels(small);
  pdqOfPixels(picture(1920, 1080, 3, "noise"));
  assert.deepEqual(pdqOfPixels(small), before);
});

test("pixels that do not fit the size, and other channel counts, are refused", () => {
  const { data } = picture(10, 10, 3, "ramp");
  for (const [size, message] of [
    [{ width: 10, height: 11, channels: 3 }, /Expected 10x11x3 bytes, got 300/],
    [{ width: 0, height: 0, channels: 3 }, /Expected 0x0x3 bytes/],
    [{ width: 15, height: 10, channels: 2 }, /Cannot hash 2 channels/],
  ])
    assert.throws(() => pdqOfPixels({ data, ...size }), message);
});

test("a program that gives another hash is not used: images count as not checked", async () => {
  const { WebAssembly } = globalThis;
  const { Instance } = WebAssembly;
  WebAssembly.Instance = function (module) {
    const { exports } = new Instance(module);
    return {
      exports: {
        ...exports,
        run: (at, width, height, channels) =>
          exports.run(at + 1, width, height, channels),
      },
    };
  };
  try {
    const fresh = await import("../dist/src/scan/pdqWasm.js?wrong");
    assert.throws(
      () => fresh.pdqOfPixels(picture(100, 100, 3, "waves")),
      (error) =>
        error instanceof fresh.PdqUnavailable && /built-in/.test(error.message),
    );
  } finally {
    WebAssembly.Instance = Instance;
  }
});

test("the program in the library is built from the source beside it", () => {
  const source = readFileSync(new URL("../native/pdq.c", import.meta.url));
  assert.equal(
    createHash("sha256").update(source).digest("hex"),
    PDQ_SOURCE_SHA256,
    "native/pdq.c changed: run scripts/build-pdq.sh",
  );
});
