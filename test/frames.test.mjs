/**
 * Every picture in a file is checked, whatever the format, and what cannot be
 * checked in full is never called clear. The pictures are generated patterns.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { crc32 } from "node:zlib";
import sharp from "sharp";
import {
  HasherUnavailable,
  pdqHash,
  pdqHashFrames,
  Scanner,
  TooManyPixels,
} from "../dist/src/scan/index.js";

const W = 96;
const H = 64;

/** A pattern with plenty of detail, as red, green, blue and alpha. */
function pattern(k, w = W, h = H, alpha = 255) {
  const data = Buffer.alloc(w * h * 4);
  for (let y = 0; y < h; y++)
    for (let x = 0; x < w; x++)
      data.set(
        [
          (x * 7 * k + y * 3) % 256,
          ((x ^ y) * k * 5) % 256,
          (y * 11 + k * 40) % 256,
          alpha,
        ],
        (y * w + x) * 4,
      );
  return data;
}
const raw = (data, width = W, height = H) =>
  sharp(data, { raw: { width, height, channels: 4 } });
const hashOf = async (data) =>
  (await pdqHash(await raw(data).png().toBuffer())).hash.toString("base64");

function chunk(type, data) {
  const body = Buffer.concat([Buffer.from(type, "latin1"), data]);
  const out = Buffer.alloc(8);
  out.writeUInt32BE(data.length, 0);
  out.writeUInt32BE(crc32(body), 4);
  return Buffer.concat([out.subarray(0, 4), body, out.subarray(4)]);
}
/** The picture data of a PNG that sharp wrote. */
function dataOf(png) {
  const parts = [];
  for (let at = 8; at < png.length; ) {
    const length = png.readUInt32BE(at);
    if (png.toString("latin1", at + 4, at + 8) === "IDAT")
      parts.push(png.subarray(at + 8, at + 8 + length));
    at += 12 + length;
  }
  return Buffer.concat(parts);
}

/**
 * An animated PNG. Each frame: { pixels, w, h, x, y, dispose, blend }.
 * `still`: a picture before the animation that is no part of it.
 */
async function apng(frames, { still, damage } = {}) {
  let sequence = 0;
  const numbered = (data) => {
    const number = Buffer.alloc(4);
    number.writeUInt32BE(sequence++, 0);
    return Buffer.concat([number, data]);
  };
  const header = Buffer.alloc(13);
  header.writeUInt32BE(W, 0);
  header.writeUInt32BE(H, 4);
  header.set([8, 6, 0, 0, 0], 8);
  const count = Buffer.alloc(8);
  count.writeUInt32BE(frames.length, 0);
  const encode = async (pixels, w, h) =>
    dataOf(await raw(pixels, w, h).png().toBuffer());

  const out = [
    Buffer.from("89504e470d0a1a0a", "hex"),
    chunk("IHDR", header),
    chunk("acTL", count),
  ];
  if (still) out.push(chunk("IDAT", await encode(still, W, H)));
  for (const [i, f] of frames.entries()) {
    const { w = W, h = H, x = 0, y = 0, dispose = 0, blend = 0 } = f;
    const control = Buffer.alloc(22);
    [w, h, x, y].forEach((n, at) => control.writeUInt32BE(n, at * 4));
    control.set([0, 1, 0, 10, dispose, blend], 16);
    out.push(chunk("fcTL", numbered(control)));
    const data =
      i === damage
        ? Buffer.from("not a picture")
        : await encode(f.pixels, w, h);
    out.push(
      i === 0 && !still ? chunk("IDAT", data) : chunk("fdAT", numbered(data)),
    );
  }
  out.push(chunk("IEND", Buffer.alloc(0)));
  return Buffer.concat(out);
}

/** Answers "match" for the hashes in `known`; `lost` hashes get no answer. */
const matcher = (known = [], lost = []) => ({
  name: "test-matcher",
  async lookup(hash) {
    const key = hash.toString("base64");
    if (lost.includes(key)) throw new Error("no answer");
    return known.includes(key)
      ? { category: "csam", matchType: "exact" }
      : null;
  },
});
const check = (file, known, lost, options) =>
  new Scanner({ matcher: matcher(known, lost), ...options }).check(file);

test("the pages of a TIFF are each checked", async () => {
  const pages = [1, 2, 3, 4].map((k) => pattern(k));
  const file = await sharp(Buffer.concat(pages), {
    raw: { width: W, height: H * 4, channels: 4, pageHeight: H },
  })
    .tiff({ compression: "lzw" })
    .toBuffer();
  const { frames, total } = await pdqHashFrames(file);
  assert.equal(total, 4);
  assert.deepEqual(
    frames.map((f) => f.frame),
    [0, 1, 2, 3],
  );
  const last = await hashOf(pages[3]);
  assert.equal(frames[3].hash.toString("base64"), last);
  const verdict = await check(file, [last]);
  assert.equal(verdict.status, "match");
  assert.equal(verdict.frame, 3);
  assert.equal((await check(file)).status, "clear");
});

test("the frames of an animated PNG are each checked", async () => {
  const pictures = [1, 2, 3].map((k) => pattern(k));
  const file = await apng(pictures.map((pixels) => ({ pixels })));
  const hashes = await Promise.all(pictures.map(hashOf));
  const { frames, total, problem } = await pdqHashFrames(file);
  assert.equal(total, 3);
  assert.equal(problem, undefined);
  assert.deepEqual(
    frames.map((f) => f.hash.toString("base64")),
    hashes,
  );
  const verdict = await check(file, [hashes[2]]);
  assert.equal(verdict.status, "match");
  assert.equal(verdict.frame, 2);
  assert.deepEqual(verdict.frames, { total: 3, checked: 3 });
  assert.equal((await check(file)).status, "clear");
});

test("a still picture that is no part of the animation is checked too", async () => {
  const [still, a, b] = [5, 1, 2].map((k) => pattern(k));
  const file = await apng([{ pixels: a }, { pixels: b }], { still });
  const { frames, total } = await pdqHashFrames(file);
  assert.equal(total, 3);
  assert.deepEqual(
    frames.map((f) => f.hash.toString("base64")),
    await Promise.all([still, a, b].map(hashOf)),
  );
});

test("frames are hashed as a viewer shows them: placed, laid over, cleared and put back", async () => {
  const [w, h, x, y] = [40, 32, 24, 16];
  const base = pattern(1);
  /** `patch` over `under`, by the rule of the PNG specification. */
  const over = (under, patch) => {
    const canvas = Buffer.from(under);
    for (let row = 0; row < h; row++)
      for (let column = 0; column < w; column++) {
        const from = (row * w + column) * 4;
        const to = ((y + row) * W + x + column) * 4;
        const alpha = patch[from + 3] / 255;
        for (let c = 0; c < 3; c++)
          canvas[to + c] = Math.round(
            patch[from + c] * alpha + canvas[to + c] * (1 - alpha),
          );
      }
    return canvas;
  };
  const solid = pattern(3, w, h);
  const thin = pattern(4, w, h, 128);
  const file = await apng([
    { pixels: base },
    { pixels: solid, w, h, x, y, dispose: 2 },
    { pixels: thin, w, h, x, y, blend: 1, dispose: 1 },
    { pixels: pattern(6, w, h), w, h, x: 0, y: 0 },
  ]);
  const cleared = Buffer.from(base);
  for (let row = y; row < y + h; row++)
    cleared.fill(0, (row * W + x) * 4, (row * W + x + w) * 4);
  for (let row = 0; row < h; row++)
    pattern(6, w, h).copy(cleared, row * W * 4, row * w * 4, (row + 1) * w * 4);

  const { frames } = await pdqHashFrames(file);
  const expected = [base, over(base, solid), over(base, thin), cleared];
  for (const [i, picture] of expected.entries()) {
    const wanted = Buffer.from(await hashOf(picture), "base64");
    let bits = 0;
    for (let b = 0; b < 32; b++)
      for (let d = wanted[b] ^ frames[i].hash[b]; d; d &= d - 1) bits++;
    assert.ok(bits <= 4, `frame ${i}: ${bits} bits`);
  }
});

test("past the frame cap, the frames of an animated PNG are spread out like the others", async () => {
  const file = await apng(
    [1, 2, 3, 4, 5, 6, 7].map((k) => ({ pixels: pattern(k) })),
  );
  const { frames, total } = await pdqHashFrames(file, 3);
  assert.equal(total, 7);
  assert.deepEqual(
    frames.map((f) => f.frame),
    [0, 3, 6],
  );
});

test("a frame that cannot be read: a match in another still counts, else the file is not clear", async () => {
  const file = await apng(
    [1, 2, 3].map((k) => ({ pixels: pattern(k) })),
    { damage: 1 },
  );
  const verdict = await check(file, [await hashOf(pattern(3))]);
  assert.equal(verdict.status, "match");
  assert.equal(verdict.frame, 2);
  assert.deepEqual(await check(file), {
    status: "error",
    reason: "undecodable",
  });
});

test("an animated PNG over the limits: its still picture is checked, and it is not clear", async () => {
  const [width, height] = [2400, 1600];
  const picture = (k) =>
    raw(pattern(k)).resize(width, height, { fit: "fill" }).png().toBuffer();
  const [a, b] = [await picture(2), await picture(3)];
  const count = Buffer.from([0, 0, 0, 2, 0, 0, 0, 0]);
  const control = (n) => {
    const c = Buffer.alloc(26);
    [n, width, height].forEach((v, i) => c.writeUInt32BE(v, i * 4));
    return chunk("fcTL", c);
  };
  const file = Buffer.concat([
    a.subarray(0, 33),
    chunk("acTL", count),
    control(0),
    chunk("IDAT", dataOf(a)),
    control(1),
    chunk("fdAT", Buffer.concat([Buffer.from([0, 0, 0, 2]), dataOf(b)])),
    chunk("IEND", Buffer.alloc(0)),
  ]);
  const { frames, total, problem } = await pdqHashFrames(file);
  assert.equal(total, 2);
  assert.deepEqual(
    frames.map((f) => f.frame),
    [0],
  );
  assert.ok(problem instanceof TooManyPixels);
  const known = frames[0].hash.toString("base64");
  assert.equal((await check(file, [known])).status, "match");
  assert.deepEqual(await check(file), {
    status: "error",
    reason: "too_many_pixels",
  });
});

// A sequence of three 64x64 patterns, written by libavif.
const SEQUENCE = Buffer.from(
  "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",
  "base64",
);

test("an AVIF sequence: its still picture is checked, and it is not clear", async () => {
  const { frames } = await pdqHashFrames(SEQUENCE);
  const verdict = await check(SEQUENCE, [frames[0].hash.toString("base64")]);
  assert.equal(verdict.status, "match");
  assert.deepEqual(await check(SEQUENCE), {
    status: "error",
    reason: "undecodable",
  });
});

test("an ordinary PNG and a still AVIF are clear as before", async () => {
  for (const format of ["png", "avif", "tiff", "jpeg"]) {
    const file = await raw(pattern(2))
      .removeAlpha()
      .toFormat(format)
      .toBuffer();
    assert.equal((await check(file)).status, "clear", format);
  }
});

test("a match in one frame stands when the lookup of another gets no answer", async () => {
  const file = await apng([1, 2, 3].map((k) => ({ pixels: pattern(k) })));
  const hashes = await Promise.all([1, 2, 3].map((k) => hashOf(pattern(k))));
  const verdict = await check(file, [hashes[1]], [hashes[0], hashes[2]]);
  assert.equal(verdict.status, "match");
  assert.equal(verdict.frame, 1);
  assert.deepEqual(await check(file, [], [hashes[2]]), {
    status: "error",
    reason: "matcher_unavailable",
  });
});

test("a match stands when the hasher is lost at a later frame", async () => {
  const hash = Buffer.alloc(32, 1);
  const frameHasher = async () => ({
    frames: [{ hash, quality: 100, frame: 0 }],
    total: 2,
    problem: new HasherUnavailable("hash worker exited"),
  });
  const file = await raw(pattern(1)).png().toBuffer();
  const known = hash.toString("base64");
  assert.equal(
    (await check(file, [known], [], { frameHasher })).status,
    "match",
  );
  assert.deepEqual(await check(file, [], [], { frameHasher }), {
    status: "error",
    reason: "hasher_unavailable",
  });
});

test("a file with too much in it to look through is not clear", async () => {
  const still = await raw(pattern(1)).png().toBuffer();
  const many = Buffer.concat(
    Array(100_001).fill(chunk("teSt", Buffer.alloc(0))),
  );
  const png = Buffer.concat([still.subarray(0, 33), many, still.subarray(33)]);
  assert.equal((await check(png)).status, "error");

  const avif = await raw(pattern(1)).avif().toBuffer();
  const box = Buffer.from([0, 0, 0, 8, ...Buffer.from("free")]);
  const few = Buffer.concat([avif, ...Array(10).fill(box)]);
  assert.equal((await check(few)).status, "clear");
  const boxes = Buffer.concat([avif, ...Array(1000).fill(box)]);
  assert.equal((await check(boxes)).status, "error");
});

/** A TIFF of blank pages, each a few bytes for each row (CCITT group 4). */
function blankTiff(pages, side) {
  const rows = Buffer.alloc(side / 8, 0xff);
  const ifdBytes = 2 + 9 * 12 + 4;
  const out = [
    Buffer.from([0x49, 0x49, 42, 0, 8 + rows.length, 0, 0, 0]),
    rows,
  ];
  out[0].writeUInt32LE(8 + rows.length, 4);
  for (let page = 0; page < pages; page++) {
    const at = 8 + rows.length + page * ifdBytes;
    const ifd = Buffer.alloc(ifdBytes);
    ifd.writeUInt16LE(9, 0);
    // Width, height, bits, compression, white is 0, offset, samples, rows, bytes.
    [
      [256, side],
      [257, side],
      [258, 1],
      [259, 4],
      [262, 0],
      [273, 8],
      [277, 1],
      [278, side],
      [279, rows.length],
    ].forEach(([tag, value], i) => {
      ifd.writeUInt16LE(tag, 2 + i * 12);
      ifd.writeUInt16LE(4, 4 + i * 12);
      ifd.writeUInt32LE(1, 6 + i * 12);
      ifd.writeUInt32LE(value, 10 + i * 12);
    });
    ifd.writeUInt32LE(page + 1 < pages ? at + ifdBytes : 0, ifdBytes - 4);
    out.push(ifd);
  }
  return Buffer.concat(out);
}

test("the pages of one TIFF have one limit together", async () => {
  assert.deepEqual(await check(blankTiff(2, 800)), {
    status: "skipped",
    reason: "featureless",
  });
  const { frames, total, problem } = await pdqHashFrames(blankTiff(4, 12_000));
  assert.equal(total, 4);
  assert.equal(frames.length, 2);
  assert.ok(problem instanceof TooManyPixels);
});
