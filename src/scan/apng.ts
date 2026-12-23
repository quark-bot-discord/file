/**
 * The pictures of an animated PNG as a viewer shows them. The decoder reads
 * the still picture of a PNG only, so each frame is given to it as a PNG of
 * its own and laid over the ones before it, as the PNG specification
 * (third edition, 2025) says.
 */
import { crc32 } from "zlib";
import type { Sharp, SharpOptions } from "sharp";
import { TooManyPixels } from "./errors.js";

type SharpFactory = (input: Buffer, options?: SharpOptions) => Sharp;

const SIGNATURE_BYTES = 8;
/** Looked at in a few milliseconds; a real file of 32 MiB has some thousands. */
const MAX_CHUNKS = 100_000;
/** Chunks before the picture data that decide how its bytes are read. */
const SHARED = new Set([
  "PLTE",
  "tRNS",
  "gAMA",
  "cHRP",
  "iCCP",
  "sRGB",
  "sBIT",
  "cICP",
]);

interface Frame {
  width: number;
  height: number;
  x: number;
  y: number;
  /** After it is shown: 0 stays, 1 its area is cleared, 2 its area is as before. */
  dispose: number;
  /** 0 replaces what is under it, 1 is laid over it. */
  blend: number;
  data: Buffer[];
}

export interface Apng {
  width: number;
  height: number;
  /** The still picture is the first frame, not one of its own. */
  stillIsFrame: boolean;
  frames: Frame[];
  /** Pictures in the file, the still one included. */
  total: number;
  header: Buffer;
  shared: Buffer[];
  /** Transparency is possible, so a frame can show what is under it. */
  alpha: boolean;
}

/**
 * The frames of a PNG, or undefined when it is an ordinary one. Throws when it
 * has too many chunks to look through.
 */
export function readApng(image: Buffer): Apng | undefined {
  let header: Buffer | undefined;
  const shared: Buffer[] = [];
  const frames: Frame[] = [];
  let animated = false;
  let still = false;
  let stillIsFrame = false;

  let chunks = 0;
  for (let at = SIGNATURE_BYTES; at + 8 <= image.length; ) {
    if (++chunks > MAX_CHUNKS)
      throw new TooManyPixels(`png, over ${MAX_CHUNKS} chunks`);
    const type = image.toString("latin1", at + 4, at + 8);
    // The last chunk of a file that was cut short has what is left of it.
    const data = image.subarray(at + 8, at + 8 + image.readUInt32BE(at));
    const next = at + 12 + image.readUInt32BE(at);
    if (type === "IHDR" && data.length === 13) header = data;
    else if (type === "acTL") animated = true;
    else if (type === "IDAT") {
      if (!animated) return undefined;
      still = true;
      if (frames.length > 0) {
        stillIsFrame = true;
        frames[0].data.push(data);
      }
    } else if (type === "fcTL" && data.length === 26) {
      frames.push({
        width: data.readUInt32BE(4),
        height: data.readUInt32BE(8),
        x: data.readUInt32BE(12),
        y: data.readUInt32BE(16),
        dispose: data[24],
        blend: data[25],
        data: [],
      });
    } else if (type === "fdAT") frames.at(-1)?.data.push(data.subarray(4));
    else if (!still && SHARED.has(type)) shared.push(image.subarray(at, next));
    else if (type === "IEND") break;
    at = next;
  }
  if (!header || frames.length === 0) return undefined;
  const total = frames.length + (stillIsFrame ? 0 : 1);
  if (total === 1) return undefined;
  return {
    width: header.readUInt32BE(0),
    height: header.readUInt32BE(4),
    stillIsFrame,
    frames,
    total,
    header,
    shared,
    alpha:
      (header[9] & 4) !== 0 ||
      shared.some((chunk) => chunk.toString("latin1", 4, 8) === "tRNS"),
  };
}

function chunk(type: string, data: Buffer): Buffer {
  const out = Buffer.alloc(12 + data.length);
  out.writeUInt32BE(data.length, 0);
  out.write(type, 4, "latin1");
  data.copy(out, 8);
  out.writeUInt32BE(crc32(out.subarray(4, 8 + data.length)), 8 + data.length);
  return out;
}

/** One frame as a PNG of its own. */
function pngOf({ header, shared }: Apng, frame: Frame): Buffer {
  const size = Buffer.from(header);
  size.writeUInt32BE(frame.width, 0);
  size.writeUInt32BE(frame.height, 4);
  return Buffer.concat([
    Buffer.from("89504e470d0a1a0a", "hex"),
    chunk("IHDR", size),
    ...shared,
    chunk("IDAT", Buffer.concat(frame.data)),
    chunk("IEND", Buffer.alloc(0)),
  ]);
}

/** A copy of one frame's area of the canvas. */
function areaOf(canvas: Buffer, across: number, frame: Frame): Buffer {
  const row = frame.width * 4;
  const area = Buffer.allocUnsafe(row * frame.height);
  for (let y = 0; y < frame.height; y++) {
    const at = ((frame.y + y) * across + frame.x) * 4;
    canvas.copy(area, y * row, at, at + row);
  }
  return area;
}

/** Write one frame over its area of the canvas, or clear that area. */
function setArea(canvas: Buffer, across: number, frame: Frame, from?: Buffer) {
  const row = frame.width * 4;
  for (let y = 0; y < frame.height; y++) {
    const at = ((frame.y + y) * across + frame.x) * 4;
    if (from) from.copy(canvas, at, y * row, (y + 1) * row);
    else canvas.fill(0, at, at + row);
  }
}

/** What reading one frame costs beyond its pixels, in pixels. */
const FRAME_OVERHEAD = 40_000;

/**
 * The canvas (red, green, blue, alpha) after each frame, in order; valid until
 * the next one is asked for. One that cannot be read in full comes with the
 * `error` and what could be read of it, and the ones after it still come. Ends
 * before the last frame when the frames together have more than `maxPixels`.
 */
export async function* composeApng(
  sharp: SharpFactory,
  apng: Apng,
  maxPixels: number,
): AsyncGenerator<{ canvas: Buffer; error?: Error }> {
  const { width, height, frames, shared } = apng;
  const overhead =
    FRAME_OVERHEAD + shared.reduce((sum, { length }) => sum + length, 0);
  let left = maxPixels;
  const canvas = Buffer.alloc(width * height * 4);
  for (const frame of frames) {
    left -= frame.width * frame.height + overhead;
    if (left < 0) return;
    let error: Error | undefined;
    const data = await pixelsOf(sharp, apng, frame, "error").catch((e) => {
      error = e as Error;
      return pixelsOf(sharp, apng, frame, "none").catch(() => undefined);
    });
    if (!data) {
      yield { canvas, error };
      continue;
    }
    const under =
      frame.dispose === 2 || (frame.blend === 1 && apng.alpha)
        ? areaOf(canvas, width, frame)
        : undefined;
    const raw = {
      width: frame.width,
      height: frame.height,
      channels: 4,
    } as const;
    setArea(
      canvas,
      width,
      frame,
      under && frame.blend === 1 && apng.alpha
        ? await sharp(under, { raw })
            .composite([{ input: data, raw }])
            .raw()
            .toBuffer()
        : data,
    );

    yield { canvas, error };

    if (frame.dispose === 2) setArea(canvas, width, frame, under);
    else if (frame.dispose === 1) setArea(canvas, width, frame);
  }
}

async function pixelsOf(
  sharp: SharpFactory,
  apng: Apng,
  frame: Frame,
  failOn: "error" | "none",
) {
  if (
    frame.width === 0 ||
    frame.height === 0 ||
    frame.x + frame.width > apng.width ||
    frame.y + frame.height > apng.height
  )
    throw new Error("A frame of the animation is outside the picture");
  const data = await sharp(pngOf(apng, frame), { failOn })
    .ensureAlpha()
    .toColourspace("srgb")
    .raw()
    .toBuffer();
  if (data.length !== frame.width * frame.height * 4)
    throw new Error("A frame of the animation was not read as RGBA");
  return data;
}
