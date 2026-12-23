import { Worker } from "worker_threads";
import type { Sharp } from "sharp";
import { composeApng, readApng } from "./apng.js";
import type { Apng } from "./apng.js";
import { HasherUnavailable, TooManyPixels } from "./errors.js";
import type { HashReply, HashRequest } from "./pdqWorker.js";

export { HasherUnavailable, TooManyPixels } from "./errors.js";

/**
 * Loaded on first use, not at import: sharp is a native module, and a consumer
 * of this package that never scans should not need it to load.
 */
async function load() {
  try {
    return (await import("sharp")).default;
  } catch (error) {
    // Do not remember the failure: the next call tries again.
    loaded = undefined;
    throw new HasherUnavailable((error as Error).message);
  }
}

let loaded: ReturnType<typeof load> | undefined;

let worker: Worker | undefined;
let nextId = 0;
const pending = new Map<
  number,
  {
    resolve: (result: { hash: Uint8Array; quality: number }) => void;
    reject: (error: Error) => void;
  }
>();

/** Hash raw pixels on the worker thread, starting it if needed. */
function hashPixels(
  pixels: Uint8Array,
  width: number,
  height: number,
  channels: number,
): Promise<{ hash: Uint8Array; quality: number }> {
  if (!worker) {
    const started = new Worker(new URL("./pdqWorker.js", import.meta.url));
    const lost = (error: Error) => {
      if (worker === started) worker = undefined;
      for (const waiting of pending.values())
        waiting.reject(new HasherUnavailable(error.message));
      pending.clear();
    };
    started.on("message", (reply: HashReply) => {
      const waiting = pending.get(reply.id);
      if (!waiting) return;
      pending.delete(reply.id);
      // An idle worker should not keep the process alive.
      if (pending.size === 0) started.unref();
      if ("error" in reply) {
        waiting.reject(
          reply.unavailable
            ? new HasherUnavailable(reply.error)
            : new Error(reply.error),
        );
      } else waiting.resolve(reply);
    });
    started.on("error", lost);
    started.on("exit", () => lost(new Error("hash worker exited")));
    worker = started;
  }
  const id = nextId++;
  // A copy the worker can take ownership of.
  const copy = new Uint8Array(pixels);
  const request: HashRequest = {
    id,
    pixels: copy.buffer,
    width,
    height,
    channels,
  };
  return new Promise((resolve, reject) => {
    pending.set(id, { resolve, reject });
    (worker as Worker).ref();
    (worker as Worker).postMessage(request, [copy.buffer]);
  });
}

/**
 * Images up to this many pixels (1920x1080 and below) are hashed at full size,
 * which reproduces Meta's reference hash bit for bit. Larger ones are shrunk
 * to fit 1024x1024 first, which bounds the time and memory one hash takes and
 * moves the hash by a few bits out of 256 (measured: at most 8 on Meta's test
 * images, against a match threshold of 31).
 */
const FULL_SIZE_PIXELS = 2_100_000;
const SHRUNK_EDGE = 1024;

/**
 * Peak memory sharp needs to decode one megapixel, in MB, measured per format.
 * JPEG and WebP shrink while decoding; GIF, AVIF and interlaced PNG hold the
 * whole canvas. A small file can declare a huge canvas, so the pixel count is
 * checked before decoding.
 */
const MB_PER_MEGAPIXEL: Record<string, number> = {
  jpeg: 0.1,
  webp: 0.1,
  png: 0.7,
  tiff: 0.7,
  gif: 5,
  heif: 17,
};
const INTERLACED_PNG_MB_PER_MEGAPIXEL = 3.5;
/** Measured (23 Dec 2026): 433 MB for frames of 9 megapixels laid over each other. */
const ANIMATED_PNG_MB_PER_MEGAPIXEL = 45;
/**
 * All frames of one animated PNG together. 100 frames of 1920x1080, about the
 * 12 s that a GIF of that size and length takes.
 */
const ANIMATED_PNG_PIXELS = 210_000_000;
const DECODE_BUDGET_MB = 150;
/** The pages of one TIFF, or the pictures of one AVIF, together. */
const PAGES_PIXELS = 400_000_000;
/** An AVIF has fewer than ten. */
const MAX_BOXES = 1000;
/** libvips' own ceiling, which applies whatever the format. */
const MAX_PIXELS = 268_402_689;

export interface PdqResult {
  /** 32 bytes in the order Meta's tools print them (most significant first). */
  hash: Buffer;
  /** 0 to 100. Meta's guidance is to discard hashes with quality under 50. */
  quality: number;
}

/** Frames hashed from an animation when nothing else is said. */
export const DEFAULT_MAX_FRAMES = 32;

/** Which frames of an animation to hash: all of them up to `max`, else `max` spread evenly from first to last. */
export function framesToHash(pages: number, max: number): number[] {
  const count = Math.max(1, Math.floor(pages));
  const cap = Math.max(1, Math.floor(max));
  if (count <= cap) return [...Array(count).keys()];
  if (cap === 1) return [0];
  const chosen = new Set<number>();
  for (let i = 0; i < cap; i++)
    chosen.add(Math.round((i * (count - 1)) / (cap - 1)));
  return [...chosen].sort((a, b) => a - b);
}

export interface PdqFrames {
  /** One result per hashed frame, in frame order. */
  frames: (PdqResult & { frame: number })[];
  /** Frames in the file (1 for a still image). */
  total: number;
  /**
   * Why a frame that should have been hashed was not (the first such reason).
   * The hashes there are can still match; without a match the file has not
   * been checked in full.
   */
  problem?: Error;
}

/**
 * PDQ perceptual hash of an image: the first frame only. Throws
 * HasherUnavailable, TooManyPixels, or the decoder's own error if the image
 * cannot be decoded.
 */
export async function pdqHash(image: Buffer): Promise<PdqResult> {
  const { frames } = await pdqHashFrames(image, 1);
  return frames[0];
}

/** Formats whose pictures sharp reads by their number. */
const PAGED = new Set(["gif", "webp", "tiff", "heif"]);

function checkSize(
  format: string,
  width: number,
  height: number,
  mbPerMegapixel: number,
) {
  if (
    width * height > MAX_PIXELS ||
    ((width * height) / 1e6) * mbPerMegapixel > DECODE_BUDGET_MB
  )
    throw new TooManyPixels(`${format} ${width}x${height}`);
}

/** Decode one picture, shrunk if it is large, and hash it. */
async function hashPicture(
  picture: Sharp,
  width: number,
  height: number,
): Promise<PdqResult> {
  let pipeline = picture.removeAlpha().toColourspace("srgb");
  if (width * height > FULL_SIZE_PIXELS) {
    pipeline = pipeline.resize(SHRUNK_EDGE, SHRUNK_EDGE, {
      fit: "inside",
      withoutEnlargement: true,
    });
  }
  const { data, info } = await pipeline
    .raw()
    .toBuffer({ resolveWithObject: true });
  const result = await hashPixels(data, info.width, info.height, info.channels);
  return { hash: Buffer.from(result.hash), quality: result.quality };
}

/**
 * Whether an AVIF file has a track ("moov") at its top level, where the frames
 * of a sequence are. Also true of a file with too many boxes to look through.
 */
function hasTrack(image: Buffer): boolean {
  for (let at = 0, seen = 0; at + 8 <= image.length; seen++) {
    if (
      seen === MAX_BOXES ||
      image.toString("latin1", at + 4, at + 8) === "moov"
    )
      return true;
    const size = image.readUInt32BE(at);
    if (size === 1 && at + 16 <= image.length)
      at += Math.max(16, Number(image.readBigUInt64BE(at + 8)));
    else if (size >= 8) at += size;
    else return false;
  }
  return false;
}

/**
 * PDQ hashes of every picture in the file, up to `maxFrames` (spread evenly
 * from the first to the last past that): the frames of an animated GIF, WebP
 * or PNG, the pages of a TIFF, the pictures of an AVIF, or the one picture of
 * a still image. Throws as `pdqHash` does when not one could be hashed;
 * otherwise `problem` says why any other was not.
 */
export async function pdqHashFrames(
  file: Buffer,
  maxFrames: number = DEFAULT_MAX_FRAMES,
): Promise<PdqFrames> {
  const sharp = await (loaded ??= load());

  let image = file;
  // An AVIF sequence has a still picture too, which sharp reads only when the
  // file says it is a still one.
  if (file.toString("latin1", 4, 12) === "ftypavis") {
    image = Buffer.from(file);
    image.write("avif", 8, "latin1");
  }

  // Header only, so safe at any size; the limit is applied to each picture.
  const header = (page: number) =>
    sharp(image, {
      failOn: "none",
      limitInputPixels: false,
      ...(page > 0 ? { page, pages: 1 } : {}),
    }).metadata();
  const first = await header(0);
  const { format = "", isProgressive } = first;

  const frames: PdqFrames["frames"] = [];
  let problem: Error | undefined;
  const failed = (error: unknown) => {
    problem ??= error as Error;
    // The hasher is gone: the other frames would fail in the same way.
    return error instanceof HasherUnavailable;
  };

  let apng: Apng | undefined;
  try {
    if (format === "png") apng = readApng(image);
  } catch (error) {
    failed(error);
  }
  const total = apng?.total ?? (PAGED.has(format) ? (first.pages ?? 1) : 1);

  const chosen = framesToHash(total, maxFrames);
  let pagesLeft = PAGES_PIXELS;
  for (const frame of apng ? [0] : chosen) {
    try {
      // The pages of a TIFF and the pictures of an AVIF each have a size.
      const sized = format === "tiff" || format === "heif";
      const { width = 0, height = 0 } =
        frame > 0 && sized ? await header(frame) : first;
      checkSize(
        format,
        width,
        height,
        format === "png" && isProgressive
          ? INTERLACED_PNG_MB_PER_MEGAPIXEL
          : (MB_PER_MEGAPIXEL[format] ?? MB_PER_MEGAPIXEL.heif),
      );
      if (sized && (pagesLeft -= width * height) < 0) {
        failed(new TooManyPixels(`${format}, ${total} pages together`));
        break;
      }
      const picture = sharp(image, {
        failOn: "none",
        sequentialRead: true,
        ...(total > 1 && !apng ? { page: frame, pages: 1 } : {}),
      });
      frames.push({ ...(await hashPicture(picture, width, height)), frame });
    } catch (error) {
      if (failed(error)) break;
    }
  }

  const done = (): PdqFrames => {
    if (frames.length === 0)
      throw problem ?? new Error("No picture in the file");
    return { frames, total, problem };
  };

  if (apng && chosen.length > 1 && !(problem instanceof HasherUnavailable)) {
    const { width, height } = apng;
    const wanted = new Set(chosen.slice(1));
    let frame = apng.stillIsFrame ? 0 : 1;
    try {
      checkSize("animated png", width, height, ANIMATED_PNG_MB_PER_MEGAPIXEL);
      for await (const { canvas, error } of composeApng(
        sharp,
        apng,
        ANIMATED_PNG_PIXELS,
      )) {
        try {
          if (error) failed(error);
          if (wanted.has(frame)) {
            const picture = sharp(canvas, {
              raw: { width, height, channels: 4 },
            });
            frames.push({
              ...(await hashPicture(picture, width, height)),
              frame,
            });
          }
        } catch (problemOfFrame) {
          if (failed(problemOfFrame)) return done();
        }
        wanted.delete(frame);
        frame++;
        if (wanted.size === 0) break;
      }
      if (wanted.size > 0)
        throw new TooManyPixels(`animated png, ${apng.frames.length} frames`);
    } catch (error) {
      failed(error);
    }
  }

  // Nothing here can decode the track of an AVIF sequence: only its still
  // picture has been checked.
  if (format === "heif" && !problem && hasTrack(image))
    problem = new Error("the frames of an AVIF sequence cannot be read");

  return done();
}
