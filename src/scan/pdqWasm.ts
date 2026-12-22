import { PDQ_WASM } from "./pdqBinary.js";

interface Exports {
  memory: { buffer: ArrayBuffer };
  matrix(): number;
  result(): number;
  prepare(width: number, height: number, channels: number): number;
  run(pixels: number, width: number, height: number, channels: number): number;
}

export interface Pixels {
  data: Uint8Array;
  width: number;
  height: number;
  /** 1 (grey) or 3 (red, green, blue). */
  channels: number;
}

/** The program could not be started: no image can be hashed at all. */
export class PdqUnavailable extends Error {}

const SIDE = 64;
const DCT = 16;

const wasm = (
  globalThis as unknown as {
    WebAssembly: {
      Module: new (bytes: Uint8Array) => object;
      Instance: new (module: object) => { exports: unknown };
    };
  }
).WebAssembly;

let loaded: Exports | undefined;

function load(): Exports {
  const { exports } = new wasm.Instance(
    new wasm.Module(Buffer.from(PDQ_WASM, "base64")),
  );
  const pdq = exports as Exports;
  const matrix = new Float32Array(pdq.memory.buffer, pdq.matrix(), DCT * SIDE);
  const scale = Math.fround(Math.sqrt(2 / SIDE));
  for (let i = 0; i < DCT; i++)
    for (let j = 0; j < SIDE; j++)
      matrix[i * SIDE + j] =
        scale * Math.cos((Math.PI / 2 / SIDE) * (i + 1) * (2 * j + 1));
  return pdq;
}

/**
 * The same PDQ hash and quality as Meta's code, from a program (native/pdq.c)
 * that needs about a tenth of the time and no full-size buffers. The hash has
 * the most significant byte first, as Meta's tools print it.
 */
export function pdqOfPixels({ data, width, height, channels }: Pixels): {
  hash: Uint8Array;
  quality: number;
} {
  if (channels !== 1 && channels !== 3)
    throw new Error(`Cannot hash ${channels} channels`);
  if (data.length !== width * height * channels || data.length === 0)
    throw new Error(
      `Expected ${width}x${height}x${channels} bytes, got ${data.length}`,
    );
  let pdq: Exports;
  try {
    pdq = loaded ??= load();
  } catch (error) {
    throw new PdqUnavailable((error as Error).message);
  }
  const at = pdq.prepare(width, height, channels);
  if (at === 0) throw new Error("Not enough memory to hash the image");
  new Uint8Array(pdq.memory.buffer).set(data, at);
  const quality = pdq.run(at, width, height, channels);
  return {
    hash: new Uint8Array(pdq.memory.buffer).slice(
      pdq.result(),
      pdq.result() + 32,
    ),
    quality,
  };
}
