/**
 * Runs the PDQ hash on its own thread, so that the main thread keeps answering
 * while a large image is hashed.
 */
import { parentPort } from "worker_threads";
import { PdqUnavailable, pdqOfPixels } from "./pdqWasm.js";

export interface HashRequest {
  id: number;
  pixels: ArrayBuffer;
  width: number;
  height: number;
  channels: number;
}

export type HashReply =
  | { id: number; hash: Uint8Array; quality: number }
  | { id: number; error: string; unavailable: boolean };

parentPort?.on("message", (request: HashRequest) => {
  const { id, pixels, width, height, channels } = request;
  let reply: HashReply;
  try {
    const data = new Uint8Array(pixels);
    reply = { id, ...pdqOfPixels({ data, width, height, channels }) };
  } catch (error) {
    reply = {
      id,
      error: (error as Error).message,
      unavailable: error instanceof PdqUnavailable,
    };
  }
  parentPort?.postMessage(reply);
});
