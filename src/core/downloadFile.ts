import fetch from "node-fetch";
import { createCipheriv } from "crypto";
import https from "https";
import { pipeline, Readable, Transform } from "stream";
import { getFileType } from "../util/getFileType.js";
import { checkBestCompression } from "../util/checkBestCompression.js";
import { getCompressionIndicator } from "../util/getCompressionIndicator.js";
import { compressData } from "./compressData.js";
import { FileWithheld } from "../scan/withheld.js";

const IDLE_MS = 30_000;

/** Marks an error after which the whole copy is worth another try. */
const retryable = <E extends object>(error: E, extra?: object) =>
  Object.assign(error, { retryable: true }, extra);

function retryAfterMs(header: string | null): number | undefined {
  if (!header) return undefined;
  const seconds = Number(header);
  const ms = Number.isFinite(seconds)
    ? seconds * 1000
    : Date.parse(header) - Date.now();
  return ms > 0 ? ms : undefined;
}

/**
 * Downloads a file from a URL, compresses it with Brotli, and encrypts it
 * Prepends a single byte (0x01) to indicate Brotli compression
 * @param {String} url URL to download the file from
 * @param {String} key Key to encrypt the file with
 * @param {String} iv IV to encrypt the file with
 * @param {String} ip IP address to bind to (optional)
 * @param {Function} inspect Given the downloaded body before anything is done
 * with it; returns the stream to store, or throws FileWithheld (optional)
 * @returns {Promise<ReadableStream>} errors if the download, the compression
 * or the encryption fails, the body is cut short or no data comes for 30 s
 */
export async function downloadFile(
  url: string,
  key: string,
  iv: string,
  ip?: string,
  inspect?: (body: NodeJS.ReadableStream) => Promise<NodeJS.ReadableStream>,
): Promise<NodeJS.ReadableStream> {
  if (!url || !key || !iv) {
    throw new Error("Invalid parameters: url, key, and iv are required");
  }

  const agent = ip ? new https.Agent({ localAddress: ip }) : undefined;

  const controller = new AbortController();
  let received: Transform | undefined;
  let timer: NodeJS.Timeout | undefined;
  const watch = () => {
    clearTimeout(timer);
    timer = setTimeout(() => {
      // Full buffers mean the reader is slow, not the source.
      if (
        received &&
        (received.readableLength >= received.readableHighWaterMark ||
          received.writableLength >= received.writableHighWaterMark)
      )
        return watch();
      received?.destroy(
        retryable(new Error("No data for 30 s while downloading the file")),
      );
      controller.abort();
    }, IDLE_MS);
    timer.unref?.();
  };

  try {
    watch();
    const res = await fetch(url, {
      agent,
      signal: controller.signal as never,
    }).catch((error: Error) => {
      if (error.name === "FetchError" || error.name === "AbortError")
        retryable(error);
      throw error;
    });
    if (!res.ok) {
      throw Object.assign(
        new Error(`Error when downloading file, got status ${res.status}`),
        {
          status: res.status,
          retryable: res.status === 429 || res.status >= 500,
          retryAfterMs: retryAfterMs(res.headers.get("retry-after")),
        },
      );
    }

    if (!res.body) {
      throw new Error("Response body is null");
    }

    const mimeType = getFileType(url, res.headers.get("content-type"));
    const compression = checkBestCompression(mimeType);
    const length = res.headers.get("content-length");
    // With a content-encoding the length is of the encoded body.
    const expected =
      length && !res.headers.get("content-encoding") ? Number(length) : NaN;

    let bytes = 0;
    received = new Transform({
      transform(chunk, encoding, callback) {
        bytes += chunk.length;
        watch();
        callback(null, chunk);
      },
      flush(callback) {
        clearTimeout(timer);
        callback(
          bytes < expected
            ? retryable(
                new Error(`Download cut short: ${bytes} of ${expected} bytes`),
              )
            : null,
        );
      },
    });
    res.body.on("error", retryable);
    pipeline(res.body as Readable, received, () => clearTimeout(timer));

    let headerWritten = false;
    const prependIndicator = new Transform({
      transform(chunk, encoding, callback) {
        if (!headerWritten) {
          this.push(getCompressionIndicator(compression));
          headerWritten = true;
        }
        this.push(chunk);
        callback();
      },
    });

    const body = inspect ? await inspect(received) : received;

    const cipher = createCipheriv("aes-256-cbc", key, iv);
    // An error in any stage destroys them all, the returned one included.
    pipeline(
      body as Readable,
      compressData(compression, length ? Number(length) : undefined),
      prependIndicator,
      cipher,
      () => {},
    );
    return cipher;
  } catch (error: unknown) {
    clearTimeout(timer);
    received?.destroy();
    controller.abort();
    if (error instanceof FileWithheld) throw error;
    const {
      retryable: again,
      status,
      retryAfterMs: after,
    } = error as {
      retryable?: boolean;
      status?: number;
      retryAfterMs?: number;
    };
    throw Object.assign(
      new Error(
        `Failed to download and process file: ${(<Error>error).message}`,
      ),
      { retryable: again, status, retryAfterMs: after },
    );
  }
}
