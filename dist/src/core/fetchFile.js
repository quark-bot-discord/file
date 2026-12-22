import { createDecipheriv } from "crypto";
import { createZstdDecompress, createBrotliDecompress } from "zlib";
import { Transform, PassThrough } from "stream";
/**
 * The writer of the zstd files ended each of them with this empty frame. Node
 * cannot read it when a chunk ends inside it ("Unknown frame descriptor"), and
 * the cipher gives its last block as a chunk of its own, so half of these files
 * failed. It holds nothing, so it is left out.
 */
const EMPTY_LAST_FRAME = Buffer.from("28b52ffd2000010000", "hex");
/**
 * Fetches a file from a stream, decrypts it, and decompresses it
 * Reads the first byte to determine compression type:
 * 0x01 = Brotli, 0x00 = None, unknown/legacy = Zstd fallback
 * @param {Stream} stream Stream to fetch the file from
 * @param {String} key Key to decrypt the file with
 * @param {String} iv IV to decrypt the file with
 * @returns {Stream}
 */
export function fetchFile(stream, key, iv) {
    const decrypted = stream.pipe(createDecipheriv("aes-256-cbc", key, iv));
    // The end of a zstd file, kept back until it is known whether it is the empty
    // frame. Null for the other formats.
    let held = null;
    // Transform stream to read indicator byte and decompress with appropriate algorithm
    const decompressWithFallback = new Transform({
        transform(chunk, encoding, callback) {
            // @ts-ignore
            if (!this.decompressor) {
                // Read first byte to determine compression type
                if (chunk.length === 0) {
                    callback();
                    return;
                }
                const indicator = chunk[0];
                const dataWithoutIndicator = chunk.slice(1);
                // Select decompressor based on indicator byte
                let dataToWrite;
                if (indicator === 0x01) {
                    // @ts-ignore
                    this.decompressor = createBrotliDecompress();
                    dataToWrite = dataWithoutIndicator;
                }
                else if (indicator === 0x00) {
                    // no compression
                    // @ts-ignore
                    this.decompressor = new PassThrough();
                    dataToWrite = dataWithoutIndicator;
                }
                else {
                    // Fallback to Zstd for unknown indicators
                    // @ts-ignore
                    this.decompressor = createZstdDecompress();
                    held = Buffer.alloc(0);
                    dataToWrite = chunk; // Use data with the indicator for Zstd
                }
                // @ts-ignore
                this.decompressor.on("data", (data) => {
                    this.push(data);
                });
                // @ts-ignore
                this.decompressor.on("error", (error) => {
                    this.destroy(error);
                });
                chunk = dataToWrite;
            }
            if (held) {
                const data = Buffer.concat([held, chunk]);
                const end = Math.max(0, data.length - EMPTY_LAST_FRAME.length);
                held = data.subarray(end);
                chunk = data.subarray(0, end);
            }
            if (chunk.length > 0) {
                // @ts-ignore
                this.decompressor.write(chunk);
            }
            callback();
        },
        flush(callback) {
            // @ts-ignore
            if (this.decompressor) {
                if (held && !held.equals(EMPTY_LAST_FRAME)) {
                    // @ts-ignore
                    this.decompressor.write(held);
                }
                // @ts-ignore
                this.decompressor.end(callback);
            }
            else {
                callback();
            }
        },
    });
    // Errors do not cross `pipe()`. A decrypt failure (bad key, truncated
    // ciphertext) on the upstream stage would otherwise be an unhandled error
    // on a stream nobody holds a reference to; route it into the stream the
    // caller actually gets.
    stream.on("error", (error) => decompressWithFallback.destroy(error));
    decrypted.on("error", (error) => decompressWithFallback.destroy(error));
    /**
     * Never an uncaught exception. A stored object that is not valid zstd
     * (`Unknown frame descriptor`) fails after `primeStream` has seen its first
     * bytes as often as before, and then nobody is listening: serverlog reads
     * the stream only when it builds the webhook POST, or not at all for a file
     * a log leaves off. That reached the bot as `uncaughtException` (34 a day on
     * main, 21 Nov). The stream is still destroyed with the error, so whoever
     * reads it later gets it as a rejection, as they would have anyway.
     */
    decompressWithFallback.on("error", () => { });
    return decrypted.pipe(decompressWithFallback);
}
//# sourceMappingURL=fetchFile.js.map