import { createDecipheriv } from "crypto";
import { createZstdDecompress, createBrotliDecompress, createGunzip, } from "zlib";
import { Transform, PassThrough } from "stream";
/**
 * Fetches a file from a stream, decrypts it, and decompresses it
 * Reads the first byte to determine compression type:
 * 0x01 = Brotli, 0x00 = None, gzip's own first byte = gzip (every file stored
 * before August 2025 that is still kept), else = Zstd (August 2025 to 2026)
 * @param {Stream} stream Stream to fetch the file from
 * @param {String} key Key to decrypt the file with
 * @param {String} iv IV to decrypt the file with
 * @returns {Stream}
 */
export function fetchFile(stream, key, iv) {
    const decrypted = stream.pipe(createDecipheriv("aes-256-cbc", key, iv));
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
                else if (indicator === 0x1f) {
                    // gzip, which has no indicator of ours in front of it
                    // @ts-ignore
                    this.decompressor = createGunzip();
                    dataToWrite = chunk;
                }
                else {
                    // Fallback to Zstd for unknown indicators
                    // @ts-ignore
                    this.decompressor = createZstdDecompress();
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
                // Write the data
                if (dataToWrite.length > 0) {
                    // @ts-ignore
                    this.decompressor.write(dataToWrite);
                }
            }
            else {
                // @ts-ignore
                this.decompressor.write(chunk);
            }
            callback();
        },
        flush(callback) {
            // @ts-ignore
            if (this.decompressor) {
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