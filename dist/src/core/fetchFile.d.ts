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
export declare function fetchFile(stream: NodeJS.ReadableStream, key: string, iv: string): NodeJS.ReadableStream;
