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
export declare function downloadFile(url: string, key: string, iv: string, ip?: string, inspect?: (body: NodeJS.ReadableStream) => Promise<NodeJS.ReadableStream>): Promise<NodeJS.ReadableStream>;
