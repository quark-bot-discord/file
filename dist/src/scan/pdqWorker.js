/**
 * Runs the PDQ hash on its own thread, so that the main thread keeps answering
 * while a large image is hashed.
 */
import { parentPort } from "worker_threads";
import { PdqUnavailable, pdqOfPixels } from "./pdqWasm.js";
parentPort?.on("message", (request) => {
    const { id, pixels, width, height, channels } = request;
    let reply;
    try {
        const data = new Uint8Array(pixels);
        reply = { id, ...pdqOfPixels({ data, width, height, channels }) };
    }
    catch (error) {
        reply = {
            id,
            error: error.message,
            unavailable: error instanceof PdqUnavailable,
        };
    }
    parentPort?.postMessage(reply);
});
//# sourceMappingURL=pdqWorker.js.map