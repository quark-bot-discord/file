import type { Match, Matcher } from "./scanner.js";
/**
 * Looks PDQ hashes up in Project Arachnid Shield (Canadian Centre for Child
 * Protection). Only the hash is sent: `POST /v1/pdq` with
 * `{ "hashes": [<base64>, ...] }`. The file never leaves this process.
 *
 * Lookups made within `batchWindowMs` of each other share one request.
 */
export declare class ArachnidShieldMatcher implements Matcher {
    name: string;
    private url;
    /** Why nothing is sent to that address, if so: every lookup fails with it. */
    private refused?;
    private authorization;
    private timeoutMs;
    private batchWindowMs;
    private batchSize;
    private queue;
    private timer?;
    constructor({ username, password, baseUrl, timeoutMs, batchWindowMs, batchSize, }: {
        username: string;
        password: string;
        baseUrl?: string;
        timeoutMs?: number;
        batchWindowMs?: number;
        batchSize?: number;
    });
    private get service();
    private get outage();
    /** The service failed a moment ago, and nobody has to find that out again. */
    get isPaused(): boolean;
    /**
     * For a caller that does without an answer rather than wait for it: no
     * during a pause, and after it yes to one caller, whose request shows
     * whether the service is back. `lookup` itself always asks.
     */
    mayAsk(): boolean;
    private noteFailure;
    lookup(hash: Buffer): Promise<Match | null>;
    private flush;
    private send;
}
