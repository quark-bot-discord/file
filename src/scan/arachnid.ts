import type { Match, Matcher } from "./scanner.js";

/** The address in Arachnid Shield's own client and API spec. */
const DEFAULT_BASE_URL = "https://shield.projectarachnid.com/";
const NO_MATCH = "no-known-match";

/** Plain http would show the credentials and the hashes to the network. */
function isPrivate({ protocol, hostname }: URL) {
  return (
    protocol === "https:" ||
    (protocol === "http:" &&
      (hostname === "localhost" ||
        hostname === "[::1]" ||
        /^127(\.\d+){3}$/.test(hostname)))
  );
}

/**
 * After a request that failed, how long `mayAsk` says no: doubled with each
 * further failure, up to the second figure.
 */
const PAUSE_MS = 10_000;
const LONGEST_PAUSE_MS = 60_000;
/** So long after a pause that nobody ended, the failure says nothing more. */
const FORGET_MS = 60_000;

/** A service that did not answer: until when it is not asked. */
interface Outage {
  waitMs: number;
  until: number;
  /** One caller is asking, and has until then for it. */
  isProbed: boolean;
}

/**
 * By address and credentials, for every matcher in this process: a host has a
 * FileStorage, and so a matcher, for each of its buckets.
 */
const outages = new Map<string, Outage>();

interface Pending {
  resolve: (match: Match | null) => void;
  reject: (error: Error) => void;
}

/**
 * Looks PDQ hashes up in Project Arachnid Shield (Canadian Centre for Child
 * Protection). Only the hash is sent: `POST /v1/pdq` with
 * `{ "hashes": [<base64>, ...] }`. The file never leaves this process.
 *
 * Lookups made within `batchWindowMs` of each other share one request.
 */
export class ArachnidShieldMatcher implements Matcher {
  name = "arachnid-shield";
  private url: string;
  /** Why nothing is sent to that address, if so: every lookup fails with it. */
  private refused?: string;
  private authorization: string;
  private timeoutMs: number;
  private batchWindowMs: number;
  private batchSize: number;
  private queue = new Map<string, Pending[]>();
  private timer?: NodeJS.Timeout;

  constructor({
    username,
    password,
    baseUrl = DEFAULT_BASE_URL,
    timeoutMs = 8000,
    batchWindowMs = 25,
    batchSize = 100,
  }: {
    username: string;
    password: string;
    baseUrl?: string;
    timeoutMs?: number;
    batchWindowMs?: number;
    batchSize?: number;
  }) {
    const url = new URL("/v1/pdq", baseUrl);
    this.url = url.toString();
    if (!isPrivate(url))
      this.refused = `the address of Arachnid Shield (ARACHNID_SHIELD_URL) must be https, not ${url.protocol}//${url.host}`;
    this.authorization =
      "Basic " + Buffer.from(`${username}:${password}`).toString("base64");
    this.timeoutMs = timeoutMs;
    this.batchWindowMs = batchWindowMs;
    this.batchSize = batchSize;
  }

  private get service() {
    return `${this.url} ${this.authorization}`;
  }

  private get outage(): Outage | undefined {
    const outage = outages.get(this.service);
    if (!outage || Date.now() < outage.until + FORGET_MS) return outage;
    outages.delete(this.service);
    return undefined;
  }

  /** The service failed a moment ago, and nobody has to find that out again. */
  get isPaused(): boolean {
    const { outage } = this;
    return !!outage && Date.now() < outage.until;
  }

  /**
   * For a caller that does without an answer rather than wait for it: no
   * during a pause, and after it yes to one caller, whose request shows
   * whether the service is back. `lookup` itself always asks.
   */
  mayAsk(): boolean {
    if (this.isPaused) return false;
    const { outage } = this;
    if (outage) {
      outage.isProbed = true;
      // Should that caller never ask, the next one does.
      outage.until = Date.now() + Math.max(this.timeoutMs, PAUSE_MS);
    }
    return true;
  }

  private noteFailure() {
    const { outage } = this;
    // One of several that were on their way when the first of them failed.
    if (outage && !outage.isProbed && this.isPaused) return;
    const waitMs = outage
      ? Math.min(outage.waitMs * 2, LONGEST_PAUSE_MS)
      : PAUSE_MS;
    outages.set(this.service, {
      waitMs,
      until: Date.now() + waitMs,
      isProbed: false,
    });
  }

  lookup(hash: Buffer): Promise<Match | null> {
    if (this.refused) return Promise.reject(new Error(this.refused));
    const key = hash.toString("base64");
    return new Promise((resolve, reject) => {
      const waiting = this.queue.get(key);
      if (waiting) waiting.push({ resolve, reject });
      else this.queue.set(key, [{ resolve, reject }]);

      if (this.queue.size >= this.batchSize) this.flush();
      else this.timer ??= setTimeout(() => this.flush(), this.batchWindowMs);
    });
  }

  private flush() {
    clearTimeout(this.timer);
    this.timer = undefined;
    const batch = this.queue;
    this.queue = new Map();
    if (batch.size === 0) return;

    this.send([...batch.keys()]).then(
      (scanned) => {
        outages.delete(this.service);
        for (const [hash, waiting] of batch) {
          const entry = scanned[hash];
          // A hash the service did not answer for has not been checked.
          if (!entry || typeof entry.classification !== "string") {
            const error = new Error("Arachnid Shield returned no result");
            waiting.forEach((w) => w.reject(error));
            continue;
          }
          const match: Match | null =
            entry.classification === NO_MATCH
              ? null
              : {
                  category: entry.classification,
                  matchType: entry.match_type ?? null,
                  // A list, one entry per known file it is near.
                  reference: Array.isArray(entry.near_match_details)
                    ? entry.near_match_details[0]?.sha256_hex
                    : undefined,
                  details: entry,
                };
          waiting.forEach((w) => w.resolve(match));
        }
      },
      (error: Error) => {
        this.noteFailure();
        for (const waiting of batch.values())
          waiting.forEach((w) => w.reject(error));
      },
    );
  }

  private async send(hashes: string[]): Promise<Record<string, any>> {
    let res: Response;
    try {
      res = await fetch(this.url, {
        method: "POST",
        headers: {
          Authorization: this.authorization,
          "Content-Type": "application/json; charset=utf-8",
        },
        body: JSON.stringify({ hashes }),
        signal: AbortSignal.timeout(this.timeoutMs),
      });
    } catch (error) {
      // Node's fetch says only "fetch failed"; the reason (DNS, refused,
      // TLS, timeout) is on its cause.
      const cause = (error as { cause?: { code?: string; message?: string } })
        .cause;
      const why = cause?.code ?? cause?.message;
      throw new Error(
        `could not reach ${new URL(this.url).host}: ${(error as Error).message}${why ? ` (${why})` : ""}`,
      );
    }
    if (!res.ok) throw new Error(`Arachnid Shield answered ${res.status}`);
    const body = (await res.json()) as { scanned_hashes?: Record<string, any> };
    if (
      !body ||
      typeof body.scanned_hashes !== "object" ||
      !body.scanned_hashes
    )
      throw new Error("Arachnid Shield answered without scanned_hashes");
    return body.scanned_hashes;
  }
}
