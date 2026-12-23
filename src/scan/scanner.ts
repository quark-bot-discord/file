import { Readable } from "stream";
import {
  DEFAULT_MAX_FRAMES,
  HasherUnavailable,
  pdqHashFrames,
  TooManyPixels,
} from "./pdq.js";
import type { PdqFrames, PdqResult } from "./pdq.js";
import type { Quarantine, QuarantineSubject } from "../quarantine/index.js";
import { count } from "./counts.js";
import { isHashableImage, SNIFF_BYTES } from "./sniff.js";
import type { ScanStage } from "./withheld.js";

export interface Match {
  /** The matcher's classification, e.g. `csam`. */
  category: string;
  /** `exact`, `near`, or null if the matcher does not say. */
  matchType: string | null;
  /** The matcher's identifier for the database entry that matched, if any. */
  reference?: string;
  /** The matcher's answer for this hash, as it gave it: the basis for a report. */
  details?: unknown;
}

/** A service that answers "is this hash known?". It is only ever given a hash. */
export interface Matcher {
  name: string;
  lookup(hash: Buffer): Promise<Match | null>;
}

export type Verdict =
  | {
      status: "clear";
      /** Base64 PDQ hash of the first frame. */
      hash: string;
      /** Every frame's hash that was looked up, base64. */
      hashes?: string[];
      /** Frames in the file, and how many were hashed. */
      frames?: { total: number; checked: number };
    }
  | ({
      status: "match";
      /** Base64 PDQ hash of the frame that matched. */
      hash: string;
      provider: string;
      /** Which frame matched (0 for a still image). */
      frame?: number;
      hashes?: string[];
      frames?: { total: number; checked: number };
    } & Match)
  /** Nothing to check: not an image, or an image with no features to hash. */
  | { status: "skipped"; reason: string }
  /**
   * An image that should have been checked and was not: the matcher or the
   * hasher is unavailable, the scanner is busy, or the image is too large or
   * cannot be decoded.
   */
  | { status: "error"; reason: string };

export interface Detection {
  time: string;
  stage: ScanStage;
  /** Where it was found: a logged attachment, an asset, a dashboard upload. */
  source?: "bot" | "assets" | "dashboard";
  provider: string;
  category: string;
  match_type: string | null;
  /** Base64 PDQ hash of the frame that matched. */
  pdq: string;
  /** Which frame of an animation matched. */
  frame?: number;
  /** Every frame hash that was looked up, base64. */
  hashes?: string[];
  /** Frames in the file, and how many were checked. */
  frames?: { total: number; checked: number };
  /** The matcher's identifier for the database entry that matched. */
  reference?: string;
  /** The matcher's answer, as it gave it. Kept in quarantine, not alerted. */
  match_details?: unknown;
  guild_id: string;
  channel_id?: string;
  attachment_id?: string;
  /** The Discord account that posted or uploaded it, when known. */
  user_id?: string;
  /** Object name in the bucket (a marker at `store`, the file at `reupload`). */
  object?: string;
  /** The dashboard route an upload came to. */
  route?: string;
  /** Whatever the caller passed, e.g. message_id and user_id. */
  context?: Record<string, string>;
}

/**
 * What goes into quarantine with a detection, besides the detection itself.
 * None of it is ever sent in the alert.
 */
export interface DetectionEvidence {
  /** The file itself, exactly as it was received. */
  content?: Buffer;
  /** Its type, e.g. image/png. */
  contentType?: string;
  /** Its name, as the uploader gave it. */
  fileName?: string;
  /** Its size as Discord declared it, to notice a download cut short. */
  declaredBytes?: number;
  /** Who sent it and from where, as far as the caller knows. */
  subject?: QuarantineSubject;
  /**
   * The relevant data about that person from the two weeks before, as the
   * caller holds it. Called only on a match. Errors are recorded, not thrown.
   */
  relevantData?: () => unknown | Promise<unknown>;
  /**
   * Reads the file again from where it is stored. With it, a file the
   * quarantine did not take is not held in memory between tries.
   */
  reload?: () => Promise<Buffer | undefined>;
  /**
   * Called once the file is in quarantine, now or after later tries: from
   * then on no other copy of it is needed.
   */
  onKept?: (id: string) => void | Promise<void>;
}

/** What became of a file that was not checked this time. */
export type UncheckedOutcome =
  | "stored"
  | "withheld"
  | "returned"
  | "returned_checked_before";

/** A match whose file is not in quarantine yet. */
interface OpenMatch {
  key: string;
  /** The quarantine item it is, or will be. */
  id?: string;
  detection: Detection;
  evidence: Omit<DetectionEvidence, "content">;
  /** Undefined between tries when `evidence.reload` can read it again. */
  content?: Buffer;
  relevant?: { data?: unknown; error?: string; bytes: number };
  since: number;
  tries: number;
  /** Set while it waits for another try. */
  timer?: NodeJS.Timeout;
}

/** A 1x1 PNG. */
const SELF_TEST_IMAGE = Buffer.from(
  "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==",
  "base64",
);

const CACHE_ENTRIES = 20_000;
const CACHE_MS = 10 * 60 * 1000;
const COMPLAIN_EVERY_MS = 60_000;

/** Waits between the tries to put a matched file in quarantine; the last repeats. */
const KEEP_WAITS_MS = [10_000, 30_000, 60_000, 120_000, 300_000];
/** Under the day after which the quarantine lists a file without its record. */
const KEEP_TRYING_MS = 12 * 60 * 60 * 1000;
/** Matches waiting for another try at once, and the bytes held for them. */
const MAX_WAITING_MATCHES = 50;
const MAX_WAITING_BYTES = 64 * 1024 * 1024;
const RELEVANT_DATA_MS = 30_000;

/** Meta's guidance: a PDQ hash with quality under 50 says nothing useful. */
const MIN_QUALITY = 50;

/**
 * The first `bytes` of a stream, put back afterwards so the stream can still
 * be read from the start. `ended` means the whole stream was shorter than
 * that and has been used up.
 */
function peek(
  stream: Readable,
  bytes: number,
): Promise<{ head: Buffer; ended: boolean }> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let length = 0;
    const cleanup = () => {
      stream.removeListener("readable", onReadable);
      stream.removeListener("end", onEnd);
      stream.removeListener("error", onError);
    };
    const onReadable = () => {
      let chunk: Buffer | null;
      while (length < bytes && (chunk = stream.read() as Buffer | null)) {
        chunks.push(chunk);
        length += chunk.length;
      }
      if (length >= bytes) {
        cleanup();
        const head = Buffer.concat(chunks);
        stream.unshift(head);
        resolve({ head, ended: false });
      }
    };
    const onEnd = () => {
      cleanup();
      resolve({ head: Buffer.concat(chunks), ended: true });
    };
    const onError = (error: Error) => {
      cleanup();
      reject(error);
    };
    stream.on("readable", onReadable);
    stream.once("end", onEnd);
    stream.once("error", onError);
  });
}

/** The whole stream in memory. Gives up past `limit` bytes or `timeoutMs`. */
function readAll(
  stream: Readable,
  limit: number,
  timeoutMs: number,
): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    // Failed while waiting for a turn: its `error` event has already gone.
    if (stream.errored) return reject(stream.errored);
    const chunks: Buffer[] = [];
    let length = 0;
    const cleanup = () => {
      clearTimeout(timer);
      stream.removeListener("data", onData);
      stream.removeListener("end", onEnd);
      stream.removeListener("error", onError);
    };
    const abandon = (error: Error) => {
      cleanup();
      // Swallow whatever the stream emits while it is torn down.
      stream.on("error", () => {});
      stream.destroy();
      reject(error);
    };
    const onData = (chunk: Buffer) => {
      chunks.push(chunk);
      length += chunk.length;
      if (length > limit) abandon(new Error("File is larger than declared"));
    };
    const onEnd = () => {
      cleanup();
      resolve(Buffer.concat(chunks));
    };
    const onError = (error: Error) => {
      cleanup();
      reject(error);
    };
    const timer = setTimeout(
      () =>
        abandon(
          Object.assign(new Error("Timed out reading the file to check it"), {
            retryable: true,
          }),
        ),
      timeoutMs,
    );
    stream.on("data", onData);
    stream.once("end", onEnd);
    stream.once("error", onError);
  });
}

/**
 * Who sent it: the caller's subject over what the detection says, with the
 * server's name from the relevant data when the caller only had it there.
 */
function subjectOf(
  detection: Detection,
  given: QuarantineSubject | undefined,
  relevant: unknown,
): QuarantineSubject {
  const subject: QuarantineSubject = {
    user_id: detection.user_id ?? detection.context?.user_id,
    guild_id: detection.guild_id,
    channel_id: detection.channel_id,
    message_id: detection.context?.message_id,
    attachment_id: detection.attachment_id,
  };
  for (const [key, value] of Object.entries(given ?? {}))
    if (value !== undefined && value !== null)
      (subject as Record<string, unknown>)[key] = value;
  const guildName = (relevant as { guild?: { name?: unknown } } | undefined)
    ?.guild?.name;
  if (!subject.guild_name && typeof guildName === "string")
    subject.guild_name = guildName;
  return subject;
}

/**
 * What is needed to find a match, for the ordinary log. Not who, not the
 * hashes and not the service's answer: those are in the sealed record. An
 * asset's other ids are its owner's and its picture's, so only its object.
 */
function placeOf(id: string | undefined, d: Detection): string {
  const asset = d.source === "assets";
  return JSON.stringify({
    item: id,
    time: d.time,
    stage: d.stage,
    source: d.source,
    guild_id: d.guild_id || undefined,
    channel_id: asset ? undefined : d.channel_id,
    message_id: d.context?.message_id,
    attachment_id: asset ? undefined : d.attachment_id,
    object: d.object,
    route: d.route,
  });
}

/** The matcher's word for it, if it is one of those known today. */
const categoryLabel = (category: string) =>
  category === "csam" || category === "harmful-abusive-material"
    ? category
    : "other";

export class Scanner {
  matcher: Matcher;
  hasher: (image: Buffer) => Promise<PdqResult>;
  frameHasher: (image: Buffer, maxFrames: number) => Promise<PdqFrames>;
  maxFrames: number;
  quarantine?: Quarantine;
  maxBytes: number;
  failClosed: boolean;
  onDetection?: (detection: Detection) => void;
  onQuarantined?: (id: string, detection: Detection) => void;
  alertWebhook?: string;
  concurrency: number;
  private maxWaiting: number;
  private maxWaitMs: number;
  private readTimeoutMs: number;
  private active = 0;
  private waiting: { grant: () => void }[] = [];
  private cache = new Map<string, { verdict: Verdict; expires: number }>();
  /** Matches with nothing left to do for their file, and the item if kept. */
  private finished = new Map<string, { id?: string }>();
  /** Matches somebody has been told of. */
  private alerted = new Set<string>();
  /** Matches being reported at this moment. */
  private reporting = new Set<string>();
  private open = new Map<string, OpenMatch>();
  private work = new Set<Promise<unknown>>();
  private complaints = new Map<string, { at: number; more: number }>();

  constructor({
    matcher,
    hasher,
    frameHasher,
    maxFrames = DEFAULT_MAX_FRAMES,
    quarantine,
    maxBytes = 32 * 1024 * 1024,
    concurrency = 2,
    maxWaiting = 200,
    maxWaitMs = 20_000,
    readTimeoutMs = 30_000,
    failClosed = true,
    onDetection,
    onQuarantined,
    alertWebhook,
  }: {
    matcher: Matcher;
    /** Computes the hash of one frame. Only replaced in tests. */
    hasher?: (image: Buffer) => Promise<PdqResult>;
    /** Computes the hash of each frame. Only replaced in tests. */
    frameHasher?: (image: Buffer, maxFrames: number) => Promise<PdqFrames>;
    /**
     * Pictures of one file (frames, pages) that are checked. Past this many,
     * this many are checked, spread evenly from the first to the last.
     */
    maxFrames?: number;
    /** Where a matched file and its data are kept for a report. */
    quarantine?: Quarantine;
    /** Images larger than this are not read into memory and so not checked. */
    maxBytes?: number;
    /**
     * Images held in memory and hashed at once. One decode is allowed up to
     * about 150 MB, so this bounds what a burst of hostile images can take.
     */
    concurrency?: number;
    /** At `store`, give up rather than queue behind more than this many. */
    maxWaiting?: number;
    /** Give up waiting for a turn after this long. */
    maxWaitMs?: number;
    /** Give up reading one image into memory after this long. */
    readTimeoutMs?: number;
    /**
     * What happens before a re-upload to an image that could not be checked:
     * true withholds it unless it passed the check when it was stored; false
     * lets it through.
     */
    failClosed?: boolean;
    onDetection?: (detection: Detection) => void;
    /**
     * Called once a match is in quarantine, e.g. to have the website add
     * what it holds about the person to the same item.
     */
    onQuarantined?: (id: string, detection: Detection) => void;
    /** Discord webhook URL that receives one message per detection. */
    alertWebhook?: string;
  }) {
    this.matcher = matcher;
    this.frameHasher =
      frameHasher ??
      (hasher
        ? async (image: Buffer) => ({
            frames: [{ ...(await hasher(image)), frame: 0 }],
            total: 1,
          })
        : pdqHashFrames);
    this.hasher =
      hasher ??
      (async (image: Buffer) => (await this.frameHasher(image, 1)).frames[0]);
    this.maxFrames = maxFrames;
    this.quarantine = quarantine;
    this.maxBytes = maxBytes;
    this.concurrency = concurrency;
    this.maxWaiting = maxWaiting;
    this.maxWaitMs = maxWaitMs;
    this.readTimeoutMs = readTimeoutMs;
    this.failClosed = failClosed;
    this.onDetection = onDetection;
    this.onQuarantined = onQuarantined;
    this.alertWebhook = alertWebhook;
  }

  /**
   * Check one whole file held in memory. Every frame of an animation is
   * checked, up to `maxFrames`. Never throws.
   */
  async check(file: Buffer, stage: ScanStage = "upload"): Promise<Verdict> {
    return this.noted(stage, await this.verdictOn(file));
  }

  private async verdictOn(file: Buffer): Promise<Verdict> {
    if (!isHashableImage(file))
      return { status: "skipped", reason: "not_image" };

    let pdq: PdqFrames;
    try {
      pdq = await this.frameHasher(file, this.maxFrames);
    } catch (error) {
      return this.notHashed(error);
    }
    const usable = pdq.frames.filter((f) => f.quality >= MIN_QUALITY);
    const frames = { total: pdq.total, checked: pdq.frames.length };
    const hashes = [...new Set(usable.map((f) => f.hash.toString("base64")))];

    const answers = await Promise.allSettled(
      hashes.map((hash) => this.lookupOne(Buffer.from(hash, "base64"))),
    );
    const unanswered = answers.find((a) => a.status === "rejected");
    if (unanswered)
      this.complain(
        "matcher_unavailable",
        `MATCHER UNAVAILABLE: ${(unanswered.reason as Error).message}`,
      );

    // A match stands, whatever became of the other frames.
    for (const answer of answers) {
      if (answer.status !== "fulfilled" || answer.value.status !== "match")
        continue;
      const verdict = answer.value;
      const frame = usable.find(
        (f) => f.hash.toString("base64") === verdict.hash,
      )?.frame;
      return { ...verdict, frame, hashes, frames };
    }
    if (unanswered) return { status: "error", reason: "matcher_unavailable" };
    if (pdq.problem) return this.notHashed(pdq.problem);
    if (usable.length === 0)
      return { status: "skipped", reason: "featureless" };
    return { status: "clear", hash: hashes[0], hashes, frames };
  }

  private notHashed(error: unknown): Verdict {
    if (error instanceof HasherUnavailable) {
      this.complain(
        "hasher_unavailable",
        `HASHER UNAVAILABLE, no image is being checked: ${error.message}`,
      );
      return { status: "error", reason: "hasher_unavailable" };
    }
    return {
      status: "error",
      reason:
        error instanceof TooManyPixels ? "too_many_pixels" : "undecodable",
    };
  }

  /** Count a verdict, and say in the log when there is none. */
  private noted<V extends Verdict>(stage: ScanStage, verdict: V): V {
    if (verdict.status === "clear" || verdict.status === "match") {
      count("checks", { stage, result: verdict.status });
    } else if (verdict.reason !== "not_image") {
      const { status, reason } = verdict;
      count("checks", { stage, result: status, reason });
      if (reason === "featureless")
        this.complain(
          reason,
          `NOT COMPARED at ${stage}: too little in the picture (${reason})`,
        );
      else if (!reason.endsWith("_unavailable"))
        this.complain(reason, `NOT CHECKED at ${stage}: ${reason}`);
    }
    return verdict;
  }

  /** One hash looked up, through the cache. Throws if the matcher fails. */
  private async lookupOne(hash: Buffer): Promise<Verdict> {
    const key = hash.toString("base64");
    const cached = this.cache.get(key);
    if (cached && cached.expires > Date.now()) return cached.verdict;
    const match = await this.matcher.lookup(hash);
    const verdict: Verdict = match
      ? { status: "match", hash: key, provider: this.matcher.name, ...match }
      : { status: "clear", hash: key };
    if (this.cache.size >= CACHE_ENTRIES) this.cache.clear();
    this.cache.set(key, { verdict, expires: Date.now() + CACHE_MS });
    return verdict;
  }

  /**
   * Check a file that is still a stream. An image is read into memory, checked,
   * and handed back as a new stream over the same bytes. Anything that is not
   * read into memory is handed back as the same stream, unread.
   * Rejects only if the stream itself fails or stalls.
   */
  async scanStream(
    source: NodeJS.ReadableStream,
    size: number,
    stage: ScanStage,
  ): Promise<{ verdict: Verdict; stream: Readable; file?: Buffer }> {
    const stream = source as Readable;
    const unread = (verdict: Verdict) => ({
      verdict: this.noted(stage, verdict),
      stream,
    });

    const { head, ended } = await peek(stream, SNIFF_BYTES);
    if (ended) {
      // Shorter than any image header, and used up by looking.
      return {
        verdict: { status: "skipped", reason: "not_image" },
        stream: Readable.from(head.length !== 0 ? [head] : [], {
          objectMode: false,
        }),
      };
    }
    if (!isHashableImage(head))
      return unread({ status: "skipped", reason: "not_image" });
    if (size > this.maxBytes)
      return unread({ status: "error", reason: "too_large" });

    // New uploads do not queue without limit: a file that is not checked now
    // is checked before any re-upload.
    if (!(await this.acquire(stage === "store" ? this.maxWaiting : Infinity)))
      return unread({ status: "error", reason: "busy" });
    try {
      const file = await readAll(stream, this.maxBytes, this.readTimeoutMs);
      return {
        verdict: await this.check(file, stage),
        stream: Readable.from([file], { objectMode: false }),
        file,
      };
    } finally {
      this.release();
    }
  }

  private acquire(maxWaiting: number): Promise<boolean> {
    if (this.active < this.concurrency) {
      this.active++;
      return Promise.resolve(true);
    }
    if (this.waiting.length >= maxWaiting) return Promise.resolve(false);
    return new Promise((resolve) => {
      const waiter = {
        grant: () => {
          clearTimeout(timer);
          resolve(true);
        },
      };
      const timer = setTimeout(() => {
        const index = this.waiting.indexOf(waiter);
        if (index !== -1) this.waiting.splice(index, 1);
        resolve(false);
      }, this.maxWaitMs);
      this.waiting.push(waiter);
    });
  }

  private release() {
    const next = this.waiting.shift();
    if (next) next.grant();
    else this.active--;
  }

  /**
   * Count a file that was not checked this time, by what became of it, and
   * say so in the log.
   */
  noteUnchecked(
    reason: string,
    stage: ScanStage = "reupload",
    outcome: UncheckedOutcome = "withheld",
  ) {
    count("unchecked", { stage, outcome, reason });
    const what = {
      stored: "STORED UNCHECKED",
      withheld: "WITHHELD UNCHECKED",
      returned: "HANDED OUT UNCHECKED (FILE_SCAN_FAIL_MODE is open)",
      returned_checked_before:
        "HANDED OUT on the check made when it was stored",
    }[outcome];
    this.complain(outcome, `${what}: the check could not run (${reason})`);
  }

  /** A loud log line, at most one of its kind a minute. */
  private complain(kind: string, message: string) {
    const last = this.complaints.get(kind);
    if (last && Date.now() - last.at < COMPLAIN_EVERY_MS) {
      last.more++;
      return;
    }
    this.complaints.set(kind, { at: Date.now(), more: 0 });
    console.error(
      `[FILE SCAN] ${message}${last?.more ? ` (and ${last.more} more like it since the last line)` : ""}`,
    );
  }

  /**
   * Hash a built-in image and make one authenticated lookup with it, and log
   * one line saying whether the check is live, so a missing native module or
   * refused credentials show up at start-up rather than as files silently
   * going unchecked. The lookup is the authenticated call (Arachnid Shield
   * answers 401 to wrong credentials); the image is a 1x1 PNG.
   */
  async selfTest(app = "this process"): Promise<boolean> {
    if (!this.quarantine)
      console.error(
        "[FILE SCAN] QUARANTINE NOT CONFIGURED (QUARANTINE_BUCKET, QUARANTINE_KEY): matches are withheld and alerted but not kept for a report",
      );
    try {
      const { hash } = await this.hasher(SELF_TEST_IMAGE);
      await this.matcher.lookup(hash);
      console.log(
        `[FILE SCAN] LIVE in ${app}: hashing works and ${this.matcher.name} accepted the credentials${this.quarantine ? "; quarantine configured" : ""}`,
      );
      return true;
    } catch (error) {
      console.error(
        `[FILE SCAN] NOT LIVE in ${app}, images cannot be checked: ${(error as Error).message}`,
      );
      return false;
    }
  }

  /** Something `settled` waits for. */
  track<T>(work: Promise<T>): Promise<T> {
    this.work.add(work);
    const over = () => void this.work.delete(work);
    work.then(over, over);
    return work;
  }

  /**
   * For the host's shutdown: resolves when every match found so far has been
   * dealt with (the alert, the quarantine, the stored copy), or after
   * `waitMs`. A file that waits for another try is tried now. Resolves with
   * the number of matches whose file is not in quarantine, each logged.
   */
  async settled(waitMs?: number): Promise<number> {
    for (const match of [...this.open.values()])
      if (match.timer) void this.track(this.keep(match));
    let deadline: NodeJS.Timeout | undefined;
    const late = new Promise<void>((resolve) => {
      if (waitMs !== undefined) deadline = setTimeout(resolve, waitMs);
    });
    const done = (async () => {
      while (this.work.size > 0) await Promise.allSettled([...this.work]);
    })();
    await Promise.race([done, late]);
    clearTimeout(deadline);
    for (const { id, detection } of this.open.values())
      console.error(
        `[FILE SCAN] NOT QUARANTINED so far ${placeOf(id, detection)}`,
      );
    return this.open.size;
  }

  /**
   * Record a match: a log line, a count, the caller's callback and the alert
   * webhook first, then the quarantine. The alert carries identifiers and
   * hashes only: never the file, a link to it, or anything about the person
   * beyond their id.
   *
   * Resolves with the quarantine id, or undefined when nothing was kept (no
   * quarantine configured, a repeat, or the write failed: each logged). A
   * file the quarantine did not take is tried again for 12 hours, within
   * limits; past them a later copy of it is taken in. Never rejects.
   */
  report(
    detection: Detection,
    evidence: DetectionEvidence = {},
  ): Promise<string | undefined> {
    return this.track(this.handleMatch(detection, evidence));
  }

  private async handleMatch(
    detection: Detection,
    { content, ...evidence }: DetectionEvidence,
  ): Promise<string | undefined> {
    const key = detection.attachment_id
      ? `${detection.guild_id}/${detection.channel_id}/${detection.attachment_id}`
      : `${detection.source}/${detection.guild_id}/${detection.user_id}/${detection.pdq}`;
    const before = this.finished.get(key);
    const repeat =
      this.reporting.has(key) ||
      this.open.has(key) ||
      (before !== undefined && this.alerted.has(key));

    let problem: string | undefined;
    if (!this.quarantine) problem = "no quarantine store is configured";
    else if (!content) problem = "the file was not in hand to keep";
    const id =
      before?.id ??
      this.open.get(key)?.id ??
      (problem || repeat ? undefined : this.quarantine?.newId?.());

    // Known from here on, whatever fails next: nothing above can fail, and
    // the alert is on its way before the first thing that is waited for.
    console.warn(
      `[FILE SCAN] MATCH ${repeat ? "(repeat) " : ""}${placeOf(id, detection)}`,
    );
    count("matches", {
      stage: detection.stage,
      source: detection.source ?? "unknown",
      category: categoryLabel(detection.category),
      repeat: String(repeat),
    });
    if (before?.id && evidence.onKept)
      void this.track(this.afterKept(evidence.onKept, before.id));
    if (repeat) return undefined;

    this.reporting.add(key);
    try {
      try {
        this.onDetection?.(detection);
      } catch (error) {
        console.error("[FILE SCAN] onDetection failed", error);
      }
      const told = this.alerted.has(key)
        ? undefined
        : this.alert(
            key,
            detection,
            before?.id ? { id: before.id } : { id, problem },
          );
      if (before?.id) {
        await told;
        return undefined;
      }
      if (problem) {
        console.error(
          `[FILE SCAN] NOT QUARANTINED ${problem} ${placeOf(id, detection)}`,
        );
        count("evidence", {
          result: this.quarantine ? "lost" : "no_quarantine",
        });
        if (!this.quarantine) this.finish(key, {});
        await told;
        return undefined;
      }
      const match: OpenMatch = {
        key,
        id,
        detection,
        evidence,
        content,
        since: Date.now(),
        tries: 0,
      };
      content = undefined;
      this.open.set(key, match);
      const [kept] = await Promise.all([this.keep(match), told]);
      return kept;
    } finally {
      this.reporting.delete(key);
    }
  }

  private finish(key: string, item: { id?: string }) {
    if (this.finished.size >= CACHE_ENTRIES) this.finished.clear();
    this.finished.set(key, item);
  }

  /** One try to put a matched file in quarantine; plans the next if it fails. */
  private async keep(match: OpenMatch): Promise<string | undefined> {
    const { key, detection, evidence } = match;
    clearTimeout(match.timer);
    match.timer = undefined;
    match.tries++;
    let id: string;
    try {
      const content = match.content ?? (await evidence.reload?.());
      if (!content) {
        await this.notKept(
          match,
          "the stored copy is gone, or another process has put it in quarantine and emptied it",
          true,
        );
        return undefined;
      }
      match.relevant ??= await this.relevantData(evidence);
      id = await (this.quarantine as Quarantine).put({
        id: match.id,
        detection,
        content,
        contentType: evidence.contentType,
        fileName: evidence.fileName,
        declaredBytes: evidence.declaredBytes,
        subject: subjectOf(detection, evidence.subject, match.relevant.data),
        relevantData: match.relevant.data,
        relevantDataError: match.relevant.error,
      });
    } catch (error) {
      await this.notKept(
        match,
        `the quarantine write failed: ${(error as Error).message.slice(0, 300)}`,
      );
      return undefined;
    }

    this.finish(key, { id });
    this.open.delete(key);
    count("evidence", { result: "kept" });
    try {
      this.onQuarantined?.(id, detection);
    } catch (error) {
      console.error("[FILE SCAN] onQuarantined failed", error);
    }
    if (evidence.onKept) void this.track(this.afterKept(evidence.onKept, id));
    if (match.tries > 1) {
      console.warn(
        `[FILE SCAN] QUARANTINED after ${match.tries} tries ${placeOf(id, detection)}`,
      );
      await this.say(
        `Quarantined after ${match.tries} tries as \`${id}\`: prepare the NCA report from /admin/safety.`,
        placeOf(id, detection),
      );
    }
    return id;
  }

  private async afterKept(
    onKept: NonNullable<DetectionEvidence["onKept"]>,
    id: string,
  ) {
    try {
      await onKept(id);
    } catch (error) {
      console.error(
        `[FILE SCAN] item ${id} is kept, but its stored copy could not be replaced: ${(error as Error).message}`,
      );
    }
  }

  private async relevantData(evidence: OpenMatch["evidence"]) {
    let timer: NodeJS.Timeout | undefined;
    try {
      const data = await Promise.race([
        evidence.relevantData?.(),
        new Promise<never>((_, reject) => {
          timer = setTimeout(
            () => reject(new Error("not ready after 30 s")),
            RELEVANT_DATA_MS,
          );
        }),
      ]);
      const bytes = data ? Buffer.byteLength(JSON.stringify(data) ?? "") : 0;
      return { data, bytes };
    } catch (error) {
      return { error: (error as Error).message, bytes: 0 };
    } finally {
      clearTimeout(timer);
    }
  }

  /** A try failed: wait for the next one, or give the file up. */
  private async notKept(match: OpenMatch, problem: string, gone = false) {
    const { id, detection, evidence, tries } = match;
    const place = placeOf(id, detection);
    const item = id ? ` item \`${id}\`` : "";
    if (evidence.reload) match.content = undefined;

    const waiting = [...this.open.values()].filter((m) => m.timer);
    const size = (m: OpenMatch) =>
      (m.content?.length ?? 0) + (m.relevant?.bytes ?? 0);
    const held = waiting.reduce((sum, m) => sum + size(m), 0);
    const limit = Math.max(MAX_WAITING_BYTES, this.maxBytes);
    let why: string | undefined;
    if (gone) why = "nothing is left to try again with";
    else if (Date.now() - match.since > KEEP_TRYING_MS)
      why = "tried for 12 hours";
    else if (
      waiting.length >= MAX_WAITING_MATCHES ||
      (held > 0 && held + size(match) > limit)
    )
      why = "too many files are waiting already";

    if (why) {
      this.open.delete(match.key);
      match.content = undefined;
      count("evidence", { result: "lost" });
      console.error(
        `[FILE SCAN] NOT QUARANTINED, given up (${why}): ${problem} ${place}`,
      );
      await this.say(
        `**NOT QUARANTINED**, given up (${why}):${item}: ${problem}. A later copy of the file is taken in.${!gone && evidence.reload && detection.object ? ` The stored copy, object \`${detection.object}\`, is withheld and stays until it expires.` : ""}`,
        place,
      );
      return;
    }

    const wait = KEEP_WAITS_MS[Math.min(tries, KEEP_WAITS_MS.length) - 1];
    match.timer = setTimeout(() => void this.track(this.keep(match)), wait);
    // `settled` is what keeps a process that is shutting down for these.
    match.timer.unref();
    console.error(
      `[FILE SCAN] NOT QUARANTINED yet, next try in ${wait / 1000} s: ${problem} ${place}`,
    );
    if (tries > 1) return;
    count("evidence", { result: "waiting" });
    await this.say(
      `**NOT QUARANTINED** yet:${item}: ${problem}. It is tried again for 12 hours; another message says how it ended.`,
      place,
    );
  }

  private async alert(
    key: string,
    detection: Detection,
    { id, problem }: { id?: string; problem?: string },
  ) {
    const stage =
      detection.stage === "store"
        ? "before storing (the original may still be on Discord)"
        : detection.stage === "reupload"
          ? detection.source === "assets"
            ? "already stored (the job that found it deletes the stored copy)"
            : "before re-upload (the stored copy is withheld, and emptied once the file is in quarantine)"
          : `refused at upload on the dashboard${detection.route ? ` (${detection.route})` : ""}`;
    const where = [
      `Server \`${detection.guild_id}\``,
      detection.channel_id &&
        `${detection.source === "assets" ? "belongs to" : "channel"} \`${detection.channel_id}\``,
      detection.attachment_id &&
        `${detection.source === "assets" ? "image" : "attachment"} \`${detection.attachment_id}\``,
      detection.user_id && `user \`${detection.user_id}\``,
    ].filter(Boolean);
    const lines = [
      `**${detection.stage === "upload" ? "Upload refused" : "File withheld"}: matched \`${detection.category}\`** (${detection.provider}, ${detection.match_type ?? "unknown"} match${detection.frame ? `, frame ${detection.frame}` : ""})`,
      `Stage: ${stage}`,
      where.join(" · "),
      ...Object.entries(detection.context ?? {}).map(
        ([name, value]) => `${name} \`${value}\``,
      ),
      `PDQ \`${detection.pdq}\`${detection.reference ? ` · matched entry \`${detection.reference}\`` : ""}`,
      `${detection.object ? `Object \`${detection.object}\` · ` : ""}${detection.time}`,
      problem
        ? `**NOT QUARANTINED**: ${problem}.`
        : `Quarantine item${id ? ` \`${id}\`` : ""}: prepare the NCA report from /admin/safety. Another message follows if the file could not be kept.`,
      "Do not open the file. Follow the abuse and takedown procedure, section 4A.",
    ];
    const place = placeOf(id, detection);
    if (!this.alertWebhook) {
      count("alerts", { result: "no_webhook" });
      console.error(
        `[FILE SCAN] NO ALERT WEBHOOK (FILE_SCAN_ALERT_WEBHOOK) for ${place}`,
      );
    } else if (!(await this.say(lines.join("\n"), place))) return;
    if (this.alerted.size >= CACHE_ENTRIES) this.alerted.clear();
    this.alerted.add(key);
  }

  /** Post to the alert webhook. False when it was not delivered; logged. */
  private async say(content: string, place = ""): Promise<boolean> {
    if (!this.alertWebhook) return false;
    try {
      await this.post(this.alertWebhook, content);
      count("alerts", { result: "delivered" });
      return true;
    } catch (error) {
      count("alerts", { result: "failed" });
      console.error(
        `[FILE SCAN] ALERT NOT DELIVERED ${(error as Error).message} ${place}`,
      );
      return false;
    }
  }

  private async post(webhook: string, content: string) {
    const body = JSON.stringify({ content, allowed_mentions: { parse: [] } });
    for (let attempt = 1; ; attempt++) {
      try {
        const res = await fetch(webhook, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body,
          signal: AbortSignal.timeout(10000),
        });
        if (res.ok) return;
        throw new Error(`webhook answered ${res.status}`);
      } catch (error) {
        if (attempt === 3) throw error;
      }
      await new Promise((resolve) => setTimeout(resolve, 2000 * attempt));
    }
  }
}
