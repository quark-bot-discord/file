import { Readable } from "stream";
import type { PdqFrames, PdqResult } from "./pdq.js";
import type { Quarantine, QuarantineSubject } from "../quarantine/index.js";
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
/** One picture of a file that matched. */
export interface FrameMatch {
    frame?: number;
    /** Base64 PDQ hash of the picture. */
    pdq: string;
    category: string;
    match_type: string | null;
    reference?: string;
    match_details?: unknown;
}
/** A service that answers "is this hash known?". It is only ever given a hash. */
export interface Matcher {
    name: string;
    lookup(hash: Buffer): Promise<Match | null>;
    /** Set while the service is not asked again, after it failed. */
    readonly isPaused?: boolean;
    /** Whether a caller that can do without an answer is to ask now. */
    mayAsk?(): boolean;
}
export type Verdict = {
    status: "clear";
    /** Base64 PDQ hash of the first frame. */
    hash: string;
    /** Every frame's hash that was looked up, base64. */
    hashes?: string[];
    /** Frames in the file, and how many were hashed. */
    frames?: {
        total: number;
        checked: number;
    };
} | ({
    status: "match";
    /** Base64 PDQ hash of the frame that matched. */
    hash: string;
    provider: string;
    /** Which frame matched (0 for a still image). */
    frame?: number;
    hashes?: string[];
    frames?: {
        total: number;
        checked: number;
    };
    /**
     * Every picture that matched, when there is more than one. The verdict
     * itself is the most serious: `csam` before any other category.
     */
    matches?: FrameMatch[];
} & Match)
/** Nothing to check: not an image, or an image with no features to hash. */
 | {
    status: "skipped";
    reason: string;
}
/**
 * An image that should have been checked and was not: the matcher or the
 * hasher is unavailable, the scanner is busy, or the image is too large or
 * cannot be decoded.
 */
 | {
    status: "error";
    reason: string;
};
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
    frames?: {
        total: number;
        checked: number;
    };
    /** The matcher's identifier for the database entry that matched. */
    reference?: string;
    /** The matcher's answer, as it gave it. Kept in quarantine, not alerted. */
    match_details?: unknown;
    /** Every picture of the file that matched, when there is more than one. */
    matches?: FrameMatch[];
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
export type UncheckedOutcome = "stored" | "withheld" | "returned" | "returned_checked_before";
export declare class Scanner {
    matcher: Matcher;
    hasher: (image: Buffer) => Promise<PdqResult>;
    frameHasher: (image: Buffer, maxFrames: number) => Promise<PdqFrames>;
    maxFrames: number;
    quarantine?: Quarantine;
    maxBytes: number;
    failClosed: boolean;
    /**
     * Set when this process cannot check at all, e.g. `no_credentials`: every
     * image gets it as its reason, unread. Not even an image that passed the
     * check when it was stored is handed out then, unless `failClosed` is off.
     */
    unavailable?: string;
    onDetection?: (detection: Detection) => void;
    onQuarantined?: (id: string, detection: Detection) => void;
    alertWebhook?: string;
    concurrency: number;
    private maxWaiting;
    private maxWaitMs;
    private readTimeoutMs;
    private active;
    private waiting;
    private cache;
    /** Matches with nothing left to do for their file, and the item if kept. */
    private finished;
    /** Matches somebody has been told of, or is being told of. */
    private alerted;
    /** Matches being reported at this moment. */
    private reporting;
    private open;
    private work;
    /** What `later` holds back, by the function that starts it now. */
    private planned;
    /** The last of the tries that follow each other. */
    private turn;
    /** The last alert: they are posted one after the other. */
    private posting;
    /** What the alerts that are not delivered yet are about. */
    private unsent;
    private complaints;
    constructor({ matcher, hasher, frameHasher, maxFrames, quarantine, maxBytes, concurrency, maxWaiting, maxWaitMs, readTimeoutMs, failClosed, unavailable, onDetection, onQuarantined, alertWebhook, }: {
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
        /** Why this process cannot check any image, if so. */
        unavailable?: string;
        onDetection?: (detection: Detection) => void;
        /**
         * Called once a match is in quarantine, e.g. to have the website add
         * what it holds about the person to the same item.
         */
        onQuarantined?: (id: string, detection: Detection) => void;
        /** Discord webhook URL that receives one message per detection. */
        alertWebhook?: string;
    });
    /**
     * Check one whole file held in memory. Every frame of an animation is
     * checked, up to `maxFrames`. Never throws.
     */
    check(file: Buffer, stage?: ScanStage, { isOptional }?: {
        isOptional?: boolean;
    }): Promise<Verdict>;
    private verdictOn;
    private notHashed;
    /** Count a verdict, and say in the log when there is none. */
    private noted;
    /** One hash looked up, through the cache. Throws if the matcher fails. */
    private lookupOne;
    /**
     * Check a file that is still a stream. An image is read into memory, checked,
     * and handed back as a new stream over the same bytes. Anything that is not
     * read into memory is handed back as the same stream, unread.
     * Rejects only if the stream itself fails or stalls.
     *
     * `isOptional`: while the matcher does not answer, the file is not checked
     * and nobody waits for that.
     */
    scanStream(source: NodeJS.ReadableStream, size: number, stage: ScanStage, { isOptional }?: {
        isOptional?: boolean;
    }): Promise<{
        verdict: Verdict;
        stream: Readable;
        file?: Buffer;
    }>;
    private acquire;
    private release;
    /**
     * Count a file that was not checked this time, by what became of it, and
     * say so in the log.
     */
    noteUnchecked(reason: string, stage?: ScanStage, outcome?: UncheckedOutcome): void;
    /** A loud log line, at most one of its kind a minute. */
    private complain;
    /**
     * Hash a built-in image and make one authenticated lookup with it, and log
     * one line saying whether the check is live, so a missing native module or
     * refused credentials show up at start-up rather than as files silently
     * going unchecked. The lookup is the authenticated call (Arachnid Shield
     * answers 401 to wrong credentials); the image is a 1x1 PNG.
     */
    selfTest(app?: string): Promise<boolean>;
    /** Something `settled` waits for. */
    track<T>(work: Promise<T>): Promise<T>;
    /**
     * Starts something after `ms`, or as soon as `settled` is called, which is
     * what keeps a process that is shutting down for it.
     */
    private later;
    /** The tries that follow a first one: one at a time, one file in memory. */
    private inTurn;
    /**
     * For the host's shutdown: resolves when every match found so far has been
     * dealt with (the alert, the quarantine, the stored copy), or after
     * `waitMs`. The files that wait for another try are tried now, one after
     * the other. Resolves with the number of matches whose file is not in
     * quarantine. Each is logged, and each alert that is not delivered.
     */
    settled(waitMs?: number): Promise<number>;
    /**
     * Record a match: a log line, a count, the caller's callback and the alert
     * webhook first, then the quarantine. The alert carries identifiers and
     * hashes only: never the file, a link to it, or anything about the person
     * beyond their id.
     *
     * Resolves with the quarantine id, or undefined when nothing was kept (no
     * quarantine configured, a repeat, or the write failed: each logged). A
     * file the quarantine did not take is tried again for 12 hours, within
     * limits; past them a later copy of it is taken in. Relevant data that is
     * not ready at once is added to the item when it comes. Never rejects.
     */
    report(detection: Detection, evidence?: DetectionEvidence): Promise<string | undefined>;
    private handleMatch;
    private finish;
    /** One try to put a matched file in quarantine; plans the next if it fails. */
    private keep;
    /**
     * No other copy of the file is needed, unless a match of it in the other
     * category is still on its way to the quarantine: that one does it then.
     */
    private freeCopies;
    private afterKept;
    /** The read under way or done; a new one if there is none, or it failed. */
    private readRelevant;
    /** Adds the relevant data to an item that was kept without it. */
    private addLate;
    private addRelevant;
    /** A try failed: wait for the next one, or give the file up. */
    private notKept;
    private alert;
    /** Post to the alert webhook. False when it was not delivered; logged. */
    private say;
    /** One after the other, so that a pause the webhook asks for holds for all. */
    private post;
    private postNow;
}
