import { Readable } from "stream";
import { DEFAULT_MAX_FRAMES, HasherUnavailable, pdqHashFrames, TooManyPixels, } from "./pdq.js";
import { within } from "../util/within.js";
import { count } from "./counts.js";
import { isHashableImage, SNIFF_BYTES } from "./sniff.js";
/** A 1x1 PNG. */
const SELF_TEST_IMAGE = Buffer.from("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==", "base64");
const CACHE_ENTRIES = 20000;
const CACHE_MS = 10 * 60 * 1000;
const COMPLAIN_EVERY_MS = 60000;
/** Waits between the tries to put a matched file in quarantine; the last repeats. */
const KEEP_WAITS_MS = [10000, 30000, 60000, 120000, 300000];
/** Under the day after which the quarantine lists a file without its record. */
const KEEP_TRYING_MS = 12 * 60 * 60 * 1000;
/** Matches waiting for another try at once, and the bytes held for them. */
const MAX_WAITING_MATCHES = 50;
const MAX_WAITING_BYTES = 64 * 1024 * 1024;
/** One read of the stored copy, and one write to the quarantine. */
const RELOAD_MS = 60000;
const PUT_MS = 5 * 60 * 1000;
/** How long a report waits for relevant data that was not ready at the match. */
const RELEVANT_DATA_MS = 5 * 60 * 1000;
/** How long `report` waits for the alert to be delivered. */
const ALERT_WAIT_MS = 10000;
/** Longest pause taken from the alert webhook's `Retry-After`. */
const MAX_RETRY_AFTER_MS = 5 * 60 * 1000;
const MAX_PAUSES = 10;
/** Meta's guidance: a PDQ hash with quality under 50 says nothing useful. */
const MIN_QUALITY = 50;
/**
 * The first `bytes` of a stream, put back afterwards so the stream can still
 * be read from the start. `ended` means the whole stream was shorter than
 * that and has been used up.
 */
function peek(stream, bytes) {
    return new Promise((resolve, reject) => {
        const chunks = [];
        let length = 0;
        const cleanup = () => {
            stream.removeListener("readable", onReadable);
            stream.removeListener("end", onEnd);
            stream.removeListener("error", onError);
        };
        const onReadable = () => {
            let chunk;
            while (length < bytes && (chunk = stream.read())) {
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
        const onError = (error) => {
            cleanup();
            reject(error);
        };
        stream.on("readable", onReadable);
        stream.once("end", onEnd);
        stream.once("error", onError);
    });
}
/** The whole stream in memory. Gives up past `limit` bytes or `timeoutMs`. */
function readAll(stream, limit, timeoutMs) {
    return new Promise((resolve, reject) => {
        // Failed while waiting for a turn: its `error` event has already gone.
        if (stream.errored)
            return reject(stream.errored);
        const chunks = [];
        let length = 0;
        const cleanup = () => {
            clearTimeout(timer);
            stream.removeListener("data", onData);
            stream.removeListener("end", onEnd);
            stream.removeListener("error", onError);
        };
        const abandon = (error) => {
            cleanup();
            // Swallow whatever the stream emits while it is torn down.
            stream.on("error", () => { });
            stream.destroy();
            reject(error);
        };
        const onData = (chunk) => {
            chunks.push(chunk);
            length += chunk.length;
            if (length > limit)
                abandon(new Error("File is larger than declared"));
        };
        const onEnd = () => {
            cleanup();
            resolve(Buffer.concat(chunks));
        };
        const onError = (error) => {
            cleanup();
            reject(error);
        };
        const timer = setTimeout(() => abandon(Object.assign(new Error("Timed out reading the file to check it"), {
            retryable: true,
        })), timeoutMs);
        stream.on("data", onData);
        stream.once("end", onEnd);
        stream.once("error", onError);
    });
}
/**
 * Who sent it: the caller's subject over what the detection says, with the
 * server's name from the relevant data when the caller only had it there.
 */
function subjectOf(detection, given, relevant) {
    const subject = {
        user_id: detection.user_id ?? detection.context?.user_id,
        guild_id: detection.guild_id,
        channel_id: detection.channel_id,
        message_id: detection.context?.message_id,
        attachment_id: detection.attachment_id,
    };
    for (const [key, value] of Object.entries(given ?? {}))
        if (value !== undefined && value !== null)
            subject[key] = value;
    const guildName = relevant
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
function placeOf(id, d) {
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
/** The category that must be reported, whatever else is in the file. */
const CSAM = "csam";
/** The matcher's word for it, if it is one of those known today. */
const categoryLabel = (category) => category === CSAM || category === "harmful-abusive-material"
    ? category
    : "other";
export class Scanner {
    constructor({ matcher, hasher, frameHasher, maxFrames = DEFAULT_MAX_FRAMES, quarantine, maxBytes = 32 * 1024 * 1024, concurrency = 2, maxWaiting = 200, maxWaitMs = 20000, readTimeoutMs = 30000, failClosed = true, unavailable, onDetection, onQuarantined, alertWebhook, }) {
        this.active = 0;
        this.waiting = [];
        this.cache = new Map();
        /** Matches with nothing left to do for their file, and the item if kept. */
        this.finished = new Map();
        /** Matches somebody has been told of, or is being told of. */
        this.alerted = new Set();
        /** Matches being reported at this moment. */
        this.reporting = new Set();
        this.open = new Map();
        this.work = new Set();
        /** What `later` holds back, by the function that starts it now. */
        this.planned = new Set();
        /** The last of the tries that follow each other. */
        this.turn = Promise.resolve();
        /** The last alert: they are posted one after the other. */
        this.posting = Promise.resolve();
        /** What the alerts that are not delivered yet are about. */
        this.unsent = new Set();
        this.complaints = new Map();
        this.matcher = matcher;
        this.frameHasher =
            frameHasher ??
                (hasher
                    ? async (image) => ({
                        frames: [{ ...(await hasher(image)), frame: 0 }],
                        total: 1,
                    })
                    : pdqHashFrames);
        this.hasher =
            hasher ??
                (async (image) => (await this.frameHasher(image, 1)).frames[0]);
        this.maxFrames = maxFrames;
        this.quarantine = quarantine;
        this.maxBytes = maxBytes;
        this.concurrency = concurrency;
        this.maxWaiting = maxWaiting;
        this.maxWaitMs = maxWaitMs;
        this.readTimeoutMs = readTimeoutMs;
        this.failClosed = failClosed;
        this.unavailable = unavailable;
        this.onDetection = onDetection;
        this.onQuarantined = onQuarantined;
        this.alertWebhook = alertWebhook;
    }
    /**
     * Check one whole file held in memory. Every frame of an animation is
     * checked, up to `maxFrames`. Never throws.
     */
    async check(file, stage = "upload", { isOptional = false } = {}) {
        return this.noted(stage, await this.verdictOn(file, isOptional));
    }
    async verdictOn(file, isOptional) {
        if (!isHashableImage(file))
            return { status: "skipped", reason: "not_image" };
        if (this.unavailable)
            return { status: "error", reason: this.unavailable };
        let pdq;
        try {
            pdq = await this.frameHasher(file, this.maxFrames);
        }
        catch (error) {
            return this.notHashed(error);
        }
        const usable = pdq.frames.filter((f) => f.quality >= MIN_QUALITY);
        const frames = { total: pdq.total, checked: pdq.frames.length };
        const hashes = [...new Set(usable.map((f) => f.hash.toString("base64")))];
        // Asked for the first hash that is really looked up, and for all of them.
        let isAllowed;
        const mayAsk = () => (isAllowed ?? (isAllowed = !isOptional || (this.matcher.mayAsk?.() ?? true)));
        const answers = await Promise.allSettled(hashes.map((hash) => this.lookupOne(Buffer.from(hash, "base64"), mayAsk)));
        const unanswered = answers.find((a) => a.status === "rejected");
        if (unanswered)
            this.complain("matcher_unavailable", `MATCHER UNAVAILABLE: ${unanswered.reason.message}`);
        // A match stands, whatever became of the other frames, and the most
        // serious one names the file, whichever picture it is in.
        const found = answers.flatMap((answer) => answer.status === "fulfilled" && answer.value.status === "match"
            ? [answer.value]
            : []);
        if (found.length > 0) {
            const matches = found.map((match) => ({
                frame: usable.find((f) => f.hash.toString("base64") === match.hash)
                    ?.frame,
                pdq: match.hash,
                category: match.category,
                match_type: match.matchType,
                reference: match.reference,
                match_details: match.details,
            }));
            const worst = Math.max(0, matches.findIndex(({ category }) => category === CSAM));
            return {
                ...found[worst],
                frame: matches[worst].frame,
                hashes,
                frames,
                ...(matches.length > 1 ? { matches } : {}),
            };
        }
        if (unanswered)
            return { status: "error", reason: "matcher_unavailable" };
        if (pdq.problem)
            return this.notHashed(pdq.problem);
        if (usable.length === 0)
            return { status: "skipped", reason: "featureless" };
        return { status: "clear", hash: hashes[0], hashes, frames };
    }
    notHashed(error) {
        if (error instanceof HasherUnavailable) {
            this.complain("hasher_unavailable", `HASHER UNAVAILABLE, no image is being checked: ${error.message}`);
            return { status: "error", reason: "hasher_unavailable" };
        }
        return {
            status: "error",
            reason: error instanceof TooManyPixels ? "too_many_pixels" : "undecodable",
        };
    }
    /** Count a verdict, and say in the log when there is none. */
    noted(stage, verdict) {
        if (verdict.status === "clear" || verdict.status === "match") {
            count("checks", { stage, result: verdict.status });
            const { total, checked } = verdict.frames ?? { total: 1, checked: 1 };
            if (verdict.status === "clear" && checked < total)
                count("partly", { stage });
        }
        else if (verdict.reason !== "not_image") {
            const { status, reason } = verdict;
            count("checks", { stage, result: status, reason });
            if (reason === "featureless")
                this.complain(reason, `NOT COMPARED at ${stage}: too little in the picture (${reason})`);
            else if (!reason.endsWith("_unavailable"))
                this.complain(reason, `NOT CHECKED at ${stage}: ${reason}`);
        }
        return verdict;
    }
    /** One hash looked up, through the cache. Throws if the matcher fails. */
    async lookupOne(hash, mayAsk) {
        const key = hash.toString("base64");
        const cached = this.cache.get(key);
        if (cached && cached.expires > Date.now())
            return cached.verdict;
        if (!mayAsk())
            throw new Error("it failed a moment ago, and is not asked again yet");
        const match = await this.matcher.lookup(hash);
        const verdict = match
            ? { status: "match", hash: key, provider: this.matcher.name, ...match }
            : { status: "clear", hash: key };
        if (this.cache.size >= CACHE_ENTRIES)
            this.cache.clear();
        this.cache.set(key, { verdict, expires: Date.now() + CACHE_MS });
        return verdict;
    }
    /**
     * Check a file that is still a stream. An image is read into memory, checked,
     * and handed back as a new stream over the same bytes. Anything that is not
     * read into memory is handed back as the same stream, unread.
     * Rejects only if the stream itself fails or stalls.
     *
     * `isOptional`: while the matcher does not answer, the file is not checked
     * and nobody waits for that.
     */
    async scanStream(source, size, stage, { isOptional = false } = {}) {
        const stream = source;
        const unread = (verdict) => ({
            verdict: this.noted(stage, verdict),
            stream,
        });
        const { head, ended } = await within(this.readTimeoutMs, "the start of the file", peek(stream, SNIFF_BYTES), (error) => stream.destroy(Object.assign(error, { retryable: true })));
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
        if (this.unavailable)
            return unread({ status: "error", reason: this.unavailable });
        if (size > this.maxBytes)
            return unread({ status: "error", reason: "too_large" });
        // New uploads do not queue without limit: a file that is not checked now
        // is checked before any re-upload.
        if (!(await this.acquire(stage === "store" ? this.maxWaiting : Infinity)))
            return unread({ status: "error", reason: "busy" });
        try {
            if (isOptional && this.matcher.isPaused)
                return unread({ status: "error", reason: "matcher_unavailable" });
            const file = await readAll(stream, this.maxBytes, this.readTimeoutMs);
            return {
                verdict: await this.check(file, stage, { isOptional }),
                stream: Readable.from([file], { objectMode: false }),
                file,
            };
        }
        finally {
            this.release();
        }
    }
    acquire(maxWaiting) {
        if (this.active < this.concurrency) {
            this.active++;
            return Promise.resolve(true);
        }
        if (this.waiting.length >= maxWaiting)
            return Promise.resolve(false);
        return new Promise((resolve) => {
            const waiter = {
                grant: () => {
                    clearTimeout(timer);
                    resolve(true);
                },
            };
            const timer = setTimeout(() => {
                const index = this.waiting.indexOf(waiter);
                if (index !== -1)
                    this.waiting.splice(index, 1);
                resolve(false);
            }, this.maxWaitMs);
            this.waiting.push(waiter);
        });
    }
    release() {
        const next = this.waiting.shift();
        if (next)
            next.grant();
        else
            this.active--;
    }
    /**
     * Count a file that was not checked this time, by what became of it, and
     * say so in the log.
     */
    noteUnchecked(reason, stage = "reupload", outcome = "withheld") {
        count("unchecked", { stage, outcome, reason });
        const what = {
            stored: "STORED UNCHECKED",
            withheld: "WITHHELD UNCHECKED",
            returned: "HANDED OUT UNCHECKED (FILE_SCAN_FAIL_MODE is open)",
            returned_checked_before: "HANDED OUT on the check made when it was stored",
        }[outcome];
        this.complain(outcome, `${what}: the check could not run (${reason})`);
    }
    /** A loud log line, at most one of its kind a minute. */
    complain(kind, message) {
        const last = this.complaints.get(kind);
        if (last && Date.now() - last.at < COMPLAIN_EVERY_MS) {
            last.more++;
            return;
        }
        this.complaints.set(kind, { at: Date.now(), more: 0 });
        console.error(`[FILE SCAN] ${message}${last?.more ? ` (and ${last.more} more like it since the last line)` : ""}`);
    }
    /**
     * Hash a built-in image and make one authenticated lookup with it, and log
     * one line saying whether the check is live, so a missing native module or
     * refused credentials show up at start-up rather than as files silently
     * going unchecked. The lookup is the authenticated call (Arachnid Shield
     * answers 401 to wrong credentials); the image is a 1x1 PNG.
     */
    async selfTest(app = "this process") {
        if (!this.quarantine)
            console.error("[FILE SCAN] QUARANTINE NOT CONFIGURED (QUARANTINE_BUCKET, QUARANTINE_KEY): matches are withheld and alerted but not kept for a report");
        try {
            const { hash } = await this.hasher(SELF_TEST_IMAGE);
            await this.matcher.lookup(hash);
            console.log(`[FILE SCAN] LIVE in ${app}: hashing works and ${this.matcher.name} accepted the credentials${this.quarantine ? "; quarantine configured" : ""}`);
            return true;
        }
        catch (error) {
            console.error(`[FILE SCAN] NOT LIVE in ${app}, images cannot be checked: ${error.message}`);
            return false;
        }
    }
    /** Something `settled` waits for. */
    track(work) {
        this.work.add(work);
        const over = () => void this.work.delete(work);
        work.then(over, over);
        return work;
    }
    /**
     * Starts something after `ms`, or as soon as `settled` is called, which is
     * what keeps a process that is shutting down for it.
     */
    later(ms, start) {
        const now = () => {
            clearTimeout(timer);
            this.planned.delete(now);
            start();
        };
        const timer = setTimeout(now, ms);
        timer.unref();
        this.planned.add(now);
    }
    /** The tries that follow a first one: one at a time, one file in memory. */
    inTurn(task) {
        this.turn = this.track(this.turn.then(task));
    }
    /**
     * For the host's shutdown: resolves when every match found so far has been
     * dealt with (the alert, the quarantine, the stored copy), or after
     * `waitMs`. The files that wait for another try are tried now, one after
     * the other. Resolves with the number of matches whose file is not in
     * quarantine. Each is logged, and each alert that is not delivered.
     */
    async settled(waitMs) {
        for (const now of [...this.planned])
            now();
        let deadline;
        const late = new Promise((resolve) => {
            if (waitMs !== undefined)
                deadline = setTimeout(resolve, waitMs);
        });
        const done = (async () => {
            while (this.work.size > 0)
                await Promise.allSettled([...this.work]);
        })();
        await Promise.race([done, late]);
        clearTimeout(deadline);
        for (const { id, detection } of this.open.values())
            console.error(`[FILE SCAN] NOT QUARANTINED so far ${placeOf(id, detection)}`);
        for (const { place } of this.unsent)
            console.error(`[FILE SCAN] ALERT NOT DELIVERED so far ${place}`);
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
     * limits; past them a later copy of it is taken in. Relevant data that is
     * not ready at once is added to the item when it comes. Never rejects.
     */
    report(detection, evidence = {}) {
        return this.track(this.handleMatch(detection, evidence));
    }
    async handleMatch(detection, { content, ...evidence }) {
        const file = detection.attachment_id
            ? `${detection.guild_id}/${detection.channel_id}/${detection.attachment_id}`
            : `${detection.source}/${detection.guild_id}/${detection.user_id}/${detection.pdq}`;
        // A file reported in another category is reported again when it turns out
        // to be csam, and not the other way round.
        const worst = `${file}/${CSAM}`;
        const key = detection.category === CSAM ||
            this.finished.has(worst) ||
            this.open.has(worst) ||
            this.reporting.has(worst)
            ? worst
            : file;
        const before = this.finished.get(key);
        const repeat = this.reporting.has(key) ||
            this.open.has(key) ||
            (before !== undefined && this.alerted.has(key));
        let problem;
        if (!this.quarantine)
            problem = "no quarantine store is configured";
        else if (!content)
            problem = "the file was not in hand to keep";
        const id = before?.id ??
            this.open.get(key)?.id ??
            (problem || repeat ? undefined : this.quarantine?.newId?.());
        // Known from here on, whatever fails next: nothing above can fail, and
        // the alert is on its way before the first thing that is waited for.
        console.warn(`[FILE SCAN] MATCH ${repeat ? "(repeat) " : ""}${placeOf(id, detection)}`);
        count("matches", {
            stage: detection.stage,
            source: detection.source ?? "unknown",
            category: categoryLabel(detection.category),
            repeat: String(repeat),
        });
        if (before?.id)
            this.freeCopies(file, evidence.onKept, before.id);
        if (repeat)
            return undefined;
        this.reporting.add(key);
        try {
            try {
                this.onDetection?.(detection);
            }
            catch (error) {
                console.error("[FILE SCAN] onDetection failed", error);
            }
            // Delivered or not, it is waited for no longer than this.
            const told = this.alerted.has(key)
                ? undefined
                : within(ALERT_WAIT_MS, "the alert", this.track(this.alert(key, detection, before?.id ? { id: before.id } : { id, problem }))).catch(() => { });
            if (before?.id) {
                await told;
                return undefined;
            }
            if (problem) {
                console.error(`[FILE SCAN] NOT QUARANTINED ${problem} ${placeOf(id, detection)}`);
                count("evidence", {
                    result: this.quarantine ? "lost" : "no_quarantine",
                });
                if (!this.quarantine)
                    this.finish(key, {});
                await told;
                return undefined;
            }
            const match = {
                key,
                file,
                id,
                detection,
                evidence,
                content,
                relevantBytes: 0,
                since: Date.now(),
                tries: 0,
                waiting: false,
            };
            content = undefined;
            this.open.set(key, match);
            const kept = await this.keep(match);
            await told;
            return kept;
        }
        finally {
            this.reporting.delete(key);
        }
    }
    finish(key, item) {
        if (this.finished.size >= CACHE_ENTRIES)
            this.finished.clear();
        this.finished.set(key, item);
    }
    /** One try to put a matched file in quarantine; plans the next if it fails. */
    async keep(match) {
        const { key, detection, evidence } = match;
        match.waiting = false;
        match.tries++;
        let id;
        let relevant;
        try {
            const content = match.content ??
                (evidence.reload &&
                    (await within(RELOAD_MS, "reading the stored copy again", evidence.reload())));
            if (!content) {
                await this.notKept(match, "the stored copy is gone, or another process has put it in quarantine and emptied it", true);
                return undefined;
            }
            // The file does not wait for the data: what is not there yet follows.
            relevant = await Promise.race([
                this.readRelevant(match),
                new Promise((resolve) => setImmediate(() => resolve(undefined))),
            ]);
            id = await within(PUT_MS, "the quarantine write", this.quarantine.put({
                id: match.id,
                detection,
                content,
                contentType: evidence.contentType,
                fileName: evidence.fileName,
                declaredBytes: evidence.declaredBytes,
                subject: subjectOf(detection, evidence.subject, relevant?.data),
                relevantData: relevant?.data,
                relevantDataError: relevant
                    ? relevant.error
                    : "not ready when the file was kept",
                relevantDataWaitMs: !relevant || relevant.error ? RELEVANT_DATA_MS : undefined,
            }));
        }
        catch (error) {
            await this.notKept(match, `the quarantine write failed: ${error.message.slice(0, 300)}`);
            return undefined;
        }
        match.content = undefined;
        this.finish(key, { id });
        this.open.delete(key);
        count("evidence", { result: "kept" });
        // After a first try whose answer was lost the record is that try's, which
        // may not have the data.
        if (!relevant ||
            relevant.error ||
            (match.tries > 1 && evidence.relevantData))
            void this.track(this.addLate(match, id));
        try {
            this.onQuarantined?.(id, detection);
        }
        catch (error) {
            console.error("[FILE SCAN] onQuarantined failed", error);
        }
        this.freeCopies(match.file, evidence.onKept, id);
        if (match.tries > 1) {
            console.warn(`[FILE SCAN] QUARANTINED after ${match.tries} tries ${placeOf(id, detection)}`);
            void this.track(this.say(`Quarantined after ${match.tries} tries as \`${id}\`: prepare the NCA report from /admin/safety.`, placeOf(id, detection)));
        }
        return id;
    }
    /**
     * No other copy of the file is needed, unless a match of it in the other
     * category is still on its way to the quarantine: that one does it then.
     */
    freeCopies(file, onKept, id) {
        if (!onKept || [...this.open.values()].some((m) => m.file === file))
            return;
        void this.track(this.afterKept(onKept, id));
    }
    async afterKept(onKept, id) {
        try {
            await onKept(id);
        }
        catch (error) {
            console.error(`[FILE SCAN] item ${id} is kept, but its stored copy could not be replaced: ${error.message}`);
        }
    }
    /** The read under way or done; a new one if there is none, or it failed. */
    readRelevant(match) {
        if (match.relevant)
            return match.relevant;
        const read = (async () => {
            try {
                const data = await match.evidence.relevantData?.();
                match.relevantBytes = data
                    ? Buffer.byteLength(JSON.stringify(data) ?? "")
                    : 0;
                return { data };
            }
            catch (error) {
                return { error: error.message };
            }
        })();
        match.relevant = read;
        void read.then(({ error }) => {
            if (error !== undefined)
                match.relevant = undefined;
        });
        return read;
    }
    /** Adds the relevant data to an item that was kept without it. */
    async addLate(match, id, tries = 1) {
        const read = this.readRelevant(match);
        const got = await within(RELEVANT_DATA_MS, "", read).catch(() => undefined);
        if (got?.error && tries < KEEP_WAITS_MS.length) {
            this.later(KEEP_WAITS_MS[tries - 1], () => void this.track(this.addLate(match, id, tries + 1)));
            return;
        }
        await this.addRelevant(id, got ?? { error: "not ready after 5 minutes" });
        if (!got)
            void read.then((late) => this.track(this.addRelevant(id, late)));
    }
    async addRelevant(id, read, tries = 1) {
        try {
            await this.quarantine.addRelevantData(id, "at-match", read, "system:scanner");
        }
        catch (error) {
            console.error(`[FILE SCAN] the relevant data of item ${id} could not be added (try ${tries}): ${error.message}`);
            if (tries < KEEP_WAITS_MS.length)
                this.later(KEEP_WAITS_MS[tries - 1], () => void this.track(this.addRelevant(id, read, tries + 1)));
        }
    }
    /** A try failed: wait for the next one, or give the file up. */
    async notKept(match, problem, gone = false) {
        const { id, detection, evidence, tries } = match;
        const place = placeOf(id, detection);
        const item = id ? ` item \`${id}\`` : "";
        if (evidence.reload)
            match.content = undefined;
        const waiting = [...this.open.values()].filter((m) => m.waiting);
        const size = (m) => (m.content?.length ?? 0) + m.relevantBytes;
        const held = waiting.reduce((sum, m) => sum + size(m), 0);
        const limit = Math.max(MAX_WAITING_BYTES, this.maxBytes);
        let why;
        if (gone)
            why = "nothing is left to try again with";
        else if (Date.now() - match.since > KEEP_TRYING_MS)
            why = "tried for 12 hours";
        else if (waiting.length >= MAX_WAITING_MATCHES ||
            (held > 0 && held + size(match) > limit))
            why = "too many files are waiting already";
        if (why) {
            this.open.delete(match.key);
            match.content = undefined;
            count("evidence", { result: "lost" });
            console.error(`[FILE SCAN] NOT QUARANTINED, given up (${why}): ${problem} ${place}`);
            void this.track(this.say(`**NOT QUARANTINED**, given up (${why}):${item}: ${problem}. A later copy of the file is taken in.${!gone && evidence.reload && detection.object ? ` The stored copy, object \`${detection.object}\`, is withheld and stays until it expires.` : ""}`, place));
            return;
        }
        const wait = KEEP_WAITS_MS[Math.min(tries, KEEP_WAITS_MS.length) - 1];
        match.waiting = true;
        this.later(wait, () => this.inTurn(() => this.keep(match)));
        console.error(`[FILE SCAN] NOT QUARANTINED yet, next try in ${wait / 1000} s: ${problem} ${place}`);
        if (tries > 1)
            return;
        count("evidence", { result: "waiting" });
        void this.track(this.say(`**NOT QUARANTINED** yet:${item}: ${problem}. It is tried again for 12 hours; another message says how it ended.`, place));
    }
    async alert(key, detection, { id, problem }) {
        const stage = detection.stage === "store"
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
            ...(detection.matches
                ? [
                    `Pictures that matched: ${detection.matches.map((m) => `\`${m.category}\`${m.frame === undefined ? "" : ` (${m.frame})`}`).join(", ")}`.slice(0, 300),
                ]
                : []),
            `Stage: ${stage}`,
            where.join(" · "),
            ...Object.entries(detection.context ?? {}).map(([name, value]) => `${name} \`${value}\``),
            `PDQ \`${detection.pdq}\`${detection.reference ? ` · matched entry \`${detection.reference}\`` : ""}`,
            `${detection.object ? `Object \`${detection.object}\` · ` : ""}${detection.time}`,
            problem
                ? `**NOT QUARANTINED**: ${problem}.`
                : `Quarantine item${id ? ` \`${id}\`` : ""}: prepare the NCA report from /admin/safety. Another message follows if the file could not be kept.`,
            "Do not open the file. Follow the abuse and takedown procedure, section 4A.",
        ];
        const place = placeOf(id, detection);
        if (this.alerted.size >= CACHE_ENTRIES)
            this.alerted.clear();
        this.alerted.add(key);
        if (!this.alertWebhook) {
            count("alerts", { result: "no_webhook" });
            console.error(`[FILE SCAN] NO ALERT WEBHOOK (FILE_SCAN_ALERT_WEBHOOK) for ${place}`);
        }
        else if (!(await this.say(lines.join("\n"), place)))
            this.alerted.delete(key);
    }
    /** Post to the alert webhook. False when it was not delivered; logged. */
    async say(content, place = "") {
        if (!this.alertWebhook)
            return false;
        const alert = { place };
        this.unsent.add(alert);
        try {
            await this.post(this.alertWebhook, content);
            count("alerts", { result: "delivered" });
            return true;
        }
        catch (error) {
            count("alerts", { result: "failed" });
            console.error(`[FILE SCAN] ALERT NOT DELIVERED ${error.message} ${place}`);
            return false;
        }
        finally {
            this.unsent.delete(alert);
        }
    }
    /** One after the other, so that a pause the webhook asks for holds for all. */
    post(webhook, content) {
        const posted = this.posting.then(() => this.postNow(webhook, content));
        this.posting = posted.catch(() => { });
        return posted;
    }
    async postNow(webhook, content) {
        const body = JSON.stringify({ content, allowed_mentions: { parse: [] } });
        const pause = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
        let pauses = 0;
        for (let attempt = 1;;) {
            try {
                const res = await fetch(webhook, {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body,
                    signal: AbortSignal.timeout(10000),
                });
                if (res.ok)
                    return;
                // Told to wait: no failure, unless it goes on and on.
                const after = Number(res.headers.get("retry-after"));
                if (res.status === 429 && after > 0 && ++pauses <= MAX_PAUSES) {
                    await pause(Math.min(after * 1000, MAX_RETRY_AFTER_MS));
                    continue;
                }
                throw new Error(`webhook answered ${res.status}`);
            }
            catch (error) {
                if (attempt === 3)
                    throw error;
            }
            await pause(2000 * attempt++);
        }
    }
}
//# sourceMappingURL=scanner.js.map