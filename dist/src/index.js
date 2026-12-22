import hashjs from "hash.js";
const { sha512 } = hashjs;
import { createHmac } from "crypto";
import { PassThrough, pipeline } from "stream";
import { Upload } from "@aws-sdk/lib-storage";
import { PutBucketLifecycleConfigurationCommand, GetObjectCommand, DeleteObjectCommand, HeadObjectCommand, S3Client, NoSuchKey, DeleteObjectsCommand, PutObjectCommand, } from "@aws-sdk/client-s3";
import { downloadFile as _downloadFile } from "./core/downloadFile.js";
import { fetchFile as _fetchFile } from "./core/fetchFile.js";
import { checkMaxAttachmentSize } from "./util/checkMaxAttachmentSize.js";
import { sortFiles } from "./util/sortFiles.js";
import { FileWithheld, Scanner, scannerFromEnv } from "./scan/index.js";
import https from "https";
import { NodeHttpHandler } from "@smithy/node-http-handler";
const httpsAgent = new https.Agent({
    maxSockets: 512,
});
/**
 * Resolve once the stream has produced its first chunk (or ended empty);
 * reject if it errors first. Nothing is consumed — `readable` only says data
 * is buffered — so the caller can pipe it afterwards as before.
 */
function primeStream(stream) {
    return new Promise((resolve, reject) => {
        const done = (err) => {
            stream.removeListener("readable", onReadable);
            stream.removeListener("end", onEnd);
            stream.removeListener("error", onError);
            if (err)
                reject(err);
            else
                resolve();
        };
        const onReadable = () => done();
        const onEnd = () => done();
        const onError = (err) => done(err);
        stream.once("readable", onReadable);
        stream.once("end", onEnd);
        stream.once("error", onError);
    });
}
const sleep = (period) => new Promise((resolve) => setTimeout(resolve, period));
/** Waits before the second and third try of a copy. */
const COPY_RETRY_WAITS = [1000, 3000];
const MAX_RETRY_AFTER_MS = 10000;
/** Waits between reads of a file that may still be on its way; 10 s in all. */
const ARRIVAL_WAITS = [500, 1000, 2000, 3000, 3500];
const ARRIVAL_AGE_MS = 2 * 60 * 1000;
const DISCORD_EPOCH = 1420070400000n;
function isRecentSnowflake(id) {
    if (!/^\d{17,20}$/.test(String(id)))
        return false;
    const created = Number((BigInt(id) >> 22n) + DISCORD_EPOCH);
    return Date.now() - created < ARRIVAL_AGE_MS;
}
/** A Discord CDN link says in `ex` (hex seconds) when it stops working. */
function isExpiredLink(url) {
    const expires = /[?&]ex=([0-9a-f]+)(&|$)/i.exec(url)?.[1];
    return expires ? parseInt(expires, 16) * 1000 < Date.now() : false;
}
/** An error from the store: worth another try unless the request was refused. */
function fromStore(error) {
    const status = error?.$metadata?.httpStatusCode;
    return Object.assign(error, {
        retryable: error.retryable === true ||
            !(status >= 400 && status < 500 && status !== 429),
    });
}
export { checkMaxAttachmentSize, sortFiles, NoSuchKey, _fetchFile, _downloadFile, FileWithheld, Scanner, };
export { ArachnidShieldMatcher, scanCredentialsSet, scannerFromEnv, } from "./scan/index.js";
export { Quarantine, QuarantineNotFound, quarantineFromEnv, reportFieldsOf, } from "./quarantine/index.js";
/**
 * S3 user-metadata key recording which key derivation an object was written
 * with. Absent means 1.
 */
const KEY_VERSION_METADATA = "kv";
/**
 * S3 user-metadata key on a marker object: an empty object stored in place of
 * a file that matched at download, holding the reason, so the log written when
 * the message is deleted can say why there is no file.
 */
const WITHHELD_METADATA = "withheld";
/** S3 user-metadata key set to "clear" on a file that passed the check when stored. */
const SCAN_METADATA = "scan";
/** A member's avatar (key `mavatar`) is stored under the member's own id. */
const assetUser = (key, ownerId) => key === "mavatar" ? String(ownerId) : undefined;
/** Assets are given one fixed size, which says nothing about the file. */
const declaredBytes = (key, size) => key == null ? size : undefined;
export default class FileStorage {
    constructor({ s3Url, s3FileBucket, s3AccessKeyId, s3SecretAccessKey, s3Region, fileExpirationDaysStandard, fileExpirationDaysExtended, fileExpirationDaysUltraExtended, downloadIp, encryptionSecret, scanner, }) {
        /** Every wait between tries goes through this. */
        this.wait = sleep;
        this.downloadIp = downloadIp;
        this.scanner = scanner === null ? undefined : (scanner ?? scannerFromEnv());
        this.encryptionSecret =
            encryptionSecret || process.env.FILE_ENCRYPTION_SECRET || undefined;
        const s3Files = new S3Client({
            endpoint: s3Url,
            credentials: {
                accessKeyId: s3AccessKeyId,
                secretAccessKey: s3SecretAccessKey,
            },
            bucketEndpoint: true,
            region: s3Region,
            requestHandler: new NodeHttpHandler({
                requestTimeout: 30000,
                httpsAgent,
            }),
        });
        this.s3Url = s3Url;
        this.s3Region = s3Region;
        this.s3FileBucket = s3FileBucket;
        this.s3Files = s3Files;
        // Every upload uses these connections. When each file had its own, it left
        // one open until the store closed it: about 0.2 GB in each main-bot worker
        // (22 Dec 2026). One that does not move for a minute is closed and the
        // request sent again: left alone, 512 of those would stop every upload.
        this.uploadConnections = new NodeHttpHandler({
            socketTimeout: 60000,
            httpsAgent: { keepAlive: true, maxSockets: 512 },
        });
        const lifecycle = this.s3Files.send(new PutBucketLifecycleConfigurationCommand({
            Bucket: `${this.s3Url}${this.s3FileBucket}`,
            LifecycleConfiguration: {
                Rules: [
                    {
                        Expiration: {
                            Days: fileExpirationDaysExtended,
                        },
                        Status: "Enabled",
                        Filter: {
                            Prefix: "",
                        },
                        ID: "DeleteOldFiles",
                    },
                    {
                        Expiration: {
                            Days: fileExpirationDaysStandard,
                        },
                        Status: "Enabled",
                        Filter: {
                            Prefix: "0_",
                        },
                        ID: "DeleteStandardFiles",
                    },
                    {
                        Expiration: {
                            Days: fileExpirationDaysUltraExtended,
                        },
                        Status: "Enabled",
                        Filter: {
                            Prefix: "2_",
                        },
                        ID: "DeleteUltraExtendedFiles",
                    },
                ],
            },
        }));
        // Unhandled, a failure here ends the process and every copy in progress.
        lifecycle?.catch((error) => console.error(`[FILE] could not set the expiry rules: ${error.message}`));
    }
    uploadStream({ Bucket, Key, Metadata, }) {
        const pass = new PassThrough();
        const upload = new Upload({
            // A client for each file, because a client allows a limited number of
            // retries: with a shared one, a short outage used them up and the files
            // after it were lost at their first error.
            client: new S3Client({
                endpoint: this.s3Url,
                region: this.s3Region,
                credentials: this.s3Files.config.credentials,
                requestHandler: this.uploadConnections,
            }),
            params: {
                Bucket,
                Key,
                Body: pass,
                Metadata,
            },
        });
        return { writeStream: pass, upload, promise: upload.done() };
    }
    checkMaxAttachmentSize(premium_tier) {
        return checkMaxAttachmentSize(premium_tier);
    }
    sortFiles(files, maxSize) {
        return sortFiles(files, maxSize);
    }
    /**
     * Version 1 derives the key from the ids, the size and a constant, all of
     * which are known to anyone who could see the message, so it only protects
     * against someone who has the stored objects and nothing else.
     *
     * Version 2 keys the derivation with `encryptionSecret`: the stored objects
     * are unreadable without a secret that never sits in the bucket.
     */
    getEncryptionKeys(guild_id, channel_id, attachment_id, file_size, version = 1) {
        if (version === 2) {
            if (!this.encryptionSecret) {
                throw new Error("File was encrypted with a secret this process does not have (FILE_ENCRYPTION_SECRET)");
            }
            const ids = `${String(guild_id)}:${String(channel_id)}:${String(attachment_id)}:${String(file_size)}`;
            const derive = (label) => createHmac("sha512", this.encryptionSecret)
                .update(`${label}:${ids}`)
                .digest("hex");
            return {
                key: derive("key").slice(0, 32),
                iv: derive("iv").slice(0, 16),
            };
        }
        return {
            key: sha512()
                .update(`${sha512()
                .update(`${String(guild_id)}${String(channel_id)}${String(attachment_id)}${String(file_size)}`)
                .digest("hex")}satoshiNakamoto`)
                .digest("hex")
                .slice(0, 32),
            iv: sha512()
                .update(`${sha512()
                .update(`${String(guild_id)}${String(channel_id)}${String(attachment_id)}`)
                .digest("hex")}${String(file_size)}`)
                .digest("hex")
                .slice(0, 16),
        };
    }
    getFileName(attachment_id, channel_id, guild_id, quark_premium, key = null, extendedExpiration = false) {
        const stringToHash = `${attachment_id}/${channel_id}/${guild_id}`;
        return `${extendedExpiration ? "2_" : ""}${key != null ? `${key}_` : ""}${quark_premium == true ? "1" : "0"}_${sha512().update(stringToHash).digest("hex")}.enc`;
    }
    async downloadFile(url, guild_id, channel_id, attachment_id, premium_tier, file_size, quark_premium, key = null, extendedExpiration = false, 
    /** Identifiers to include if the file is reported, e.g. message_id. */
    context, 
    /**
     * Kept with the file in quarantine if it matches, never sent in the
     * alert: who posted it, and their relevant data from the two weeks before.
     */
    evidence) {
        const maxFileSize = this.checkMaxAttachmentSize(premium_tier);
        if (maxFileSize < file_size)
            throw new Error("File too big");
        const fileName = this.getFileName(attachment_id, channel_id, guild_id, quark_premium, key, extendedExpiration);
        // Keyed objects (assets) stay on version 1: asset-storage-node hands their
        // keys to its readers by calling getEncryptionKeys itself, and that path
        // does not read the version.
        const keyVersion = this.encryptionSecret && key == null ? 2 : 1;
        const { key: encryptionKey, iv: encryptionIv } = this.getEncryptionKeys(guild_id, channel_id, attachment_id, file_size, keyVersion);
        const scanner = this.scanner;
        for (let attempt = 1;; attempt++) {
            // Set by the callback below; a property so the compiler does not assume
            // it is still undefined afterwards. New each try: it describes the bytes
            // of this download only.
            const scan = {};
            try {
                let stream = await _downloadFile(url, encryptionKey, encryptionIv, this.downloadIp, scanner &&
                    (async (body) => {
                        const scanned = await scanner.scanStream(body, file_size, "store");
                        scan.verdict = scanned.verdict;
                        if (scanned.verdict.status === "match")
                            scan.file = scanned.file;
                        if (scanned.verdict.status === "match") {
                            scanned.stream.destroy();
                            throw new FileWithheld(scanned.verdict.category, "store");
                        }
                        // An image that could not be checked this time must not replace
                        // the marker left when an earlier download of it matched (a
                        // message edit downloads every attachment again).
                        if (scanned.verdict.status === "error" && key == null) {
                            let marked;
                            try {
                                marked =
                                    (await this.withheldMarker(fileName)) ??
                                        (await this.withheldMarker(this.getFileName(attachment_id, channel_id, guild_id, !quark_premium, key, extendedExpiration)));
                            }
                            catch (error) {
                                scanned.stream.destroy();
                                throw fromStore(error);
                            }
                            if (marked) {
                                scanned.stream.destroy();
                                throw new FileWithheld(marked, "store");
                            }
                        }
                        return scanned.stream;
                    }));
                const metadata = {};
                if (keyVersion === 2)
                    metadata[KEY_VERSION_METADATA] = "2";
                // The key derivation needs the original size; kept so an admin can
                // read the copy back for the quarantine (`file/attachments`).
                metadata.sz = String(file_size);
                if (scan.verdict?.status === "clear")
                    metadata[SCAN_METADATA] = "clear";
                const upload = this.uploadFrom(stream, {
                    Bucket: this.s3FileBucket,
                    Key: fileName,
                    Metadata: Object.keys(metadata).length !== 0 ? metadata : undefined,
                });
                // A checked image is whole in memory: not kept for the next try's wait.
                stream = null;
                return await upload;
            }
            catch (error) {
                const verdict = scan.verdict;
                if (scanner &&
                    error instanceof FileWithheld &&
                    verdict?.status === "match") {
                    // Nothing is stored. For a message attachment, leave a marker so the
                    // delete log can say why. Assets are read by other code that does not
                    // know about markers, so they simply stay absent.
                    if (key == null) {
                        await this.s3Files
                            .send(new PutObjectCommand({
                            Bucket: `${this.s3Url}${this.s3FileBucket}`,
                            Key: fileName,
                            Body: "",
                            Metadata: { [WITHHELD_METADATA]: verdict.category },
                        }))
                            .catch((markerError) => console.error(`[FILE SCAN] could not write marker ${fileName}: ${markerError.message}`));
                    }
                    void scanner.report({
                        time: new Date().toISOString(),
                        stage: "store",
                        source: key == null ? "bot" : "assets",
                        provider: verdict.provider,
                        category: verdict.category,
                        match_type: verdict.matchType,
                        pdq: verdict.hash,
                        frame: verdict.frame,
                        reference: verdict.reference,
                        match_details: verdict.details,
                        guild_id: String(guild_id),
                        channel_id: String(channel_id),
                        attachment_id: String(attachment_id),
                        user_id: context?.user_id ?? assetUser(key, channel_id),
                        object: fileName,
                        context,
                        hashes: verdict.hashes,
                        frames: verdict.frames,
                    }, {
                        ...evidence,
                        content: scan.file,
                        declaredBytes: declaredBytes(key, file_size),
                    });
                }
                const failure = error;
                if (attempt > COPY_RETRY_WAITS.length ||
                    failure.retryable !== true ||
                    isExpiredLink(url))
                    throw error;
                await this.wait(Math.max(COPY_RETRY_WAITS[attempt - 1], Math.min(failure.retryAfterMs ?? 0, MAX_RETRY_AFTER_MS)));
            }
        }
    }
    /**
     * Upload what `stream` gives. A failure on either side stops the other and
     * removes the parts already uploaded.
     */
    async uploadFrom(stream, params) {
        const { writeStream, upload, promise } = this.uploadStream(params);
        // The upload reports the download's error too: it reads the same stream.
        pipeline(stream, writeStream, () => { });
        try {
            return await promise;
        }
        catch (error) {
            stream.destroy();
            // lib-storage does this for a failed part but not for a failed
            // completion.
            await upload
                .markUploadAsAborted?.()
                .catch((abortError) => console.error(`[FILE] could not abort the upload of ${params.Key}: ${abortError.message}`));
            throw fromStore(error);
        }
    }
    async fetchFile(guild_id, channel_id, attachment_id, file_size, quark_premium, key = null, extendedExpiration = false, 
    /** Identifiers to include if the file is reported, e.g. message_id. */
    context, 
    /** As for downloadFile. */
    evidence) {
        // The name says which plan the server had when the file was saved. An
        // asset is read under the name in its row and no other.
        const plans = key == null ? [quark_premium, !quark_premium] : [quark_premium];
        const names = plans.map((premium) => this.getFileName(attachment_id, channel_id, guild_id, premium, key, extendedExpiration));
        const { raw, fileName } = await this.fetchStored(names, key == null && isRecentSnowflake(attachment_id));
        // A marker, not a file: it matched when it was downloaded and was never
        // stored. Honoured even with no scanner configured.
        const withheld = raw.Metadata?.[WITHHELD_METADATA];
        if (withheld) {
            // @ts-ignore the Node body is a Readable
            raw.Body?.destroy?.();
            throw new FileWithheld(withheld, "store");
        }
        if (!raw.Body) {
            throw new Error("File body is null");
        }
        // The object says which derivation it was written with, so files stored
        // before the secret was set stay readable until they expire.
        let encryptionKey;
        let encryptionIv;
        try {
            ({ key: encryptionKey, iv: encryptionIv } = this.getEncryptionKeys(guild_id, channel_id, attachment_id, file_size, raw.Metadata?.[KEY_VERSION_METADATA] === "2" ? 2 : 1));
        }
        catch (error) {
            // The response body is already open. Left unread it would hold its
            // connection in the shared pool until the socket timed out.
            // @ts-ignore the Node body is a Readable
            raw.Body.destroy?.();
            throw error;
        }
        const stream = _fetchFile(
        // @ts-ignore this works
        raw.Body, encryptionKey, encryptionIv);
        /**
         * Fail HERE, inside the caller's try/catch, rather than later.
         *
         * The decompressor only sees the first bytes when something starts
         * reading the stream — which in serverlog is the multipart body of the
         * webhook POST, long after `fetchFile` has returned. A stored object that
         * is not valid Brotli/zstd (`Unknown frame descriptor`, ~130/h on main)
         * therefore surfaced as an unhandled `error` event on a stream nobody was
         * listening to: an uncaught exception at process level and a failed send,
         * instead of a log sent without its attachment. Waiting for the first
         * readable chunk (or the error) before returning turns it back into an
         * ordinary rejection the existing `catch` around every call already
         * handles.
         */
        if (!this.scanner) {
            await primeStream(stream);
            return {
                stream,
                size: raw.ContentLength,
                name: fileName,
            };
        }
        // Checked again here because the database of known material grows: a
        // file that was clear when stored may match by the time it is re-uploaded.
        // Reading the first bytes also does what primeStream does above.
        const scanned = await this.scanner.scanStream(stream, file_size, "reupload");
        const verdict = scanned.verdict;
        if (verdict.status === "match") {
            scanned.stream.destroy();
            // @ts-ignore the Node body is a Readable
            raw.Body.destroy?.();
            void this.scanner.report({
                time: new Date().toISOString(),
                stage: "reupload",
                source: key == null ? "bot" : "assets",
                provider: verdict.provider,
                category: verdict.category,
                match_type: verdict.matchType,
                pdq: verdict.hash,
                frame: verdict.frame,
                reference: verdict.reference,
                match_details: verdict.details,
                guild_id: String(guild_id),
                channel_id: String(channel_id),
                attachment_id: String(attachment_id),
                user_id: context?.user_id ?? assetUser(key, channel_id),
                object: fileName,
                context,
                hashes: verdict.hashes,
                frames: verdict.frames,
            }, {
                ...evidence,
                content: scanned.file,
                declaredBytes: declaredBytes(key, file_size),
            });
            throw new FileWithheld(verdict.category, "reupload");
        }
        if (verdict.status === "error" &&
            this.scanner.failClosed &&
            raw.Metadata?.[SCAN_METADATA] !== "clear") {
            scanned.stream.destroy();
            // @ts-ignore the Node body is a Readable
            raw.Body.destroy?.();
            this.scanner.noteUnchecked(verdict.reason);
            throw new FileWithheld("unchecked", "reupload");
        }
        return {
            stream: scanned.stream,
            size: raw.ContentLength,
            name: fileName,
        };
    }
    /** The reason on a marker object, or undefined if there is no marker. */
    async withheldMarker(fileName) {
        try {
            const head = await this.s3Files.send(new HeadObjectCommand({
                Bucket: `${this.s3Url}${this.s3FileBucket}`,
                Key: fileName,
            }));
            return head.Metadata?.[WITHHELD_METADATA];
        }
        catch (error) {
            if (error?.name === "NotFound" ||
                error?.$metadata?.httpStatusCode === 404)
                return undefined;
            throw error;
        }
    }
    /**
     * The first of `names` that exists. A message deleted just after it was
     * posted may be asked for while its file is still being copied or checked,
     * so with `mayArrive` they are asked for again for 10 s.
     */
    async fetchStored(names, mayArrive) {
        const waits = mayArrive ? ARRIVAL_WAITS : [];
        for (let round = 0;; round++) {
            let missing;
            for (const fileName of names) {
                try {
                    const raw = await this.fetchFileRaw(`${this.s3Url}${this.s3FileBucket}`, fileName);
                    return { raw, fileName };
                }
                catch (error) {
                    if (error.name !== "NoSuchKey")
                        throw error;
                    missing ?? (missing = error);
                }
            }
            if (round >= waits.length)
                throw missing;
            await this.wait(waits[round]);
        }
    }
    async fetchFileRaw(bucket, key) {
        return this.s3Files.send(new GetObjectCommand({
            Bucket: bucket,
            Key: key,
        }));
    }
    deleteFile(name) {
        return this.s3Files.send(new DeleteObjectCommand({
            Bucket: `${this.s3Url}${this.s3FileBucket}`,
            Key: name,
        }));
    }
    bulkDeleteFiles(files) {
        return this.s3Files.send(new DeleteObjectsCommand({
            Bucket: `${this.s3Url}${this.s3FileBucket}`,
            Delete: {
                Objects: files.map((file) => ({ Key: file })),
            },
        }));
    }
    /**
     * Whether a file is in the store. False only when the store says it is not
     * there; any other failure is thrown, so that a caller can tell "there is no
     * file" from "the store did not answer".
     */
    async lookUpFile(attachment_id, channel_id, guild_id, quark_premium, key = null, extendedExpiration = false) {
        const fileName = this.getFileName(attachment_id, channel_id, guild_id, quark_premium, key, extendedExpiration);
        try {
            await this.s3Files.send(new HeadObjectCommand({
                Bucket: `${this.s3Url}${this.s3FileBucket}`,
                Key: fileName,
            }));
            return true;
        }
        catch (error) {
            if (error?.name === "NotFound" ||
                error?.$metadata?.httpStatusCode === 404) {
                return false;
            }
            throw error;
        }
    }
    /** {@link lookUpFile}, with a failure of the store counted as "not there". */
    async checkFileExists(attachment_id, channel_id, guild_id, quark_premium, key = null, extendedExpiration = false) {
        return this.lookUpFile(attachment_id, channel_id, guild_id, quark_premium, key, extendedExpiration).catch(() => false);
    }
}
//# sourceMappingURL=index.js.map