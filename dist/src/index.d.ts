import { PassThrough, Readable } from "stream";
import { Upload } from "@aws-sdk/lib-storage";
import { S3Client, NoSuchKey } from "@aws-sdk/client-s3";
import { downloadFile as _downloadFile } from "./core/downloadFile.js";
import { fetchFile as _fetchFile } from "./core/fetchFile.js";
import { checkMaxAttachmentSize } from "./util/checkMaxAttachmentSize.js";
import { sortFiles } from "./util/sortFiles.js";
import { FileWithheld, Scanner } from "./scan/index.js";
import type { DetectionEvidence, Verdict } from "./scan/index.js";
import { NodeHttpHandler } from "@smithy/node-http-handler";
export { checkMaxAttachmentSize, sortFiles, NoSuchKey, _fetchFile, _downloadFile, FileWithheld, Scanner, };
export { ArachnidShieldMatcher, onScanCount, scanCounts, scanCredentialsSet, scannerFromEnv, } from "./scan/index.js";
export { Quarantine, QuarantineNotFound, quarantineFromEnv, reportFieldsOf, } from "./quarantine/index.js";
export type { QuarantineRecord, QuarantineSubject, QuarantineSummary, } from "./quarantine/index.js";
export type { Detection, DetectionEvidence, Match, Matcher, ScanCountListener, ScanCountName, ScanStage, Verdict, WithheldReason, } from "./scan/index.js";
/**
 * What the checks of stored assets found, kept by the host where all its
 * processes see it, for as long as the store keeps a file. A key names the
 * object and its bytes. Both may reject.
 */
export interface CheckNotes {
    get(key: string): Promise<string | null | undefined>;
    set(key: string, note: string): Promise<unknown>;
}
export default class FileStorage {
    downloadIp?: string;
    encryptionSecret?: string;
    scanner?: Scanner;
    s3Url: string;
    s3Region: string;
    s3FileBucket: string;
    s3Files: S3Client;
    uploadConnections: NodeHttpHandler;
    /** Every wait between tries goes through this. */
    wait: (ms: number) => Promise<void>;
    /** Longest wait for one answer of the store about a file that matched. */
    storeTimeoutMs: number;
    /** Object names of matched files, and their category. */
    private withheldNames;
    checkNotes?: CheckNotes;
    /** Assets that are being checked before they are handed out, by name. */
    private assetChecks;
    /** Names of assets that this process found to match, and since when. */
    private withheldAssets;
    private noteFailedAt;
    constructor({ s3Url, s3FileBucket, s3AccessKeyId, s3SecretAccessKey, s3Region, fileExpirationDaysStandard, fileExpirationDaysExtended, fileExpirationDaysUltraExtended, downloadIp, encryptionSecret, scanner, checkNotes, }: {
        s3Url: string;
        s3FileBucket: string;
        s3AccessKeyId: string;
        s3SecretAccessKey: string;
        s3Region: string;
        fileExpirationDaysStandard?: number;
        fileExpirationDaysExtended?: number;
        fileExpirationDaysUltraExtended?: number;
        downloadIp?: string;
        /**
         * Secret mixed into the key for message attachments. Falls back to the
         * FILE_ENCRYPTION_SECRET env var, so a consumer opts in by setting that
         * and nothing else. Unset: behaviour is unchanged.
         */
        encryptionSecret?: string;
        /**
         * Checks images against a database of known illegal material before they
         * are stored and again before they are handed back. Falls back to one
         * built from the environment (see scannerFromEnv). Neither: no image is
         * handed out, unless FILE_SCAN_FAIL_MODE is `open`. Pass `null` to switch
         * it off whatever the environment says.
         */
        scanner?: Scanner | null;
        /** Where the results of the checks of stored assets are kept, if at all. */
        checkNotes?: CheckNotes;
    });
    uploadStream({ Bucket, Key, Metadata, }: {
        Bucket: string;
        Key: string;
        Metadata?: Record<string, string>;
    }): {
        writeStream: PassThrough;
        upload: Upload;
        promise: Promise<import("@aws-sdk/client-s3").CompleteMultipartUploadCommandOutput>;
    };
    checkMaxAttachmentSize(premium_tier: number): number;
    sortFiles(files: any[], maxSize: number): any[][];
    /**
     * Version 1 derives the key from the ids, the size and a constant, all of
     * which are known to anyone who could see the message, so it only protects
     * against someone who has the stored objects and nothing else.
     *
     * Version 2 keys the derivation with `encryptionSecret`: the stored objects
     * are unreadable without a secret that never sits in the bucket.
     */
    getEncryptionKeys(guild_id: string, channel_id: string, attachment_id: string, file_size: number, version?: 1 | 2): {
        key: string;
        iv: string;
    };
    getFileName(attachment_id: string, channel_id: string, guild_id: string, quark_premium: boolean, key?: string | null, extendedExpiration?: boolean): string;
    downloadFile(url: string, guild_id: string, channel_id: string, attachment_id: string, premium_tier: number, file_size: number, quark_premium: boolean, key?: string | null, extendedExpiration?: boolean, 
    /** Identifiers to include if the file is reported, e.g. message_id. */
    context?: Record<string, string>, 
    /**
     * Kept with the file in quarantine if it matches, never sent in the
     * alert: who posted it, and their relevant data from the two weeks before.
     */
    evidence?: Omit<DetectionEvidence, "content">): Promise<import("@aws-sdk/client-s3").CompleteMultipartUploadCommandOutput>;
    /**
     * Upload what `stream` gives. A failure on either side stops the other and
     * removes the parts already uploaded.
     */
    private uploadFrom;
    fetchFile(guild_id: string, channel_id: string, attachment_id: string, file_size: number, quark_premium: boolean, key?: string | null, extendedExpiration?: boolean, 
    /** Identifiers to include if the file is reported, e.g. message_id. */
    context?: Record<string, string>, 
    /** As for downloadFile. */
    evidence?: Omit<DetectionEvidence, "content">): Promise<{
        stream: Readable | NodeJS.ReadableStream;
        size: number | undefined;
        name: string;
        etag: string | undefined;
        mark: string | undefined;
    }>;
    /** fetchFile, with the verdict, and `close` for a file that is not read. */
    private open;
    /**
     * Whether an asset is stored and may be handed out by its address, to a
     * reader that makes no check. It may when it passed the check at its upload,
     * or when that is in `checkNotes`; any other is checked now. The verdict
     * decides: a note saves the next check, no more. Rejects with FileWithheld
     * when it matches (dealt with as in fetchFile), or could not be checked.
     * Callers at the same time share one check.
     */
    mayHandOut(guild_id: string, channel_id: string, attachment_id: string, file_size: number, quark_premium: boolean, key?: string | null, extendedExpiration?: boolean): Promise<boolean>;
    /**
     * Notes what the check of these bytes of a stored asset found, so that they
     * are handed out from now on without another. Nothing for a match
     * (`noteWithheld`) or an error, and never over a note that it matched.
     * Never rejects: a note that is missing costs a check. Resolves with
     * whether it is there.
     */
    noteChecked(name: string, etag: string | undefined, verdict: Verdict): Promise<boolean>;
    /**
     * An asset matched: from now on this process hands out none of its stored
     * copies, and no other process that has the same `checkNotes` does. Resolves
     * with whether that is noted for all of them. `isKept`: the quarantine has
     * the file, which stays noted.
     */
    noteWithheld(names: string[], category: string, isKept?: boolean): Promise<boolean>;
    /**
     * While the notes are away: again each minute, as long as this process may
     * still be putting the file in quarantine.
     */
    private noteWithheldLater;
    private readNote;
    private writeNote;
    /** Counted each time, and logged at most once a minute. */
    private noteFailed;
    /**
     * The names a file can be stored under. The name says which plan the server
     * had when the file was saved; the plan it has now comes first.
     */
    private planNames;
    /**
     * A file matched: report it, and see to it that no stored copy of it is
     * handed out again. The order matters. The report comes first: it makes the
     * match known before anything here can fail. Then the stored copies are
     * marked as withheld with their bytes left in place, since they may be the
     * only evidence. When the quarantine has the file, they are emptied.
     *
     * Resolves when the copies are marked. `settled` waits for the rest.
     */
    private withholdMatch;
    /** Three tries, with the waits of a copy. */
    private withRetries;
    /**
     * Mark each stored copy as withheld, bytes in place. Where there is none, a
     * marker is written: under both names after a re-upload, else under the
     * first. Resolves with the names of the copies that have their bytes.
     */
    private markStored;
    /**
     * The quarantine has the file: leave an empty marker in place of each stored
     * copy, or nothing for an asset, whose readers do not know about markers.
     */
    private emptyStored;
    private putMarker;
    /** The store's answer, or an error when it takes too long. */
    private answer;
    private readStored;
    /** The original bytes of a stored file, for the quarantine only. */
    private readAgain;
    /**
     * For the host's shutdown: resolves when every match found so far has been
     * dealt with (see `Scanner.settled`), or after `waitMs`. Resolves with the
     * number of matches whose file is not in quarantine. Nothing to wait for
     * without a scanner.
     */
    settled(waitMs?: number): Promise<number>;
    /** The reason on a marker object, or undefined if there is no marker. */
    withheldMarker(fileName: string): Promise<string | undefined>;
    /** What the store says of an object, or undefined if it is not there. */
    private stored;
    /**
     * The first of `names` that exists. A message deleted just after it was
     * posted may be asked for while its file is still being copied or checked,
     * so with `mayArrive` they are asked for again for 10 s.
     */
    private fetchStored;
    fetchFileRaw(bucket: string, key: string): Promise<import("@aws-sdk/client-s3").GetObjectCommandOutput>;
    deleteFile(name: string): Promise<import("@aws-sdk/client-s3").DeleteObjectCommandOutput>;
    bulkDeleteFiles(files: string[]): Promise<import("@aws-sdk/client-s3").DeleteObjectsCommandOutput>;
    /**
     * Whether a file is in the store. False only when the store says it is not
     * there; any other failure is thrown, so that a caller can tell "there is no
     * file" from "the store did not answer".
     */
    lookUpFile(attachment_id: string, channel_id: string, guild_id: string, quark_premium: boolean, key?: string | null, extendedExpiration?: boolean): Promise<boolean>;
    /** {@link lookUpFile}, with a failure of the store counted as "not there". */
    checkFileExists(attachment_id: string, channel_id: string, guild_id: string, quark_premium: boolean, key?: string | null, extendedExpiration?: boolean): Promise<boolean>;
}
