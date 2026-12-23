import type { ObjectClient } from "../quarantine/index.js";
export interface AttachmentRef {
    guildId: string;
    channelId: string;
    attachmentId: string;
}
export interface FoundCopy {
    name: string;
    /** The original size, when the copy recorded it. */
    size: number | null;
    keyVersion: 1 | 2;
    /** The image check matched: a marker with no file, unless `hasFile`. */
    withheld: string | null;
    /** Withheld, but its bytes are still there: the quarantine may not have them. */
    hasFile?: boolean;
}
/** `.../attachments/<channel_id>/<attachment_id>/<filename>` */
export declare function attachmentFromUrl(url: string): {
    channelId: string;
    attachmentId: string;
} | null;
/** Every name one stored copy can have. */
export declare function storedNames(ref: AttachmentRef, keys?: string[]): string[];
export declare class AttachmentStore {
    private client;
    private bucket;
    constructor(client: ObjectClient, bucket: string);
    get bucketName(): string;
    find(ref: AttachmentRef, keys?: string[]): Promise<FoundCopy[]>;
    /**
     * The original bytes of the first copy that can be decrypted, trying the
     * recorded size and then each of `sizes`. Null when there is no copy, or
     * none of the sizes opens it (`tried` says which were tried).
     */
    read(ref: AttachmentRef, sizes?: number[]): Promise<{
        bytes: Buffer;
        size: number;
        name: string;
    } | {
        bytes: null;
        tried: number[];
        copies: number;
    }>;
    /** Deletes every stored name of the copy; the names that were there. */
    delete(ref: AttachmentRef, keys?: string[]): Promise<string[]>;
}
/**
 * One store per bucket, from the environment:
 *
 *   FILES_S3_URL, FILES_S3_REGION, FILES_S3_ACCESS_KEY_ID,
 *   FILES_S3_SECRET_ACCESS_KEY, and the buckets as FILES_BUCKETS, a comma
 *   list of `variant:bucket` (e.g. `main:files,pro:files-pro`).
 *
 * Empty when any is missing.
 */
export declare function attachmentStoresFromEnv(env?: NodeJS.ProcessEnv): {
    variant: string;
    store: AttachmentStore;
}[];
