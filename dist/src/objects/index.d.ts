/**
 * A plain S3 bucket for an app's own small files, configured from the
 * environment under a prefix. The website keeps log avatars uploaded on the
 * dashboard here (`LOG_AVATAR_*`), after the image check, and an admin
 * takedown deletes them again (`delete`).
 *
 *   <PREFIX>_BUCKET, <PREFIX>_S3_URL, <PREFIX>_S3_REGION,
 *   <PREFIX>_S3_ACCESS_KEY_ID, <PREFIX>_S3_SECRET_ACCESS_KEY
 */
import { S3Client } from "@aws-sdk/client-s3";
import type { ObjectClient } from "../quarantine/index.js";
/**
 * S3Client for the ObjectStore. Since @aws-sdk/client-s3 3.729 the SDK adds a
 * CRC32 checksum (and aws-chunked uploads) by default, which third-party S3
 * stores such as Linode Object Storage reject. Checksums are therefore only
 * calculated and validated when an operation requires them, and DeleteObjects
 * (which requires one, so still gets x-amz-checksum-crc32) is switched to
 * Content-MD5 as AWS documents:
 * https://github.com/aws/aws-sdk-js-v3/blob/main/supplemental-docs/MD5_FALLBACK.md
 * The middleware is added after flexibleChecksumsMiddleware (build step, so
 * after serialization) and so before signing; it acts on DeleteObjectsCommand
 * only.
 */
export declare function createObjectS3Client(config: {
    endpoint: string;
    region: string;
    accessKeyId: string;
    secretAccessKey: string;
}): S3Client;
export declare class ObjectStore {
    private client;
    private bucket;
    constructor(client: ObjectClient, bucket: string);
    put(key: string, body: Buffer, contentType: string): Promise<void>;
    /** The bytes, or null when there is no such object. */
    get(key: string): Promise<Buffer | null>;
    /**
     * Deletes the object. True when it was there, false when it was already
     * gone; an S3 delete of a missing key succeeds, so it is looked for first.
     */
    delete(key: string): Promise<boolean>;
    /** Whether the object exists (HeadObject). Errors other than 404 are thrown. */
    has(key: string): Promise<boolean>;
    /**
     * One page of the keys that start with `prefix`, in key order. The prefix
     * is a raw S3 prefix, not a folder: a caller scoping to one server must end
     * it with `/` (`g/1` also matches `g/10`). `after` is
     * the `next` of the previous page (keys after it are returned); `next` is
     * set only when more keys follow. `limit` is 1 to 1000, default 1000.
     */
    list(prefix: string, o?: {
        after?: string;
        limit?: number;
    }): Promise<{
        keys: Array<{
            key: string;
            lastModified: number;
            size: number;
        }>;
        next?: string;
    }>;
    /**
     * Deletes the objects in batches of 1000. Missing keys are fine. It stops
     * at the first failed batch: earlier batches stay deleted, and the error
     * names the first key S3 could not delete. Callers re-list (with a prefix
     * ending in `/`, as for `list`) and retry.
     */
    deleteMany(keys: string[]): Promise<void>;
    /**
     * Creates the bucket when it does not exist. Two pods starting together can
     * both see 404; the loser gets BucketAlreadyOwnedByYou (409), which means
     * the bucket exists and is ours, so it is success. BucketAlreadyExists (owned
     * by someone else) and other errors are thrown.
     */
    ensureBucket(): Promise<void>;
}
export declare function objectStoreFromEnv(prefix: string, env?: NodeJS.ProcessEnv): ObjectStore | undefined;
