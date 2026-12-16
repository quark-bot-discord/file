import type { ObjectClient } from "../quarantine/index.js";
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
     * One page of the keys that start with `prefix`, in key order. `after` is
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
     * Deletes the objects in batches of 1000. Missing keys are fine. When S3
     * reports a key it could not delete, throws with the first such key.
     */
    deleteMany(keys: string[]): Promise<void>;
    /** Creates the bucket when it does not exist. Other errors are thrown. */
    ensureBucket(): Promise<void>;
}
export declare function objectStoreFromEnv(prefix: string, env?: NodeJS.ProcessEnv): ObjectStore | undefined;
