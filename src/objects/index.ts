/**
 * A plain S3 bucket for an app's own small files, configured from the
 * environment under a prefix. The website keeps log avatars uploaded on the
 * dashboard here (`LOG_AVATAR_*`), after the image check, and an admin
 * takedown deletes them again (`delete`).
 *
 *   <PREFIX>_BUCKET, <PREFIX>_S3_URL, <PREFIX>_S3_REGION,
 *   <PREFIX>_S3_ACCESS_KEY_ID, <PREFIX>_S3_SECRET_ACCESS_KEY
 */
import {
  CreateBucketCommand,
  DeleteObjectCommand,
  DeleteObjectsCommand,
  GetObjectCommand,
  HeadBucketCommand,
  HeadObjectCommand,
  ListObjectsV2Command,
  PutObjectCommand,
  S3Client,
} from "@aws-sdk/client-s3";
import type { ObjectClient } from "../quarantine/index.js";

/** S3 allows at most 1000 keys in one list page and one DeleteObjects call. */
const S3_BATCH = 1000;

/** True for the answers S3 gives for a missing object or bucket. */
function isNotFound(error: any): boolean {
  return (
    error?.name === "NotFound" ||
    error?.name === "NoSuchKey" ||
    error?.name === "NoSuchBucket" ||
    error?.$metadata?.httpStatusCode === 404
  );
}

export class ObjectStore {
  constructor(
    private client: ObjectClient,
    private bucket: string,
  ) {}

  async put(key: string, body: Buffer, contentType: string) {
    await this.client.send(
      new PutObjectCommand({
        Bucket: this.bucket,
        Key: key,
        Body: body,
        ContentType: contentType,
      }),
    );
  }

  /** The bytes, or null when there is no such object. */
  async get(key: string): Promise<Buffer | null> {
    try {
      const res = await this.client.send(
        new GetObjectCommand({ Bucket: this.bucket, Key: key }),
      );
      return Buffer.from(await res.Body.transformToByteArray());
    } catch (error: any) {
      if (error?.name === "NoSuchKey" || error?.$metadata?.httpStatusCode === 404)
        return null;
      throw error;
    }
  }

  /**
   * Deletes the object. True when it was there, false when it was already
   * gone; an S3 delete of a missing key succeeds, so it is looked for first.
   */
  async delete(key: string): Promise<boolean> {
    const there = (await this.get(key)) !== null;
    await this.client.send(
      new DeleteObjectCommand({ Bucket: this.bucket, Key: key }),
    );
    return there;
  }

  /** Whether the object exists (HeadObject). Errors other than 404 are thrown. */
  async has(key: string): Promise<boolean> {
    try {
      await this.client.send(
        new HeadObjectCommand({ Bucket: this.bucket, Key: key }),
      );
      return true;
    } catch (error: any) {
      if (isNotFound(error)) return false;
      throw error;
    }
  }

  /**
   * One page of the keys that start with `prefix`, in key order. `after` is
   * the `next` of the previous page (keys after it are returned); `next` is
   * set only when more keys follow. `limit` is 1 to 1000, default 1000.
   */
  async list(
    prefix: string,
    o: { after?: string; limit?: number } = {},
  ): Promise<{
    keys: Array<{ key: string; lastModified: number; size: number }>;
    next?: string;
  }> {
    const limit = o.limit ?? S3_BATCH;
    if (!Number.isInteger(limit) || limit < 1 || limit > S3_BATCH)
      throw new RangeError(`limit must be an integer from 1 to ${S3_BATCH}`);
    const res = await this.client.send(
      new ListObjectsV2Command({
        Bucket: this.bucket,
        Prefix: prefix,
        MaxKeys: limit,
        ...(o.after ? { StartAfter: o.after } : {}),
      }),
    );
    const keys = (res.Contents ?? [])
      .filter((item: any) => typeof item.Key === "string")
      .map((item: any) => ({
        key: item.Key as string,
        lastModified: item.LastModified ? new Date(item.LastModified).getTime() : 0,
        size: item.Size ?? 0,
      }));
    return res.IsTruncated && keys.length > 0
      ? { keys, next: keys[keys.length - 1].key }
      : { keys };
  }

  /**
   * Deletes the objects in batches of 1000. Missing keys are fine. When S3
   * reports a key it could not delete, throws with the first such key.
   */
  async deleteMany(keys: string[]): Promise<void> {
    for (let i = 0; i < keys.length; i += S3_BATCH) {
      const res = await this.client.send(
        new DeleteObjectsCommand({
          Bucket: this.bucket,
          Delete: {
            Objects: keys.slice(i, i + S3_BATCH).map((Key) => ({ Key })),
            Quiet: true,
          },
        }),
      );
      const failed = res?.Errors ?? [];
      if (failed.length > 0)
        throw new Error(
          `Could not delete ${failed.length} object(s); first: ${failed[0].Key} (${failed[0].Code ?? "unknown"}${failed[0].Message ? `: ${failed[0].Message}` : ""})`,
        );
    }
  }

  /** Creates the bucket when it does not exist. Other errors are thrown. */
  async ensureBucket(): Promise<void> {
    try {
      await this.client.send(new HeadBucketCommand({ Bucket: this.bucket }));
    } catch (error: any) {
      if (!isNotFound(error)) throw error;
      await this.client.send(new CreateBucketCommand({ Bucket: this.bucket }));
    }
  }
}

export function objectStoreFromEnv(
  prefix: string,
  env: NodeJS.ProcessEnv = process.env,
): ObjectStore | undefined {
  const bucket = env[`${prefix}_BUCKET`];
  const endpoint = env[`${prefix}_S3_URL`];
  const accessKeyId = env[`${prefix}_S3_ACCESS_KEY_ID`];
  const secretAccessKey = env[`${prefix}_S3_SECRET_ACCESS_KEY`];
  if (!bucket || !endpoint || !accessKeyId || !secretAccessKey) return undefined;
  return new ObjectStore(
    new S3Client({
      endpoint,
      region: env[`${prefix}_S3_REGION`] || "garage",
      forcePathStyle: true,
      credentials: { accessKeyId, secretAccessKey },
    }),
    bucket,
  );
}
