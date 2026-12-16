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
import { createHash } from "node:crypto";
import type { ObjectClient } from "../quarantine/index.js";

/** S3 allows at most 1000 keys in one list page and one DeleteObjects call. */
const S3_BATCH = 1000;

/**
 * S3Client for the ObjectStore. Since @aws-sdk/client-s3 3.729 the SDK adds a
 * CRC32 checksum (and aws-chunked uploads) by default, which third-party S3
 * stores such as Linode Object Storage reject. Checksums are therefore only
 * calculated and validated when an operation requires them, and DeleteObjects
 * (which requires one, so still gets x-amz-checksum-crc32) is switched to
 * Content-MD5 as AWS documents:
 * https://github.com/aws/aws-sdk-js-v3/blob/main/supplemental-docs/MD5_FALLBACK.md
 * The middleware is added to every command's stack with low priority in the
 * build step; it acts on DeleteObjectsCommand only. It must not be placed
 * relative to flexibleChecksumsMiddleware: that middleware is only in the stack
 * of commands that use checksums, and addRelativeTo throws "... is not found"
 * when building the stack of the others (HeadObject, ListObjectsV2, ...).
 *
 * Order, checked in node_modules of @aws-sdk/client-s3 3.1191.0:
 * - @smithy/core/dist-cjs/submodules/client/index.js:283-294 stepWeights
 *   (build 3, finalizeRequest 2) and priorityWeights (normal 2, low 1); :29-30
 *   sorts higher step first, then higher priority first; :269-275 resolve()
 *   wraps the list in reverse, so the first entry runs first.
 *   So build runs before finalizeRequest (signing), and within build a `low`
 *   entry runs after every `normal` one.
 * - @aws-sdk/checksums/dist-cjs/submodules/flexible-checksums/index.js:148-153
 *   flexibleChecksumsMiddleware is step "build", default (normal) priority;
 *   :413 it is added to the stack; :154-240 it sets the x-amz-checksum-* and
 *   x-amz-sdk-checksum-algorithm headers and calls next() with those headers,
 *   so this middleware sees them and removes them.
 * - @smithy/core/dist-cjs/index.js:126-137 httpSigningMiddleware is step
 *   "finalizeRequest", so signing sees the headers set here.
 */
export function createObjectS3Client(config: {
  endpoint: string;
  region: string;
  accessKeyId: string;
  secretAccessKey: string;
}): S3Client {
  const client = new S3Client({
    endpoint: config.endpoint,
    region: config.region,
    forcePathStyle: true,
    credentials: {
      accessKeyId: config.accessKeyId,
      secretAccessKey: config.secretAccessKey,
    },
    requestChecksumCalculation: "WHEN_REQUIRED",
    responseChecksumValidation: "WHEN_REQUIRED",
  } as any);
  client.middlewareStack.add(
    (next: any, context: any) => async (args: any) => {
      if (context.commandName !== "DeleteObjectsCommand") return next(args);
      const headers = args.request.headers;
      for (const name of Object.keys(headers)) {
        const lower = name.toLowerCase();
        if (lower.startsWith("x-amz-checksum-") || lower.startsWith("x-amz-sdk-checksum-"))
          delete headers[name];
      }
      if (args.request.body)
        headers["Content-MD5"] = createHash("md5")
          .update(Buffer.from(args.request.body))
          .digest("base64");
      return next(args);
    },
    {
      step: "build",
      priority: "low",
      name: "addMD5ChecksumForDeleteObjects",
      tags: ["MD5_FALLBACK"],
    },
  );
  return client;
}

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
   * One page of the keys that start with `prefix`, in key order. The prefix
   * is a raw S3 prefix, not a folder: a caller scoping to one server must end
   * it with `/` (`g/1` also matches `g/10`). `after` is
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
   * Deletes the objects in batches of 1000. Missing keys are fine. It stops
   * at the first failed batch: earlier batches stay deleted, and the error
   * names the first key S3 could not delete. Callers re-list (with a prefix
   * ending in `/`, as for `list`) and retry.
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

  /**
   * Creates the bucket when it does not exist. Two pods starting together can
   * both see 404; the loser gets BucketAlreadyOwnedByYou (409), which means
   * the bucket exists and is ours, so it is success. BucketAlreadyExists (owned
   * by someone else) and other errors are thrown.
   */
  async ensureBucket(): Promise<void> {
    try {
      await this.client.send(new HeadBucketCommand({ Bucket: this.bucket }));
    } catch (error: any) {
      if (!isNotFound(error)) throw error;
      try {
        await this.client.send(new CreateBucketCommand({ Bucket: this.bucket }));
      } catch (createError: any) {
        if (createError?.name !== "BucketAlreadyOwnedByYou") throw createError;
      }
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
    createObjectS3Client({
      endpoint,
      region: env[`${prefix}_S3_REGION`] || "garage",
      accessKeyId,
      secretAccessKey,
    }),
    bucket,
  );
}
