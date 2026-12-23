import hashjs from "hash.js";
const { sha512 } = hashjs;
import { createHmac } from "crypto";
import { PassThrough, pipeline, Readable } from "stream";
import { Upload } from "@aws-sdk/lib-storage";
import {
  PutBucketLifecycleConfigurationCommand,
  GetObjectCommand,
  DeleteObjectCommand,
  HeadObjectCommand,
  S3Client,
  NoSuchKey,
  DeleteObjectsCommand,
  PutObjectCommand,
} from "@aws-sdk/client-s3";
import { downloadFile as _downloadFile } from "./core/downloadFile.js";
import { fetchFile as _fetchFile } from "./core/fetchFile.js";
import { checkMaxAttachmentSize } from "./util/checkMaxAttachmentSize.js";
import { sortFiles } from "./util/sortFiles.js";
import { within } from "./util/within.js";
import { count } from "./scan/counts.js";
import {
  FileWithheld,
  Scanner,
  scannerFromEnv,
  scannerWithoutCredentials,
} from "./scan/index.js";
import type { Detection, DetectionEvidence, Verdict } from "./scan/index.js";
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
function primeStream(stream: NodeJS.ReadableStream): Promise<void> {
  return new Promise((resolve, reject) => {
    const done = (err?: Error) => {
      stream.removeListener("readable", onReadable);
      stream.removeListener("end", onEnd);
      stream.removeListener("error", onError);
      if (err) reject(err);
      else resolve();
    };
    const onReadable = () => done();
    const onEnd = () => done();
    const onError = (err: Error) => done(err);
    stream.once("readable", onReadable);
    stream.once("end", onEnd);
    stream.once("error", onError);
  });
}

const sleep = (period: number) =>
  new Promise<void>((resolve) => setTimeout(resolve, period));

/** Waits before the second and third try of a copy. */
const COPY_RETRY_WAITS = [1000, 3000];
const MAX_RETRY_AFTER_MS = 10_000;

/** Waits between reads of a file that may still be on its way; 10 s in all. */
const ARRIVAL_WAITS = [500, 1000, 2000, 3000, 3500];
const ARRIVAL_AGE_MS = 2 * 60 * 1000;
const DISCORD_EPOCH = 1420070400000n;

function isRecentSnowflake(id: string) {
  if (!/^\d{17,20}$/.test(String(id))) return false;
  const created = Number((BigInt(id) >> 22n) + DISCORD_EPOCH);
  return Date.now() - created < ARRIVAL_AGE_MS;
}

/** A Discord CDN link says in `ex` (hex seconds) when it stops working. */
function isExpiredLink(url: string) {
  const expires = /[?&]ex=([0-9a-f]+)(&|$)/i.exec(url)?.[1];
  return expires ? parseInt(expires, 16) * 1000 < Date.now() : false;
}

/** The store says that the object is not there. */
const etagOf = ({ ETag }: { ETag?: string }) =>
  ETag?.replace(/"/g, "") || undefined;

const isMissing = (error: any) =>
  error?.name === "NotFound" ||
  error?.name === "NoSuchKey" ||
  error?.$metadata?.httpStatusCode === 404;

/** The whole stream, or an error if it takes longer than `ms` to give it. */
function collect(stream: Readable, ms: number): Promise<Buffer> {
  return within(
    ms,
    "reading a stored file",
    (async () => {
      const chunks: Buffer[] = [];
      for await (const chunk of stream) chunks.push(Buffer.from(chunk));
      return Buffer.concat(chunks);
    })(),
    (error) => stream.destroy(error),
  );
}

/** An error from the store: worth another try unless the request was refused. */
function fromStore(error: any) {
  const status = error?.$metadata?.httpStatusCode;
  return Object.assign(error, {
    retryable:
      error.retryable === true ||
      !(status >= 400 && status < 500 && status !== 429),
  });
}

export {
  checkMaxAttachmentSize,
  sortFiles,
  NoSuchKey,
  _fetchFile,
  _downloadFile,
  FileWithheld,
  Scanner,
};
export {
  ArachnidShieldMatcher,
  onScanCount,
  scanCounts,
  scanCredentialsSet,
  scannerFromEnv,
} from "./scan/index.js";
export {
  Quarantine,
  QuarantineNotFound,
  quarantineFromEnv,
  reportFieldsOf,
} from "./quarantine/index.js";
export type {
  QuarantineRecord,
  QuarantineSubject,
  QuarantineSummary,
} from "./quarantine/index.js";
export type {
  Detection,
  DetectionEvidence,
  Match,
  Matcher,
  ScanCountListener,
  ScanCountName,
  ScanStage,
  Verdict,
  WithheldReason,
} from "./scan/index.js";

/**
 * S3 user-metadata key recording which key derivation an object was written
 * with. Absent means 1.
 */
const KEY_VERSION_METADATA = "kv";

/**
 * S3 user-metadata key on a marker object: an empty object stored in place of
 * a file that matched at download, holding the reason, so the log written when
 * the message is deleted can say why there is no file. On an object that is
 * not empty it withholds the file the same way: those bytes stay until the
 * quarantine has them.
 */
const WITHHELD_METADATA = "withheld";

/** Stored copies this process knows to be withheld, whatever the store says. */
const MAX_WITHHELD_NAMES = 10_000;

/**
 * S3 user-metadata key set to "clear" on a file that passed the check when
 * stored. An asset also gets the reason why there was nothing to compare
 * (`featureless`, `not_image`): it is handed out without a second look, so
 * what is on it must say that it was looked at.
 */
const SCAN_METADATA = "scan";
const markOf = (verdict: Verdict): string | undefined =>
  verdict.status === "clear"
    ? "clear"
    : verdict.status === "skipped"
      ? verdict.reason
      : undefined;

/**
 * What the checks of stored assets found, kept by the host where all its
 * processes see it, for as long as the store keeps a file. A key names the
 * object and its bytes. Both may reject.
 */
export interface CheckNotes {
  get(key: string): Promise<string | null | undefined>;
  set(key: string, note: string): Promise<unknown>;
}

/** Longest wait for one note. */
const NOTE_MS = 2000;

/** How long the process that found a match goes on to put it in quarantine. */
const EVIDENCE_TRIED_MS = 12 * 60 * 60 * 1000;

const isPassed = (note: string | undefined) =>
  note === "clear" || note === "featureless" || note === "not_image";

/** What is noted of an asset that matched. */
interface Withheld {
  category: string;
  /** When it was found. */
  at: number;
  /** The quarantine has the file: its stored copy only has to go. */
  isKept: boolean;
}

const withheldBy = (note: string | undefined): Withheld | undefined => {
  const [kind, category, at, kept] = note?.split(":") ?? [];
  if (kind !== "withheld") return undefined;
  return {
    category: category || "withheld",
    at: Number(at) || 0,
    isKept: kept === "kept",
  };
};

/** A member's avatar (key `mavatar`) is stored under the member's own id. */
const assetUser = (key: string | null, ownerId: string) =>
  key === "mavatar" ? String(ownerId) : undefined;

/** Assets are given one fixed size, which says nothing about the file. */
const declaredBytes = (key: string | null, size: number) =>
  key == null ? size : undefined;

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
  wait: (ms: number) => Promise<void> = sleep;
  /** Longest wait for one answer of the store about a file that matched. */
  storeTimeoutMs = 30_000;
  /** Object names of matched files, and their category. */
  private withheldNames = new Map<string, string>();
  checkNotes?: CheckNotes;
  /** Assets that are being checked before they are handed out, by name. */
  private assetChecks = new Map<string, Promise<boolean>>();
  /** Names of assets that this process found to match, and since when. */
  private withheldAssets = new Map<string, Withheld>();
  private noteFailedAt = -Infinity;

  constructor({
    s3Url,
    s3FileBucket,
    s3AccessKeyId,
    s3SecretAccessKey,
    s3Region,
    fileExpirationDaysStandard,
    fileExpirationDaysExtended,
    fileExpirationDaysUltraExtended,
    downloadIp,
    encryptionSecret,
    scanner,
    checkNotes,
  }: {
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
  }) {
    this.downloadIp = downloadIp;
    this.checkNotes = checkNotes;

    this.scanner =
      scanner === null
        ? undefined
        : (scanner ?? scannerFromEnv() ?? scannerWithoutCredentials());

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

    const lifecycle = this.s3Files.send(
      new PutBucketLifecycleConfigurationCommand({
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
      }),
    );
    // Unhandled, a failure here ends the process and every copy in progress.
    lifecycle?.catch((error: Error) =>
      console.error(`[FILE] could not set the expiry rules: ${error.message}`),
    );
  }

  uploadStream({
    Bucket,
    Key,
    Metadata,
  }: {
    Bucket: string;
    Key: string;
    Metadata?: Record<string, string>;
  }) {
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

  checkMaxAttachmentSize(premium_tier: number) {
    return checkMaxAttachmentSize(premium_tier);
  }

  sortFiles(files: any[], maxSize: number) {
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
  getEncryptionKeys(
    guild_id: string,
    channel_id: string,
    attachment_id: string,
    file_size: number,
    version: 1 | 2 = 1,
  ) {
    if (version === 2) {
      if (!this.encryptionSecret) {
        throw new Error(
          "File was encrypted with a secret this process does not have (FILE_ENCRYPTION_SECRET)",
        );
      }
      const ids = `${String(guild_id)}:${String(channel_id)}:${String(
        attachment_id,
      )}:${String(file_size)}`;
      const derive = (label: string) =>
        createHmac("sha512", this.encryptionSecret as string)
          .update(`${label}:${ids}`)
          .digest("hex");
      return {
        key: derive("key").slice(0, 32),
        iv: derive("iv").slice(0, 16),
      };
    }
    return {
      key: sha512()
        .update(
          `${sha512()
            .update(
              `${String(guild_id)}${String(channel_id)}${String(
                attachment_id,
              )}${String(file_size)}`,
            )
            .digest("hex")}satoshiNakamoto`,
        )
        .digest("hex")
        .slice(0, 32),
      iv: sha512()
        .update(
          `${sha512()
            .update(
              `${String(guild_id)}${String(channel_id)}${String(attachment_id)}`,
            )
            .digest("hex")}${String(file_size)}`,
        )
        .digest("hex")
        .slice(0, 16),
    };
  }

  getFileName(
    attachment_id: string,
    channel_id: string,
    guild_id: string,
    quark_premium: boolean,
    key: string | null = null,
    extendedExpiration = false,
  ) {
    const stringToHash = `${attachment_id}/${channel_id}/${guild_id}`;

    return `${extendedExpiration ? "2_" : ""}${key != null ? `${key}_` : ""}${
      quark_premium == true ? "1" : "0"
    }_${sha512().update(stringToHash).digest("hex")}.enc`;
  }

  async downloadFile(
    url: string,
    guild_id: string,
    channel_id: string,
    attachment_id: string,
    premium_tier: number,
    file_size: number,
    quark_premium: boolean,
    key: string | null = null,
    extendedExpiration = false,
    /** Identifiers to include if the file is reported, e.g. message_id. */
    context?: Record<string, string>,
    /**
     * Kept with the file in quarantine if it matches, never sent in the
     * alert: who posted it, and their relevant data from the two weeks before.
     */
    evidence?: Omit<DetectionEvidence, "content">,
  ) {
    const maxFileSize = this.checkMaxAttachmentSize(premium_tier);

    if (maxFileSize < file_size) throw new Error("File too big");

    const fileName = this.getFileName(
      attachment_id,
      channel_id,
      guild_id,
      quark_premium,
      key,
      extendedExpiration,
    );

    const names = this.planNames(
      attachment_id,
      channel_id,
      guild_id,
      quark_premium,
      key,
      extendedExpiration,
    );

    // Keyed objects (assets) stay on version 1: asset-storage-node hands their
    // keys to its readers by calling getEncryptionKeys itself, and that path
    // does not read the version.
    const keyVersion = this.encryptionSecret && key == null ? 2 : 1;

    const { key: encryptionKey, iv: encryptionIv } = this.getEncryptionKeys(
      guild_id,
      channel_id,
      attachment_id,
      file_size,
      keyVersion,
    );

    const scanner = this.scanner;

    // An asset is handed out without a second look: what could not be checked
    // is not stored. While the service is down nobody waits to be told so.
    const mustBeChecked = key != null && !!scanner?.failClosed;
    const refuseUnchecked = (reason: string) => {
      scanner?.noteUnchecked(reason, "store", "withheld");
      return new FileWithheld("unchecked", "store");
    };
    if (mustBeChecked && scanner?.matcher.isPaused)
      throw refuseUnchecked("matcher_unavailable");

    for (let attempt = 1; ; attempt++) {
      // Set by the callback below; a property so the compiler does not assume
      // it is still undefined afterwards. New each try: it describes the bytes
      // of this download only.
      const scan: { verdict?: Verdict; file?: Buffer } = {};

      try {
        let stream: NodeJS.ReadableStream | null = await _downloadFile(
          url,
          encryptionKey,
          encryptionIv,
          this.downloadIp,
          scanner &&
            (async (body) => {
              const scanned = await scanner.scanStream(
                body,
                file_size,
                "store",
                { isOptional: key != null },
              );
              scan.verdict = scanned.verdict;
              if (scanned.verdict.status === "match") scan.file = scanned.file;
              if (scanned.verdict.status === "match") {
                scanned.stream.destroy();
                throw new FileWithheld(scanned.verdict.category, "store");
              }
              if (scanned.verdict.status === "error" && mustBeChecked) {
                scanned.stream.destroy();
                throw refuseUnchecked(scanned.verdict.reason);
              }
              // An image that could not be checked this time must not replace
              // the marker left when an earlier download of it matched (a
              // message edit downloads every attachment again).
              if (scanned.verdict.status === "error" && key == null) {
                let marked: string | undefined;
                try {
                  for (const name of names)
                    marked ??=
                      this.withheldNames.get(name) ??
                      (await this.withheldMarker(name));
                } catch (error) {
                  scanned.stream.destroy();
                  throw fromStore(error);
                }
                if (marked) {
                  scanned.stream.destroy();
                  throw new FileWithheld(marked, "store");
                }
              }
              return scanned.stream;
            }),
        );
        const metadata: Record<string, string> = {};
        if (keyVersion === 2) metadata[KEY_VERSION_METADATA] = "2";
        // The key derivation needs the original size; kept so an admin can
        // read the copy back for the quarantine (`file/attachments`).
        metadata.sz = String(file_size);
        const mark = scan.verdict && markOf(scan.verdict);
        if (mark && (mark === "clear" || key != null))
          metadata[SCAN_METADATA] = mark;

        const upload = this.uploadFrom(stream, {
          Bucket: this.s3FileBucket,
          Key: fileName,
          Metadata: Object.keys(metadata).length !== 0 ? metadata : undefined,
        });
        // A checked image is whole in memory: not kept for the next try's wait.
        stream = null;
        const stored = await upload;
        if (scan.verdict?.status === "error")
          scanner?.noteUnchecked(scan.verdict.reason, "store", "stored");
        if (scan.verdict?.status === "clear") {
          this.withheldNames.delete(fileName);
          this.withheldAssets.delete(fileName);
        }
        return stored;
      } catch (error) {
        const verdict = scan.verdict;
        if (
          scanner &&
          error instanceof FileWithheld &&
          verdict?.status === "match"
        ) {
          // Nothing is stored. For a message attachment, leave a marker so the
          // delete log can say why. Assets are read by other code that does not
          // know about markers, so they simply stay absent.
          await this.withholdMatch(scanner, verdict, "store", {
            guild_id,
            channel_id,
            attachment_id,
            file_size,
            key,
            context,
            evidence,
            content: scan.file,
            names,
          });
        }

        const failure = error as { retryable?: boolean; retryAfterMs?: number };
        if (
          attempt > COPY_RETRY_WAITS.length ||
          failure.retryable !== true ||
          isExpiredLink(url)
        )
          throw error;
        await this.wait(
          Math.max(
            COPY_RETRY_WAITS[attempt - 1],
            Math.min(failure.retryAfterMs ?? 0, MAX_RETRY_AFTER_MS),
          ),
        );
      }
    }
  }

  /**
   * Upload what `stream` gives. A failure on either side stops the other and
   * removes the parts already uploaded.
   */
  private async uploadFrom(
    stream: NodeJS.ReadableStream,
    params: {
      Bucket: string;
      Key: string;
      Metadata?: Record<string, string>;
    },
  ) {
    const { writeStream, upload, promise } = this.uploadStream(params);
    // The upload reports the download's error too: it reads the same stream.
    pipeline(stream as Readable, writeStream, () => {});
    try {
      return await promise;
    } catch (error) {
      (stream as Readable).destroy();
      // lib-storage does this for a failed part but not for a failed
      // completion.
      await (upload as unknown as { markUploadAsAborted?(): Promise<void> })
        .markUploadAsAborted?.()
        .catch((abortError: Error) =>
          console.error(
            `[FILE] could not abort the upload of ${params.Key}: ${abortError.message}`,
          ),
        );
      throw fromStore(error);
    }
  }

  async fetchFile(
    guild_id: string,
    channel_id: string,
    attachment_id: string,
    file_size: number,
    quark_premium: boolean,
    key: string | null = null,
    extendedExpiration = false,
    /** Identifiers to include if the file is reported, e.g. message_id. */
    context?: Record<string, string>,
    /** As for downloadFile. */
    evidence?: Omit<DetectionEvidence, "content">,
  ) {
    const { stream, size, name, etag, mark } = await this.open(
      guild_id,
      channel_id,
      attachment_id,
      file_size,
      quark_premium,
      key,
      extendedExpiration,
      context,
      evidence,
    );
    return { stream, size, name, etag, mark };
  }

  /** fetchFile, with the verdict, and `close` for a file that is not read. */
  private async open(
    guild_id: string,
    channel_id: string,
    attachment_id: string,
    file_size: number,
    quark_premium: boolean,
    key: string | null,
    extendedExpiration: boolean,
    context?: Record<string, string>,
    evidence?: Omit<DetectionEvidence, "content">,
    /** That it passed when it was stored is not enough. */
    needsVerdict = false,
  ) {
    const names = this.planNames(
      attachment_id,
      channel_id,
      guild_id,
      quark_premium,
      key,
      extendedExpiration,
    );

    // An asset is read under the name in its row and no other.
    const { raw, fileName } = await this.fetchStored(
      key == null ? names : names.slice(0, 1),
      key == null && isRecentSnowflake(attachment_id),
    );

    // It matched before. Honoured even with no scanner configured. A marker
    // is empty; a file that is still there is one the quarantine did not have
    // when it was last looked at, so it is checked, and reported, once more.
    const withheld =
      raw.Metadata?.[WITHHELD_METADATA] ?? this.withheldNames.get(fileName);
    const scanner = this.scanner;
    if (withheld && !(scanner && raw.ContentLength)) {
      // @ts-ignore the Node body is a Readable
      raw.Body?.destroy?.();
      throw new FileWithheld(withheld, "store");
    }

    if (!raw.Body) {
      throw new Error("File body is null");
    }

    // The object says which derivation it was written with, so files stored
    // before the secret was set stay readable until they expire.
    let encryptionKey: string;
    let encryptionIv: string;
    try {
      ({ key: encryptionKey, iv: encryptionIv } = this.getEncryptionKeys(
        guild_id,
        channel_id,
        attachment_id,
        file_size,
        raw.Metadata?.[KEY_VERSION_METADATA] === "2" ? 2 : 1,
      ));
    } catch (error) {
      // The response body is already open. Left unread it would hold its
      // connection in the shared pool until the socket timed out.
      // @ts-ignore the Node body is a Readable
      raw.Body.destroy?.();
      if (withheld) throw new FileWithheld(withheld, "reupload");
      throw error;
    }

    const stream = _fetchFile(
      // @ts-ignore this works
      raw.Body,
      encryptionKey,
      encryptionIv,
    );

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
    const about = {
      size: raw.ContentLength,
      name: fileName,
      etag: etagOf(raw),
      /** What the check at its upload found, if that is on it. */
      mark: raw.Metadata?.[SCAN_METADATA],
    };
    const closeRaw = () => {
      // @ts-ignore the Node body is a Readable
      raw.Body?.destroy?.();
    };
    if (!scanner) {
      await primeStream(stream);

      const close = () => {
        (stream as Readable).destroy();
        closeRaw();
      };
      return { ...about, stream, close, verdict: undefined };
    }

    // Checked again here because the database of known material grows: a
    // file that was clear when stored may match by the time it is re-uploaded.
    // Reading the first bytes also does what primeStream does above.
    const scanned = await scanner
      .scanStream(stream, file_size, "reupload", { isOptional: key != null })
      .catch((error: Error) => {
        throw withheld ? new FileWithheld(withheld, "reupload") : error;
      });
    const verdict = scanned.verdict;
    const drop = () => {
      scanned.stream.destroy();
      closeRaw();
    };

    if (verdict.status === "match") {
      drop();
      await this.withholdMatch(scanner, verdict, "reupload", {
        guild_id,
        channel_id,
        attachment_id,
        file_size,
        key,
        context,
        evidence,
        content: scanned.file,
        names: [fileName, ...names.filter((name) => name !== fileName)],
      });
      throw new FileWithheld(verdict.category, "reupload");
    }

    if (withheld) {
      drop();
      throw new FileWithheld(withheld, "reupload");
    }

    if (verdict.status === "error") {
      const passed = !needsVerdict && raw.Metadata?.[SCAN_METADATA] === "clear";
      if (scanner.failClosed && (!passed || scanner.unavailable)) {
        drop();
        scanner.noteUnchecked(verdict.reason);
        throw new FileWithheld("unchecked", "reupload");
      }
      scanner.noteUnchecked(
        verdict.reason,
        "reupload",
        passed ? "returned_checked_before" : "returned",
      );
    }

    return { ...about, stream: scanned.stream, close: drop, verdict };
  }

  /**
   * Whether an asset is stored and may be handed out by its address, to a
   * reader that makes no check. It may when it passed the check at its upload,
   * or when that is in `checkNotes`; any other is checked now. The verdict
   * decides: a note saves the next check, no more. Rejects with FileWithheld
   * when it matches (dealt with as in fetchFile), or could not be checked.
   * Callers at the same time share one check.
   */
  async mayHandOut(
    guild_id: string,
    channel_id: string,
    attachment_id: string,
    file_size: number,
    quark_premium: boolean,
    key: string | null = null,
    extendedExpiration = false,
  ): Promise<boolean> {
    const scanner = this.scanner;
    const refuseUnchecked = (reason: string) => {
      scanner?.noteUnchecked(reason);
      return new FileWithheld("unchecked", "reupload");
    };
    if (scanner?.unavailable && scanner.failClosed)
      throw refuseUnchecked(scanner.unavailable);

    const name = this.getFileName(
      attachment_id,
      channel_id,
      guild_id,
      quark_premium,
      key,
      extendedExpiration,
    );
    const stored = await this.stored(name);
    if (!stored) return false;

    // A note that it matched wins over the mark of its upload. Without an
    // answer nobody knows whether there is one, so the file is checked.
    let note: string | undefined;
    let isUnsure = false;
    try {
      note = await this.readNote(name, stored.etag);
    } catch (error) {
      isUnsure = true;
      this.noteFailed(error as Error);
    }
    const noted = withheldBy(note);
    const withheld = noted?.isKept
      ? noted
      : (this.withheldAssets.get(name) ?? noted);
    if (withheld?.isKept) {
      // Its copy could not be deleted then. Nothing is reported again.
      const gone = this.emptyStored([name], withheld.category, true).catch(
        (error: Error) =>
          console.error(
            `[FILE SCAN] ${name} is in quarantine, and its stored copy could not be deleted: ${error.message}`,
          ),
      );
      void scanner?.track(gone);
    }
    if (
      withheld &&
      (withheld.isKept || Date.now() - withheld.at < EVIDENCE_TRIED_MS)
    )
      throw new FileWithheld(withheld.category, "reupload");
    if (!scanner) {
      if (withheld) throw new FileWithheld(withheld.category, "reupload");
      return true;
    }
    const { [SCAN_METADATA]: mark, [WITHHELD_METADATA]: marker } =
      stored.metadata;
    if (!withheld && !isUnsure && !marker && (mark || isPassed(note)))
      return true;

    const running = this.assetChecks.get(name);
    if (running) return running;
    if (scanner.failClosed && scanner.matcher.isPaused)
      throw refuseUnchecked("matcher_unavailable");
    const verdictNow = (async () => {
      const file = await this.open(
        guild_id,
        channel_id,
        attachment_id,
        file_size,
        quark_premium,
        key,
        extendedExpiration,
        undefined,
        undefined,
        true,
      );
      file.close();
      // Still there long after it matched: the quarantine may not have it, so
      // it was looked at once more. It is not handed out for that.
      if (withheld) throw new FileWithheld(withheld.category, "reupload");
      return file;
    })();
    const check = verdictNow.then(() => true);
    this.assetChecks.set(name, check);
    void scanner.track(
      verdictNow
        .then(({ etag, verdict }) =>
          verdict ? this.noteChecked(name, etag, verdict) : false,
        )
        .catch(() => {})
        .finally(() => this.assetChecks.delete(name)),
    );
    return check;
  }

  /**
   * Notes what the check of these bytes of a stored asset found, so that they
   * are handed out from now on without another. Nothing for a match
   * (`noteWithheld`) or an error, and never over a note that it matched.
   * Never rejects: a note that is missing costs a check. Resolves with
   * whether it is there.
   */
  async noteChecked(
    name: string,
    etag: string | undefined,
    verdict: Verdict,
  ): Promise<boolean> {
    const mark = markOf(verdict);
    if (!mark || !etag || !this.checkNotes) return false;
    try {
      const note = await this.readNote(name, etag);
      if (withheldBy(note)) return false;
      if (note !== mark) await this.writeNote(name, etag, mark);
      return true;
    } catch (error) {
      this.noteFailed(error as Error);
      return false;
    }
  }

  /**
   * An asset matched: from now on this process hands out none of its stored
   * copies, and no other process that has the same `checkNotes` does. Resolves
   * with whether that is noted for all of them. `isKept`: the quarantine has
   * the file, which stays noted.
   */
  async noteWithheld(
    names: string[],
    category: string,
    isKept = names.some((name) => this.withheldAssets.get(name)?.isKept),
  ): Promise<boolean> {
    const at = Date.now();
    const note = `withheld:${category}:${at}${isKept ? ":kept" : ""}`;
    if (this.withheldAssets.size >= MAX_WITHHELD_NAMES)
      this.withheldAssets.clear();
    for (const name of names)
      this.withheldAssets.set(name, { category, at, isKept });
    if (!this.checkNotes) return false;
    try {
      for (const name of names)
        await this.withRetries(async () => {
          const etag = (await this.stored(name))?.etag;
          if (etag) await this.writeNote(name, etag, note);
        });
      return true;
    } catch (error) {
      this.noteFailed(error as Error);
      return false;
    }
  }

  /**
   * While the notes are away: again each minute, as long as this process may
   * still be putting the file in quarantine.
   */
  private noteWithheldLater(
    names: string[],
    category: string,
    until = Date.now() + EVIDENCE_TRIED_MS,
  ) {
    const again = async () => {
      if (await this.noteWithheld(names, category)) return;
      if (Date.now() < until) this.noteWithheldLater(names, category, until);
    };
    setTimeout(() => void again(), 60_000).unref();
  }

  private async readNote(name: string, etag: string | undefined) {
    if (!this.checkNotes || !etag) return undefined;
    const note = this.checkNotes.get(`${name}:${etag}`);
    return (await within(NOTE_MS, "reading a note", note)) ?? undefined;
  }

  private async writeNote(name: string, etag: string, note: string) {
    const written = this.checkNotes!.set(`${name}:${etag}`, note);
    await within(NOTE_MS, "writing a note", written);
    count("notes", { result: "written" });
  }

  /** Counted each time, and logged at most once a minute. */
  private noteFailed({ message }: Error) {
    count("notes", { result: "failed" });
    if (Date.now() - this.noteFailedAt < 60_000) return;
    this.noteFailedAt = Date.now();
    console.error(
      `[FILE SCAN] a note of the checks of stored assets could not be read or written: ${message}. They are checked at each use meanwhile`,
    );
  }

  /**
   * The names a file can be stored under. The name says which plan the server
   * had when the file was saved; the plan it has now comes first.
   */
  private planNames(
    attachment_id: string,
    channel_id: string,
    guild_id: string,
    quark_premium: boolean,
    key: string | null,
    extendedExpiration: boolean,
  ) {
    return [quark_premium, !quark_premium].map((premium) =>
      this.getFileName(
        attachment_id,
        channel_id,
        guild_id,
        premium,
        key,
        extendedExpiration,
      ),
    );
  }

  /**
   * A file matched: report it, and see to it that no stored copy of it is
   * handed out again. The order matters. The report comes first: it makes the
   * match known before anything here can fail. Then the stored copies are
   * marked as withheld with their bytes left in place, since they may be the
   * only evidence. When the quarantine has the file, they are emptied.
   *
   * Resolves when the copies are marked. `settled` waits for the rest.
   */
  private async withholdMatch(
    scanner: Scanner,
    verdict: Extract<Verdict, { status: "match" }>,
    stage: "store" | "reupload",
    file: {
      guild_id: string;
      channel_id: string;
      attachment_id: string;
      file_size: number;
      key: string | null;
      context?: Record<string, string>;
      evidence?: Omit<DetectionEvidence, "content">;
      content?: Buffer;
      /** The name it has or would have had, then the other plan's. */
      names: string[];
    },
  ) {
    // Without the bytes: what is kept for later tries must not hold them.
    const { content, evidence, names, context, key, ...ids } = file;
    const [object] = names;
    const { category } = verdict;
    if (key == null)
      for (const name of names) {
        if (this.withheldNames.size >= MAX_WITHHELD_NAMES)
          this.withheldNames.clear();
        this.withheldNames.set(name, category);
      }

    /** The copies that still have their bytes. */
    let whole = names;
    let marked: Promise<void> = Promise.resolve();
    const detection: Detection = {
      time: new Date().toISOString(),
      stage,
      source: key == null ? "bot" : "assets",
      provider: verdict.provider,
      category,
      match_type: verdict.matchType,
      pdq: verdict.hash,
      frame: verdict.frame,
      reference: verdict.reference,
      match_details: verdict.details,
      guild_id: String(ids.guild_id),
      channel_id: String(ids.channel_id),
      attachment_id: String(ids.attachment_id),
      user_id: context?.user_id ?? assetUser(key, ids.channel_id),
      object,
      context,
      hashes: verdict.hashes,
      frames: verdict.frames,
      matches: verdict.matches,
    };
    const report = () =>
      scanner.report(detection, {
        ...evidence,
        content,
        declaredBytes: declaredBytes(key, ids.file_size),
        reload:
          stage === "reupload" ? () => this.readAgain(object, ids) : undefined,
        onKept: async () => {
          if (key != null) await this.noteWithheld(names, category, true);
          await marked;
          await this.emptyStored(whole, category, key != null);
        },
      });
    if (key != null) {
      // Its readers do not come here. So first of all every process learns
      // that it is withheld: the quarantine may take hours to have it.
      const noted = within(
        NOTE_MS,
        "noting a match",
        scanner.track(
          this.noteWithheld(names, category).then((isNoted) => {
            if (!isNoted && this.checkNotes)
              this.noteWithheldLater(names, category);
          }),
        ),
      ).catch((error: Error) => this.noteFailed(error));
      void scanner.track(noted.then(report));
      await noted;
      return;
    }
    void report();

    marked = scanner.track(
      this.withRetries(async () => {
        whole = await this.markStored(names, category, stage);
      }).catch((error: Error) =>
        console.error(
          `[FILE SCAN] could not mark ${object} as withheld in the store; this process withholds it: ${error.message}`,
        ),
      ),
    );
    // The caller waits for a store that answers. One that does not is tried
    // again without the caller, and this process withholds the file already.
    await within(this.storeTimeoutMs, "marking", marked).catch(() => {});
  }

  /** Three tries, with the waits of a copy. */
  private async withRetries(work: () => Promise<void>) {
    for (const wait of COPY_RETRY_WAITS) {
      try {
        return await work();
      } catch {
        await this.wait(wait);
      }
    }
    return work();
  }

  /**
   * Mark each stored copy as withheld, bytes in place. Where there is none, a
   * marker is written: under both names after a re-upload, else under the
   * first. Resolves with the names of the copies that have their bytes.
   */
  private async markStored(
    names: string[],
    category: string,
    stage: "store" | "reupload",
  ): Promise<string[]> {
    const whole: string[] = [];
    for (const name of names) {
      const stored = await this.stored(name);
      if (!stored) {
        if (stage === "reupload" || name === names[0])
          await this.putMarker(name, category);
        continue;
      }
      if (stored.bytes !== 0) whole.push(name);
      if (stored.metadata[WITHHELD_METADATA]) continue;
      const raw = await this.readStored(name);
      const { [SCAN_METADATA]: _clear, ...kept } = raw.Metadata ?? {};
      await this.putMarker(
        name,
        category,
        await collect(raw.Body as unknown as Readable, this.storeTimeoutMs),
        kept,
      );
    }
    return whole;
  }

  /**
   * The quarantine has the file: leave an empty marker in place of each stored
   * copy, or nothing for an asset, whose readers do not know about markers.
   */
  private async emptyStored(names: string[], category: string, asset: boolean) {
    for (const name of names)
      await this.withRetries(async () => {
        if (asset) await this.answer(this.deleteFile(name));
        else await this.putMarker(name, category);
      });
  }

  private async putMarker(
    Key: string,
    category: string,
    Body: Buffer | string = "",
    metadata: Record<string, string> = {},
  ) {
    await this.answer(
      this.s3Files.send(
        new PutObjectCommand({
          Bucket: `${this.s3Url}${this.s3FileBucket}`,
          Key,
          Body,
          Metadata: { ...metadata, [WITHHELD_METADATA]: category },
        }),
      ),
    );
  }

  /** The store's answer, or an error when it takes too long. */
  private answer<T>(asked: Promise<T>): Promise<T> {
    return within(this.storeTimeoutMs, "the store's answer", asked);
  }

  private readStored(name: string) {
    return this.answer(
      this.fetchFileRaw(`${this.s3Url}${this.s3FileBucket}`, name),
    );
  }

  /** The original bytes of a stored file, for the quarantine only. */
  private async readAgain(
    name: string,
    file: {
      guild_id: string;
      channel_id: string;
      attachment_id: string;
      file_size: number;
    },
  ): Promise<Buffer | undefined> {
    let raw;
    try {
      raw = await this.readStored(name);
    } catch (error) {
      if (isMissing(error)) return undefined;
      throw error;
    }
    const { key, iv } = this.getEncryptionKeys(
      file.guild_id,
      file.channel_id,
      file.attachment_id,
      file.file_size,
      raw.Metadata?.[KEY_VERSION_METADATA] === "2" ? 2 : 1,
    );
    if (!raw.ContentLength) {
      // @ts-ignore the Node body is a Readable
      raw.Body?.destroy?.();
      return undefined;
    }
    const body = raw.Body as unknown as Readable;
    try {
      return await collect(
        _fetchFile(body, key, iv) as Readable,
        this.storeTimeoutMs,
      );
    } finally {
      body.destroy();
    }
  }

  /**
   * For the host's shutdown: resolves when every match found so far has been
   * dealt with (see `Scanner.settled`), or after `waitMs`. Resolves with the
   * number of matches whose file is not in quarantine. Nothing to wait for
   * without a scanner.
   */
  async settled(waitMs?: number): Promise<number> {
    return (await this.scanner?.settled(waitMs)) ?? 0;
  }

  /** The reason on a marker object, or undefined if there is no marker. */
  async withheldMarker(fileName: string): Promise<string | undefined> {
    return (await this.stored(fileName))?.metadata[WITHHELD_METADATA];
  }

  /** What the store says of an object, or undefined if it is not there. */
  private async stored(
    fileName: string,
  ): Promise<
    | { metadata: Record<string, string>; bytes?: number; etag?: string }
    | undefined
  > {
    try {
      const head = await this.answer(
        this.s3Files.send(
          new HeadObjectCommand({
            Bucket: `${this.s3Url}${this.s3FileBucket}`,
            Key: fileName,
          }),
        ),
      );
      return {
        metadata: head.Metadata ?? {},
        bytes: head.ContentLength,
        etag: etagOf(head),
      };
    } catch (error) {
      if (isMissing(error)) return undefined;
      throw error;
    }
  }

  /**
   * The first of `names` that exists. A message deleted just after it was
   * posted may be asked for while its file is still being copied or checked,
   * so with `mayArrive` they are asked for again for 10 s.
   */
  private async fetchStored(names: string[], mayArrive: boolean) {
    const waits = mayArrive ? ARRIVAL_WAITS : [];
    for (let round = 0; ; round++) {
      let missing: unknown;
      for (const fileName of names) {
        try {
          const raw = await this.fetchFileRaw(
            `${this.s3Url}${this.s3FileBucket}`,
            fileName,
          );
          return { raw, fileName };
        } catch (error) {
          if ((error as Error).name !== "NoSuchKey") throw error;
          missing ??= error;
        }
      }
      if (round >= waits.length) throw missing;
      await this.wait(waits[round]);
    }
  }

  async fetchFileRaw(bucket: string, key: string) {
    return this.s3Files.send(
      new GetObjectCommand({
        Bucket: bucket,
        Key: key,
      }),
    );
  }

  deleteFile(name: string) {
    return this.s3Files.send(
      new DeleteObjectCommand({
        Bucket: `${this.s3Url}${this.s3FileBucket}`,
        Key: name,
      }),
    );
  }

  bulkDeleteFiles(files: string[]) {
    return this.s3Files.send(
      new DeleteObjectsCommand({
        Bucket: `${this.s3Url}${this.s3FileBucket}`,
        Delete: {
          Objects: files.map((file) => ({ Key: file })),
        },
      }),
    );
  }

  /**
   * Whether a file is in the store. False only when the store says it is not
   * there; any other failure is thrown, so that a caller can tell "there is no
   * file" from "the store did not answer".
   */
  async lookUpFile(
    attachment_id: string,
    channel_id: string,
    guild_id: string,
    quark_premium: boolean,
    key: string | null = null,
    extendedExpiration = false,
  ) {
    const fileName = this.getFileName(
      attachment_id,
      channel_id,
      guild_id,
      quark_premium,
      key,
      extendedExpiration,
    );

    try {
      await this.s3Files.send(
        new HeadObjectCommand({
          Bucket: `${this.s3Url}${this.s3FileBucket}`,
          Key: fileName,
        }),
      );

      return true;
    } catch (error: any) {
      if (
        error?.name === "NotFound" ||
        error?.$metadata?.httpStatusCode === 404
      ) {
        return false;
      }
      throw error;
    }
  }

  /** {@link lookUpFile}, with a failure of the store counted as "not there". */
  async checkFileExists(
    attachment_id: string,
    channel_id: string,
    guild_id: string,
    quark_premium: boolean,
    key: string | null = null,
    extendedExpiration = false,
  ) {
    return this.lookUpFile(
      attachment_id,
      channel_id,
      guild_id,
      quark_premium,
      key,
      extendedExpiration,
    ).catch(() => false);
  }
}
