/**
 * The restricted store for files that matched known child sexual abuse
 * material, and what a report to the NCA needs about each one.
 *
 * Under the CSEA reporting regulations (SI 2026/268) a provider that reports
 * keeps, for one year, the content, the report, the basis for it and the
 * user's relevant data from the two weeks before; the report reference is
 * kept for five years (reg 8), all of it secured (reg 9). This module is that
 * store:
 *
 * - One private S3 bucket (`QUARANTINE_BUCKET`), with its own access key.
 * - Every object is sealed with AES-256-GCM under `QUARANTINE_KEY`, a key
 *   used for nothing else, bound to its object name so one cannot be swapped
 *   for another.
 * - Every read, export, change and deletion appends an entry to the access
 *   log (`access/`), which holds who, what, when and the item id, never
 *   anything about the person reported.
 * - `sweep` deletes an item a year after it was detected, or a year after
 *   it was reported if that is later, and a report reference five years after
 *   the report. Expiry is done here rather than by bucket lifecycle rules
 *   because Garage has no tag-filtered lifecycle and a reported item must
 *   outlive an unreported one.
 *
 * Nothing here submits a report. The admin page prepares the fields; James
 * submits them on the NCA portal and records the reference back here.
 *
 * Layout in the bucket:
 *
 *   items/<id>/record     sealed JSON: QuarantineRecord
 *   items/<id>/content    sealed bytes: the file as received
 *   items/<id>/relevant/<part>  sealed JSON: relevant data added by an app
 *                         after the match (the website's archive, cases and
 *                         tickets for a bot match)
 *   items/<id>/submitted  sealed JSON: the report as submitted to the NCA
 *   items/<id>/covered-by sealed JSON: the reported item of the same file
 *   items/<id>/by-hand    sealed JSON: the reference a person recorded for an
 *                         item whose record cannot be opened. The record stays
 *                         as it is: with the right key it opens again
 *   items/<id>/hold       sealed JSON: the legal hold, also in the record. Here
 *                         it counts when the record cannot be opened
 *   references/<id>       sealed JSON: QuarantineReference
 *   settings/nca-api-key  sealed JSON: NcaApiKeyRecord, the NCA API key
 *                         entered on the admin page (it lasts six months)
 *   access/<yyyy>/<mm>/<time>-<rand>.json   plain JSON: AccessEntry
 */
import {
  createCipheriv,
  createDecipheriv,
  createHash,
  randomBytes,
} from "crypto";
import {
  DeleteObjectCommand,
  GetObjectCommand,
  ListObjectsV2Command,
  PutObjectCommand,
  S3Client,
} from "@aws-sdk/client-s3";
import { NodeHttpHandler } from "@smithy/node-http-handler";
import exifr from "exifr";
import sharp from "sharp";
import type { Detection } from "../scan/scanner.js";
import {
  chatDocument,
  endsProperly,
  mediaNameAndType,
  NcaLocalError,
  NcaNotSentError,
  ncaFailureKind,
  ncaPayload,
  submitReferral,
  type NcaConfig,
  type NcaResult,
} from "./nca.js";

const DAY_MS = 24 * 60 * 60 * 1000;
/**
 * A file with no record is listed only after this: its record may still be on
 * its way (the scanner tries for 12 hours).
 */
const RECORD_WAIT_MS = DAY_MS;
/** How long past its window a report waits for the channel's messages. */
export const CONTEXT_WAIT_MS = 10 * 60 * 1000;
/** reg 8: content, report, basis and relevant data. */
export const RETENTION_DAYS = 365;
/** reg 8: the report reference. */
export const REFERENCE_RETENTION_DAYS = 5 * 365;
/** The report register: six years from a case's last change. */
export const REGISTER_RETENTION_DAYS = 6 * 365;

const MAGIC = Buffer.from("QZ1");
/** A report that was being sent longer ago than this is not under way any more. */
const SENDING_MS = 10 * 60 * 1000;

/** What `seal` puts before the bytes: the magic, the nonce and the tag. */
const SEAL_BYTES = 31;

/** The part that holds the relevant data read at the match, when it came late. */
const AT_MATCH = "at-match";

/** Who sent it and from where, as far as the app that found it knows. */
export interface QuarantineSubject {
  /** Discord user id. */
  user_id?: string;
  username?: string;
  display_name?: string;
  guild_id?: string;
  guild_name?: string;
  channel_id?: string;
  message_id?: string;
  attachment_id?: string;
  /** Dashboard uploads only: the client IP from the site's trusted header. */
  ip?: string;
  user_agent?: string;
  /** Dashboard uploads only: the route it was sent to. */
  route?: string;
}

/**
 * How urgent the report is, chosen by the person preparing it:
 * `immediate_risk` a child is at immediate risk (call 999 first);
 * `serious_harm` risk of serious harm (report as soon as reasonably
 * practicable); `other` (report without undue delay).
 */
export const PRIORITIES = ["immediate_risk", "serious_harm", "other"] as const;
export type Priority = (typeof PRIORITIES)[number];

export interface QuarantineRecord {
  id: string;
  version: 1;
  detected_at: string;
  source: NonNullable<Detection["source"]> | "unknown";
  detection: Detection;
  content: {
    stored: boolean;
    bytes: number;
    sha256: string;
    type?: string;
    name?: string;
    /** Set when the file held is shorter than the size Discord declared. */
    declared_bytes?: number;
  };
  subject: QuarantineSubject;
  /** The user's relevant data from the two weeks before, as the app held it. */
  relevant_data?: unknown;
  relevant_data_error?: string;
  /**
   * Set when that data was not ready: it follows as the part `at-match`, and
   * the item is not reported automatically before this time.
   */
  relevant_data_until?: string;
  /** When `sweep` deletes the item, unless it is on hold. */
  expires_at: string;
  priority?: { level: Priority; set_by: string; set_at: string };
  /** Kept past its time: a law-enforcement request. Cleared to let it expire. */
  hold?: { reason: string; set_by: string; set_at: string };
  report?: {
    reference: string;
    reported_at: string;
    recorded_by: string;
    recorded_at: string;
    /** Set when it went through the API: the NCA's own ids. */
    via_api?: { referral_id: string; report_id?: number };
    /** Sent without the file (e.g. the NCA's service refused its bytes), and why. */
    file_not_sent?: string;
    /**
     * The NCA said the report's media did not all upload (their email "Some
     * media files have not uploaded"). Cleared by a supplementary report.
     */
    media_missing?: { note: string; set_by: string; set_at: string };
    /** The other matches of the uploader that went with it. */
    included?: string[];
  };
  /**
   * Sent to the NCA as other relevant information (reg. 6(4)(d)) with the
   * report on another item from the same uploader: a `harmful-abusive-material`
   * match attached to a `csam` report. Kept a year from that report.
   */
  included_in?: { item: string; reference: string; at: string };
  /**
   * The channel's messages from 15 minutes before to 15 minutes after the
   * match (all users; extended while further matches follow in the same
   * channel), added by the bot as the `channel-context` part once the window
   * closes. The report waits for it, up to 10 minutes past `pending_until`.
   */
  channel_context?: { pending_until: string; done_at?: string; messages?: number };
  /** Supplementary reports (SI 2026/268 reg. 6(5)), oldest first. */
  supplementary?: Array<{
    reference: string;
    reported_at: string;
    reason: string;
    referral_id?: string;
    /** The other matches of the uploader that went with it. */
    included?: string[];
    /** Set when a person recorded its reference by hand. */
    recorded_by?: string;
  }>;
  /** How it came to Quark when not from the image check. */
  intake?: Intake;
  /**
   * Set when the item's own record was never written (the process ended, or
   * the store went away, after the file and before the record) and this one
   * stands in for it: what it says about the match and the person is empty.
   * The alert and the log line that name the item's id say where it was.
   */
  incomplete?: string;
  /**
   * Only in a list: the item has a record, but it cannot be opened (the
   * reason). Everything else here but the id, its time and `content.bytes` is
   * a blank. The item may be reported or on hold: nothing may be concluded, or
   * written elsewhere, from what is missing.
   */
  unreadable?: string;
  /** Automatic reporting to the NCA (`autoReportBlocker`). */
  nca?: {
    /** Set by an admin: do not report automatically, and why. */
    paused?: { reason: string; set_by: string; set_at: string };
    attempts?: number;
    last_attempt_at?: string;
    /**
     * Written before a report is sent and taken away with its result. Still
     * there: how the sending ended is not known, so the NCA may have it.
     */
    sending_since?: string;
    /** The other matches in the report that is being sent, or may have been. */
    sending_included?: string[];
    /**
     * Set when that report is a supplementary one: why it is sent, and
     * whether the file that the first report lacked goes with it.
     */
    sending_supplement?: { reason: string; has_file: boolean };
    /**
     * The last failure. `permanent`: not tried again automatically, because
     * the NCA refused it or because it may have been received (`uncertain`).
     */
    error?: { message: string; permanent: boolean; uncertain?: boolean; local?: boolean; at: string };
    /**
     * The item whose report covers this file (same attachment). Kept as an
     * object of its own, `items/<id>/covered-by`, and filled in when read.
     */
    covered_by?: string;
  };
}

/** Routes a report can come to Quark by, other than the image check. */
export const INTAKE_ROUTES = [
  "email",
  "legal_report_form",
  "support_server",
  "discord",
  "police",
  "regulator",
  "other_org",
] as const;
export type IntakeRoute = (typeof INTAKE_ROUTES)[number];

export interface Intake {
  route: IntakeRoute;
  /** Who reported it, as they gave it (a name, an address, "anonymous"). */
  reporter?: string;
  /** Their reference, e.g. a police case number. */
  reference?: string;
  /** One neutral sentence: what was alleged. */
  summary?: string;
  recorded_by: string;
  recorded_at: string;
  /** Report to the NCA without waiting for an admin. */
  auto_report: boolean;
}

/** What is listed on the admin page: everything but the relevant data. */
export type QuarantineSummary = Omit<QuarantineRecord, "relevant_data">;

/** One item with everything added to it since. */
export type QuarantineItem = QuarantineRecord & {
  /** Parts added after the match, by name (`website`, ...). */
  relevant_data_parts: Record<string, unknown>;
  /** Parts that are here and cannot be opened: named in a report, not in it. */
  unreadable_parts?: string[];
  /** The report as it was submitted, once it has been. */
  submitted?: unknown;
};

export interface QuarantineReference {
  id: string;
  reference: string;
  reported_at: string;
  detected_at: string;
  category: string;
  pdq: string;
  /** Who it was about, so a later report can say it relates to this one. */
  user_id?: string;
  /** Where, so a later report from the same server can name this one. */
  guild_id?: string;
  expires_at: string;
  hold?: QuarantineRecord["hold"];
  /** References of supplementary reports, kept as long as this one. */
  supplementary?: string[];
}

export interface AccessEntry {
  time: string;
  /** `admin:<discord id>`, or `system:<what>` for the apps themselves. */
  actor: string;
  action:
    | "write"
    | "list"
    | "read"
    | "export_fields"
    | "export_content"
    | "record_report"
    | "correct_reference"
    | "clear_nca_failure"
    | "set_priority"
    | "set_hold"
    | "add_relevant_data"
    | "expire"
    | "expire_reference"
    | "intake"
    | "submit_nca"
    | "submit_nca_failed"
    | "submit_nca_supplementary"
    | "mark_media_missing"
    | "include_in_report"
    | "set_auto_report"
    | "delete_unreported"
    | "set_nca_api_key"
    | "check_nca" // past entries only: the check was removed
    | "mark_covered"
    | "write_register"
    | "expire_register";
  id?: string;
  detail?: string;
}

/**
 * One item in a register case: identifiers and what happened to it. Never
 * content: no file, no relevant data.
 */
export interface RegisterItem {
  quarantine_id: string;
  detected_at: string;
  category: string;
  stage?: string;
  pdq?: string;
  guild_id?: string;
  channel_id?: string;
  message_id?: string;
  attachment_id?: string;
  user_id?: string;
  outcome: "pending" | "reported" | "cleared";
  /** The NCA reference, for a reported item. */
  reference?: string;
  /** When it was reported or cleared. */
  at?: string;
  /** Why it was cleared without a report. */
  reason?: string;
}

/**
 * One line of the report register (procedure section 7): a case of one or
 * more quarantined items that belong together, written by the app and kept
 * after the items themselves are deleted. Identifiers only.
 */
export interface RegisterEntry {
  id: string;
  opened_at: string;
  updated_at: string;
  /** "image check", or the intake route. */
  route: string;
  reporter: string;
  type: "A";
  /** One neutral sentence. */
  allegation: string;
  items: RegisterItem[];
  notes?: string;
}

/** The NCA API key as entered on the admin page. Never sent back to a page. */
export interface NcaApiKeyRecord {
  api_key: string;
  set_at: string;
  set_by: string;
  /** When the NCA says the key stops working (they last six months). */
  expires_at: string;
  /** Reminders already sent, in days before expiry (0 = expired). */
  reminded: number[];
}

/** What a page may see of the stored key. */
export interface NcaApiKeyStatus {
  set_at: string;
  set_by: string;
  expires_at: string;
  last4: string;
}

const NCA_KEY_OBJECT = "settings/nca-api-key";

export interface PutInput {
  detection: Detection;
  /** The file; null for a report with no file Quark still holds. */
  content: Buffer | null;
  contentType?: string;
  fileName?: string;
  /** The size Discord declared; recorded when the file is shorter. */
  declaredBytes?: number;
  subject: QuarantineSubject;
  relevantData?: unknown;
  relevantDataError?: string;
  /** The relevant data follows (`addRelevantData`, part `at-match`) in this time. */
  relevantDataWaitMs?: number;
  intake?: Intake;
  /**
   * From `newId`, so that the item can be named before it is written, and a
   * second try completes the first in place of leaving two.
   */
  id?: string;
}

/** The part of an S3 client this needs; tests pass a map. */
export interface ObjectClient {
  send(command: unknown): Promise<any>;
}

export class QuarantineNotFound extends Error {}

/** The object is there and was read, but it cannot be opened or parsed. */
export class QuarantineUnreadable extends Error {
  constructor(
    message: string,
    /** When the object was written, if the store said so. */
    readonly written?: Date,
  ) {
    super(message);
  }
}

const ITEM_ID = /^([a-z0-9]+)-[0-9a-f]{12}$/;

const checkPortal = (record: { report?: unknown }) =>
  `Check "Previously submitted reports" on the portal: if it is there, record its reference; if not, ${record.report ? "send the supplementary report again" : "use Report to the NCA now"}`;

/** `admin:` and a Discord id, or `system:` and a name. */
const LONGEST_ACTOR = 64;

const NO_RECORD = "its record was never written";

interface ItemParts {
  hasRecord: boolean;
  isCovered: boolean;
  isByHand: boolean;
  isHeld: boolean;
  /** The size of its file, if that is there. */
  bytes?: number;
}

type Report = NonNullable<QuarantineRecord["report"]>;
type Hold = NonNullable<QuarantineRecord["hold"]>;
type Supplementary = NonNullable<QuarantineRecord["supplementary"]>[number];

/** No report of the item is being sent, or may have been received. */
const NOTHING_OPEN = {
  error: undefined,
  sending_since: undefined,
  sending_included: undefined,
  sending_supplement: undefined,
};

/** What a person recorded for an item whose record cannot be opened. */
interface ByHand {
  report: Report;
}

/** The reference of a report that is known to be there, and no more. */
export const UNKNOWN_REFERENCE = "unknown (recorded with another key)";

const cleanReferenceOf = (reference: string) => {
  const clean = reference.trim();
  if (!clean || clean.length > 200) throw new Error("The reference must be 1 to 200 characters");
  return clean;
};

/** The report that a kept reference is about. */
const reportOf = (kept: QuarantineReference | undefined): Report | undefined =>
  kept && {
    reference: kept.reference,
    reported_at: kept.reported_at,
    recorded_by: "system:reference",
    recorded_at: kept.reported_at,
  };

/** Which matches went with the reports of an item, as other information. */
const sentWith = (record: QuarantineRecord) => [
  ...(record.report?.included ?? []).map((id) => ({
    id,
    reference: record.report!.reference,
    at: record.report!.reported_at,
  })),
  ...(record.supplementary ?? []).flatMap(({ included, reference, reported_at }) =>
    (included ?? []).map((id) => ({ id, reference, at: reported_at })),
  ),
];

/** An item with the report a person recorded beside its record. */
const withReport = (record: QuarantineRecord, report: QuarantineRecord["report"]) =>
  report && !record.report
    ? { ...record, report, expires_at: later(record.expires_at, addDays(report.reported_at, RETENTION_DAYS)) }
    : record;

/** Every item's id, which parts are there, and the size of its file. */
function partsOf(objects: { name: string; size: number }[]): Map<string, ItemParts> {
  const items = new Map<string, ItemParts>();
  for (const { name, size } of objects) {
    const [, id, part] = name.split("/");
    if (!ITEM_ID.test(id)) continue;
    const item = items.get(id) ?? { hasRecord: false, isCovered: false, isByHand: false, isHeld: false };
    if (part === "record") item.hasRecord = true;
    if (part === "content") item.bytes = Math.max(0, size - SEAL_BYTES);
    if (part === "covered-by") item.isCovered = true;
    if (part === "by-hand") item.isByHand = true;
    if (part === "hold") item.isHeld = true;
    items.set(id, item);
  }
  return items;
}

const attachmentOf = (item: QuarantineSummary) =>
  item.subject.attachment_id ?? item.detection.attachment_id;

/**
 * Work on a report before anything of it is sent. A store that did not answer
 * there is no doubt about whether the NCA has it: it is tried again.
 */
async function beforeSending<T>(work: () => Promise<T>): Promise<T> {
  try {
    return await work();
  } catch (error) {
    if (error instanceof NcaLocalError) throw error;
    // It will not open the next time either: somebody has to look.
    if (error instanceof QuarantineUnreadable)
      throw new NcaLocalError(`a part of the item cannot be opened (${error.message})`);
    throw new NcaNotSentError((error as Error).message, error);
  }
}

/** What is known of an item without its record. */
function blankRecord(id: string, bytes?: number): QuarantineRecord {
  const detectedAt = timeOf(id).toISOString();
  return {
    id,
    version: 1,
    detected_at: detectedAt,
    source: "unknown",
    detection: {
      time: detectedAt,
      stage: "store",
      provider: "unknown",
      category: "unknown",
      match_type: null,
      pdq: "",
      guild_id: "",
    },
    content: { stored: bytes !== undefined, bytes: bytes ?? 0, sha256: "" },
    subject: {},
    expires_at: addDays(detectedAt, RETENTION_DAYS),
  };
}

/** When the item was made: its id starts with the time. */
function timeOf(id: string): Date {
  const time = new Date(parseInt(ITEM_ID.exec(id)?.[1] ?? "", 36));
  if (Number.isNaN(time.getTime())) throw new QuarantineNotFound(id);
  return time;
}

/** Seal bytes under the key, bound to the object name. */
export function seal(key: Buffer, name: string, plain: Buffer): Buffer {
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  cipher.setAAD(Buffer.from(name));
  const body = Buffer.concat([cipher.update(plain), cipher.final()]);
  return Buffer.concat([MAGIC, iv, cipher.getAuthTag(), body]);
}

/** Open what `seal` made. Throws if the key, the name or a byte is wrong. */
export function unseal(key: Buffer, name: string, sealed: Buffer): Buffer {
  if (sealed.length < SEAL_BYTES || !sealed.subarray(0, 3).equals(MAGIC))
    throw new Error("Not a sealed quarantine object");
  const iv = sealed.subarray(3, 15);
  const tag = sealed.subarray(15, 31);
  const decipher = createDecipheriv("aes-256-gcm", key, iv);
  decipher.setAAD(Buffer.from(name));
  decipher.setAuthTag(tag);
  return Buffer.concat([
    decipher.update(sealed.subarray(31)),
    decipher.final(),
  ]);
}

/** A 32-byte key from base64 or hex, or an error saying what is wrong. */
export function parseKey(raw: string): Buffer {
  const text = raw.trim();
  const key = /^[0-9a-f]{64}$/i.test(text)
    ? Buffer.from(text, "hex")
    : Buffer.from(text, "base64");
  if (key.length !== 32)
    throw new Error(
      "QUARANTINE_KEY must be 32 bytes, as 64 hex characters or base64",
    );
  return key;
}

const addDays = (iso: string, days: number) =>
  new Date(Date.parse(iso) + days * DAY_MS).toISOString();
/** Whether a time has passed. Throws for no time: that is not "passed". */
const hasPassed = (iso: string, now: Date) => {
  const time = Date.parse(iso);
  if (Number.isNaN(time)) throw new Error("it has no expiry date");
  return time <= now.getTime();
};
const later = (a: string, b: string) => (Date.parse(a) >= Date.parse(b) ? a : b);

async function bodyBytes(body: any): Promise<Buffer> {
  if (!body) return Buffer.alloc(0);
  if (Buffer.isBuffer(body)) return body;
  if (body instanceof Uint8Array) return Buffer.from(body);
  if (typeof body.transformToByteArray === "function")
    return Buffer.from(await body.transformToByteArray());
  const chunks: Buffer[] = [];
  for await (const chunk of body) chunks.push(Buffer.from(chunk));
  return Buffer.concat(chunks);
}

const notFound = (error: any) =>
  error?.name === "NoSuchKey" ||
  error?.name === "NotFound" ||
  error?.$metadata?.httpStatusCode === 404;

export class Quarantine {
  private client: ObjectClient;
  private bucket: string;
  private key: Buffer;
  private now: () => Date;

  constructor({
    client,
    bucket,
    key,
    now = () => new Date(),
  }: {
    client: ObjectClient;
    bucket: string;
    /** 32 bytes. */
    key: Buffer;
    now?: () => Date;
  }) {
    if (key.length !== 32) throw new Error("The quarantine key must be 32 bytes");
    this.client = client;
    this.bucket = bucket;
    this.key = key;
    this.now = now;
  }

  /* ---------------- objects ---------------- */

  private async putSealed(name: string, plain: Buffer) {
    await this.client.send(
      new PutObjectCommand({
        Bucket: this.bucket,
        Key: name,
        Body: seal(this.key, name, plain),
        ContentType: "application/octet-stream",
      }),
    );
  }

  private async getSealed(name: string): Promise<Buffer | null> {
    try {
      const res = await this.client.send(
        new GetObjectCommand({ Bucket: this.bucket, Key: name }),
      );
      const sealed = await bodyBytes(res.Body);
      try {
        return unseal(this.key, name, sealed);
      } catch (error) {
        throw new QuarantineUnreadable((error as Error).message, res.LastModified);
      }
    } catch (error) {
      if (notFound(error)) return null;
      throw error;
    }
  }

  private async getJson<T>(name: string): Promise<T | null> {
    const plain = await this.getSealed(name);
    if (!plain) return null;
    try {
      return JSON.parse(plain.toString("utf8")) as T;
    } catch (error) {
      throw new QuarantineUnreadable((error as Error).message);
    }
  }

  private async remove(name: string) {
    await this.client.send(
      new DeleteObjectCommand({ Bucket: this.bucket, Key: name }),
    );
  }

  private async listNames(prefix: string): Promise<string[]> {
    return (await this.listObjects(prefix)).map(({ name }) => name);
  }

  private async listObjects(
    prefix: string,
  ): Promise<{ name: string; size: number }[]> {
    const objects: { name: string; size: number }[] = [];
    let token: string | undefined;
    do {
      const res = await this.client.send(
        new ListObjectsV2Command({
          Bucket: this.bucket,
          Prefix: prefix,
          ContinuationToken: token,
        }),
      );
      for (const item of res.Contents ?? [])
        if (item.Key) objects.push({ name: item.Key, size: item.Size ?? 0 });
      token = res.IsTruncated ? res.NextContinuationToken : undefined;
    } while (token);
    return objects;
  }

  /** Append to the access log. A failure here fails the access. */
  async logAccess(entry: Omit<AccessEntry, "time">) {
    const time = this.now().toISOString();
    const name = `access/${time.slice(0, 4)}/${time.slice(5, 7)}/${time}-${randomBytes(4).toString("hex")}.json`;
    await this.client.send(
      new PutObjectCommand({
        Bucket: this.bucket,
        Key: name,
        Body: JSON.stringify({ time, ...entry } satisfies AccessEntry),
        ContentType: "application/json",
      }),
    );
  }

  /**
   * Append to the access log after a change that has been made. A failure must
   * not make the caller believe that the change was not: it goes to the
   * ordinary log, which then has the entry's place.
   */
  private async logDone(entry: Omit<AccessEntry, "time">) {
    await this.logAccess(entry).catch((error: Error) =>
      console.error(
        `[FILE SCAN] quarantine: ${entry.action} of ${entry.id} is done, but its access log entry could not be written (${error.message}): ${this.now().toISOString()} ${entry.actor}${entry.detail ? ` ${entry.detail}` : ""}`,
      ),
    );
  }

  /** The access log, newest first, up to `limit` entries. */
  async accessLog(actor: string, limit = 200): Promise<AccessEntry[]> {
    const names = (await this.listNames("access/")).sort().reverse();
    const entries: AccessEntry[] = [];
    for (const name of names.slice(0, limit)) {
      entries.push(await this.readAccess(name));
    }
    await this.logAccess({ actor, action: "read", detail: "access log" });
    return entries;
  }

  /* ---------------- NCA API key ---------------- */

  /**
   * Store a new NCA API key, replacing the old one. Logged, without the key.
   */
  async setNcaApiKey(apiKey: string, expiresAt: Date, actor: string) {
    const key = apiKey.trim();
    if (!key || key.length > 1000 || /\s/.test(key))
      throw new Error("That does not look like an API key");
    if (Number.isNaN(expiresAt.getTime()) || expiresAt <= this.now())
      throw new Error("The expiry date must be in the future");
    const record: NcaApiKeyRecord = {
      api_key: key,
      set_at: this.now().toISOString(),
      set_by: actor,
      expires_at: expiresAt.toISOString(),
      reminded: [],
    };
    await this.logAccess({
      actor,
      action: "set_nca_api_key",
      detail: `ending ${key.slice(-4)}, expires ${record.expires_at.slice(0, 10)}`,
    });
    await this.putSealed(NCA_KEY_OBJECT, Buffer.from(JSON.stringify(record)));
    return statusOf(record);
  }

  /** The stored key, for sending reports. Null if none was entered. */
  async ncaApiKey(): Promise<NcaApiKeyRecord | null> {
    const plain = await this.getSealed(NCA_KEY_OBJECT);
    return plain ? (JSON.parse(plain.toString("utf8")) as NcaApiKeyRecord) : null;
  }

  /** When and by whom the key was set, its expiry and last four characters. */
  async ncaApiKeyStatus(): Promise<NcaApiKeyStatus | null> {
    const record = await this.ncaApiKey();
    return record ? statusOf(record) : null;
  }

  /**
   * Note that the reminder for `days` before expiry was sent, so it is sent
   * once. False if the key changed since `setAt` or it was already sent.
   */
  async markNcaKeyReminder(setAt: string, days: number): Promise<boolean> {
    const record = await this.ncaApiKey();
    if (!record || record.set_at !== setAt || record.reminded.includes(days))
      return false;
    record.reminded.push(days);
    await this.putSealed(NCA_KEY_OBJECT, Buffer.from(JSON.stringify(record)));
    return true;
  }

  /* ---------------- items ---------------- */

  /** The id for an item that is about to be put. */
  newId(): string {
    return `${this.now().getTime().toString(36)}-${randomBytes(6).toString("hex")}`;
  }

  /**
   * Keep a matched file and its data. Resolves with the item's id once the
   * file and its record are written.
   */
  async put(input: PutInput): Promise<string> {
    const id = input.id ?? this.newId();
    const detectedAt = timeOf(id).toISOString();
    const earlier = input.id
      ? await this.getJson<QuarantineRecord>(`items/${id}/record`)
      : null;
    // Written by an earlier try whose answer was lost: it may have been
    // reported since, so it is not written again.
    if (earlier && !earlier.incomplete) return id;
    const record: QuarantineRecord = {
      id,
      version: 1,
      detected_at: detectedAt,
      source: input.detection.source ?? "unknown",
      detection: input.detection,
      content: {
        stored: !!input.content,
        bytes: input.content?.length ?? 0,
        sha256: input.content ? createHash("sha256").update(input.content).digest("hex") : "",
        type: input.contentType,
        name: input.fileName,
        ...(input.content && input.declaredBytes && input.declaredBytes > input.content.length
          ? { declared_bytes: input.declaredBytes }
          : {}),
      },
      subject: input.subject,
      relevant_data: input.relevantData,
      relevant_data_error: input.relevantDataError,
      relevant_data_until: input.relevantDataWaitMs
        ? new Date(this.now().getTime() + input.relevantDataWaitMs).toISOString()
        : undefined,
      intake: input.intake,
      expires_at: addDays(detectedAt, RETENTION_DAYS),
    };
    // Somebody acted on the item between two tries, when it had no record of
    // its own: what they decided stays, what was not known is filled in.
    if (earlier) {
      const { hold, priority, report, supplementary, included_in, nca, channel_context } = earlier;
      Object.assign(record, { hold, priority, report, supplementary, included_in, nca, channel_context });
      record.expires_at = later(record.expires_at, earlier.expires_at);
    }
    // Content first: a record never points at content that was not written.
    if (input.content) await this.putSealed(`items/${id}/content`, input.content);
    await this.putSealed(
      `items/${id}/record`,
      Buffer.from(JSON.stringify(record)),
    );
    await this.logDone({
      actor: input.intake ? input.intake.recorded_by : `system:${record.source}`,
      action: input.intake ? "intake" : "write",
      id,
      detail: input.intake
        ? `${input.intake.route}${input.detection.guild_id ? ` guild ${input.detection.guild_id}` : ""}`
        : `${input.detection.category}${input.detection.guild_id ? ` guild ${input.detection.guild_id}` : ""}`,
    });
    return id;
  }

  private async readRecord(id: string, known?: ItemParts): Promise<QuarantineRecord> {
    if (!ITEM_ID.test(id)) throw new QuarantineNotFound(id);
    const parts = known ?? partsOf(await this.listObjects(`items/${id}/`)).get(id);
    if (!parts) throw new QuarantineNotFound(id);
    return this.withBeside(await this.readRecordAlone(id), parts);
  }

  /** A record with what is kept beside it, where the record does not say so. */
  private async withBeside(record: QuarantineRecord, parts: ItemParts): Promise<QuarantineRecord> {
    const { id } = record;
    const reported =
      record.report || !parts.isByHand ? record : withReport(record, await this.reportBeside(id));
    return reported.hold || !parts.isHeld ? reported : { ...reported, hold: await this.holdBeside(id) };
  }

  /**
   * The report a person recorded beside the record. One that another key
   * sealed is a report all the same: the item is not sent again.
   */
  private async reportBeside(id: string): Promise<Report | undefined> {
    let written: Date | undefined;
    try {
      return (await this.getJson<ByHand>(`items/${id}/by-hand`))?.report;
    } catch (error) {
      if (!(error instanceof QuarantineUnreadable)) throw error;
      written = error.written;
    }
    const at = (written ?? this.now()).toISOString();
    return (
      reportOf(await this.keptReference(id)) ?? {
        reference: UNKNOWN_REFERENCE,
        reported_at: at,
        recorded_by: "unknown",
        recorded_at: at,
      }
    );
  }

  private async keptReference(id: string): Promise<QuarantineReference | undefined> {
    const kept = await this.openable(id, "reference", () =>
      this.getJson<QuarantineReference>(`references/${id}`),
    );
    return kept?.value ?? undefined;
  }

  private async holdBeside(id: string): Promise<Hold | undefined> {
    try {
      return (await this.getJson<{ hold: Hold }>(`items/${id}/hold`))?.hold;
    } catch (error) {
      if (!(error instanceof QuarantineUnreadable)) throw error;
      return { reason: "unknown (set with another key)", set_by: "unknown", set_at: (error.written ?? this.now()).toISOString() };
    }
  }

  private async readRecordAlone(id: string): Promise<QuarantineRecord> {
    const record = await this.getJson<QuarantineRecord>(`items/${id}/record`);
    if (record) return record;
    const content = await this.openable(id, "content", () =>
      this.getSealed(`items/${id}/content`),
    );
    if (content && !content.value) throw new QuarantineNotFound(id);
    const bytes = content?.value;
    return {
      ...blankRecord(id, bytes?.length ?? 0),
      content: {
        stored: true,
        bytes: bytes?.length ?? 0,
        sha256: bytes ? createHash("sha256").update(bytes).digest("hex") : "",
      },
      incomplete: NO_RECORD,
    };
  }

  /**
   * What is known of an item whose record cannot be opened: what is kept
   * beside it, and the kept reference of its report.
   */
  private async unreadableRecord(id: string, unreadable: string, known?: ItemParts): Promise<QuarantineRecord> {
    const parts = known ?? partsOf(await this.listObjects(`items/${id}/`)).get(id);
    if (!parts) throw new QuarantineNotFound(id);
    const record = await this.withBeside({ ...blankRecord(id, parts.bytes), unreadable }, parts);
    const kept = await this.keptReference(id);
    return withReport({ ...record, hold: record.hold ?? kept?.hold }, reportOf(kept));
  }

  /**
   * Whether an item was put on hold and not released since, by the access log.
   * That log is not sealed. It is long, so only entries that have the size of
   * one about a hold are read.
   */
  private async isHeldInLog(id: string): Promise<boolean> {
    const time = this.now().toISOString();
    const size = (detail: string) =>
      JSON.stringify({ time, actor: "", action: "set_hold", id, detail } satisfies AccessEntry).length;
    const months: string[] = [];
    const month = timeOf(id);
    month.setUTCDate(1);
    for (; month <= this.now(); month.setUTCMonth(month.getUTCMonth() + 1))
      months.push(month.toISOString().slice(0, 7).replace("-", "/"));
    const objects = await Promise.all(months.map((m) => this.listObjects(`access/${m}/`)));
    const names = objects
      .flat()
      .filter((o) => o.size >= size("set") && o.size <= size("lifted") + LONGEST_ACTOR)
      .map((o) => o.name)
      .sort()
      .reverse();
    for (let i = 0; i < names.length; i += 20) {
      const entries = await Promise.all(
        names.slice(i, i + 20).map((name) => this.readAccess(name)),
      );
      const last = entries.find((entry) => entry.action === "set_hold" && entry.id === id);
      if (last) return last.detail !== "lifted";
    }
    return false;
  }

  private async readAccess(name: string): Promise<AccessEntry> {
    const res = await this.client.send(
      new GetObjectCommand({ Bucket: this.bucket, Key: name }),
    );
    return JSON.parse((await bodyBytes(res.Body)).toString("utf8"));
  }

  /** Records whose own mark that they went with a report is missing. */
  private unmarked = new WeakSet<QuarantineRecord>();

  private async items() {
    return partsOf(await this.listObjects("items/"));
  }

  /**
   * Every record, newest first. In place of one that was never written (after
   * a day: it may still come) or cannot be opened there is a blank that says
   * so, without reading the file. A store that does not answer is an error: an
   * item that is only missing from this list must not change what is done
   * with the others.
   */
  private async allRecords(): Promise<QuarantineRecord[]> {
    const latest = this.now().getTime() - RECORD_WAIT_MS;
    const items = [...(await this.items())].sort(([a], [b]) => (a < b ? 1 : -1));
    const records: QuarantineRecord[] = [];
    for (const [id, parts] of items) {
      if (!parts.hasRecord) {
        if (timeOf(id).getTime() < latest)
          records.push(await this.withBeside({ ...blankRecord(id, parts.bytes), incomplete: NO_RECORD }, parts));
        continue;
      }
      try {
        const record = await this.readRecord(id, parts);
        if (parts.isCovered)
          record.nca = { ...record.nca, covered_by: await this.coverOf(id) };
        records.push(record);
      } catch (error) {
        if (error instanceof QuarantineNotFound) continue;
        if (!(error instanceof QuarantineUnreadable)) throw error;
        const unreadable = error.message;
        console.error(
          `[FILE SCAN] quarantine: the record of ${id} cannot be opened: ${unreadable}`,
        );
        records.push(await this.unreadableRecord(id, unreadable, parts));
      }
    }
    // Known from the report they went with, should the mark on them be missing.
    const byId = new Map(records.map((record) => [record.id, record]));
    for (const record of records)
      for (const { id, reference, at } of sentWith(record)) {
        const other = byId.get(id);
        if (!other || other.included_in) continue;
        other.included_in = { item: record.id, reference, at };
        this.unmarked.add(other);
      }
    return records;
  }

  /**
   * Every item, newest first, without the relevant data or the file. One whose
   * record was never written is there with `incomplete` set, one whose record
   * cannot be opened with `unreadable` set.
   */
  async list(actor: string): Promise<QuarantineSummary[]> {
    const all = await this.allRecords();
    await this.noteCovered(all, actor);
    await this.noteIncluded(all, actor);
    const records = all.map(
      // eslint-disable-next-line @typescript-eslint/no-unused-vars
      ({ relevant_data, ...summary }): QuarantineSummary => summary,
    );
    await this.logAccess({ actor, action: "list", detail: `${records.length} items` });
    return records;
  }

  /** One item's record, with its relevant data and the report as submitted. Not the file. */
  async get(id: string, actor: string): Promise<QuarantineItem> {
    const item = await this.readItem(id);
    await this.logAccess({ actor, action: "read", id });
    return item;
  }

  private async readItem(id: string): Promise<QuarantineItem> {
    const record = await this.readRecord(id);
    const parts: Record<string, unknown> = {};
    const unreadable: string[] = [];
    const read = async (name: string, part: string) => {
      const found = await this.openable(id, part, () => this.getJson<unknown>(name));
      if (!found) unreadable.push(part);
      return found?.value ?? undefined;
    };
    for (const name of await this.listNames(`items/${id}/relevant/`)) {
      const part = name.slice(`items/${id}/relevant/`.length);
      const value = await read(name, part);
      if (value !== undefined) parts[part] = value;
    }
    const submitted = await read(`items/${id}/submitted`, "submitted");
    return {
      ...record,
      relevant_data_parts: parts,
      ...(unreadable.length ? { unreadable_parts: unreadable } : {}),
      submitted,
    };
  }

  /**
   * A part of an item, or undefined when it can never be opened: one damaged
   * part must not stop a report, or the record that one was made.
   */
  private async openable<T>(
    id: string,
    part: string,
    read: () => Promise<T>,
  ): Promise<{ value: T } | undefined> {
    try {
      return { value: await read() };
    } catch (error) {
      if (!(error instanceof QuarantineUnreadable)) throw error;
      console.error(
        `[FILE SCAN] quarantine: ${part} of ${id} cannot be opened: ${error.message}`,
      );
      return undefined;
    }
  }

  /**
   * Add relevant data to an item after the match, under a name: the website
   * adds what it holds (archive rows, cases, tickets) to a bot's match.
   */
  async addRelevantData(
    id: string,
    part: string,
    data: unknown,
    actor: string,
  ): Promise<void> {
    if (!/^[a-z0-9-]{1,32}$/.test(part)) throw new Error("Bad part name");
    const record = await this.readRecord(id);
    await this.putSealed(
      `items/${id}/relevant/${part}`,
      Buffer.from(JSON.stringify(data)),
    );
    const done = part === "channel-context" && (data as { complete?: boolean } | null)?.complete === true;
    if (done) {
      record.channel_context = {
        pending_until: record.channel_context?.pending_until ?? this.now().toISOString(),
        done_at: this.now().toISOString(),
        messages: ((data as { messages?: unknown[] }).messages ?? []).length,
      };
      await this.writeRecord(record);
    }
    await this.logDone({ actor, action: "add_relevant_data", id, detail: part });
  }

  /**
   * The bot will add the channel's messages around this match once its
   * window closes at `until` (moved later while further matches follow).
   * Until then, and 10 minutes after, it is not reported automatically.
   */
  async expectChannelContext(id: string, until: string, actor: string): Promise<void> {
    const record = await this.readRecord(id);
    if (record.report || record.channel_context?.done_at) return;
    const current = record.channel_context?.pending_until;
    if (current && current >= until) return;
    record.channel_context = { pending_until: until };
    await this.writeRecord(record);
    await this.logAccess({ actor, action: "add_relevant_data", id, detail: `channel-context expected until ${until}` });
  }

  /** How urgent the report is. */
  async setPriority(
    id: string,
    level: Priority,
    actor: string,
  ): Promise<QuarantineRecord> {
    if (!PRIORITIES.includes(level)) throw new Error("Unknown priority");
    const record = await this.readRecord(id);
    record.priority = {
      level,
      set_by: actor,
      set_at: this.now().toISOString(),
    };
    await this.writeRecord(record);
    await this.logAccess({ actor, action: "set_priority", id, detail: level });
    return record;
  }

  /**
   * Keep an item (and its report reference) past its time for a
   * law-enforcement request, with the reason; `null` lifts the hold and the
   * item expires at its usual time.
   */
  async setHold(
    id: string,
    reason: string | null,
    actor: string,
  ): Promise<QuarantineRecord> {
    const clean = reason?.trim() ?? "";
    if (reason !== null && (!clean || clean.length > 500))
      throw new Error("The reason must be 1 to 500 characters");
    const hold = reason === null
      ? undefined
      : { reason: clean, set_by: actor, set_at: this.now().toISOString() };
    const record = await this.readRecord(id).catch((error: Error) => {
      if (!(error instanceof QuarantineUnreadable)) throw error;
      return this.unreadableRecord(id, error.message);
    });
    record.hold = hold;
    // Set beside the record first and released there last: between the two
    // writes, and if one fails, the item is on hold.
    if (hold) await this.putSealed(`items/${id}/hold`, Buffer.from(JSON.stringify({ hold })));
    if (!record.unreadable) await this.writeRecord(record);
    if (!hold) await this.remove(`items/${id}/hold`);
    const refName = `references/${id}`;
    const kept = await this.keptReference(id);
    if (kept)
      await this.putSealed(refName, Buffer.from(JSON.stringify({ ...kept, hold: record.hold })));
    await this.logAccess({
      actor,
      action: "set_hold",
      id,
      detail: reason === null ? "lifted" : "set",
    });
    return record;
  }

  /**
   * Delete an item that is not to be reported: the database's
   * `harmful-abusive-material`, a recorded report found not to be CSEA, a
   * match judged a false positive by the NCA or the police. Everything
   * stored for it goes; the access log keeps who deleted it, when and why.
   *
   * Refused for an item already reported (regulation 8 keeps it a year from
   * the report), for one on legal hold, and for one whose file is also here as
   * csam (`csamTwin`): that one decides about the file.
   *
   * A person can delete an item whose record cannot be opened, also a reported
   * one once its year is over (the sweep keeps what it cannot read). Only when
   * it is the one such item and others open: more than one, or none that
   * opens, means a wrong key, and then what would be deleted is not damaged.
   */
  async deleteUnreported(id: string, reason: string, actor: string) {
    const bySystem = actor.startsWith("system:");
    let record: QuarantineRecord;
    try {
      record = await this.readRecord(id);
    } catch (error) {
      if (!(error instanceof QuarantineUnreadable) || bySystem) throw error;
      record = await this.unreadableRecord(id, error.message);
      if (!record.hold && (await this.isHeldInLog(id)))
        throw new Error("The access log says that this item is on legal hold. It cannot be deleted");
    }
    const all = await this.allRecords();
    const others = all.filter((o) => o.id !== id);
    if (
      record.unreadable &&
      (others.some((o) => o.unreadable) || !others.some((o) => !o.unreadable && !o.incomplete))
    )
      throw new Error("The likely cause is a wrong QUARANTINE_KEY in one service: with the right key the record opens again. An item that cannot be opened is deleted only when it is the one such item and another record opens");
    const names = await this.listNames(`items/${id}/`);
    if (record.unreadable && !record.report && names.includes(`items/${id}/submitted`))
      throw new Error("A report of this item was sent, and its record cannot be opened: record the reference first");
    if (record.report && !(record.unreadable && hasPassed(record.expires_at, this.now())))
      throw new Error("Reported items are kept for one year from the report and cannot be deleted");
    if (record.hold)
      throw new Error("This item is on legal hold. Lift the hold first");
    const clean = reason.trim();
    if (!clean || clean.length > 500)
      throw new Error("The reason must be 1 to 500 characters");
    const sent = all.find((o) => o.id === id)?.included_in;
    if (sent)
      throw new Error(`Sent to the NCA with ${sent.reference}: kept for one year from that report`);
    if (bySystem && all.some((o) => o.nca?.sending_included?.includes(id)))
      throw new Error("It may have gone to the NCA with a report whose end is not known: it is kept until that is settled");
    const twin = this.csamTwin(record, all);
    if (!twin && bySystem && (await this.unknownTwins(record, all)).length)
      throw new Error("An item cannot be read, and it may be this file: nothing is deleted automatically until that is settled");
    if (twin)
      throw new Error(`The same file is item ${twin}, classified csam: this one is kept with it`);
    for (const name of names)
      if (name !== `items/${id}/record`) await this.remove(name);
    await this.remove(`items/${id}/record`);
    await this.logDone({
      actor,
      action: "delete_unreported",
      id,
      detail: record.unreadable ? `${clean} (its record could not be opened)` : clean,
    });
  }

  /**
   * The items that cannot be opened and could be the csam copy of this one.
   * What the register says of an item was written while its record opened, and
   * which file it is about does not change: it can rule one out.
   */
  private async unknownTwins(record: QuarantineSummary, all: QuarantineSummary[]) {
    const unreadable = all.filter((o) => o.unreadable);
    if (!unreadable.length) return [];
    const known = new Map(
      (await this.registerEntries()).flatMap((entry) =>
        entry.items.map((item) => [item.quarantine_id, item] as const),
      ),
    );
    return unreadable.filter((o) => {
      const item = known.get(o.id);
      if (!item || item.category === "unknown") return true;
      return (
        item.category === "csam" &&
        !!item.attachment_id &&
        item.attachment_id === attachmentOf(record)
      );
    });
  }

  private async writeRecord(record: QuarantineRecord) {
    await this.putSealed(
      `items/${record.id}/record`,
      Buffer.from(JSON.stringify(record)),
    );
  }

  /**
   * The fields a report needs (Schedule 1, "where available"), as one
   * object. Logged as an export.
   */
  async reportFields(id: string, actor: string, app: AppReportData = {}) {
    const item = await this.readItem(id);
    const fields = await this.fieldsFor(item, app);
    await this.logAccess({ actor, action: "export_fields", id });
    return fields;
  }

  /**
   * Everything the report's fields are made from that is not in the record:
   * earlier reports about the same user or image, and the file's EXIF.
   */
  private async fieldsFor(item: QuarantineItem, app: AppReportData = {}) {
    const content = await this.openable(item.id, "content", () =>
      this.getSealed(`items/${item.id}/content`),
    );
    return reportFieldsOf(item, {
      ...app,
      previousReports: await this.previousReports(item),
      exif: !content
        ? { error: "the stored file cannot be read" }
        : content.value
          ? await exifOf(content.value)
          : { error: "the file is not held" },
    });
  }

  /**
   * Reports already sent that this one relates to (Schedule 1: "whether it
   * relates to a previous report"): the same Discord user, the same image
   * by its PDQ hash, or the same server within two weeks either side (one
   * incident in one server, reported per file). Read from the kept references, which outlive their
   * items. References made before `user_id` was kept match by image only,
   * unless their item is still here to say who it was about.
   */
  async previousReports(item: QuarantineRecord): Promise<PreviousReport[]> {
    const userId = item.subject.user_id ?? item.detection.user_id;
    const guildId = item.subject.guild_id ?? item.detection.guild_id;
    const out: PreviousReport[] = [];
    for (const name of await this.listNames("references/")) {
      let kept: QuarantineReference | null;
      try {
        kept = await this.getJson<QuarantineReference>(name);
      } catch (error) {
        if (!(error instanceof QuarantineUnreadable)) throw error;
        // One that cannot be opened must not stop every report.
        console.error(
          `[FILE SCAN] quarantine: ${name} cannot be opened: ${error.message}`,
        );
        continue;
      }
      if (!kept || kept.id === item.id) continue;
      let keptUser = kept.user_id;
      let keptGuild = kept.guild_id;
      if (!keptUser || !keptGuild) {
        try {
          const other = await this.readRecord(kept.id);
          keptUser = keptUser ?? other.subject.user_id ?? other.detection.user_id;
          keptGuild = keptGuild ?? other.subject.guild_id ?? other.detection.guild_id;
        } catch (error) {
          // Gone, or it cannot be opened: known by its reference only.
          if (
            !(error instanceof QuarantineNotFound) &&
            !(error instanceof QuarantineUnreadable)
          )
            throw error;
        }
      }
      const sameUser = !!userId && keptUser === userId;
      const sameImage = !!kept.pdq && kept.pdq === item.detection.pdq;
      const sameServer =
        !!guildId &&
        keptGuild === guildId &&
        Math.abs(Date.parse(kept.detected_at) - Date.parse(item.detected_at)) <= 14 * 24 * 60 * 60 * 1000;
      if (!sameUser && !sameImage && !sameServer) continue;
      out.push({
        reference: kept.reference,
        reported_at: kept.reported_at,
        quarantine_id: kept.id,
        relates_by: [sameUser && "same user", sameImage && "same image", sameServer && "same server within two weeks"]
          .filter(Boolean)
          .join(", "),
      });
    }
    return out.sort((a, b) => a.reported_at.localeCompare(b.reported_at));
  }

  /**
   * Stop (reason) or allow (null) automatic reporting of one item. A report
   * an admin submits by hand is not affected.
   */
  async setAutoReport(id: string, pausedReason: string | null, actor: string) {
    const record = await this.readRecord(id);
    const clean = pausedReason?.trim() ?? "";
    if (pausedReason !== null && (!clean || clean.length > 500))
      throw new Error("The reason must be 1 to 500 characters");
    record.nca = {
      ...record.nca,
      paused: pausedReason === null ? undefined : { reason: clean, set_by: actor, set_at: this.now().toISOString() },
    };
    await this.writeRecord(record);
    await this.logAccess({ actor, action: "set_auto_report", id, detail: pausedReason === null ? "allowed" : `paused: ${clean}` });
    return record;
  }

  /**
   * Why an item is not reported automatically, or null when it should be.
   * `others` are the other items, to find one that already covers the same
   * file: the same attachment matched when stored and again before re-upload,
   * or copied by more than one bot (a server with both main and Pro). The
   * earliest is reported; ties go to the lower id.
   */
  autoReportBlocker(record: QuarantineSummary, others: QuarantineSummary[] = []): string | null {
    if (record.report) return "already reported";
    if (record.incomplete)
      return `${record.incomplete}: find the match by this id in the alerts and report it by hand`;
    if (record.nca?.sending_since)
      return `a report of it was being sent at ${record.nca.sending_since.slice(0, 16).replace("T", " ")} UTC, and how that ended is not known: it may have reached the NCA. ${checkPortal(record)}`;
    if (record.unreadable)
      return `its record cannot be read (${record.unreadable}): it may have been reported already`;
    const until = record.relevant_data_until;
    if (until && this.now().getTime() < Date.parse(until))
      return `waiting for the user's data (until ${until.slice(11, 16)} UTC)`;
    const ctx = record.channel_context;
    if (ctx && !ctx.done_at && this.now().getTime() < Date.parse(ctx.pending_until) + CONTEXT_WAIT_MS)
      return `waiting for the channel's messages around it (until ${ctx.pending_until.slice(11, 16)} UTC)`;
    if (record.included_in)
      return `sent to the NCA with ${record.included_in.reference} as other relevant information (same uploader)`;
    if (record.nca?.paused) return `paused: ${record.nca.paused.reason}`;
    if (record.nca?.error?.uncertain)
      return `the last attempt may have reached the NCA (${record.nca.error.message}). ${checkPortal(record)}`;
    if (record.nca?.error?.local) return `not sent: ${record.nca.error.message}`;
    if (record.nca?.error?.permanent) return `the NCA refused it: ${record.nca.error.message}`;
    if (record.intake && !record.intake.auto_report) return "recorded for a decision by hand";
    if (record.intake && !record.priority)
      return "set the priority first: a report received by hand may describe a child at risk now (priority 1 or 2)";
    const twin = this.csamTwin(record, others);
    if (twin) return `same file as ${twin}, which is csam`;
    if (!record.intake && record.detection.category !== "csam")
      return `classified ${record.detection.category}: decide by hand whether it is reportable`;
    const covering = this.coveredBy(record, others);
    return covering ? `same file as ${covering.id}` : null;
  }

  /**
   * The item whose report covers this one: the earliest of the same
   * attachment. One that is itself not reported covers nothing. What was noted
   * once (`covered-by`, only for one that was reported) holds also when that
   * item's record cannot be opened any more, or when its time is over.
   */
  private coveredBy(
    record: QuarantineSummary,
    others: QuarantineSummary[],
  ): Pick<QuarantineSummary, "id" | "report"> | undefined {
    const attachment = attachmentOf(record);
    return (
      others.find(
        (o) =>
          !!attachment &&
          o.id !== record.id &&
          attachmentOf(o) === attachment &&
          (o.report || o.intake || o.detection.category === "csam") &&
          (o.report ||
            o.detected_at < record.detected_at ||
            (o.detected_at === record.detected_at && o.id < record.id)),
      ) ?? (record.nca?.covered_by ? { id: record.nca.covered_by } : undefined)
    );
  }

  /**
   * The csam item of the same attachment, for an item of another category: the
   * same file, classified twice. That file is CSEA content whatever this item
   * says, so this one is not cleared as if it were not. Its id: once reported,
   * it counts also when its own time is over.
   */
  csamTwin(
    record: QuarantineSummary,
    others: QuarantineSummary[],
  ): string | undefined {
    if (record.intake || record.detection.category === "csam") return undefined;
    return (
      this.csamItemOf(record, others)?.id ??
      others.find((o) => o.id === record.id)?.nca?.covered_by
    );
  }

  private csamItemOf(record: QuarantineSummary, others: QuarantineSummary[]) {
    const attachment = attachmentOf(record);
    const same = others.filter(
      (o) =>
        !!attachment &&
        attachmentOf(o) === attachment &&
        o.detection.category === "csam",
    );
    return same.find((o) => o.report) ?? same[0];
  }

  /**
   * Notes for each item which report covers it, when that is first seen, so
   * that it holds if the reported item is damaged or deleted later (the copy
   * may be a later one, and is kept longer). In an object of its own: the
   * item's record may be changed by somebody at this moment.
   */
  private async noteCovered(records: QuarantineRecord[], actor: string) {
    for (const record of records) {
      if (record.report || record.unreadable || record.incomplete) continue;
      const covering =
        record.intake || record.detection.category === "csam"
          ? this.coveredBy(record, records)
          : this.csamItemOf(record, records);
      if (!covering?.report || record.nca?.covered_by === covering.id) continue;
      const by = covering.id;
      try {
        await this.putSealed(
          `items/${record.id}/covered-by`,
          Buffer.from(JSON.stringify({ id: by, at: this.now().toISOString() })),
        );
        record.nca = { ...record.nca, covered_by: by };
        await this.logDone({ actor, action: "mark_covered", id: record.id, detail: by });
      } catch (error) {
        console.error(
          `[FILE SCAN] quarantine: could not note that ${by} covers ${record.id}: ${(error as Error).message}`,
        );
      }
    }
  }

  /** Marks a match that went with a report, when that failed at the time. */
  private async noteIncluded(records: QuarantineRecord[], actor: string) {
    for (const record of records) {
      if (!this.unmarked.has(record) || record.unreadable) continue;
      const { item, reference, at } = record.included_in!;
      await this.markIncluded([record], item, reference, at, actor);
    }
  }

  private async coverOf(id: string): Promise<string | undefined> {
    try {
      return (await this.getJson<{ id: string }>(`items/${id}/covered-by`))?.id;
    } catch (error) {
      if (!(error instanceof QuarantineUnreadable)) throw error;
      return undefined;
    }
  }

  /**
   * Report one item to the NCA through the API: the fields, a JSON document
   * with everything else held, and the file itself, sent from here. The
   * reference is then recorded as for any report. Throws; the failure is kept
   * on the item, and only one that certainly was not processed
   * (`ncaFailureKind` "retry") is tried again automatically.
   */
  /**
   * The quarantined file as it will be sent: read, checked against the
   * checksum recorded when it was kept, and named and typed from its own
   * bytes. Throws `NcaLocalError` when it is missing or does not match: the
   * report is then not sent, rather than sent without its file.
   */
  /** Why the file of an item can not be sent, now or later, if so. */
  private async whyNoMedia(record: QuarantineRecord): Promise<string | undefined> {
    try {
      await this.mediaFor(record);
      return undefined;
    } catch (error) {
      if (error instanceof NcaLocalError) return error.message;
      throw error;
    }
  }

  private async mediaFor(record: QuarantineRecord): Promise<{ name: string; type: string; bytes: Buffer; note?: string } | null> {
    if (!record.content.stored) return null;
    let bytes: Buffer | null;
    try {
      bytes = await this.getSealed(`items/${record.id}/content`);
    } catch (error) {
      if (!(error instanceof QuarantineUnreadable)) throw error;
      throw new NcaLocalError(`the stored file could not be opened (${error.message})`);
    }
    if (!bytes) throw new NcaLocalError("the stored file is missing from the quarantine");
    const sha256 = createHash("sha256").update(bytes).digest("hex");
    if (bytes.length !== record.content.bytes || sha256 !== record.content.sha256)
      throw new NcaLocalError("the stored file does not match the checksum recorded when it was kept");
    const { name, type } = mediaNameAndType(bytes, record.content.name, record.id);
    const short = !!record.content.declared_bytes && record.content.declared_bytes > bytes.length;
    const complete = short ? false : endsProperly(bytes);
    return {
      name,
      type,
      bytes,
      ...(complete === false
        ? {
            note: short
              ? `The file appears to be cut short: Quark holds ${bytes.length} bytes of the ${record.content.declared_bytes} Discord declared. It is sent exactly as Quark holds it.`
              : "The file appears to be cut short (it does not end the way its format requires). It is sent exactly as Quark holds it.",
          }
        : {}),
    };
  }

  /**
   * The same uploader's other matches to attach to a `csam` report as other
   * relevant information (reg. 6(4)(d)): unreported `harmful-abusive-material`
   * matches with a stored file, not already sent with a report. Only for a
   * match found by the image check (not a report recorded by hand), and not
   * the reported file itself, kept earlier in the other category.
   */
  relatedMatches(record: QuarantineSummary, all: QuarantineSummary[]): QuarantineSummary[] {
    // May be with the NCA already, in another report whose end is not known.
    const maybeSent = new Set(
      all.flatMap((o) => (o.id === record.id ? [] : (o.nca?.sending_included ?? []))),
    );
    if (record.intake || record.unreadable || record.detection.category !== "csam") return [];
    const who = record.subject.user_id ?? record.detection.user_id;
    if (!who) return [];
    return all
      .filter(
        (o) =>
          o.id !== record.id &&
          !o.intake &&
          !o.report &&
          !o.included_in &&
          !maybeSent.has(o.id) &&
          (!attachmentOf(o) || attachmentOf(o) !== attachmentOf(record)) &&
          o.content.stored &&
          o.detection.category === "harmful-abusive-material" &&
          (o.subject.user_id ?? o.detection.user_id) === who,
      )
      .sort((a, b) => (a.detected_at < b.detected_at ? -1 : 1));
  }

  /** The files for one report, the payload adjusted to list them, and lines to add. */
  private async build(
    id: string,
    record: QuarantineRecord,
    config: NcaConfig,
    app: AppReportData,
    {
      withoutFile,
      mainSentWith,
      extraLines = [],
      related = [],
      others = [],
      chatOnly = false,
    }: {
      withoutFile?: string;
      /** The main file went with this earlier report: not sent again. */
      mainSentWith?: string;
      extraLines?: string[];
      related?: string[];
      /** The same uploader's other matches, attached after the main file. */
      others?: QuarantineRecord[];
      /** Send the chat document whatever the setting (a supplementary report for it). */
      chatOnly?: boolean;
    } = {},
  ) {
    const item = await this.readItem(id);
    const fields = await this.fieldsFor(item, app);
    const payload = ncaPayload(item, fields, config) as Record<string, any>;
    const files: { name: string; type: string; bytes: Buffer }[] = [];
    const lines = [...extraLines];
    if (mainSentWith) {
      lines.push(`The reported file was sent with ${mainSentWith} and is not repeated here.`);
    } else if (withoutFile) {
      lines.push(
        `The reported file is NOT attached: ${withoutFile}. SHA-256 ${record.content.sha256}${fields["5_how_detected"].pdq_hash_hex ? `, PDQ ${fields["5_how_detected"].pdq_hash_hex}` : ""}, ${record.content.bytes} bytes. Quark keeps it and will send it in a supplementary report, or in any way the NCA asks.`,
      );
    } else {
      const media = await this.mediaFor(record);
      if (media) {
        files.push({ name: media.name, type: media.type, bytes: media.bytes });
        if (media.note) lines.push(media.note);
      }
    }
    const included: QuarantineRecord[] = [];
    const otherEntries: Record<string, unknown>[] = [];
    for (const other of others) {
      let media: Awaited<ReturnType<Quarantine["mediaFor"]>>;
      try {
        media = await this.mediaFor(other);
      } catch (error) {
        lines.push(`A further match from the same uploader (quarantine ${other.id}) could not be attached: ${(error as Error).message}.`);
        continue;
      }
      if (!media) continue;
      const name = `other-match-${included.length + 1}-${media.name}`;
      files.push({ name, type: media.type, bytes: media.bytes });
      included.push(other);
      otherEntries.push({
        originalFilename: name,
        uploadedDateTime: other.detected_at.slice(0, 19),
        ipAddress: "Data not held",
        potentialMeme: false,
        links: { link: [{ href: other.subject.guild_id && other.subject.channel_id && other.subject.message_id ? `https://discord.com/channels/${other.subject.guild_id}/${other.subject.channel_id}/${other.subject.message_id}` : "Data not held", rel: "URL of content" }] },
        originalFileHashes: { originalFileHash: [{ value: `SHA-256: ${other.content.sha256}` }, ...(other.detection.pdq ? [{ value: `PDQ: ${other.detection.pdq}` }] : [])] },
        sourceInformation: { sourceCapture: [{ captureType: "IP address", value: "", eventName: "LOGIN", dateTime: "" }] },
        additionalInformation: [
          {
            value: `Other relevant information (SI 2026/268 reg. 6(4)(d)): a further match from the same uploader, found ${other.detected_at.slice(0, 19)} UTC (quarantine ${other.id}). Arachnid Shield classified it harmful-abusive-material: in C3P's assessment it does not appear to meet a criminal threshold across multiple jurisdictions. Not assessed under UK law and not viewed by Quark.${media.note ? ` ${media.note}` : ""}`,
          },
        ],
      });
      if (media.note) lines.push(`${name}: ${media.note}`);
    }
    if (included.length)
      lines.push(
        `Attached as other relevant information (reg. 6(4)(d)): ${included.length} further match${included.length === 1 ? "" : "es"} from the same uploader that Arachnid Shield classified harmful-abusive-material (below C3P's multi-jurisdiction criminal threshold; not assessed under UK law; not viewed by Quark). Each is described in its uploadedFile entry.`,
      );
    if (config.chatDocument === "txt" || chatOnly) {
      files.push({
        name: `chat-log-${record.id}.txt`,
        type: "text/plain",
        bytes: Buffer.from(chatDocument({ id: record.id, report: record.report }, fields), "utf8"),
      });
      lines.push(`The chat record Quark holds for this report is attached as chat-log-${record.id}.txt (plain text).`);
    }
    const reportFile = {
      name: "quark-report.json",
      type: "application/json",
      bytes: Buffer.from(JSON.stringify(fields, null, 2)),
    };
    // listFiles pairs the first entries with the main file and the JSON; the
    // other matches' entries are added after it.
    const mainFiles = files.filter((f) => !f.name.startsWith("other-match-"));
    const otherFiles = files.filter((f) => f.name.startsWith("other-match-"));
    files.length = 0;
    files.push(...mainFiles, reportFile, ...otherFiles);
    listFiles(payload, [...mainFiles, reportFile], this.now());
    payload.reportedInformation.uploadedFiles.uploadedFile.push(...otherEntries);
    const info = payload.reportedInformation;
    if (lines.length)
      info.additionalInformation = [...lines.map((value) => ({ value: value.slice(0, 4000) })), ...info.additionalInformation];
    if (related.length) {
      const existing = String(info.incidentSummary.relatedPreviousReferrals || "").split(",").filter(Boolean);
      info.incidentSummary.relatedPreviousReferrals = [...new Set([...related, ...existing])].join(",");
    }
    return { payload, fields, files, included };
  }

  /** Mark matches as sent with a report: kept a year from it, never cleared. */
  private async markIncluded(included: QuarantineRecord[], item: string, reference: string, at: string, actor: string) {
    for (const other of included) {
      try {
        const record = await this.readRecord(other.id);
        record.included_in = { item, reference, at };
        record.expires_at = later(record.expires_at, addDays(at, RETENTION_DAYS));
        await this.writeRecord(record);
        await this.logDone({ actor, action: "include_in_report", id: other.id, detail: `${reference} (${item})` });
      } catch (error) {
        console.error(
          `[FILE SCAN] quarantine: ${other.id} was sent with ${reference} (${item}), but that could not be written on it: ${(error as Error).message}`,
        );
      }
    }
  }

  /**
   * Changes what an item says about its reporting. Read again just before, so
   * that a hold or a priority set in the meantime stays.
   */
  private async editNca(
    id: string,
    edit: (nca: NonNullable<QuarantineRecord["nca"]>) => QuarantineRecord["nca"],
  ) {
    const record = await this.readRecord(id);
    record.nca = edit(record.nca ?? {});
    await this.writeRecord(record);
  }

  /**
   * Says on the item that a report is about to go out, before it does. Should
   * this process end, or the store fail, before the result is written, the
   * next round knows that the NCA may have it.
   */
  private startSending(
    id: string,
    at: string,
    included: QuarantineRecord[],
    supplement?: NonNullable<QuarantineRecord["nca"]>["sending_supplement"],
  ) {
    return this.editNca(id, (nca) => {
      this.refuseWhileSending(nca.sending_since);
      return {
        ...nca,
        sending_included: included.length ? included.map((o) => o.id) : undefined,
        sending_supplement: supplement,
        attempts: (nca.attempts ?? 0) + 1,
        last_attempt_at: at,
        sending_since: at,
      };
    });
  }

  /**
   * Keeps a failure on the item, and says whether it could. Never throws: the
   * failure itself is what counts.
   */
  private async noteFailure(id: string, actor: string, error: unknown, at: string): Promise<boolean> {
    const kind = ncaFailureKind(error);
    const message = (error as Error)?.message?.slice(0, 500) ?? String(error);
    try {
      await this.editNca(id, (nca) => {
        const isOpen = kind === "uncertain" || nca.sending_since !== at;
        return {
          ...nca,
          attempts: (nca.attempts ?? 0) + (nca.last_attempt_at === at ? 0 : 1),
          last_attempt_at: at,
          // Only its own mark: another process may be sending the item.
          sending_since: nca.sending_since === at ? undefined : nca.sending_since,
          sending_included: isOpen ? nca.sending_included : undefined,
          sending_supplement: isOpen ? nca.sending_supplement : undefined,
          error: {
            message,
            permanent: kind !== "retry",
            ...(kind === "uncertain" ? { uncertain: true } : {}),
            ...((error as Error)?.name === "NcaLocalError" ? { local: true } : {}),
            at,
          },
        };
      });
      await this.logDone({ actor, action: "submit_nca_failed", id, detail: message.slice(0, 200) });
      return true;
    } catch (storeError) {
      console.error(
        `[FILE SCAN] quarantine: the failed report of ${id} (${message}) could not be noted: ${(storeError as Error).message}`,
      );
      return false;
    }
  }

  /**
   * A report that was being sent when the process ended, or whose result could
   * not be written, becomes a failure that a person has to settle. True when
   * that was written now, so that somebody is told once.
   */
  async noteUnknownResult(id: string, actor: string): Promise<boolean> {
    const since = (await this.readRecord(id)).nca?.sending_since;
    if (!since || this.mayBeSending(since)) return false;
    return this.noteFailure(
      id,
      actor,
      new Error(`it was being sent at ${since.slice(0, 16).replace("T", " ")} UTC, and how that ended is not known`),
      since,
    );
  }

  /** Whether a report whose sending began then may still be under way. */
  private mayBeSending(since: string) {
    return this.now().getTime() - Date.parse(since) < SENDING_MS;
  }

  private refuseWhileSending(since: string | undefined) {
    if (since && this.mayBeSending(since))
      throw new Error(`A report of it is being sent since ${since}. Look again in ${SENDING_MS / 60_000} minutes`);
  }

  /**
   * Nobody sends an item while a report of it is under way, and without a
   * person it is not sent again: the last time it may have reached the NCA.
   */
  private async refuseUnknownResult(record: QuarantineRecord, actor: string) {
    this.refuseWhileSending(record.nca?.sending_since);
    if (!actor.startsWith("system:")) return;
    if (record.nca?.error?.uncertain)
      throw new Error(`The last report may have reached the NCA (${record.nca.error.message}). ${checkPortal(record)}`);
    if (!record.nca?.sending_since) return;
    await this.noteUnknownResult(record.id, actor);
    throw new Error(`A report was being sent at ${record.nca.sending_since}, and how that ended is not known. It may have reached the NCA`);
  }

  /**
   * What is written once the NCA has a report. A failure here must name the
   * reference, and must not lead to the report being sent again.
   */
  private async recordSent<T>(
    { id, reference, actor, at }: { id: string; reference: string; actor: string; at: string },
    work: () => Promise<T>,
  ): Promise<T> {
    try {
      return await work();
    } catch (cause) {
      const error = new Error(
        `The NCA has the report of ${id} as ${reference}, but that could not be recorded (${(cause as Error).message}). Record the reference by hand`,
      );
      console.error(`[FILE SCAN] quarantine: ${error.message}`);
      await this.noteFailure(id, actor, error, at);
      throw error;
    }
  }

  /**
   * Report one item to the NCA. `withoutFile`: send an initial report without
   * the file, giving the reason (SI 2026/268 reg. 6(5)); the file follows in
   * a supplementary report.
   */
  async submitToNca(
    id: string,
    actor: string,
    config: NcaConfig,
    app: AppReportData = {},
    { withoutFile }: { withoutFile?: string } = {},
  ): Promise<{ record: QuarantineRecord; result: NcaResult }> {
    const record = await this.readRecord(id);
    if (record.report) throw new Error(`Already reported (${record.report.reference})`);
    if (record.incomplete) throw new Error(`Cannot be reported from here: ${record.incomplete}`);
    if (withoutFile !== undefined && !withoutFile.trim()) throw new Error("Give the reason the file is not sent");
    await this.refuseUnknownResult(record, actor);
    const at = this.now().toISOString();
    let result: NcaResult;
    let built: Awaited<ReturnType<Quarantine["build"]>>;
    try {
      built = await beforeSending(async () => {
        const others = this.relatedMatches(record, await this.allRecords()) as QuarantineRecord[];
        const ready = await this.build(id, record, config, app, { withoutFile: withoutFile?.trim(), others });
        await this.startSending(id, at, ready.included);
        return ready;
      });
      result = await submitReferral(config, built.payload, built.files);
    } catch (error) {
      await this.noteFailure(id, actor, error, at);
      throw error;
    }
    const { payload, fields, files, included } = built;
    const reference = result.referralFriendlyID;
    const reported = await this.recordSent({ id, reference, actor, at }, async () => {
      const recorded = await this.recordReport(
        id,
        {
          reference,
          reportedAt: at,
          submitted: { via: "api", payload, fields, files: files.map((f) => ({ name: f.name, type: f.type, bytes: f.bytes.length })) },
          viaApi: { referral_id: result.referralID, report_id: result.reportID },
          fileNotSent: withoutFile?.trim(),
        },
        actor,
      );
      await this.logDone({ actor, action: "submit_nca", id, detail: reference });
      return recorded;
    });
    await this.markIncluded(included, id, reference, at, actor);
    return { record: reported, result };
  }

  /**
   * Record that the NCA said the media of an item's report did not all upload
   * (their email names the reference). The item then shows a supplementary
   * report is needed.
   */
  async markMediaMissing(id: string, note: string, actor: string): Promise<QuarantineRecord> {
    const record = await this.readRecord(id);
    if (!record.report) throw new Error("Not reported yet");
    record.report.media_missing = { note: note.trim().slice(0, 500) || "NCA email: some media files have not uploaded", set_by: actor, set_at: this.now().toISOString() };
    await this.writeRecord(record);
    await this.logAccess({ actor, action: "mark_media_missing", id, detail: record.report.reference });
    return record;
  }

  /**
   * A supplementary report (SI 2026/268 reg. 6(5)): the same report again
   * with the file, naming the earlier reference, for a report sent without
   * the file or whose media the NCA did not receive. Keeps the item a year
   * from this report, and the new reference with the old. Not while the
   * earlier reference is unknown: a person records it first.
   */
  async submitSupplementary(
    id: string,
    actor: string,
    config: NcaConfig,
    app: AppReportData = {},
    { chatDocument: chatOnly = false }: { chatDocument?: boolean } = {},
  ): Promise<{ record: QuarantineRecord; result: NcaResult }> {
    const record = await this.readRecord(id);
    const report = record.report;
    if (!report) throw new Error("Not reported yet: send the report first");
    if (report.reference === UNKNOWN_REFERENCE)
      throw new Error("The reference of its first report is not known here, and a supplementary report must name it. Record that reference first");
    await this.refuseUnknownResult(record, actor);
    const all = await this.allRecords();
    const others = this.relatedMatches(record, all) as QuarantineRecord[];
    const at = this.now().toISOString();
    const owed = !!(report.media_missing || report.file_not_sent);
    // The file is still owed and cannot be read: the rest goes without it.
    let withoutFile: string | undefined;
    if (owed && (others.length || chatOnly))
      try {
        withoutFile = await beforeSending(() => this.whyNoMedia(record));
      } catch (error) {
        await this.noteFailure(id, actor, error, at);
        throw error;
      }
    const resend = owed && !withoutFile;
    const why = resend && report.media_missing
      ? `the NCA said the media of ${report.reference} did not all upload`
      : resend
        ? `${report.reference} was sent without the file (${report.file_not_sent})`
        : others.length
          ? `further matches from the same uploader, found since ${report.reference}`
          : chatOnly
            ? `the chat record Quark holds for ${report.reference}, as a readable document, at the NCA's request`
            : null;
    if (!why) {
      // What failed has nothing left to send, e.g. its further match was deleted.
      if (record.nca?.error || record.nca?.sending_since) {
        const sent = record.nca.sending_included ?? [];
        if (all.some((o) => o.unreadable && sent.includes(o.id)))
          throw new Error("Nothing to supplement now: a match that was being sent cannot be opened. Settle that item first");
        await this.editNca(id, (nca) => {
          this.refuseWhileSending(nca.sending_since);
          return { ...nca, ...NOTHING_OPEN };
        });
        await this.logDone({ actor, action: "clear_nca_failure", id, detail: "nothing is left to supplement" });
      }
      throw new Error("Nothing to supplement: the report was sent with its file, the NCA has not said it is missing, and there are no further matches from the uploader");
    }
    const earlier = [report.reference, ...(record.supplementary ?? []).map((s) => s.reference)];
    let result: NcaResult;
    let built: Awaited<ReturnType<Quarantine["build"]>>;
    try {
      built = await beforeSending(() => this.build(id, record, config, app, {
        extraLines: [
          `Supplementary report to ${report.reference} (SI 2026/268 regulation 6(5)): ${why}.${resend ? " This report repeats it with the file." : ""}`,
        ],
        related: earlier,
        others,
        chatOnly,
        ...(withoutFile ? { withoutFile } : resend ? {} : { mainSentWith: report.reference }),
      }));
      if (!built.files.some((f) => f.name !== "quark-report.json"))
        throw new NcaLocalError("there is no stored file to send");
      await beforeSending(() => this.startSending(id, at, built.included, { reason: why, has_file: resend }));
      result = await submitReferral(config, built.payload, built.files);
    } catch (error) {
      await this.noteFailure(id, actor, error, at);
      throw error;
    }
    const reference = result.referralFriendlyID;
    const fresh = await this.recordSent({ id, reference, actor, at }, async () => {
      const fresh = await this.keepSupplementary(
        await this.readRecord(id),
        {
          reference,
          reported_at: at,
          reason: why,
          referral_id: result.referralID,
          ...(built.included.length ? { included: built.included.map((o) => o.id) } : {}),
        },
        {
          isFileSent: !withoutFile,
          submitted: { via: "api", payload: built.payload, fields: built.fields, files: built.files.map((f) => ({ name: f.name, type: f.type, bytes: f.bytes.length })) },
        },
      );
      await this.logDone({ actor, action: "submit_nca_supplementary", id, detail: `${result.referralFriendlyID} supplements ${report.reference}` });
      return fresh;
    });
    await this.markIncluded(built.included, id, reference, at, actor);
    return { record: fresh, result };
  }

  /**
   * Adds a supplementary report to an item: its reference is kept five years
   * with that of the first report, which stays as it is. The record comes
   * first, as it is what keeps the report from being sent again. One that a
   * person recorded while it was being sent is the same report, and gets what
   * the sender knows of it.
   */
  private async keepSupplementary(
    record: QuarantineRecord,
    entry: Supplementary,
    { isFileSent, submitted }: { isFileSent: boolean; submitted: unknown },
  ): Promise<QuarantineRecord> {
    const { id, supplementary = [] } = record;
    const { reference, reported_at } = entry;
    const known = supplementary.find((s) => s.reference === reference);
    const full = { ...known, ...entry, included: entry.included ?? known?.included };
    const entries = known ? supplementary.map((s) => (s === known ? full : s)) : [...supplementary, full];
    record.supplementary = entries;
    record.nca = { ...record.nca, ...NOTHING_OPEN };
    if (record.report && isFileSent) {
      delete record.report.media_missing;
      delete record.report.file_not_sent;
    }
    record.expires_at = later(record.expires_at, addDays(reported_at, RETENTION_DAYS));
    await this.writeRecord(record);
    const kept = await this.keptReference(id);
    if (kept) {
      kept.supplementary = [...new Set([...(kept.supplementary ?? []), reference])];
      kept.expires_at = later(kept.expires_at, addDays(reported_at, REFERENCE_RETENTION_DAYS));
      await this.putSealed(`references/${id}`, Buffer.from(JSON.stringify(kept)));
    }
    const name = `items/${id}/submitted-${entries.indexOf(full) + 1}`;
    // Of one whose reference was written and the rest was not, only the rest.
    if (known !== entry || !(await this.listNames(name)).includes(name))
      await this.putSealed(
        name,
        Buffer.from(JSON.stringify({ reference, reported_at, supplements: record.report?.reference, report: submitted })),
      );
    return record;
  }

  /**
   * The reference of a further report, for an item that has one: a person
   * found it on the portal, or made it there. It never takes the place of the
   * first.
   */
  private async recordFurther(
    record: QuarantineRecord,
    first: Report,
    report: Report,
    { isFileSent, submitted }: { isFileSent?: boolean; submitted?: unknown },
    actor: string,
  ): Promise<QuarantineRecord> {
    const { id, nca } = record;
    const { reference, reported_at, via_api } = report;
    const sending = nca?.sending_supplement;
    const known = record.supplementary?.find((s) => s.reference === reference);
    if (via_api && first.reference === reference) {
      // A person recorded it while it was being sent: the same report.
      record.report = { ...first, ...report, included: first.included ?? nca?.sending_included };
      record.nca = { ...nca, ...NOTHING_OPEN };
      await this.writeRecord(record);
      await this.putSubmitted(id, record.report, submitted);
      await this.logDone({ actor, action: "record_report", id, detail: reference });
      return record;
    }
    if (known || first.reference === reference) {
      // Only what could not be written after it is still to do.
      if (sending || !nca?.error?.uncertain)
        throw new Error(`${reference} is recorded for it already. A supplementary report has a reference of its own`);
      if (!known) {
        record.nca = { ...nca, ...NOTHING_OPEN };
        await this.writeRecord(record);
        await this.logDone({ actor, action: "record_report", id, detail: reference });
        return record;
      }
    }
    const kept = await this.keepSupplementary(
      record,
      known ?? {
        reference,
        reported_at,
        reason: sending?.reason ?? (via_api ? `sent while ${first.reference} was recorded` : "recorded by hand"),
        ...(via_api ? { referral_id: via_api.referral_id } : { recorded_by: actor }),
        ...(nca?.sending_included ? { included: nca.sending_included } : {}),
      },
      {
        isFileSent: isFileSent ?? sending?.has_file ?? false,
        submitted: submitted ?? (await this.fieldsFor(await this.readItem(id))),
      },
    );
    await this.logDone({ actor, action: "record_report", id, detail: `${reference} supplements ${first.reference}` });
    return kept;
  }

  /**
   * Keeps a report for an item whose record cannot be opened: beside the
   * record, which is not touched. Once: a second one would hide the first.
   */
  private async recordBeside(
    record: QuarantineRecord,
    report: Report,
    actor: string,
  ): Promise<QuarantineRecord> {
    const { id } = record;
    if (record.report)
      throw new Error(`A reference is recorded for it already (${record.report.reference}). It is not replaced while the record cannot be opened`);
    await this.putSealed(`items/${id}/by-hand`, Buffer.from(JSON.stringify({ report } satisfies ByHand)));
    const kept = await this.openable(id, "reference", () =>
      this.getJson<QuarantineReference>(`references/${id}`),
    );
    // One that is there and cannot be opened stays as it is, too.
    if (kept) {
      const reference: QuarantineReference = {
        id,
        detected_at: record.detected_at,
        category: record.detection.category,
        pdq: record.detection.pdq,
        ...kept.value,
        reference: report.reference,
        reported_at: report.reported_at,
        expires_at: addDays(report.reported_at, REFERENCE_RETENTION_DAYS),
      };
      await this.putSealed(`references/${id}`, Buffer.from(JSON.stringify(reference)));
    }
    await this.logDone({
      actor,
      action: "record_report",
      id,
      detail: `${report.reference} (its record cannot be opened)`,
    });
    return withReport(record, report);
  }

  private putSubmitted(id: string, { reference, reported_at }: Report, report: unknown) {
    return this.putSealed(`items/${id}/submitted`, Buffer.from(JSON.stringify({ reference, reported_at, report })));
  }

  /**
   * Corrects a reference that a person mistyped, everywhere it is kept. The
   * old one stays in the access log, which is written first. One that the
   * NCA's own answer gave is not mistyped, and an unknown one is recorded with
   * `recordReport`.
   */
  async correctReference(
    id: string,
    { from, to }: { from: string; to: string },
    actor: string,
  ): Promise<QuarantineRecord> {
    if (actor.startsWith("system:")) throw new Error("Only a person corrects a reference");
    const reference = cleanReferenceOf(to);
    let record: QuarantineRecord;
    try {
      record = await this.readRecord(id);
    } catch (error) {
      if (!(error instanceof QuarantineUnreadable)) throw error;
      record = await this.unreadableRecord(id, error.message);
    }
    const all = [...(record.report ? [record.report] : []), ...(record.supplementary ?? [])];
    const wrong = all.find((r) => r.reference === from);
    if (!wrong || from === UNKNOWN_REFERENCE) throw new Error(`${from} is not a reference that is recorded for it`);
    const isByHand = wrong.recorded_by?.startsWith("admin:") && !("via_api" in wrong || "referral_id" in wrong);
    if (!isByHand) throw new Error(`The reference ${from} was not recorded by hand, so it is not corrected by hand`);
    if (all.some((r) => r.reference === reference)) throw new Error(`The reference ${reference} is recorded for it already`);
    await this.logAccess({ actor, action: "correct_reference", id, detail: `${from} -> ${reference}` });

    // The record is last: while it has the old one, the same correction can be
    // made again after a write that failed.
    const corrected = (value: string | undefined) => (value === from ? reference : value);
    const kept = await this.keptReference(id);
    if (kept) {
      kept.reference = corrected(kept.reference)!;
      if (kept.supplementary) kept.supplementary = kept.supplementary.map((r) => corrected(r)!);
      await this.putSealed(`references/${id}`, Buffer.from(JSON.stringify(kept)));
    }
    for (const name of await this.listNames(`items/${id}/submitted`)) {
      const found = await this.openable(id, name, () => this.getJson<{ reference: string; supplements?: string }>(name));
      if (!found?.value) continue;
      const { value } = found;
      const now = { ...value, reference: corrected(value.reference), supplements: corrected(value.supplements) };
      await this.putSealed(name, Buffer.from(JSON.stringify(now)));
    }
    for (const other of wrong.included ?? []) {
      const sent = await this.readRecord(other).catch((error: Error) => {
        if (error instanceof QuarantineUnreadable || error instanceof QuarantineNotFound) return undefined;
        throw error;
      });
      if (sent?.included_in?.item !== id || sent.included_in.reference !== from) continue;
      sent.included_in.reference = reference;
      await this.writeRecord(sent);
    }
    wrong.reference = reference;
    if (record.unreadable)
      await this.putSealed(`items/${id}/by-hand`, Buffer.from(JSON.stringify({ report: wrong as Report } satisfies ByHand)));
    else await this.writeRecord(record);
    return record;
  }

  /**
   * Record the NCA's reference for a submitted report. The item is then kept
   * at least a year from the report date, and the reference five years. For an
   * item that has a report, this is a supplementary one: the first stays.
   */
  async recordReport(
    id: string,
    {
      reference,
      reportedAt,
      submitted,
      viaApi,
      fileNotSent,
      isFileSent,
    }: {
      reference: string;
      reportedAt: string;
      /** The report as submitted; the fields as they stand when not given. */
      submitted?: unknown;
      viaApi?: { referral_id: string; report_id?: number };
      /** Why it was sent without the file, if so. */
      fileNotSent?: string;
      /**
       * For a supplementary report: whether the file went with it that the
       * first one lacked. When not given, what its sending says, or no.
       */
      isFileSent?: boolean;
    },
    actor: string,
  ): Promise<QuarantineRecord> {
    const cleanReference = cleanReferenceOf(reference);
    const reported = new Date(reportedAt);
    if (Number.isNaN(reported.getTime()) || reported > this.now())
      throw new Error("The report date must be a date that has passed");
    const reportedIso = reported.toISOString();
    const report: Report = {
      reference: cleanReference,
      reported_at: reportedIso,
      recorded_by: actor,
      recorded_at: this.now().toISOString(),
      ...(viaApi ? { via_api: viaApi } : {}),
      ...(fileNotSent ? { file_not_sent: fileNotSent } : {}),
    };
    let record: QuarantineRecord;
    try {
      record = await this.readRecord(id);
    } catch (error) {
      if (!(error instanceof QuarantineUnreadable) || actor.startsWith("system:")) throw error;
      return this.recordBeside(await this.unreadableRecord(id, error.message), report, actor);
    }
    const first = record.report;
    if (first && first.reference !== UNKNOWN_REFERENCE)
      return this.recordFurther(record, first, report, { isFileSent, submitted }, actor);
    const included = record.nca?.sending_included;
    record.report = {
      ...report,
      ...(included ? { included } : {}),
      // Said of the report while its reference was not known: still owed.
      ...(first?.media_missing ? { media_missing: first.media_missing } : {}),
    };
    if (record.nca) record.nca = { ...record.nca, ...NOTHING_OPEN };
    record.expires_at = later(
      record.expires_at,
      addDays(reportedIso, RETENTION_DAYS),
    );
    const kept: QuarantineReference = {
      id,
      reference: cleanReference,
      reported_at: reportedIso,
      detected_at: record.detected_at,
      category: record.detection.category,
      pdq: record.detection.pdq,
      user_id: record.subject.user_id ?? record.detection.user_id,
      guild_id: record.subject.guild_id ?? record.detection.guild_id,
      expires_at: addDays(reportedIso, REFERENCE_RETENTION_DAYS),
    };
    kept.hold = record.hold;
    const asSubmitted =
      submitted ?? (await this.fieldsFor(await this.readItem(id)));
    await this.putSubmitted(id, report, asSubmitted);
    await this.putSealed(`references/${id}`, Buffer.from(JSON.stringify(kept)));
    await this.writeRecord(record);
    await this.logDone({
      actor,
      action: "record_report",
      id,
      detail: cleanReference,
    });
    return record;
  }

  /** Report references still kept, including those whose item has gone. */
  async references(actor: string): Promise<QuarantineReference[]> {
    const out: QuarantineReference[] = [];
    for (const name of await this.listNames("references/")) {
      const kept = await this.openable(name.slice("references/".length), "reference", () =>
        this.getJson<QuarantineReference>(name),
      );
      if (kept?.value) out.push(kept.value);
    }
    await this.logAccess({ actor, action: "read", detail: "references" });
    return out;
  }

  /** Write (or replace) one case in the report register. */
  async putRegister(entry: RegisterEntry, actor: string) {
    if (!/^[\w-]{1,100}$/.test(entry.id)) throw new Error("Bad register id");
    await this.putSealed(`register/${entry.id}`, Buffer.from(JSON.stringify(entry)));
    await this.logAccess({ actor, action: "write_register", id: entry.id });
  }

  /** Every case in the report register, oldest first. */
  async register(actor: string): Promise<RegisterEntry[]> {
    const out = await this.registerEntries();
    await this.logAccess({ actor, action: "read", detail: "register" });
    return out.sort((a, b) => a.opened_at.localeCompare(b.opened_at));
  }

  private async registerEntries(): Promise<RegisterEntry[]> {
    const out: RegisterEntry[] = [];
    for (const name of await this.listNames("register/")) {
      const plain = await this.getSealed(name);
      if (plain) out.push(JSON.parse(plain.toString("utf8")));
    }
    return out;
  }

  /**
   * Delete what has passed its time: items a year after detection (or after
   * the report, if later), references five years after the report, and access
   * log entries five years old. Run daily by the bots. Each deletion is
   * logged. What cannot be read is kept, since it may be on hold or reported,
   * logged as an error and counted in `failed`; the others are still swept.
   */
  async sweep(actor = "system:sweep"): Promise<{
    items: number;
    references: number;
    accessEntries: number;
    failed: number;
  }> {
    const now = this.now();
    const done = { items: 0, references: 0, accessEntries: 0, failed: 0 };
    const one = async (name: string, work: () => Promise<void>) => {
      try {
        await work();
      } catch (error) {
        if (error instanceof QuarantineNotFound) return;
        done.failed++;
        console.error(
          `[FILE SCAN] quarantine sweep: ${name} was left as it is: ${(error as Error).message}`,
        );
      }
    };
    const read = async <T>(name: string): Promise<T> => {
      const value = await this.getJson<T>(name);
      if (!value) throw new QuarantineNotFound(name);
      return value;
    };

    for (const [id, parts] of await this.items())
      await one(`items/${id}`, async () => {
        const record: Pick<QuarantineRecord, "hold" | "expires_at"> = parts.hasRecord
          ? await this.readRecord(id, parts)
          : await this.withBeside(blankRecord(id), parts);
        if (record.hold || !hasPassed(record.expires_at, now)) return;
        // The record last, so an interrupted sweep is finished next time.
        for (const name of await this.listNames(`items/${id}/`))
          if (name !== `items/${id}/record`) await this.remove(name);
        await this.remove(`items/${id}/record`);
        done.items++;
        await this.logDone({ actor, action: "expire", id });
      });
    for (const name of await this.listNames("references/"))
      await one(name, async () => {
        const kept = await read<QuarantineReference>(name);
        if (kept.hold || !hasPassed(kept.expires_at, now)) return;
        await this.remove(name);
        done.references++;
        await this.logDone({ actor, action: "expire_reference", id: kept.id });
      });
    for (const name of await this.listNames("register/"))
      await one(name, async () => {
        const entry = await read<RegisterEntry>(name);
        if (!hasPassed(addDays(entry.updated_at, REGISTER_RETENTION_DAYS), now)) return;
        await this.remove(name);
        await this.logDone({ actor, action: "expire_register", id: entry.id });
      });
    const cutoff = new Date(now.getTime() - REFERENCE_RETENTION_DAYS * DAY_MS)
      .toISOString()
      .slice(0, 7);
    for (const name of await this.listNames("access/")) {
      const month = name.slice("access/".length, "access/".length + 7).replace("/", "-");
      if (month < cutoff)
        await one(name, async () => {
          await this.remove(name);
          done.accessEntries++;
        });
    }
    return done;
  }
}

/** A snowflake's creation time, or undefined. */
function snowflakeTime(id?: string): string | undefined {
  if (!id || !/^\d{17,20}$/.test(id)) return undefined;
  return new Date(Number((BigInt(id) >> 22n) + 1420070400000n)).toISOString();
}

const PRIORITY_TEXT: Record<Priority, string> = {
  immediate_risk:
    "A child is at immediate risk: call 999 first, then report",
  serious_harm:
    "Risk of serious harm: report as soon as reasonably practicable",
  other: "Report without undue delay",
};

/** What an app adds to the report that the quarantine does not hold. */
export interface AppReportData {
  /**
   * The user's billing records with the app (Schedule 1, item 4: name,
   * address and date of birth from billing details, email, phone), one per
   * customer record. `[]` when the app looked and found none; left out when
   * it did not look.
   */
  billing?: BillingRecord[];
  /** Set when the app could not look, e.g. the payment provider was down. */
  billingError?: string;
}

export interface BillingRecord {
  /** Where it is held, e.g. "Stripe customer cus_123". */
  source: string;
  name?: string | null;
  email?: string | null;
  phone?: string | null;
  address?: Record<string, string | null> | null;
  /** Names and addresses on payment methods, which may differ. */
  payment_methods?: {
    type: string;
    name?: string | null;
    email?: string | null;
    phone?: string | null;
    address?: Record<string, string | null> | null;
  }[];
  created_at?: string;
}

export interface PreviousReport {
  reference: string;
  reported_at: string;
  quarantine_id: string;
  relates_by: string;
}

export type ExifResult =
  | { tags: Record<string, unknown> | null; raw_base64: string | null }
  | { error: string };

/**
 * The file's EXIF (Schedule 1: "linked exif data"): readable tags, GPS
 * included, and the raw block so nothing is lost in reading it. Discord
 * strips some of it from uploads, so `tags: null` is a normal answer.
 */
export async function exifOf(content: Buffer): Promise<ExifResult> {
  let raw: Buffer | undefined;
  try {
    raw = (await sharp(content, { animated: false }).metadata()).exif;
  } catch {
    // Not an image sharp reads; exifr may still find a block.
  }
  try {
    const tags = (await exifr.parse(content, {
      tiff: true,
      exif: true,
      gps: true,
      ifd1: false,
      interop: false,
      xmp: false,
      icc: false,
      iptc: false,
      jfif: false,
      ihdr: false,
      makerNote: false,
      userComment: true,
      translateValues: true,
      reviveValues: true,
    })) as Record<string, unknown> | undefined;
    return {
      tags: tags && Object.keys(tags).length ? jsonSafe(tags) : null,
      raw_base64: raw?.length ? raw.toString("base64") : null,
    };
  } catch (error) {
    return raw?.length
      ? { tags: null, raw_base64: raw.toString("base64") }
      : { error: `could not be read: ${(error as Error).message}` };
  }
}

/** Dates as ISO strings, bytes as base64, so the tags survive JSON. */
function jsonSafe(value: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [key, v] of Object.entries(value)) {
    if (v instanceof Date) out[key] = Number.isNaN(v.getTime()) ? null : v.toISOString();
    else if (v instanceof Uint8Array) out[key] = Buffer.from(v).toString("base64");
    else out[key] = v;
  }
  return out;
}

const SNOWFLAKE = /^\d{17,20}$/;

/** The Discord link to the message the file was posted in, when all three ids are known. */
function messageUrl(guild?: string, channel?: string, message?: string) {
  return guild && channel && message && [guild, channel, message].every((id) => SNOWFLAKE.test(id))
    ? `https://discord.com/channels/${guild}/${channel}/${message}`
    : null;
}

/** The quark.bot address a dashboard upload was sent to. */
function uploadUrl(route?: string) {
  return route && route.startsWith("/") ? `https://quark.bot${route}` : null;
}

/** What a picture kept by asset-storage is, by the key in its object name. */
const ASSET_KINDS: Record<string, { is: string; ownerIs: string }> = {
  mavatar: { is: "A member's server avatar", ownerIs: "Discord user ID" },
  gicon: { is: "The server's icon", ownerIs: "Discord server ID" },
  gbanner: { is: "The server's banner", ownerIs: "Discord server ID" },
  ricon: { is: "The icon of a role", ownerIs: "Discord role ID" },
  wavatar: { is: "The avatar of a webhook", ownerIs: "Discord webhook ID" },
  eimage: { is: "The image of a scheduled event", ownerIs: "Discord event ID" },
};

/**
 * An asset has no channel, message or attachment. Its detection carries the
 * id of what it belongs to as `channel_id`, and its hash as `attachment_id`.
 */
function assetOf(d: Detection) {
  if (d.source !== "assets") return null;
  const key = /^2_([a-z]+)_[01]_/.exec(d.object ?? "")?.[1] ?? "";
  const kind = ASSET_KINDS[key] ?? { is: "A picture", ownerIs: "Discord ID" };
  return {
    key,
    is: kind.is,
    belongs_to: d.channel_id ? `${kind.ownerIs} ${d.channel_id}` : null,
    image_hash: d.attachment_id ?? null,
  };
}

/**
 * The report's fields from an item: Schedule 1, "where available", in the
 * order the report is made (reporter, urgency, the user, the content and how
 * it was found, where and when, the relevant data). What Quark does not hold
 * is named under `not_available` rather than left out silently.
 *
 * `extra` is what is not in the record: earlier reports and the EXIF (read
 * by the store), and billing records (from the app, which holds them).
 */
export function reportFieldsOf(
  item: QuarantineRecord | QuarantineItem,
  extra: AppReportData & {
    previousReports?: PreviousReport[];
    exif?: ExifResult;
  } = {},
) {
  const { [AT_MATCH]: late, ...parts } =
    "relevant_data_parts" in item ? item.relevant_data_parts : {};
  const { data: lateData, error: lateError } = (late ?? {}) as {
    data?: unknown;
    error?: string;
  };
  const atMatch = item.relevant_data ?? lateData ?? null;
  const guild = (atMatch as { guild?: { name?: unknown } } | null)?.guild;
  const s = {
    ...item.subject,
    guild_name:
      item.subject.guild_name ||
      (typeof guild?.name === "string" ? guild.name : undefined),
  };
  const d = item.detection;
  const asset = item.intake ? null : assetOf(d);
  const userId =
    s.user_id ?? d.user_id ?? (asset?.key === "mavatar" ? d.channel_id : undefined);
  const guildId = s.guild_id ?? d.guild_id;
  const channelId = asset ? undefined : (s.channel_id ?? d.channel_id);
  const billing = extra.billing;
  const billingHas = (key: "email" | "phone" | "name" | "address") =>
    !!billing?.some(
      (b) => b[key] || b.payment_methods?.some((m) => m[key]),
    );

  const notAvailable: string[] = [];
  if (!s.ip)
    notAvailable.push(
      item.source === "dashboard"
        ? "IP address: not received with this upload"
        : "IP address: not available. Discord does not give bots the IP address of the person who posted",
    );
  notAvailable.push(
    "Port number: not recorded",
    "Registration and login IP addresses: not held. Quark keeps only a one-way hash of the addresses used to sign in to its dashboard",
    "Date of birth: not held",
  );
  if (extra.billingError)
    notAvailable.push(`Billing details: could not be checked (${extra.billingError})`);
  else if (billing === undefined)
    notAvailable.push("Billing details: not checked");
  else if (!billing.length)
    notAvailable.push(
      "Billing name, address, email and phone: the user has never paid Quark. Discord does not give bots email addresses or phone numbers",
    );
  else {
    if (!billingHas("email"))
      notAvailable.push("Email address: not on the user's billing records");
    if (!billingHas("phone"))
      notAvailable.push("Telephone number: not on the user's billing records");
  }
  if (!userId) notAvailable.push("Discord account: not known for this file");
  if (!s.guild_name) notAvailable.push("Server name: not known at the time");
  const damaged = ("unreadable_parts" in item && item.unreadable_parts) || [];
  for (const part of damaged)
    if (part !== "submitted")
      notAvailable.push(
        `Relevant data, part "${part}": Quark's stored copy is damaged and cannot be read`,
      );
  if (extra.exif && "tags" in extra.exif && !extra.exif.tags && !extra.exif.raw_base64)
    notAvailable.push("EXIF data: none in the file");

  const previous = extra.previousReports ?? [];
  return {
    "1_reporting_service": {
      name: "Quark",
      description:
        "Discord bot that logs server activity, and its dashboard at quark.bot",
    },
    "2_priority": item.priority
      ? { level: item.priority.level, meaning: PRIORITY_TEXT[item.priority.level] }
      : { level: null, meaning: "Not chosen yet" },
    "3_user": {
      discord_user_id: userId ?? null,
      username: s.username ?? null,
      display_name: s.display_name ?? null,
      profile_url: userId && SNOWFLAKE.test(userId) ? `https://discord.com/users/${userId}` : null,
      account_created_at: snowflakeTime(userId) ?? null,
      ip_address: s.ip ?? null,
      ip_address_time: s.ip ? d.time : null,
      user_agent: s.user_agent ?? null,
      billing: extra.billingError ? null : (billing ?? null),
    },
    "4_content": {
      description: item.incomplete
        ? `Not known: ${item.incomplete}`
        : item.intake
        ? item.content.stored
          ? `Quark's stored copy of the reported file, kept without being viewed. Reported to Quark via ${item.intake.route}: ${item.intake.summary ?? ""}`
          : `Reported to Quark via ${item.intake.route}: ${item.intake.summary ?? ""}. Quark holds no copy of the file.`
        : "Image file matched against known material by perceptual hash. Not viewed by Quark.",
      file_type: item.content.type ?? null,
      file_name: item.content.name ?? null,
      size_bytes: item.content.bytes,
      sha256: item.content.sha256,
      exif: extra.exif ?? null,
      held: item.content.stored
        ? "Kept encrypted in Quark's restricted store, and sent with this report straight from it."
        : "Not held by Quark.",
    },
    "5_how_detected": {
      method: item.incomplete
        ? `Not known: ${item.incomplete}`
        : item.intake
        ? `Reported to Quark (${item.intake.route}${item.intake.reporter ? `, by ${item.intake.reporter}` : ""}${item.intake.reference ? `, their reference ${item.intake.reference}` : ""}). Not matched by Quark's image check.`
        : "PDQ perceptual hash computed by Quark and matched by Project Arachnid Shield (Canadian Centre for Child Protection). Only the hash was sent.",
      provider: d.provider,
      classification: d.category,
      match_type: d.match_type,
      matched_entry: d.reference ?? null,
      match_response: d.match_details ?? null,
      pdq_hash_hex: Buffer.from(d.pdq, "base64").toString("hex"),
      pdq_hash_base64: d.pdq,
      frame: d.frame ?? 0,
      frames: d.frames ?? null,
      all_frame_hashes_base64: d.hashes ?? [d.pdq],
    },
    "6_when_and_where": {
      posted_or_uploaded_at: d.time,
      detected_at: item.detected_at,
      where: item.incomplete
        ? `Not known: ${item.incomplete}`
        : item.intake
        ? guildId
          ? "In a Discord server that uses Quark, as reported to Quark"
          : "As reported to Quark"
        : d.stage === "upload"
          ? `Upload to the quark.bot dashboard${s.route ? ` (${s.route})` : ""}`
          : asset
            ? `${asset.is} in a Discord server, stored by Quark for its logs`
          : d.stage === "store"
            ? "Attachment posted in a Discord server, checked when Quark stored it for its logs"
            : "Attachment stored by Quark, checked before Quark re-posted it in a log",
      url: item.intake
        ? messageUrl(guildId, channelId, s.message_id)
        : d.stage === "upload"
          ? uploadUrl(s.route)
          : messageUrl(guildId, channelId, s.message_id),
      discord_server_id: guildId ?? null,
      discord_server_name: s.guild_name ?? null,
      discord_channel_id: channelId ?? null,
      discord_message_id: s.message_id ?? null,
      discord_attachment_id: asset ? null : (s.attachment_id ?? d.attachment_id ?? null),
      ...(asset ? { asset: { belongs_to: asset.belongs_to, image_hash: asset.image_hash } } : {}),
    },
    "7_relevant_data_two_weeks": {
      at_match: atMatch,
      at_match_error: late
        ? (lateError ?? null)
        : (item.relevant_data_error ?? null),
      added_since: parts,
    },
    "8_previous_reports": {
      relates_to_previous_report: previous.length > 0,
      reports: previous,
    },
    not_available: notAvailable,
    quarantine_id: item.id,
    report: item.report ?? null,
  };
}

/**
 * The store from the environment, or undefined when it is not configured.
 *
 *   QUARANTINE_BUCKET                 the private bucket
 *   QUARANTINE_KEY                    32 bytes, hex or base64; nothing else uses it
 *   QUARANTINE_S3_URL                 endpoint, else S3_URI
 *   QUARANTINE_S3_REGION              else S3_REGION, else "garage"
 *   QUARANTINE_S3_ACCESS_KEY_ID       else S3_ACCESS_KEY_ID
 *   QUARANTINE_S3_SECRET_ACCESS_KEY   else S3_ACCESS_KEY_SECRET
 *
 * A key for this bucket alone is the intent; the fallbacks exist so a bot pod
 * that already has S3 credentials can be pointed at the bucket while that key
 * is made.
 */
export function quarantineFromEnv(
  env: NodeJS.ProcessEnv = process.env,
): Quarantine | undefined {
  const bucket = env.QUARANTINE_BUCKET;
  const rawKey = env.QUARANTINE_KEY;
  const endpoint = env.QUARANTINE_S3_URL || env.S3_URI;
  const accessKeyId = env.QUARANTINE_S3_ACCESS_KEY_ID || env.S3_ACCESS_KEY_ID;
  const secretAccessKey =
    env.QUARANTINE_S3_SECRET_ACCESS_KEY || env.S3_ACCESS_KEY_SECRET;
  if (!bucket || !rawKey || !endpoint || !accessKeyId || !secretAccessKey)
    return undefined;
  let key: Buffer;
  try {
    key = parseKey(rawKey);
  } catch (error) {
    console.error(`[FILE SCAN] QUARANTINE OFF: ${(error as Error).message}`);
    return undefined;
  }
  return new Quarantine({
    client: new S3Client({
      endpoint,
      region: env.QUARANTINE_S3_REGION || env.S3_REGION || "garage",
      forcePathStyle: true,
      credentials: { accessKeyId, secretAccessKey },
      // A store that does not answer is a failed write, which is tried again.
      requestHandler: new NodeHttpHandler({
        connectionTimeout: 10_000,
        socketTimeout: 60_000,
      }),
    }),
    bucket,
    key,
  });
}
/**
 * One `uploadedFile` entry per attached file, in the same order, with the
 * attached file's name as `originalFilename`, as in the NCA's sample payload.
 * The reported file's entry is the one `ncaPayload` built; quark-report.json
 * gets its own.
 */
function listFiles(payload: Record<string, unknown>, files: { name: string; bytes: Buffer }[], now: Date) {
  const info = (payload as { reportedInformation: { uploadedFiles: { uploadedFile: Record<string, unknown>[] } } })
    .reportedInformation.uploadedFiles;
  const built = info.uploadedFile;
  info.uploadedFile = files.map((file, i) => {
    const sha256 = createHash("sha256").update(file.bytes).digest("hex");
    if (file.name !== "quark-report.json" && built[i]) return { ...built[i], originalFilename: file.name };
    return {
      originalFilename: file.name,
      uploadedDateTime: now.toISOString().slice(0, 19),
      ipAddress: "Data not held",
      potentialMeme: false,
      links: { link: [{ href: "Data not held", rel: "URL of content" }] },
      originalFileHashes: { originalFileHash: [{ value: `SHA-256: ${sha256}` }] },
      sourceInformation: { sourceCapture: [{ captureType: "IP address", value: "", eventName: "LOGIN", dateTime: "" }] },
      additionalInformation: [
        { value: "Not reported content: Quark's record of everything it holds that relates to this report, as JSON." },
      ],
    };
  });
}

function statusOf(record: NcaApiKeyRecord): NcaApiKeyStatus {
  return {
    set_at: record.set_at,
    set_by: record.set_by,
    expires_at: record.expires_at,
    last4: record.api_key.slice(-4),
  };
}

export * from "./nca.js";
