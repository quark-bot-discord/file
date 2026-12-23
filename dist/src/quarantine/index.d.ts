import type { Detection } from "../scan/scanner.js";
import { type NcaConfig, type NcaResult } from "./nca.js";
/** How long past its window a report waits for the channel's messages. */
export declare const CONTEXT_WAIT_MS: number;
/** reg 8: content, report, basis and relevant data. */
export declare const RETENTION_DAYS = 365;
/** reg 8: the report reference. */
export declare const REFERENCE_RETENTION_DAYS: number;
/** The report register: six years from a case's last change. */
export declare const REGISTER_RETENTION_DAYS: number;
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
export declare const PRIORITIES: readonly ["immediate_risk", "serious_harm", "other"];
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
    priority?: {
        level: Priority;
        set_by: string;
        set_at: string;
    };
    /** Kept past its time: a law-enforcement request. Cleared to let it expire. */
    hold?: {
        reason: string;
        set_by: string;
        set_at: string;
    };
    report?: {
        reference: string;
        reported_at: string;
        recorded_by: string;
        recorded_at: string;
        /** Set when it went through the API: the NCA's own ids. */
        via_api?: {
            referral_id: string;
            report_id?: number;
        };
        /** Sent without the file (e.g. the NCA's service refused its bytes), and why. */
        file_not_sent?: string;
        /**
         * The NCA said the report's media did not all upload (their email "Some
         * media files have not uploaded"). Cleared by a supplementary report.
         */
        media_missing?: {
            note: string;
            set_by: string;
            set_at: string;
        };
        /** The other matches of the uploader that went with it. */
        included?: string[];
    };
    /**
     * Sent to the NCA as other relevant information (reg. 6(4)(d)) with the
     * report on another item from the same uploader: a `harmful-abusive-material`
     * match attached to a `csam` report. Kept a year from that report.
     */
    included_in?: {
        item: string;
        reference: string;
        at: string;
    };
    /**
     * The channel's messages from 15 minutes before to 15 minutes after the
     * match (all users; extended while further matches follow in the same
     * channel), added by the bot as the `channel-context` part once the window
     * closes. The report waits for it, up to 10 minutes past `pending_until`.
     */
    channel_context?: {
        pending_until: string;
        done_at?: string;
        messages?: number;
    };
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
        paused?: {
            reason: string;
            set_by: string;
            set_at: string;
        };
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
        sending_supplement?: {
            reason: string;
            has_file: boolean;
        };
        /**
         * The last failure. `permanent`: not tried again automatically, because
         * the NCA refused it or because it may have been received (`uncertain`).
         */
        error?: {
            message: string;
            permanent: boolean;
            uncertain?: boolean;
            local?: boolean;
            at: string;
        };
        /**
         * The item whose report covers this file (same attachment). Kept as an
         * object of its own, `items/<id>/covered-by`, and filled in when read.
         */
        covered_by?: string;
    };
}
/** Routes a report can come to Quark by, other than the image check. */
export declare const INTAKE_ROUTES: readonly ["email", "legal_report_form", "support_server", "discord", "police", "regulator", "other_org"];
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
    action: "write" | "list" | "read" | "export_fields" | "export_content" | "record_report" | "correct_reference" | "clear_nca_failure" | "set_priority" | "set_hold" | "add_relevant_data" | "expire" | "expire_reference" | "intake" | "submit_nca" | "submit_nca_failed" | "submit_nca_supplementary" | "mark_media_missing" | "include_in_report" | "set_auto_report" | "delete_unreported" | "set_nca_api_key" | "check_nca" | "mark_covered" | "write_register" | "expire_register";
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
export declare class QuarantineNotFound extends Error {
}
/** The object is there and was read, but it cannot be opened or parsed. */
export declare class QuarantineUnreadable extends Error {
    /** When the object was written, if the store said so. */
    readonly written?: Date | undefined;
    constructor(message: string, 
    /** When the object was written, if the store said so. */
    written?: Date | undefined);
}
/** The reference of a report that is known to be there, and no more. */
export declare const UNKNOWN_REFERENCE = "unknown (recorded with another key)";
/** Seal bytes under the key, bound to the object name. */
export declare function seal(key: Buffer, name: string, plain: Buffer): Buffer;
/** Open what `seal` made. Throws if the key, the name or a byte is wrong. */
export declare function unseal(key: Buffer, name: string, sealed: Buffer): Buffer;
/** A 32-byte key from base64 or hex, or an error saying what is wrong. */
export declare function parseKey(raw: string): Buffer;
export declare class Quarantine {
    private client;
    private bucket;
    private key;
    private now;
    constructor({ client, bucket, key, now, }: {
        client: ObjectClient;
        bucket: string;
        /** 32 bytes. */
        key: Buffer;
        now?: () => Date;
    });
    private putSealed;
    private getSealed;
    private getJson;
    private remove;
    private listNames;
    private listObjects;
    /** Append to the access log. A failure here fails the access. */
    logAccess(entry: Omit<AccessEntry, "time">): Promise<void>;
    /**
     * Append to the access log after a change that has been made. A failure must
     * not make the caller believe that the change was not: it goes to the
     * ordinary log, which then has the entry's place.
     */
    private logDone;
    /** The access log, newest first, up to `limit` entries. */
    accessLog(actor: string, limit?: number): Promise<AccessEntry[]>;
    /**
     * Store a new NCA API key, replacing the old one. Logged, without the key.
     */
    setNcaApiKey(apiKey: string, expiresAt: Date, actor: string): Promise<NcaApiKeyStatus>;
    /** The stored key, for sending reports. Null if none was entered. */
    ncaApiKey(): Promise<NcaApiKeyRecord | null>;
    /** When and by whom the key was set, its expiry and last four characters. */
    ncaApiKeyStatus(): Promise<NcaApiKeyStatus | null>;
    /**
     * Note that the reminder for `days` before expiry was sent, so it is sent
     * once. False if the key changed since `setAt` or it was already sent.
     */
    markNcaKeyReminder(setAt: string, days: number): Promise<boolean>;
    /** The id for an item that is about to be put. */
    newId(): string;
    /**
     * Keep a matched file and its data. Resolves with the item's id once the
     * file and its record are written.
     */
    put(input: PutInput): Promise<string>;
    private readRecord;
    /** A record with what is kept beside it, where the record does not say so. */
    private withBeside;
    /**
     * The report a person recorded beside the record. One that another key
     * sealed is a report all the same: the item is not sent again.
     */
    private reportBeside;
    private keptReference;
    private holdBeside;
    private readRecordAlone;
    /**
     * What is known of an item whose record cannot be opened: what is kept
     * beside it, and the kept reference of its report.
     */
    private unreadableRecord;
    /**
     * Whether an item was put on hold and not released since, by the access log.
     * That log is not sealed. It is long, so only entries that have the size of
     * one about a hold are read.
     */
    private isHeldInLog;
    private readAccess;
    /** Records whose own mark that they went with a report is missing. */
    private unmarked;
    private items;
    /**
     * Every record, newest first. In place of one that was never written (after
     * a day: it may still come) or cannot be opened there is a blank that says
     * so, without reading the file. A store that does not answer is an error: an
     * item that is only missing from this list must not change what is done
     * with the others.
     */
    private allRecords;
    /**
     * Every item, newest first, without the relevant data or the file. One whose
     * record was never written is there with `incomplete` set, one whose record
     * cannot be opened with `unreadable` set.
     */
    list(actor: string): Promise<QuarantineSummary[]>;
    /** One item's record, with its relevant data and the report as submitted. Not the file. */
    get(id: string, actor: string): Promise<QuarantineItem>;
    private readItem;
    /**
     * A part of an item, or undefined when it can never be opened: one damaged
     * part must not stop a report, or the record that one was made.
     */
    private openable;
    /**
     * Add relevant data to an item after the match, under a name: the website
     * adds what it holds (archive rows, cases, tickets) to a bot's match.
     */
    addRelevantData(id: string, part: string, data: unknown, actor: string): Promise<void>;
    /**
     * The bot will add the channel's messages around this match once its
     * window closes at `until` (moved later while further matches follow).
     * Until then, and 10 minutes after, it is not reported automatically.
     */
    expectChannelContext(id: string, until: string, actor: string): Promise<void>;
    /** How urgent the report is. */
    setPriority(id: string, level: Priority, actor: string): Promise<QuarantineRecord>;
    /**
     * Keep an item (and its report reference) past its time for a
     * law-enforcement request, with the reason; `null` lifts the hold and the
     * item expires at its usual time.
     */
    setHold(id: string, reason: string | null, actor: string): Promise<QuarantineRecord>;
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
    deleteUnreported(id: string, reason: string, actor: string): Promise<void>;
    /**
     * The items that cannot be opened and could be the csam copy of this one.
     * What the register says of an item was written while its record opened, and
     * which file it is about does not change: it can rule one out.
     */
    private unknownTwins;
    private writeRecord;
    /**
     * The fields a report needs (Schedule 1, "where available"), as one
     * object. Logged as an export.
     */
    reportFields(id: string, actor: string, app?: AppReportData): Promise<{
        "1_reporting_service": {
            name: string;
            description: string;
        };
        "2_priority": {
            level: "immediate_risk" | "serious_harm" | "other";
            meaning: string;
        } | {
            level: null;
            meaning: string;
        };
        "3_user": {
            discord_user_id: string | null;
            username: string | null;
            display_name: string | null;
            profile_url: string | null;
            account_created_at: string | null;
            ip_address: string | null;
            ip_address_time: string | null;
            user_agent: string | null;
            billing: BillingRecord[] | null;
        };
        "4_content": {
            description: string;
            file_type: string | null;
            file_name: string | null;
            size_bytes: number;
            sha256: string;
            exif: ExifResult | null;
            held: string;
        };
        "5_how_detected": {
            method: string;
            provider: string;
            classification: string;
            match_type: string | null;
            matched_entry: string | null;
            match_response: {} | null;
            pdq_hash_hex: string;
            pdq_hash_base64: string;
            frame: number;
            frames: {
                total: number;
                checked: number;
            } | null;
            all_frame_hashes_base64: string[];
        };
        "6_when_and_where": {
            asset?: {
                belongs_to: string | null;
                image_hash: string | null;
            } | undefined;
            posted_or_uploaded_at: string;
            detected_at: string;
            where: string;
            url: string | null;
            discord_server_id: string;
            discord_server_name: string | null;
            discord_channel_id: string | null;
            discord_message_id: string | null;
            discord_attachment_id: string | null;
        };
        "7_relevant_data_two_weeks": {
            at_match: {} | null;
            at_match_error: string | null;
            added_since: {
                [x: string]: unknown;
            };
        };
        "8_previous_reports": {
            relates_to_previous_report: boolean;
            reports: PreviousReport[];
        };
        not_available: string[];
        quarantine_id: string;
        report: {
            reference: string;
            reported_at: string;
            recorded_by: string;
            recorded_at: string;
            /** Set when it went through the API: the NCA's own ids. */
            via_api?: {
                referral_id: string;
                report_id?: number;
            };
            /** Sent without the file (e.g. the NCA's service refused its bytes), and why. */
            file_not_sent?: string;
            /**
             * The NCA said the report's media did not all upload (their email "Some
             * media files have not uploaded"). Cleared by a supplementary report.
             */
            media_missing?: {
                note: string;
                set_by: string;
                set_at: string;
            };
            /** The other matches of the uploader that went with it. */
            included?: string[];
        } | null;
    }>;
    /**
     * Everything the report's fields are made from that is not in the record:
     * earlier reports about the same user or image, and the file's EXIF.
     */
    private fieldsFor;
    /**
     * Reports already sent that this one relates to (Schedule 1: "whether it
     * relates to a previous report"): the same Discord user, the same image
     * by its PDQ hash, or the same server within two weeks either side (one
     * incident in one server, reported per file). Read from the kept references, which outlive their
     * items. References made before `user_id` was kept match by image only,
     * unless their item is still here to say who it was about.
     */
    previousReports(item: QuarantineRecord): Promise<PreviousReport[]>;
    /**
     * Stop (reason) or allow (null) automatic reporting of one item. A report
     * an admin submits by hand is not affected.
     */
    setAutoReport(id: string, pausedReason: string | null, actor: string): Promise<QuarantineRecord>;
    /**
     * Why an item is not reported automatically, or null when it should be.
     * `others` are the other items, to find one that already covers the same
     * file: the same attachment matched when stored and again before re-upload,
     * or copied by more than one bot (a server with both main and Pro). The
     * earliest is reported; ties go to the lower id.
     */
    autoReportBlocker(record: QuarantineSummary, others?: QuarantineSummary[]): string | null;
    /**
     * The item whose report covers this one: the earliest of the same
     * attachment. One that is itself not reported covers nothing. What was noted
     * once (`covered-by`, only for one that was reported) holds also when that
     * item's record cannot be opened any more, or when its time is over.
     */
    private coveredBy;
    /**
     * The csam item of the same attachment, for an item of another category: the
     * same file, classified twice. That file is CSEA content whatever this item
     * says, so this one is not cleared as if it were not. Its id: once reported,
     * it counts also when its own time is over.
     */
    csamTwin(record: QuarantineSummary, others: QuarantineSummary[]): string | undefined;
    private csamItemOf;
    /**
     * Notes for each item which report covers it, when that is first seen, so
     * that it holds if the reported item is damaged or deleted later (the copy
     * may be a later one, and is kept longer). In an object of its own: the
     * item's record may be changed by somebody at this moment.
     */
    private noteCovered;
    /** Marks a match that went with a report, when that failed at the time. */
    private noteIncluded;
    private coverOf;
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
    private whyNoMedia;
    private mediaFor;
    /**
     * The same uploader's other matches to attach to a `csam` report as other
     * relevant information (reg. 6(4)(d)): unreported `harmful-abusive-material`
     * matches with a stored file, not already sent with a report. Only for a
     * match found by the image check (not a report recorded by hand), and not
     * the reported file itself, kept earlier in the other category.
     */
    relatedMatches(record: QuarantineSummary, all: QuarantineSummary[]): QuarantineSummary[];
    /** The files for one report, the payload adjusted to list them, and lines to add. */
    private build;
    /** Mark matches as sent with a report: kept a year from it, never cleared. */
    private markIncluded;
    /**
     * Changes what an item says about its reporting. Read again just before, so
     * that a hold or a priority set in the meantime stays.
     */
    private editNca;
    /**
     * Says on the item that a report is about to go out, before it does. Should
     * this process end, or the store fail, before the result is written, the
     * next round knows that the NCA may have it.
     */
    private startSending;
    /**
     * Keeps a failure on the item, and says whether it could. Never throws: the
     * failure itself is what counts.
     */
    private noteFailure;
    /**
     * A report that was being sent when the process ended, or whose result could
     * not be written, becomes a failure that a person has to settle. True when
     * that was written now, so that somebody is told once.
     */
    noteUnknownResult(id: string, actor: string): Promise<boolean>;
    /** Whether a report whose sending began then may still be under way. */
    private mayBeSending;
    private refuseWhileSending;
    /**
     * Nobody sends an item while a report of it is under way, and without a
     * person it is not sent again: the last time it may have reached the NCA.
     */
    private refuseUnknownResult;
    /**
     * What is written once the NCA has a report. A failure here must name the
     * reference, and must not lead to the report being sent again.
     */
    private recordSent;
    /**
     * Report one item to the NCA. `withoutFile`: send an initial report without
     * the file, giving the reason (SI 2026/268 reg. 6(5)); the file follows in
     * a supplementary report.
     */
    submitToNca(id: string, actor: string, config: NcaConfig, app?: AppReportData, { withoutFile }?: {
        withoutFile?: string;
    }): Promise<{
        record: QuarantineRecord;
        result: NcaResult;
    }>;
    /**
     * Record that the NCA said the media of an item's report did not all upload
     * (their email names the reference). The item then shows a supplementary
     * report is needed.
     */
    markMediaMissing(id: string, note: string, actor: string): Promise<QuarantineRecord>;
    /**
     * A supplementary report (SI 2026/268 reg. 6(5)): the same report again
     * with the file, naming the earlier reference, for a report sent without
     * the file or whose media the NCA did not receive. Keeps the item a year
     * from this report, and the new reference with the old. Not while the
     * earlier reference is unknown: a person records it first.
     */
    submitSupplementary(id: string, actor: string, config: NcaConfig, app?: AppReportData, { chatDocument: chatOnly }?: {
        chatDocument?: boolean;
    }): Promise<{
        record: QuarantineRecord;
        result: NcaResult;
    }>;
    /**
     * Adds a supplementary report to an item: its reference is kept five years
     * with that of the first report, which stays as it is. The record comes
     * first, as it is what keeps the report from being sent again. One that a
     * person recorded while it was being sent is the same report, and gets what
     * the sender knows of it.
     */
    private keepSupplementary;
    /**
     * The reference of a further report, for an item that has one: a person
     * found it on the portal, or made it there. It never takes the place of the
     * first.
     */
    private recordFurther;
    /**
     * Keeps a report for an item whose record cannot be opened: beside the
     * record, which is not touched. Once: a second one would hide the first.
     */
    private recordBeside;
    private putSubmitted;
    /**
     * Corrects a reference that a person mistyped, everywhere it is kept. The
     * old one stays in the access log, which is written first. One that the
     * NCA's own answer gave is not mistyped, and an unknown one is recorded with
     * `recordReport`.
     */
    correctReference(id: string, { from, to }: {
        from: string;
        to: string;
    }, actor: string): Promise<QuarantineRecord>;
    /**
     * Record the NCA's reference for a submitted report. The item is then kept
     * at least a year from the report date, and the reference five years. For an
     * item that has a report, this is a supplementary one: the first stays.
     */
    recordReport(id: string, { reference, reportedAt, submitted, viaApi, fileNotSent, isFileSent, }: {
        reference: string;
        reportedAt: string;
        /** The report as submitted; the fields as they stand when not given. */
        submitted?: unknown;
        viaApi?: {
            referral_id: string;
            report_id?: number;
        };
        /** Why it was sent without the file, if so. */
        fileNotSent?: string;
        /**
         * For a supplementary report: whether the file went with it that the
         * first one lacked. When not given, what its sending says, or no.
         */
        isFileSent?: boolean;
    }, actor: string): Promise<QuarantineRecord>;
    /** Report references still kept, including those whose item has gone. */
    references(actor: string): Promise<QuarantineReference[]>;
    /** Write (or replace) one case in the report register. */
    putRegister(entry: RegisterEntry, actor: string): Promise<void>;
    /** Every case in the report register, oldest first. */
    register(actor: string): Promise<RegisterEntry[]>;
    private registerEntries;
    /**
     * Delete what has passed its time: items a year after detection (or after
     * the report, if later), references five years after the report, and access
     * log entries five years old. Run daily by the bots. Each deletion is
     * logged. What cannot be read is kept, since it may be on hold or reported,
     * logged as an error and counted in `failed`; the others are still swept.
     */
    sweep(actor?: string): Promise<{
        items: number;
        references: number;
        accessEntries: number;
        failed: number;
    }>;
}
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
export type ExifResult = {
    tags: Record<string, unknown> | null;
    raw_base64: string | null;
} | {
    error: string;
};
/**
 * The file's EXIF (Schedule 1: "linked exif data"): readable tags, GPS
 * included, and the raw block so nothing is lost in reading it. Discord
 * strips some of it from uploads, so `tags: null` is a normal answer.
 */
export declare function exifOf(content: Buffer): Promise<ExifResult>;
/**
 * The report's fields from an item: Schedule 1, "where available", in the
 * order the report is made (reporter, urgency, the user, the content and how
 * it was found, where and when, the relevant data). What Quark does not hold
 * is named under `not_available` rather than left out silently.
 *
 * `extra` is what is not in the record: earlier reports and the EXIF (read
 * by the store), and billing records (from the app, which holds them).
 */
export declare function reportFieldsOf(item: QuarantineRecord | QuarantineItem, extra?: AppReportData & {
    previousReports?: PreviousReport[];
    exif?: ExifResult;
}): {
    "1_reporting_service": {
        name: string;
        description: string;
    };
    "2_priority": {
        level: "immediate_risk" | "serious_harm" | "other";
        meaning: string;
    } | {
        level: null;
        meaning: string;
    };
    "3_user": {
        discord_user_id: string | null;
        username: string | null;
        display_name: string | null;
        profile_url: string | null;
        account_created_at: string | null;
        ip_address: string | null;
        ip_address_time: string | null;
        user_agent: string | null;
        billing: BillingRecord[] | null;
    };
    "4_content": {
        description: string;
        file_type: string | null;
        file_name: string | null;
        size_bytes: number;
        sha256: string;
        exif: ExifResult | null;
        held: string;
    };
    "5_how_detected": {
        method: string;
        provider: string;
        classification: string;
        match_type: string | null;
        matched_entry: string | null;
        match_response: {} | null;
        pdq_hash_hex: string;
        pdq_hash_base64: string;
        frame: number;
        frames: {
            total: number;
            checked: number;
        } | null;
        all_frame_hashes_base64: string[];
    };
    "6_when_and_where": {
        asset?: {
            belongs_to: string | null;
            image_hash: string | null;
        } | undefined;
        posted_or_uploaded_at: string;
        detected_at: string;
        where: string;
        url: string | null;
        discord_server_id: string;
        discord_server_name: string | null;
        discord_channel_id: string | null;
        discord_message_id: string | null;
        discord_attachment_id: string | null;
    };
    "7_relevant_data_two_weeks": {
        at_match: {} | null;
        at_match_error: string | null;
        added_since: {
            [x: string]: unknown;
        };
    };
    "8_previous_reports": {
        relates_to_previous_report: boolean;
        reports: PreviousReport[];
    };
    not_available: string[];
    quarantine_id: string;
    report: {
        reference: string;
        reported_at: string;
        recorded_by: string;
        recorded_at: string;
        /** Set when it went through the API: the NCA's own ids. */
        via_api?: {
            referral_id: string;
            report_id?: number;
        };
        /** Sent without the file (e.g. the NCA's service refused its bytes), and why. */
        file_not_sent?: string;
        /**
         * The NCA said the report's media did not all upload (their email "Some
         * media files have not uploaded"). Cleared by a supplementary report.
         */
        media_missing?: {
            note: string;
            set_by: string;
            set_at: string;
        };
        /** The other matches of the uploader that went with it. */
        included?: string[];
    } | null;
};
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
export declare function quarantineFromEnv(env?: NodeJS.ProcessEnv): Quarantine | undefined;
export * from "./nca.js";
