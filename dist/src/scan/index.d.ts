import { Scanner } from "./scanner.js";
import type { Quarantine } from "../quarantine/index.js";
export { ArachnidShieldMatcher } from "./arachnid.js";
export { Scanner } from "./scanner.js";
export type { Detection, DetectionEvidence, FrameMatch, Match, Matcher, Verdict, } from "./scanner.js";
export { onScanCount, scanCounts } from "./counts.js";
export type { ScanCountListener, ScanCountName } from "./counts.js";
export { FileWithheld } from "./withheld.js";
export type { ScanStage, WithheldReason } from "./withheld.js";
export { DEFAULT_MAX_FRAMES, framesToHash, HasherUnavailable, pdqHash, pdqHashFrames, TooManyPixels, } from "./pdq.js";
export type { PdqFrames, PdqResult } from "./pdq.js";
/** True when the environment has Arachnid Shield credentials. */
export declare function scanCredentialsSet(env?: NodeJS.ProcessEnv): boolean;
/**
 * A scanner built from the environment, or undefined when no matcher is
 * configured (see below).
 *
 *   ARACHNID_SHIELD_USERNAME, ARACHNID_SHIELD_PASSWORD   of the service
 *   ARACHNID_SHIELD_URL          other address for the service, https (plain
 *                                http only for this machine)
 *   FILE_SCAN_ALERT_WEBHOOK      Discord webhook that receives each detection
 *   FILE_SCAN_FAIL_MODE          `closed` (default) or `open`, see Scanner
 *   FILE_SCAN_MAX_BYTES          largest image checked, in bytes, default 32 MiB
 *   FILE_SCAN_CONCURRENCY        images hashed at once, default 2
 *   FILE_SCAN_MAX_FRAMES         frames of an animation checked, default 32
 *   QUARANTINE_*                 where matches are kept, see quarantineFromEnv
 *
 * With no credentials it logs `[FILE SCAN] NOT WORKING: no credentials` once
 * (when reading process.env), counts it (`off`) and returns undefined: a
 * caller that has no scanner must refuse images (FileStorage does, see
 * `scannerWithoutCredentials`). It also logs an error when there is no alert
 * webhook, or when the fail mode is open.
 */
export declare function scannerFromEnv(env?: NodeJS.ProcessEnv, { quarantine, app, }?: {
    quarantine?: Quarantine;
    /** Named in the start-up line, e.g. "serverlog" or "website". */
    app?: string;
}): Scanner | undefined;
/**
 * What FileStorage uses when there are no credentials: no image is marked as
 * clear and none is handed out. Only `FILE_SCAN_FAIL_MODE=open`, said out
 * loud, hands them out unchecked (local development, tests).
 */
export declare function scannerWithoutCredentials(env?: NodeJS.ProcessEnv): Scanner;
