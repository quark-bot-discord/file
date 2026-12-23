/**
 * What the image check did, as counts since the process started, for the host
 * to export under its own metrics (`onScanCount`). Every label comes from a
 * short fixed list: never an id, a hash or anything about a person.
 *
 *   checks     stage, result, reason   one per image looked at
 *   unchecked  stage, outcome, reason  one per file that went on, or was held
 *                                      back, with no check of it this time
 *   partly     stage                   clear, on some of its many frames
 *   matches    stage, source, category, repeat
 *   evidence   result                  kept | waiting | lost | no_quarantine
 *   alerts     result                  delivered | failed | no_webhook
 *   notes      result                  written | failed: what the check of a
 *                                      stored asset found, for the next use
 *   off        reason                  the process started with no check
 */
export type ScanCountName = "checks" | "unchecked" | "partly" | "matches" | "evidence" | "alerts" | "notes" | "off";
export type ScanCountListener = (name: ScanCountName, labels: Record<string, string>, value: number) => void;
export declare function count(name: ScanCountName, labels: Record<string, string>): void;
/** Every count so far. */
export declare const scanCounts: () => {
    name: ScanCountName;
    labels: Record<string, string>;
    value: number;
}[];
/**
 * Called with each count from now on, and at once with those already made
 * (the check starts before most hosts have their metrics ready). Returns a
 * function that stops it.
 */
export declare function onScanCount(listener: ScanCountListener): () => void;
