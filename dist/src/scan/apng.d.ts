import type { Sharp, SharpOptions } from "sharp";
type SharpFactory = (input: Buffer, options?: SharpOptions) => Sharp;
interface Frame {
    width: number;
    height: number;
    x: number;
    y: number;
    /** After it is shown: 0 stays, 1 its area is cleared, 2 its area is as before. */
    dispose: number;
    /** 0 replaces what is under it, 1 is laid over it. */
    blend: number;
    data: Buffer[];
}
export interface Apng {
    width: number;
    height: number;
    /** The still picture is the first frame, not one of its own. */
    stillIsFrame: boolean;
    frames: Frame[];
    /** Pictures in the file, the still one included. */
    total: number;
    header: Buffer;
    shared: Buffer[];
    /** Transparency is possible, so a frame can show what is under it. */
    alpha: boolean;
}
/**
 * The frames of a PNG, or undefined when it is an ordinary one. Throws when it
 * has too many chunks to look through.
 */
export declare function readApng(image: Buffer): Apng | undefined;
/**
 * The canvas (red, green, blue, alpha) after each frame, in order; valid until
 * the next one is asked for. One that cannot be read in full comes with the
 * `error` and what could be read of it, and the ones after it still come. Ends
 * before the last frame when the frames together have more than `maxPixels`.
 */
export declare function composeApng(sharp: SharpFactory, apng: Apng, maxPixels: number): AsyncGenerator<{
    canvas: Buffer;
    error?: Error;
}>;
export {};
