export interface Pixels {
    data: Uint8Array;
    width: number;
    height: number;
    /** 1 (grey) or 3 (red, green, blue). */
    channels: number;
}
/** The program could not be started: no image can be hashed at all. */
export declare class PdqUnavailable extends Error {
}
/**
 * The same PDQ hash and quality as Meta's code, from a program (native/pdq.c)
 * that needs about a tenth of the time and no full-size buffers. The hash has
 * the most significant byte first, as Meta's tools print it.
 */
export declare function pdqOfPixels({ data, width, height, channels }: Pixels): {
    hash: Uint8Array;
    quality: number;
};
