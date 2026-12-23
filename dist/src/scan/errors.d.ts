/** sharp or the hash worker could not be loaded: no image can be hashed at all. */
export declare class HasherUnavailable extends Error {
}
/** Reading the image would take more memory or time than one check is allowed. */
export declare class TooManyPixels extends Error {
}
