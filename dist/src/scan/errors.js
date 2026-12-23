/** sharp or the hash worker could not be loaded: no image can be hashed at all. */
export class HasherUnavailable extends Error {
}
/** Reading the image would take more memory or time than one check is allowed. */
export class TooManyPixels extends Error {
}
//# sourceMappingURL=errors.js.map