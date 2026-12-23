/**
 * What `work` gives, or an error when that takes longer than `ms`. The work
 * itself is not stopped: `onLate` can do that.
 */
export declare function within<T>(ms: number, what: string, work: Promise<T>, onLate?: (error: Error) => void): Promise<T>;
