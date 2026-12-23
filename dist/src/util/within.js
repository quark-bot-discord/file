/**
 * What `work` gives, or an error when that takes longer than `ms`. The work
 * itself is not stopped: `onLate` can do that.
 */
export async function within(ms, what, work, onLate) {
    let timer;
    const late = new Promise((_, reject) => {
        timer = setTimeout(() => {
            const error = new Error(`${what} took longer than ${ms / 1000} s`);
            onLate?.(error);
            reject(error);
        }, ms);
    });
    try {
        return await Promise.race([work, late]);
    }
    finally {
        clearTimeout(timer);
        // It may still fail when nobody waits for it any more.
        work.catch(() => { });
    }
}
//# sourceMappingURL=within.js.map