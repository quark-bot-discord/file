/**
 * What `work` gives, or an error when that takes longer than `ms`. The work
 * itself is not stopped: `onLate` can do that.
 */
export async function within<T>(
  ms: number,
  what: string,
  work: Promise<T>,
  onLate?: (error: Error) => void,
): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  const late = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      const error = new Error(`${what} took longer than ${ms / 1000} s`);
      onLate?.(error);
      reject(error);
    }, ms);
  });
  try {
    return await Promise.race([work, late]);
  } finally {
    clearTimeout(timer);
    // It may still fail when nobody waits for it any more.
    work.catch(() => {});
  }
}
