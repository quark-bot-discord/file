const totals = new Map();
const listeners = new Set();
function tell(listener, ...count) {
    try {
        listener(...count);
    }
    catch (error) {
        console.error("[FILE SCAN] a count could not be exported", error);
    }
}
export function count(name, labels) {
    const key = JSON.stringify([name, labels]);
    const total = totals.get(key) ?? { name, labels, value: 0 };
    total.value++;
    totals.set(key, total);
    for (const listener of listeners)
        tell(listener, name, labels, 1);
}
/** Every count so far. */
export const scanCounts = () => [...totals.values()].map((total) => ({ ...total }));
/**
 * Called with each count from now on, and at once with those already made
 * (the check starts before most hosts have their metrics ready). Returns a
 * function that stops it.
 */
export function onScanCount(listener) {
    for (const { name, labels, value } of totals.values())
        tell(listener, name, labels, value);
    listeners.add(listener);
    return () => void listeners.delete(listener);
}
//# sourceMappingURL=counts.js.map