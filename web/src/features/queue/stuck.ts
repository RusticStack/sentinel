/** The reasons that waiting alone will not end: somebody has to change something. Apart from their words, because every page counts them. */
const STUCK = ["no_matching_worker", "disk_short", "worker_offline", "arch_mismatch", "label_missing", "runtime_missing", "policy"];

export const isStuck = (code: string) => STUCK.includes(code);
