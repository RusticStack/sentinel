/** The reasons that waiting alone will not end: somebody has to change something. */
const STUCK = ["no_worker", "no_matching_worker", "disk_short", "worker_offline", "arch_mismatch", "label_missing", "runtime_missing"];

export const isStuck = (code: string) => STUCK.includes(code);
