/** What a repository may hold of each worker, in words. */
export const boundWords = (percent: number) => (percent >= 100 ? "all of each worker" : `${percent}% of each worker`);
