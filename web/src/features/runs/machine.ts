/** What went wrong with a machine, by `failure_class`. */
export const MACHINE: Record<string, string> = {
  worker_lost: "The worker was lost while the job ran.",
  lease_expired: "The worker stopped answering while the job ran.",
  reconciled: "The worker came back without the job.",
  preparation: "The job could not be set up: its checkout, image or container.",
  runtime: "The container or virtual machine failed.",
  publication: "What the job made could not be stored.",
  queue_timeout: "No worker took the job in time.",
};
