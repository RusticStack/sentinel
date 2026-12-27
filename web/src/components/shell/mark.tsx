/** The mark is a run: three jobs on a time axis, the last one still going. */
export function Mark({ className = "size-4" }: { className?: string }) {
  return (
    <svg viewBox="0 0 16 16" aria-hidden="true" className={className}>
      <rect x="1" y="2.5" width="8" height="2.5" rx="0.75" fill="currentColor" />
      <rect x="4" y="6.75" width="8" height="2.5" rx="0.75" fill="currentColor" />
      <rect x="9" y="11" width="6" height="2.5" rx="0.75" className="fill-live" />
    </svg>
  );
}
