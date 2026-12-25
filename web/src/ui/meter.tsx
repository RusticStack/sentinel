"use client";
// Because of its SVG: see `state.tsx`.
/** A share of a whole as a bar, beside words that say the same. Its size is an attribute, so it needs no style. */
export function Meter({ value, of, label, tone = "text-ink" }: { value: number; of: number; label: string; tone?: string }) {
  const share = of > 0 ? Math.min(100, (100 * value) / of) : 0;
  return (
    <div>
      <p>{label}</p>
      <svg className="mt-1 block h-1.5 w-full max-w-48 rounded-control bg-raised" aria-hidden="true">
        <rect width={`${value > 0 ? Math.max(1.5, share).toFixed(1) : 0}%`} height="100%" fill="currentColor" className={tone} />
      </svg>
    </div>
  );
}
