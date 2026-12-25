import type { RunDetails } from "@/api/aggregate";
import { bytes, words } from "@/lib/format";
import { Load } from "@/ui/load";

export function Caches({ jobs, onRetry }: { jobs: RunDetails["caches"]; onRetry: () => void }) {
  const shown = jobs.filter(({ caches }) => !caches.ok || (caches.value.present && caches.value.caches.length));
  if (!shown.length) return null;
  const failed = shown.find(({ caches }) => !caches.ok)?.caches;
  return (
    <section aria-labelledby="caches">
      <h2 id="caches" className="text-lead">
        Caches
      </h2>
      {failed ? (
        <div className="mt-3">
          <Load of={failed} what="some of the caches" onRetry={onRetry}>
            {() => null}
          </Load>
        </div>
      ) : null}
      <table className="mt-2 w-full max-w-3xl text-left">
        <thead className="text-small text-quiet">
          <tr className="border-b border-edge">
            <th scope="col" className="py-1.5 pr-4 font-semibold">Job</th>
            <th scope="col" className="py-1.5 pr-4 font-semibold">Cache</th>
            <th scope="col" className="py-1.5 pr-4 font-semibold">Result</th>
            <th scope="col" className="py-1.5 text-right font-semibold">Size</th>
          </tr>
        </thead>
        <tbody>
          {shown.flatMap(({ job, name, caches }) =>
            caches.ok && caches.value.present
              ? caches.value.caches.map((cache) => (
                  <tr key={`${job} ${cache.name}`} className="border-b border-line">
                    <td className="py-1.5 pr-4 break-words">{name}</td>
                    <td className="py-1.5 pr-4 break-words">{cache.name}</td>
                    <td className="py-1.5 pr-4">{words(cache.outcome)}</td>
                    <td className="py-1.5 text-right whitespace-nowrap">{bytes(cache.bytes)}</td>
                  </tr>
                ))
              : [],
          )}
        </tbody>
      </table>
    </section>
  );
}
