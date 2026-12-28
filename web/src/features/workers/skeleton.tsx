import { TableSkeleton } from "@/components/table/skeleton";
import { Skeleton } from "@/components/ui/skeleton";

export const WorkersSkeleton = () => (
  <>
    <div aria-hidden="true" className="px-(--gutter) pt-6 pb-4">
      <Skeleton className="h-6 w-80 max-w-full" />
      <Skeleton className="mt-2 h-4 w-96 max-w-full" />
    </div>
    <TableSkeleton label="Reading the workers" rows={6} />
  </>
);
