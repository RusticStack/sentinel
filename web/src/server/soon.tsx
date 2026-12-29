import type { ReactNode } from "react";
import { Kept } from "@/components/page/kept";
import { late } from "./late";

/** Reads, and gives what is shown of it. A function rather than an element, whose reading nobody could wait for. */
export type Contents = () => Promise<Awaited<ReactNode>>;

/**
 * What `children` give, and `fallback` in its place if that takes long. Contents that are there in time go out with the
 * page: once a fallback has been painted, React shows what replaces it no sooner than 300 ms after that.
 */
export async function Soon({ fallback, children }: { fallback: ReactNode; children: Contents }) {
  const { now, later } = await late(children());
  return (
    <Kept fallback={fallback} later={later}>
      {now}
    </Kept>
  );
}
