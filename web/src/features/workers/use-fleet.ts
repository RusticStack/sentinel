"use client";
import { useRef, useState } from "react";
import type { Hosts, Pools } from "@/api/administration";
import { type About, type Work, workPath } from "@/api/aggregate";
import { get } from "@/api/browser";
import type { Topic } from "@/api/live";
import type { Fault, Loaded } from "@/api/loaded";
import { type Following, useChanges } from "@/components/shell/changes";
import { now } from "@/lib/now";
import { FEW, FLEET_PARTS, type Fleet, fleetOf, MOST_READ, newerFleet, type Ran, type RanAnswer, ranOf, ranPath } from "./fleet";

const FLEET: readonly Topic[] = ["workers", "queue"];
const RAN: readonly Topic[] = ["workers"];
/** What many machines ran takes a read for each of them. */
const SELDOM_MS = 15_000;

export interface FleetProps {
  initial: { fleet: Fleet; ran: Ran };
  about: About;
  /** The reader administers the platform: every organization's jobs count, and the platform's own record is there. */
  all: boolean;
  /** When the server read it. */
  at: number;
}

/** The workers and what they ran, kept current. `only`: the one that the page is about. */
export function useFleet({ initial, about, all, at }: FleetProps, only?: string): { fleet: Fleet; ran: Ran; /** When `ran` was read. */ read: number; following: Following; reread: () => void } {
  const [fleet, setFleet] = useState(initial.fleet);
  const [ran, setRan] = useState({ of: initial.ran, read: at });
  const pools = useRef<Loaded<Pools> | null>(null);

  async function readFleet(): Promise<Fault | null> {
    const [work, hosts, known] = await Promise.all([
      about.slugs.length || all ? get<Work>(workPath(FLEET_PARTS, about)) : null,
      all ? get<Hosts>("/api/v1/admin/workers") : null,
      all ? (pools.current ?? get<Pools>("/api/v1/admin/pools")) : null,
    ]);
    if (work && !work.ok) return work.error;
    if (known?.ok) pools.current = known;
    const next = fleetOf(work?.value ?? {}, hosts, known, now());
    setFleet((was) => newerFleet(was, next));
    return next.failed[0]?.fault ?? null;
  }
  async function readRan(): Promise<Fault | null> {
    // One that did nothing in the last half hour and does nothing now has nothing new to tell.
    const ids = only ? [only] : fleet.machines.filter(({ id, work }) => work && (work.held_attempts || ran.of.past[id]?.now.length || !ran.of.past[id])).map(({ id }) => id).slice(0, MOST_READ);
    if (!ids.length) return null;
    const answer = await get<RanAnswer>(ranPath(ids));
    if (!answer.ok) return answer.error;
    const next = ranOf(answer.value, only !== undefined || fleet.machines.length <= FEW, all ? null : about.slugs);
    // A comparison needs all of them; a part of them leaves the one there was.
    setRan(({ of }) => ({ of: { past: { ...of.past, ...next.past }, jobs: { ...of.jobs, ...next.jobs }, paces: only ? of.paces : { ...of.paces, ...next.paces } }, read: now() }));
    return null;
  }

  const following = useChanges(FLEET, at, readFleet);
  useChanges(RAN, at, readRan, only || fleet.machines.length <= FEW ? undefined : SELDOM_MS);
  return { fleet, ran: ran.of, read: ran.read, following, reread: () => void readFleet() };
}
