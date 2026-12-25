import type { Metadata } from "next";
import type { Pools } from "@/api/administration";
import { CreatePool, PoolUsers } from "@/features/platform/pools";
import { workersHref } from "@/lib/places";
import { read, required } from "@/server/controller";
import { Link } from "@/ui/link";
import { Load } from "@/ui/load";
import { Nothing, Part } from "@/ui/page";
import { Cell, Name, Row, Table } from "@/ui/table";

export const metadata: Metadata = { title: "Pools" };

export default async function PoolsPage() {
  const pools = await required(await read<Pools>("/api/v1/admin/pools"));
  return (
    <>
      <Part
        title="Pools"
        lead="A pool is a group of workers. It decides whose jobs they run, and so whose code and secrets reach them."
        action={
          <Link href={workersHref()} className="underline">
            Workers
          </Link>
        }
      >
        <Load of={pools} what="the pools">
          {({ pools: list }) =>
            list.length ? (
              <Table caption="Pools" columns={["Pool", { label: "Workers", number: true }, "Who may use it"]}>
                {list.map((pool) => (
                  <Row key={pool.id}>
                    <Name>
                      {pool.name}
                      {pool.active ? null : <span className="font-normal text-warn"> (switched off)</span>}
                    </Name>
                    <Cell label="Workers" number>
                      {pool.workers}
                    </Cell>
                    <Cell label="Who may use it">{pool.kind === "dedicated" ? `Only ${pool.owner}` : <PoolUsers pool={pool} />}</Cell>
                  </Row>
                ))}
              </Table>
            ) : (
              <Nothing>There is none yet. Create one before you add the first worker.</Nothing>
            )
          }
        </Load>
      </Part>
      <Part title="Create a pool">
        <CreatePool />
      </Part>
    </>
  );
}
