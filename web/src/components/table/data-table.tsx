import type { Route } from "next";
import { Fragment, type ReactNode } from "react";
import { Link } from "@/components/ui/link";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { cn } from "@/lib/utils";
import { OPENS } from "./opens";

export interface Column<T> {
  /** Also its key. */
  head: string;
  /** Said to assistive technology only, as for the column of menus. */
  silent?: boolean;
  /** Null leaves the place empty on a wide screen and out on a phone. */
  cell: (row: T) => ReactNode;
  align?: "end";
  /** 2 leaves below 1024 px, 3 below 1280. On a phone every column is there again, in the second line. */
  priority?: 1 | 2 | 3;
  /** A width class: the columns keep their places whatever stands in them. */
  width?: string;
  /** On a phone: beside the first column, at the end of the row over both lines, or not there. The others share the second line. */
  phone?: "side" | "menu" | "off";
  /** Text that wraps on a phone rather than being cut. It must be inline there, or the comma after it stands alone. */
  flows?: boolean;
}

/** Rows under a line that says what they have in common. A list without groups is one group without a `head`. */
export interface RowGroup<T> {
  key: string;
  head?: string;
  /** Of all its rows, also those that are not drawn. */
  count?: number;
  note?: ReactNode;
  rows: T[];
}

interface DataTableProps<T> {
  /** Names the table for assistive technology. */
  label: string;
  columns: Column<T>[];
  groups: RowGroup<T>[];
  rowKey: (row: T) => string;
  /** A sign of 16 px before the first column. The second line on a phone stands under the text beside it. */
  mark?: (row: T) => ReactNode;
  selected?: (row: T) => boolean;
  /** The page that a press anywhere in a row opens. Its first column holds the `RowLink` to it. Null for a row without one. */
  opens?: (row: T) => Route | null;
  /** Over the whole width under a row, and part of it. Null where there is nothing. */
  below?: (row: T) => ReactNode;
}

/**
 * A column that leaves keeps its place without a width. Taken out of the table, a row over all columns would ask for one
 * more than there are, and the browser would give the missing one a share of the table.
 */
const LEAVES = {
  1: "",
  2: "md:max-lg:invisible md:max-lg:w-0! md:max-lg:p-0! md:max-lg:overflow-hidden! md:max-lg:text-[0px]! md:max-lg:leading-[0]! md:max-lg:*:hidden!",
  3: "md:max-xl:invisible md:max-xl:w-0! md:max-xl:p-0! md:max-xl:overflow-hidden! md:max-xl:text-[0px]! md:max-xl:leading-[0]! md:max-xl:*:hidden!",
};

/**
 * The one table. On a phone a row is two lines: the first column with what stands beside it, then the rest. The roles are
 * written out because that form takes the table layout away, and with it what browsers tell assistive technology.
 */
export function DataTable<T>({ label, columns, groups, rowKey, mark, selected, opens, below }: DataTableProps<T>) {
  const [first, ...others] = columns;
  if (!first) return null;
  const line = "max-md:h-auto! max-md:border-0 max-md:p-0!";
  return (
    <Table role="table" aria-label={label} className="table-fixed border-t max-md:block">
      <TableHeader role="rowgroup" className="max-md:sr-only">
        <TableRow role="row">
          {columns.map(({ head, silent, align, priority = 1, width }) => (
            <TableHead key={head} role="columnheader" className={cn(width, LEAVES[priority], align === "end" && "text-right")}>
              {silent ? <span className="sr-only">{head}</span> : head}
            </TableHead>
          ))}
        </TableRow>
      </TableHeader>
      {groups.map((group) => (
      <TableBody key={group.key} role="rowgroup" className="max-md:block">
        {group.head ? (
          <tr role="row" className="max-md:block">
            <th role="rowheader" scope="rowgroup" colSpan={columns.length} className="h-8 border-b px-(--gutter) text-left text-xs font-normal text-muted-foreground max-md:block max-md:h-auto max-md:py-1.5">
              <span className="font-medium">{group.head}</span>
              {group.count === undefined ? null : <span className="ml-2 text-faint">{group.count}</span>}
              {group.note ? <span className="ml-4 text-faint max-md:ml-0 max-md:block">{group.note}</span> : null}
            </th>
          </tr>
        ) : null}
        {group.rows.map((row) => {
          const cells = others.map((column) => ({ column, content: column.cell(row) }));
          const last = cells.findLast(({ column, content }) => !column.phone && content !== null);
          const under = below?.(row) ?? null;
          const page = opens?.(row) ?? null;
          return (
            <Fragment key={rowKey(row)}>
            <TableRow
              role="row"
              aria-selected={selected?.(row) || undefined}
              className={cn(page && OPENS, under !== null && "border-b-0! *:border-b-0! has-[+tr:hover]:bg-muted", "max-md:relative max-md:flex max-md:min-h-13 max-md:flex-wrap max-md:content-center max-md:items-center max-md:gap-x-1 max-md:border-b max-md:px-(--gutter) max-md:py-2 max-md:after:order-1 max-md:after:h-0 max-md:after:basis-full max-md:after:content-[''] max-md:has-data-[phone=menu]:pr-15", mark && "max-md:pl-[calc(var(--gutter)+1.625rem)]")}
            >
              <TableCell role="rowheader" className={cn(line, "font-medium max-md:min-w-0 max-md:grow max-md:basis-12", mark && "max-md:-ml-6.5")}>
                {mark ? (
                  <span className="flex min-w-0 items-center gap-2.5 *:[svg]:size-4 *:[svg]:shrink-0">
                    {mark(row)}
                    {first.cell(row)}
                  </span>
                ) : (
                  first.cell(row)
                )}
              </TableCell>
              {cells.map(({ column: { head, align, priority = 1, phone, flows }, content }) => (
                <TableCell
                  key={head}
                  role="cell"
                  data-phone={phone}
                  className={cn(
                    line,
                    LEAVES[priority],
                    align === "end" && "text-right",
                    content === null && "max-md:hidden!",
                    phone === "off" && "max-md:hidden!",
                    phone === "side" && "max-md:ml-2 max-md:flex max-md:items-center",
                    phone === "menu" && "max-md:absolute max-md:inset-y-0 max-md:right-2 max-md:flex max-md:items-center",
                    phone === "off" && "text-muted-foreground",
                    !phone && "text-muted-foreground max-md:order-2 max-md:max-w-full max-md:min-w-0 max-md:text-xs",
                    !phone && !flows && "max-md:flex",
                    !phone && last?.column.head !== head && "max-md:after:content-[',']",
                  )}
                >
                  {phone ? content : <div className={flows ? "min-w-0 max-md:inline" : "min-w-0"}>{content}</div>}
                </TableCell>
              ))}
            </TableRow>
            {under === null ? null : (
              <tr role="row" className="transition-colors max-md:block [tr:hover+&]:bg-muted hover:bg-muted">
                <td role="cell" colSpan={columns.length} className="relative border-b px-(--gutter) pb-3 max-md:block">
                  {/* The area of the row's own link ends with its first line. */}
                  {page ? <Link href={page} tabIndex={-1} aria-hidden="true" className="absolute inset-0" /> : null}
                  <div className={page ? "pointer-events-none relative [&_a]:pointer-events-auto" : undefined}>{under}</div>
                </td>
              </tr>
            )}
            </Fragment>
          );
        })}
      </TableBody>
      ))}
    </Table>
  );
}
