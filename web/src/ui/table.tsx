import type { ReactNode } from "react";

interface Column {
  label: string;
  /** Set for amounts, which line up at their last digit. */
  number?: boolean;
  /** Said to assistive technology only: the column of buttons. */
  silent?: boolean;
}

/**
 * Rows under column headings, or one labelled list per row where the columns do not fit. The roles are written out
 * because that second form takes the table layout away, and with it what some browsers tell assistive technology.
 */
export function Table({ caption, columns, tight = false, children }: { caption: string; columns: (string | Column)[]; /** Keeps its columns at any width. */ tight?: boolean; children: ReactNode }) {
  return (
    <div className="rows-box">
      <table role="table" className={tight ? "rows rows-tight" : "rows"}>
        <caption className="sr-only">{caption}</caption>
        <thead role="rowgroup">
          <tr role="row">
            {columns.map((column) => {
              const { label, number, silent }: Column = typeof column === "string" ? { label: column } : column;
              return (
                <th key={label} scope="col" role="columnheader" className={number ? "rows-number" : undefined}>
                  {silent ? <span className="sr-only">{label}</span> : label}
                </th>
              );
            })}
          </tr>
        </thead>
        <tbody role="rowgroup">{children}</tbody>
      </table>
    </div>
  );
}

export const Row = ({ children }: { children: ReactNode }) => <tr role="row">{children}</tr>;

/** The cell that names its row. */
export const Name = ({ children }: { children: ReactNode }) => (
  <th scope="row" role="rowheader">
    <div className="font-semibold">{children}</div>
  </th>
);

/** `label` repeats the column's heading where the headings are not shown. */
export function Cell({ label, number, children }: { label: string; number?: boolean; children: ReactNode }) {
  return (
    <td role="cell" className={number ? "rows-number" : undefined}>
      <span className="rows-label" aria-hidden="true">
        {label}
      </span>
      <div className="min-w-0">{children}</div>
    </td>
  );
}

export const Actions = ({ children }: { children?: ReactNode }) => (
  <td role="cell" className="rows-actions">
    {children ? <div className="inline-flex gap-2">{children}</div> : null}
  </td>
);
