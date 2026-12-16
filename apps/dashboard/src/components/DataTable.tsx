import {
  type ColumnDef,
  flexRender,
  getCoreRowModel,
  getSortedRowModel,
  type Row,
  type RowData,
  type SortingState,
  useReactTable,
} from "@tanstack/react-table";
import { ArrowDown, ArrowUp, ArrowUpDown } from "lucide-react";
import { useState } from "react";

declare module "@tanstack/react-table" {
  // eslint-disable-next-line @typescript-eslint/no-unused-vars
  interface ColumnMeta<TData extends RowData, TValue> {
    align?: "left" | "right";
  }
}

interface DataTableProps<TData> {
  data: TData[];
  columns: ColumnDef<TData, unknown>[];
  emptyMessage: string;
  initialSorting?: SortingState;
  getRowId?: (originalRow: TData, index: number) => string;
  selectedRowId?: string | null;
  onRowClick?: (row: Row<TData>) => void;
}

export function DataTable<TData>({
  data,
  columns,
  emptyMessage,
  initialSorting = [],
  getRowId,
  selectedRowId,
  onRowClick,
}: DataTableProps<TData>) {
  const [sorting, setSorting] = useState<SortingState>(initialSorting);

  const table = useReactTable({
    data,
    columns,
    state: { sorting },
    onSortingChange: setSorting,
    getCoreRowModel: getCoreRowModel(),
    getSortedRowModel: getSortedRowModel(),
    getRowId,
  });

  const rows = table.getRowModel().rows;

  return (
    <div className="border-line overflow-x-auto rounded-md border">
      <table className="w-full border-collapse text-left text-[12.5px]">
        <thead>
          {table.getHeaderGroups().map((headerGroup) => (
            <tr
              key={headerGroup.id}
              className="border-line bg-well text-ink-muted border-b font-mono text-[10.5px] tracking-[0.04em] uppercase"
            >
              {headerGroup.headers.map((header) => {
                const canSort = header.column.getCanSort();
                const sorted = header.column.getIsSorted();
                const alignRight = header.column.columnDef.meta?.align === "right";
                return (
                  <th
                    key={header.id}
                    className={`px-3 py-2.5 font-medium ${alignRight ? "text-right" : ""}`}
                  >
                    {header.isPlaceholder ? null : canSort ? (
                      <button
                        type="button"
                        onClick={header.column.getToggleSortingHandler()}
                        className={`hover:text-ink inline-flex cursor-pointer items-center gap-1 uppercase transition-colors ${
                          alignRight ? "ml-auto" : ""
                        }`}
                      >
                        <span>
                          {flexRender(header.column.columnDef.header, header.getContext())}
                        </span>
                        {sorted === "asc" ? (
                          <ArrowUp className="h-3 w-3" aria-hidden="true" />
                        ) : sorted === "desc" ? (
                          <ArrowDown className="h-3 w-3" aria-hidden="true" />
                        ) : (
                          <ArrowUpDown className="h-3 w-3 opacity-45" aria-hidden="true" />
                        )}
                      </button>
                    ) : (
                      flexRender(header.column.columnDef.header, header.getContext())
                    )}
                  </th>
                );
              })}
            </tr>
          ))}
        </thead>
        <tbody className="divide-line divide-y">
          {rows.length === 0 ? (
            <tr>
              <td
                colSpan={columns.length}
                className="text-ink-muted px-4 py-8 text-center text-[12.5px]"
              >
                {emptyMessage}
              </td>
            </tr>
          ) : (
            rows.map((row) => {
              const isSelected = selectedRowId !== undefined && row.id === selectedRowId;
              const interactive = Boolean(onRowClick);
              return (
                <tr
                  key={row.id}
                  tabIndex={interactive ? 0 : undefined}
                  aria-selected={interactive ? isSelected : undefined}
                  onClick={interactive ? () => onRowClick?.(row) : undefined}
                  onKeyDown={
                    interactive
                      ? (e) => {
                          if (e.key === "Enter" || e.key === " ") {
                            e.preventDefault();
                            onRowClick?.(row);
                          }
                        }
                      : undefined
                  }
                  className={`transition-colors ${
                    interactive
                      ? isSelected
                        ? "bg-surface cursor-pointer"
                        : "hover:bg-surface/50 cursor-pointer"
                      : "hover:bg-surface/40"
                  }`}
                >
                  {row.getVisibleCells().map((cell) => {
                    const alignRight = cell.column.columnDef.meta?.align === "right";
                    return (
                      <td
                        key={cell.id}
                        className={`px-3 py-2.5 align-top ${alignRight ? "text-right" : ""}`}
                      >
                        {flexRender(cell.column.columnDef.cell, cell.getContext())}
                      </td>
                    );
                  })}
                </tr>
              );
            })
          )}
        </tbody>
      </table>
    </div>
  );
}
