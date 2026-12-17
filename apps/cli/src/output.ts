const MAX_CELL = 60;

/** Formats a scalar for display; objects render as JSON, empty values as "-". */
export function display(value: unknown): string {
  if (value === null || value === undefined || value === "") return "-";
  if (
    typeof value === "string" ||
    typeof value === "number" ||
    typeof value === "boolean" ||
    typeof value === "bigint"
  ) {
    return String(value);
  }
  return JSON.stringify(value) ?? "-";
}

function cell(value: unknown): string {
  const text = display(value).replace(/\s+/g, " ");
  return text.length > MAX_CELL ? `${text.slice(0, MAX_CELL - 1)}…` : text;
}

/** Renders a plain left-aligned text table. */
export function table(headers: readonly string[], rows: readonly (readonly unknown[])[]): string {
  const cells = rows.map((row) => row.map(cell));
  const widths = headers.map((header, i) =>
    Math.max(header.length, ...cells.map((row) => row[i]?.length ?? 0)),
  );
  const line = (values: readonly string[]) =>
    values
      .map((value, i) => (i === values.length - 1 ? value : value.padEnd(widths[i] ?? 0)))
      .join("  ");
  return [line(headers), ...cells.map(line)].join("\n");
}

/** Renders `key: value` lines with aligned keys. */
export function fields(entries: readonly (readonly [string, unknown])[]): string {
  const width = Math.max(...entries.map(([key]) => key.length));
  return entries
    .map(([key, value]) => `${`${key}:`.padEnd(width + 2)}${display(value)}`)
    .join("\n");
}

export function list<T>(
  items: readonly T[],
  empty: string,
  headers: readonly string[],
  row: (item: T) => readonly unknown[],
): string {
  return items.length === 0 ? empty : table(headers, items.map(row));
}
