/**
 * sql — plain-text SQL helpers shared by the detectors that read a
 * project's migrations (Supabase RLS, missing indexes).
 *
 * Everything here is string work on SQL text: comments and dollar-quoted
 * bodies are blanked (newlines kept, so offsets still map to real line
 * numbers), statements are split on `;`, and parenthesized lists are split
 * on their top-level commas. Nothing is parsed into a full grammar and
 * nothing is executed (ENG-05).
 *
 * Every function is linear in its input: these run on every `.sql` file of
 * a scanned (possibly hostile) repo, so no regex here has more than one
 * unbounded gap.
 */

/** A possibly schema-qualified, possibly double-quoted SQL identifier (regex source fragment). */
export const SQL_IDENT = String.raw`(?:"[^"]+"|[\w$]+)(?:\s*\.\s*(?:"[^"]+"|[\w$]+))?`;

/**
 * Blanks out SQL comments and dollar-quoted bodies (function/DO blocks) so
 * their text cannot be mistaken for statements, while preserving every
 * newline — statement offsets still map back to real line numbers.
 */
export function maskNonStatementText(sql: string): string {
  const keepNewlines = (text: string): string => text.replace(/[^\n]/g, " ");
  return sql
    .replace(/\$([\w]*)\$[\s\S]*?\$\1\$/g, keepNewlines)
    .replace(/\/\*[\s\S]*?\*\//g, keepNewlines)
    .replace(/--[^\n]*/g, keepNewlines);
}

/** One `;`-terminated statement: its text, the 1-indexed line its first keyword sits on, and its offset in the source. */
export interface SqlStatement {
  text: string;
  line: number;
  /** Offset of `text` (including its leading whitespace) in the SQL it was split from. */
  offset: number;
}

/** Number of `\n` characters in `text` between `from` (inclusive) and `to` (exclusive). */
function countNewlines(text: string, from: number, to: number): number {
  let count = 0;
  for (let index = text.indexOf("\n", from); index !== -1 && index < to; index = text.indexOf("\n", index + 1)) {
    count += 1;
  }
  return count;
}

/** Splits masked SQL into statements, tracking each statement's starting line (one linear pass). */
export function splitStatements(sql: string): SqlStatement[] {
  const statements: SqlStatement[] = [];
  let offset = 0;
  let linesBefore = 0;
  for (const chunk of sql.split(";")) {
    const leading = chunk.length - chunk.trimStart().length;
    if (chunk.trim() !== "") {
      statements.push({ text: chunk, line: linesBefore + countNewlines(chunk, 0, leading) + 1, offset });
    }
    linesBefore += countNewlines(chunk, 0, chunk.length);
    offset += chunk.length + 1;
  }
  return statements;
}

/** 1-indexed line of `offset` within `statement` (whose own first line is `statement.line`). */
export function lineWithin(statement: SqlStatement, offset: number): number {
  const leading = statement.text.length - statement.text.trimStart().length;
  return statement.line + countNewlines(statement.text, leading, Math.max(leading, offset));
}

/**
 * Index of the `)` that closes the `(` at `openIndex`, or -1 when it is
 * never closed. Quoted strings are not special-cased: the masked SQL these
 * helpers run on rarely puts parentheses inside string literals, and a
 * mismatch only ever loses a finding.
 */
export function closingParen(text: string, openIndex: number): number {
  let depth = 0;
  for (let index = openIndex; index < text.length; index += 1) {
    const char = text.charAt(index);
    if (char === "(") {
      depth += 1;
    } else if (char === ")") {
      depth -= 1;
      if (depth === 0) {
        return index;
      }
    }
  }
  return -1;
}

/** One element of a top-level comma-separated list, with its offset in the source text. */
export interface ListItem {
  text: string;
  offset: number;
}

/** Splits `text` on commas that are not inside parentheses. */
export function splitTopLevel(text: string, baseOffset = 0): ListItem[] {
  const items: ListItem[] = [];
  let depth = 0;
  let start = 0;
  for (let index = 0; index < text.length; index += 1) {
    const char = text.charAt(index);
    if (char === "(") {
      depth += 1;
    } else if (char === ")") {
      depth = Math.max(0, depth - 1);
    } else if (char === "," && depth === 0) {
      items.push({ text: text.slice(start, index), offset: baseOffset + start });
      start = index + 1;
    }
  }
  items.push({ text: text.slice(start), offset: baseOffset + start });
  return items.filter((item) => item.text.trim() !== "");
}

/** An identifier with its double quotes removed and, unless it was quoted, lowercased (Postgres folding). */
export function unquoteIdentifier(raw: string): string {
  const trimmed = raw.trim();
  return trimmed.startsWith('"') && trimmed.endsWith('"') && trimmed.length >= 2 ? trimmed.slice(1, -1) : trimmed.toLowerCase();
}

/** A table reference split into schema (default `public`) and name, both unquoted. */
export interface TableRef {
  schema: string;
  name: string;
}

/** Splits a possibly schema-qualified, possibly quoted table identifier; schema defaults to `public`. */
export function tableRef(raw: string): TableRef | undefined {
  const parts = raw.split(".").map((part) => unquoteIdentifier(part));
  const name = parts.at(-1);
  if (name === undefined || name === "" || parts.length > 2) {
    return undefined;
  }
  return { schema: parts.length === 2 ? (parts[0] ?? "public") : "public", name };
}
