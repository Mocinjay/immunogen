/**
 * missingIndexDetector — "#2 thing that breaks at 10,000 users": the page
 * that got slower while you changed nothing.
 *
 * A query that filters on a column with no index reads every row of the
 * table. At launch the table has 50 rows and nobody notices; at 10,000
 * users it has two million and the same page takes seconds — nothing in
 * the code changed, the data grew. Postgres indexes primary keys and unique
 * constraints automatically, but NOT foreign key columns, and nothing
 * indexes the `user_id` an RLS policy compares on every query.
 *
 *   SCALE-04 (LOW/HIGH): a Supabase/Postgres RLS policy compares a column
 *   with `auth.uid()` (`using (auth.uid() = user_id)`) and that column has
 *   no index. The policy runs on EVERY query against the table, so every
 *   read and write scans the whole table.
 *
 *   SCALE-05 (LOW/MEDIUM): a foreign key column with no index, in SQL
 *   migrations or a Prisma schema — every "all orders for this user" lookup
 *   and every cascade delete on the parent scans the child table. Columns
 *   already reported as SCALE-04 are not repeated.
 *
 * Each rule reports once per file (at the first offending line), naming
 * every column in it, so the remediation is one ready-to-paste migration
 * rather than many near-identical findings a report would merge under one
 * column's statement.
 *
 * A column counts as indexed when it is the leading column of any index,
 * primary key or unique constraint declared anywhere in the repo (a later
 * migration can add the index). Tables whose CREATE TABLE is not in the repo
 * are skipped, since their indexes cannot be seen. MySQL migrations are
 * skipped for SCALE-05 (InnoDB indexes foreign keys itself), and so is a
 * Prisma schema on MySQL unless it uses `relationMode = "prisma"`. When a
 * Prisma schema exists, its generated `prisma/migrations` SQL is not read
 * again. Drizzle TypeScript schemas are not read (generated `drizzle/*.sql`
 * migrations are).
 *
 * The remediation is the exact statement to add: `create index ... on
 * public.<table> (<column>)` for SQL, `@@index([<field>])` for Prisma.
 *
 * Text-only (ENG-05): reads SQL and Prisma schema as strings; never runs
 * them.
 *
 * No-throw contract (src/core/types.ts Detector.detect): the whole body runs
 * inside a try/catch returning `[]` on any failure.
 */
import {
  closingParen,
  lineWithin,
  maskNonStatementText,
  splitStatements,
  splitTopLevel,
  SQL_IDENT,
  tableRef,
  unquoteIdentifier,
} from "../shared/sql.js";
import { isInTestDirectory } from "../shared/test-paths.js";

import type { Detector, DetectorContext, Finding } from "../../core/types.js";
import type { SqlStatement } from "../shared/sql.js";

/** A column at a place in a file. */
interface ColumnSite {
  /** `schema.table` (SQL) or the model name (Prisma). */
  table: string;
  column: string;
  file: string;
  line: number;
}

/** A policy comparison site; `bareAuthUid` when it calls `auth.uid()` per row instead of `(select auth.uid())`. */
interface PolicySite extends ColumnSite {
  bareAuthUid: boolean;
}

/** One table (SQL) or model (Prisma) and what is known about it. */
interface TableInfo {
  kind: "sql" | "prisma";
  /** The repo creates this table (CREATE TABLE / Prisma model), so all of its indexes should be visible. */
  created: boolean;
  columns: Set<string>;
  /** Columns that lead some index, primary key or unique constraint. */
  indexed: Set<string>;
}

/** Repo-wide schema facts, computed once per scan (cached by fileSet identity). */
interface SchemaFacts {
  tables: Map<string, TableInfo>;
  foreignKeys: ColumnSite[];
  policies: PolicySite[];
}

/* eslint-disable security/detect-non-literal-regexp -- built from the fixed SQL_IDENT fragment, never from scanned content */
const CREATE_TABLE_RE = new RegExp(
  String.raw`^\s*create\s+(?:(?:global|local)\s+)?(?:(?:temp|temporary|unlogged)\s+)?table\s+(?:if\s+not\s+exists\s+)?(${SQL_IDENT})\s*\(`,
  "i",
);
const ALTER_TABLE_RE = new RegExp(String.raw`^\s*alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?(${SQL_IDENT})\s+`, "i");
const CREATE_INDEX_RE = new RegExp(
  String.raw`^\s*create\s+(?:unique\s+)?index\s+(?:concurrently\s+)?(?:if\s+not\s+exists\s+)?(?:(?!on\s)(?:"[^"]+"|[\w$.]+)\s+)?on\s+(?:only\s+)?(${SQL_IDENT})\s*(?:using\s+\w+\s*)?\(`,
  "i",
);
const CREATE_POLICY_RE = new RegExp(String.raw`^\s*create\s+policy\s+(?:"[^"]+"|[\w$]+)\s+on\s+(${SQL_IDENT})`, "i");
const REFERENCES_RE = new RegExp(String.raw`\breferences\s+(${SQL_IDENT})`, "i");
const FOREIGN_KEY_RE = new RegExp(String.raw`^foreign\s+key\s*\(([^)]*)\)\s*references\s+(${SQL_IDENT})`, "i");
/* eslint-enable security/detect-non-literal-regexp */

/** A column reference in a policy predicate: `user_id`, `"userId"`, `posts.user_id`. */
const COLUMN_REF = String.raw`((?:"[^"]+"|[a-z_][\w$]*)(?:\s*\.\s*(?:"[^"]+"|[a-z_][\w$]*))?)`;
/** `auth.uid()` or `(select auth.uid())`, optionally cast. */
const AUTH_UID = String.raw`(?:\(\s*select\s+auth\.uid\(\s*\)\s*\)|auth\.uid\(\s*\))(?:\s*::\s*\w+)?`;
/* eslint-disable security/detect-non-literal-regexp -- built from the fixed fragments above */
const UID_EQUALS_COLUMN_RE = new RegExp(String.raw`${AUTH_UID}\s*=\s*${COLUMN_REF}`, "gi");
const COLUMN_EQUALS_UID_RE = new RegExp(String.raw`${COLUMN_REF}(?:\s*::\s*\w+)?\s*=\s*${AUTH_UID}`, "gi");
/* eslint-enable security/detect-non-literal-regexp */

/** SQL words a column-reference match can land on that are not columns. */
const NOT_COLUMNS = new Set(["select", "and", "or", "not", "using", "check", "with", "where", "true", "false", "null", "auth"]);

/** InnoDB indexes foreign keys itself: skip MySQL-flavored files for SCALE-05. */
const MYSQL_RE = /\bengine\s*=\s*innodb\b|\bauto_increment\b|`\w+`\s+(?:int|varchar|bigint|char|text)\b/i;

/** Table key used in maps: `schema.name`. */
function tableKey(raw: string): string | undefined {
  const ref = tableRef(raw);
  return ref === undefined ? undefined : `${ref.schema}.${ref.name}`;
}

/** Leading column of a `(a, b desc, ...)` column list, or undefined when it starts with an expression. */
function leadingColumn(list: string): string | undefined {
  const first = splitTopLevel(list).at(0)?.text.trim() ?? "";
  // eslint-disable-next-line security/detect-unsafe-regex -- anchored, one unbounded run per group; benchmarked linear on 100k-char adversarial input
  const match = first.match(/^("[^"]+"|[\w$]+)(?:\s+collate\s+\S+)?(?:\s+\w+_ops)?(?:\s+(?:asc|desc))?(?:\s+nulls\s+(?:first|last))?$/i);
  return match === null ? undefined : unquoteIdentifier(match[1] ?? "");
}

/** Gets or creates the TableInfo for `key`. */
function tableFor(facts: SchemaFacts, key: string, kind: TableInfo["kind"]): TableInfo {
  let info = facts.tables.get(key);
  if (info === undefined) {
    info = { kind, created: false, columns: new Set(), indexed: new Set() };
    facts.tables.set(key, info);
  }
  return info;
}

/** Records one column definition (`user_id uuid references auth.users not null unique`) of `table`. */
function columnDefinition(facts: SchemaFacts, table: string, definition: string, file: string, line: number, mysql: boolean): void {
  const name = definition.trim().match(/^("[^"]+"|[\w$]+)/)?.[1];
  if (name === undefined || /^(?:constraint|primary|unique|foreign|check|exclude|like)$/i.test(name)) {
    return;
  }
  const column = unquoteIdentifier(name);
  const info = tableFor(facts, table, "sql");
  info.columns.add(column);
  if (/\bprimary\s+key\b|\bunique\b/i.test(definition)) {
    info.indexed.add(column);
  }
  if (REFERENCES_RE.test(definition) && !mysql) {
    facts.foreignKeys.push({ table, column, file, line });
  }
}

/** Records one table-level constraint (`primary key (...)`, `unique (...)`, `foreign key (...) references ...`). */
function tableConstraint(facts: SchemaFacts, table: string, constraint: string, file: string, line: number, mysql: boolean): boolean {
  const body = constraint.trim().replace(/^constraint\s+(?:"[^"]+"|[\w$]+)\s+/i, "");
  // eslint-disable-next-line security/detect-unsafe-regex -- anchored, one unbounded run per group; benchmarked linear on 100k-char adversarial input
  const keyed = body.match(/^(?:primary\s+key|unique(?:\s+nulls\s+(?:not\s+)?distinct)?)\s*\(([^)]*)\)/i);
  if (keyed !== null) {
    const column = leadingColumn(keyed[1] ?? "");
    if (column !== undefined) {
      tableFor(facts, table, "sql").indexed.add(column);
    }
    return true;
  }
  const foreign = body.match(FOREIGN_KEY_RE);
  if (foreign !== null) {
    const column = leadingColumn(foreign[1] ?? "");
    if (column !== undefined && !mysql) {
      facts.foreignKeys.push({ table, column, file, line });
    }
    return true;
  }
  return /^(?:check|exclude|like)\b/i.test(body);
}

/** Blanks every `(select ... from ...)` subquery so its columns are not attributed to the policy's table. */
function maskSubqueries(text: string): string {
  let result = text;
  for (const match of text.matchAll(/\(\s*select\b/gi)) {
    const start = match.index;
    if (result.charAt(start) !== "(") {
      continue; // inside a subquery already blanked
    }
    const end = closingParen(result, start);
    if (end !== -1 && /\bfrom\b/i.test(result.slice(start, end))) {
      result = `${result.slice(0, start)}${" ".repeat(end - start + 1)}${result.slice(end + 1)}`;
    }
  }
  return result;
}

/** Columns a policy statement compares with `auth.uid()` (outside subqueries). */
function policyColumns(statement: string): string[] {
  const predicates = maskSubqueries(statement);
  const columns: string[] = [];
  for (const pattern of [UID_EQUALS_COLUMN_RE, COLUMN_EQUALS_UID_RE]) {
    for (const match of predicates.matchAll(pattern)) {
      const ref = (match[1] ?? "").split(".").at(-1) ?? "";
      const column = unquoteIdentifier(ref);
      if (column !== "" && !NOT_COLUMNS.has(column)) {
        columns.push(column);
      }
    }
  }
  return columns;
}

/** Reads one SQL file's tables, indexes, foreign keys and policies into `facts`. */
function readSqlFile(facts: SchemaFacts, file: string, content: string): void {
  const mysql = MYSQL_RE.test(content);
  for (const statement of splitStatements(maskNonStatementText(content))) {
    readSqlStatement(facts, file, statement, mysql);
  }
}

/** Reads one SQL statement into `facts`. */
function readSqlStatement(facts: SchemaFacts, file: string, statement: SqlStatement, mysql: boolean): void {
  const text = statement.text;
  const created = text.match(CREATE_TABLE_RE);
  if (created !== null) {
    const table = tableKey(created[1] ?? "");
    const open = (created.index ?? 0) + created[0].length - 1;
    const close = closingParen(text, open);
    if (table === undefined || close === -1) {
      return;
    }
    tableFor(facts, table, "sql").created = true;
    for (const item of splitTopLevel(text.slice(open + 1, close), open + 1)) {
      const leading = item.text.length - item.text.trimStart().length;
      const line = lineWithin(statement, item.offset + leading);
      if (!tableConstraint(facts, table, item.text, file, line, mysql)) {
        columnDefinition(facts, table, item.text, file, line, mysql);
      }
    }
    return;
  }

  const indexed = text.match(CREATE_INDEX_RE);
  if (indexed !== null) {
    const table = tableKey(indexed[1] ?? "");
    const open = (indexed.index ?? 0) + indexed[0].length - 1;
    const close = closingParen(text, open);
    const column = close === -1 ? undefined : leadingColumn(text.slice(open + 1, close));
    if (table !== undefined && column !== undefined) {
      tableFor(facts, table, "sql").indexed.add(column);
    }
    return;
  }

  const altered = text.match(ALTER_TABLE_RE);
  if (altered !== null) {
    const table = tableKey(altered[1] ?? "");
    const start = (altered.index ?? 0) + altered[0].length;
    if (table === undefined) {
      return;
    }
    for (const action of splitTopLevel(text.slice(start), start)) {
      const leading = action.text.length - action.text.trimStart().length;
      const line = lineWithin(statement, action.offset + leading);
      // eslint-disable-next-line security/detect-unsafe-regex -- anchored, one unbounded run per group; benchmarked linear on 100k-char adversarial input
      const added = action.text.trim().match(/^add\s+(?:column\s+)?(?:if\s+not\s+exists\s+)?([\s\S]*)$/i);
      if (added !== null && !tableConstraint(facts, table, added[1] ?? "", file, line, mysql)) {
        columnDefinition(facts, table, added[1] ?? "", file, line, mysql);
      }
    }
    return;
  }

  const policy = text.match(CREATE_POLICY_RE);
  if (policy !== null) {
    const table = tableKey(policy[1] ?? "");
    if (table === undefined) {
      return;
    }
    const bareAuthUid = /auth\.uid\(\s*\)/i.test(text.replace(/\(\s*select\s+auth\.uid\(\s*\)\s*\)/gi, ""));
    for (const column of new Set(policyColumns(text))) {
      facts.policies.push({ table, column, file, line: statement.line, bareAuthUid });
    }
  }
}

/** Reads one Prisma schema file's models, relation fields and indexes into `facts`. */
function readPrismaFile(facts: SchemaFacts, file: string, content: string): void {
  const datasource = content.match(/datasource\s+\w+\s*\{([^}]*)\}/)?.[1] ?? "";
  const provider = datasource.match(/provider\s*=\s*"(\w+)"/)?.[1]?.toLowerCase();
  const emulatedRelations = /relationMode\s*=\s*"prisma"/.test(datasource);
  if (provider === "mongodb" || (provider === "mysql" && !emulatedRelations)) {
    return;
  }
  const lines = content.split("\n");
  let model: string | undefined;
  lines.forEach((raw, index) => {
    const text = raw.replace(/\/\/.*$/, "");
    const opened = text.match(/^\s*model\s+(\w+)\s*\{/);
    if (opened !== null) {
      model = opened[1];
      tableFor(facts, model ?? "", "prisma").created = true;
      return;
    }
    if (model === undefined) {
      return;
    }
    if (/^\s*\}/.test(text)) {
      model = undefined;
      return;
    }
    const info = tableFor(facts, model, "prisma");
    // eslint-disable-next-line security/detect-unsafe-regex -- anchored, one unbounded run per group; benchmarked linear on 100k-char adversarial input
    const blockIndex = text.match(/^\s*@@(?:index|unique|id)\(\s*(?:fields\s*:\s*)?\[([^\]]*)\]/);
    if (blockIndex !== null) {
      const first = (blockIndex[1] ?? "").split(",").at(0)?.trim().match(/^(\w+)/)?.[1];
      if (first !== undefined) {
        info.indexed.add(first);
      }
      return;
    }
    const field = text.match(/^\s*(\w+)\s+\w+/);
    if (field === null) {
      return;
    }
    info.columns.add(field[1] ?? "");
    if (/@id\b|@unique\b/.test(text)) {
      info.indexed.add(field[1] ?? "");
    }
    const relation = text.match(/@relation\([^)]*\bfields\s*:\s*\[([^\]]*)\]/);
    const first = relation?.[1]?.split(",").at(0)?.trim();
    if (first !== undefined && first !== "") {
      facts.foreignKeys.push({ table: model, column: first, file, line: index + 1 });
    }
  });
}

const factsCache = new WeakMap<ReadonlyMap<string, string>, SchemaFacts>();

/** Computes (once per fileSet) every table, index, foreign key and RLS policy column the repo declares. */
function schemaFacts(fileSet: ReadonlyMap<string, string>): SchemaFacts {
  const cached = factsCache.get(fileSet);
  if (cached !== undefined) {
    return cached;
  }
  const facts: SchemaFacts = { tables: new Map(), foreignKeys: [], policies: [] };
  const files = [...fileSet].filter(([path]) => !isInTestDirectory(path)).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  const hasPrismaSchema = files.some(([path]) => path.endsWith(".prisma"));
  for (const [path, content] of files) {
    const lower = path.toLowerCase();
    if (lower.endsWith(".prisma")) {
      readPrismaFile(facts, path, content);
    } else if (lower.endsWith(".sql") && !(hasPrismaSchema && /(?:^|\/)prisma\/migrations\//.test(path))) {
      readSqlFile(facts, path, content);
    }
  }
  factsCache.set(fileSet, facts);
  return facts;
}

/** True when `site.column` exists on a table the repo defines and leads no index. */
function unindexed(facts: SchemaFacts, site: ColumnSite): boolean {
  const info = facts.tables.get(site.table);
  return info !== undefined && info.created && info.columns.has(site.column) && !info.indexed.has(site.column);
}

/** Quotes an identifier when Postgres would otherwise fold or reject it. */
function sqlIdentifier(name: string): string {
  return /^[a-z_][a-z0-9_$]*$/.test(name) ? name : `"${name.replaceAll('"', '""')}"`;
}

/** `create index if not exists posts_user_id_idx on public.posts (user_id);` */
function createIndexSql(table: string, column: string): string {
  const [schema = "public", name = table] = table.split(".");
  const indexName = `${name}_${column}_idx`.toLowerCase().replace(/[^a-z0-9_]/g, "_").slice(0, 63);
  return `create index if not exists ${indexName} on ${sqlIdentifier(schema)}.${sqlIdentifier(name)} (${sqlIdentifier(column)});`;
}

/** First occurrence per table/column, in file then line order. */
function firstPerColumn<T extends ColumnSite>(sites: readonly T[]): T[] {
  const seen = new Set<string>();
  const sorted = [...sites].sort((a, b) => (a.file < b.file ? -1 : a.file > b.file ? 1 : a.line - b.line));
  return sorted.filter((site) => {
    const key = `${site.table}\u0000${site.column}`;
    if (seen.has(key)) {
      return false;
    }
    seen.add(key);
    return true;
  });
}

/** Display name: `public.posts.user_id` for SQL, `Post.userId` for Prisma. */
function displayName(site: ColumnSite): string {
  return `${site.table}.${site.column}`;
}

/** Most columns named in one message (the remediation always covers all of them). */
const MAX_LISTED = 8;

/** Most statements written into one remediation. */
const MAX_STATEMENTS = 40;

/** `public.todos.user_id (line 9), ...` — the first MAX_LISTED sites, then a count. */
function listSites(sites: readonly ColumnSite[]): string {
  const listed = sites.slice(0, MAX_LISTED).map((site) => `${displayName(site)} (line ${String(site.line)})`);
  const rest = sites.length - listed.length;
  return rest > 0 ? `${listed.join(", ")}, and ${String(rest)} more` : listed.join(", ");
}

/** The `create index` statements for `sites`, ready to paste into one migration. */
function sqlFix(sites: readonly ColumnSite[]): string {
  const statements = sites.slice(0, MAX_STATEMENTS).map((site) => createIndexSql(site.table, site.column));
  const rest = sites.length - statements.length;
  return rest > 0 ? `${statements.join(" ")} (and ${String(rest)} more, one per column listed)` : statements.join(" ");
}

/** `Add @@index([authorId]) to model Post and @@index([orgId]) to model Comment` */
function prismaFix(sites: readonly ColumnSite[]): string {
  const parts = sites.slice(0, MAX_STATEMENTS).map((site) => `@@index([${site.column}]) to model ${site.table}`);
  return `Add ${parts.join(", ")}`;
}

export const missingIndexDetector: Detector = {
  config: {
    name: "missing-index",
    category: "scale",
    globs: ["**/*.sql", "**/*.prisma"],
  },

  // Not declared `async` — plain synchronous text work wrapped in Promise.resolve().
  detect(ctx: DetectorContext): Promise<Finding[]> {
    try {
      if (isInTestDirectory(ctx.filePath)) {
        return Promise.resolve([]);
      }
      const facts = schemaFacts(ctx.fileSet);
      const findings: Finding[] = [];

      const policySites = firstPerColumn(facts.policies).filter((site) => unindexed(facts, site));
      const reported = new Set(policySites.map((site) => `${site.table}\u0000${site.column}`));
      const ownPolicies = policySites.filter((site) => site.file === ctx.filePath);
      const [firstPolicy] = ownPolicies;
      if (firstPolicy !== undefined) {
        const bare = ownPolicies.filter((site) => site.bareAuthUid);
        const tip =
          bare.length > 0
            ? ` Also write the check as (select auth.uid()) = ${bare.at(0)?.column ?? "user_id"} so Postgres evaluates auth.uid() once per query instead of once per row.`
            : "";
        findings.push({
          ruleId: "SCALE-04",
          category: "scale",
          detectorName: "missing-index",
          file: ctx.filePath,
          line: firstPolicy.line,
          severity: "LOW",
          confidence: "HIGH",
          message:
            ownPolicies.length === 1
              ? `RLS policy on ${firstPolicy.table} filters every query by ${firstPolicy.column}, which has no index — each read and write scans the whole table, so pages on it slow down as the table grows even when the code doesn't change.`
              : `RLS policies here filter every query by ${String(ownPolicies.length)} columns with no index (${listSites(ownPolicies)}) — each read and write on those tables scans the whole table, so pages slow down as the tables grow even when the code doesn't change.`,
          remediation: `Add a migration: ${sqlFix(ownPolicies)}${tip}`,
          matchedText: displayName(firstPolicy),
        });
      }

      const ownForeignKeys = firstPerColumn(facts.foreignKeys).filter(
        (site) => site.file === ctx.filePath && !reported.has(`${site.table}\u0000${site.column}`) && unindexed(facts, site),
      );
      const [firstForeignKey] = ownForeignKeys;
      if (firstForeignKey !== undefined) {
        const prisma = facts.tables.get(firstForeignKey.table)?.kind === "prisma";
        findings.push({
          ruleId: "SCALE-05",
          category: "scale",
          detectorName: "missing-index",
          file: ctx.filePath,
          line: firstForeignKey.line,
          severity: "LOW",
          confidence: "MEDIUM",
          message:
            ownForeignKeys.length === 1
              ? `Foreign key ${displayName(firstForeignKey)} has no index — Postgres does not create one for foreign keys, so every lookup by it and every delete of the parent row scans the whole table.`
              : `${String(ownForeignKeys.length)} foreign keys here have no index (${listSites(ownForeignKeys)}) — Postgres does not create one for foreign keys, so every lookup by them and every delete of a parent row scans the whole table.`,
          remediation: prisma ? `${prismaFix(ownForeignKeys)} in ${ctx.filePath}, then run prisma migrate dev.` : `Add a migration: ${sqlFix(ownForeignKeys)}`,
          matchedText: displayName(firstForeignKey),
        });
      }
      return Promise.resolve(findings);
    } catch {
      // No-throw contract (src/core/types.ts Detector.detect).
      return Promise.resolve([]);
    }
  },
};
