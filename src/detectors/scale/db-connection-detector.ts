/**
 * dbConnectionDetector — "#1 thing that breaks at 10,000 users":
 * database connections that are never pooled.
 *
 * Postgres accepts a fixed number of connections (60 on Supabase's smallest
 * plan). A long-running server opens a handful and reuses them, but a
 * serverless platform (Vercel, Netlify, Lambda, Cloudflare, Supabase Edge
 * Functions) starts a new copy of the function for each burst of traffic,
 * and every copy opens its own connections. 200 copies against a 60-seat
 * database means 140 requests fail with a 500 — the database is not slow,
 * it is full. The fix is a connection pooler (Supabase's transaction pooler
 * on port 6543, Neon's `-pooler` host, RDS Proxy, PgBouncer, Prisma
 * Accelerate, Cloudflare Hyperdrive): functions borrow a connection for one
 * transaction and give it back.
 *
 *   SCALE-01: a serverless project opens Postgres connections with a driver
 *   or ORM that connects straight to the database (Prisma, Drizzle over
 *   node-postgres / postgres.js, pg, postgres.js, Knex, Kysely, Sequelize,
 *   TypeORM) and the connection string it reads does not go through a
 *   pooler. MEDIUM/HIGH when a committed env file (`.env.example`, ...)
 *   shows a direct host, Supabase's session-mode pooler (port 5432), or the
 *   variable is one platforms define as the direct URL
 *   (`POSTGRES_URL_NON_POOLING`, `SUPABASE_DB_URL`, ...); LOW/LOW "verify"
 *   when the URL is not visible in the repo at all. supabase-js is never
 *   flagged: it talks to the REST API, which is already pooled.
 *
 *   SCALE-02: a database client is created INSIDE a request handler (a
 *   Next.js route / page / Server Action, an Express route, a Lambda
 *   `handler`, a `Deno.serve` callback) instead of once per module — every
 *   request opens fresh connections, and Prisma never closes them.
 *
 *   SCALE-03: the connection goes through a transaction-mode pooler but the
 *   client still uses named prepared statements, which break there ("works
 *   in transaction mode" is half of the fix): Prisma without
 *   `?pgbouncer=true`, postgres.js (directly or under Drizzle) without
 *   `prepare: false`.
 *
 * Text and AST only (ENG-05): reads source and env files as strings and
 * walks a parsed tree; never evaluates scanned code or connects anywhere.
 *
 * No-throw contract (src/core/types.ts Detector.detect): the whole body runs
 * inside a try/catch returning `[]` on any failure.
 */
import { isBabelFile, traverseAst } from "../ast/ast-utils.js";
import { isTestOrFixturePath } from "../shared/test-paths.js";

import type { NodePath } from "../ast/ast-utils.js";
import type { Detector, DetectorContext, Finding, Severity, StackHints } from "../../core/types.js";
import type { CallExpression, File, NewExpression } from "@babel/types";

/** How a connection string reaches the database. */
type Route = "transaction" | "pooled" | "session" | "direct" | "local";

/** One `NAME=postgres://...` line in a committed env file. */
interface UrlEvidence {
  varName: string;
  file: string;
  line: number;
  route: Route;
  host: string;
  port: string | undefined;
  /** `?pgbouncer=true` is present (Prisma's transaction-mode switch). */
  pgbouncerParam: boolean;
}

/** The kind of client a site constructs — decides which transaction-mode fix applies. */
type ClientKind = "prisma" | "pg" | "postgres-js" | "other";

/** A place in a file where a direct Postgres client is constructed. */
interface ClientSite {
  kind: ClientKind;
  /** Human label, e.g. "Prisma", "Drizzle (postgres.js)". */
  label: string;
  line: number;
}

/** Deploy configuration files that put the project on a serverless platform. */
const SERVERLESS_CONFIG_BASENAMES = new Set([
  "vercel.json",
  "netlify.toml",
  "serverless.yml",
  "serverless.yaml",
  "serverless.ts",
  "serverless.js",
  "sst.config.ts",
  "sst.config.js",
  "wrangler.toml",
  "wrangler.json",
  "wrangler.jsonc",
  "amplify.yml",
]);

/** npm packages that deploy the project as serverless functions. */
const SERVERLESS_PACKAGES = [
  "@vercel/node",
  "@vercel/functions",
  "@netlify/functions",
  "@sveltejs/adapter-vercel",
  "@sveltejs/adapter-netlify",
  "@sveltejs/adapter-cloudflare",
  "@astrojs/vercel",
  "@astrojs/netlify",
  "@astrojs/cloudflare",
  "@opennextjs/cloudflare",
  "@opennextjs/aws",
  "@remix-run/vercel",
  "firebase-functions",
  "@types/aws-lambda",
  "serverless-http",
  "@vendia/serverless-express",
  "@codegenie/serverless-express",
];

/** A file that is itself a serverless function: a Supabase Edge Function or Netlify function, or a Lambda-style `handler` export. */
function isServerlessFunctionFile(filePath: string, content: string): boolean {
  return (
    /(?:^|\/)(?:supabase\/functions|netlify\/functions|netlify\/edge-functions)\//.test(filePath) ||
    /\bexports\.handler\s*=|\bexport\s+(?:const|async\s+function|function)\s+handler\b[^\n]*\bevent\b/.test(content)
  );
}

/** Files whose connections never serve user traffic: seeds, migrations, one-off scripts, tooling config. */
function isToolingFile(filePath: string): boolean {
  const basename = filePath.split("/").at(-1) ?? "";
  return (
    /(?:^|\/)(?:scripts?|migrations?|seeds?|seeders|tools)\//.test(filePath) ||
    /^(?:seed|migrate|migration|reset-db|drizzle\.config|knexfile|ormconfig|prisma\.config)\b/i.test(basename)
  );
}

/** Env var names that hold a database URL. */
const DB_VAR_RE = /DATABASE|POSTGRES|^PG|(?:^|_)DB(?:_|$)|CONNECTION_STRING/;

/** Env var names platforms define as the direct (unpooled) connection — never right for runtime traffic. */
const DIRECT_VAR_RE = /NON_POOLING|UNPOOLED|^DIRECT_URL$|^DIRECT_DATABASE_URL$|^SUPABASE_DB_URL$/;

/** Env var names reserved for migrations / tooling, which should stay direct. */
const MIGRATION_VAR_RE = /DIRECT|NON_POOLING|UNPOOLED|SHADOW|MIGRAT/;

/** Env var names platforms define as the pooled connection. */
const POOLED_VAR_RE = /^POSTGRES_PRISMA_URL$|POOLED|POOLER|PGBOUNCER/;

/** Env var references in source: process.env.X, process.env["X"], Deno.env.get("X"), import.meta.env.X, env.X (Workers). */
const ENV_REFERENCE_RE =
  /process\.env\.([A-Z][A-Z0-9_]*)|process\.env\[\s*["']([A-Z][A-Z0-9_]*)["']\s*\]|Deno\.env\.get\(\s*["']([A-Z][A-Z0-9_]*)["']\s*\)|import\.meta\.env\.([A-Z][A-Z0-9_]*)|\benv\.([A-Z][A-Z0-9_]*)/g;

/** A pooled path chosen in code: Cloudflare Hyperdrive, Prisma Accelerate. */
const CODE_POOLED_RE = /\bhyperdrive\b|\bwithAccelerate\b|@prisma\/extension-accelerate/i;

/** `postgres://user:pass@host:port/db?params` — scheme, host, port, query (credentials are never kept). */
// eslint-disable-next-line security/detect-unsafe-regex -- anchored, one unbounded run per group; benchmarked linear on 100k-char adversarial input
const URL_RE = /^(postgres(?:ql)?|prisma(?:\+postgres)?):\/\/(?:[^/?#\s]*@)?(\[[^\]]+\]|[^/:?#@\s]+)(?::(\d+))?[^?#\s]*(?:\?([^#\s]*))?/i;

/** Classifies a connection string's host and port. */
function classifyUrl(value: string): Omit<UrlEvidence, "varName" | "file" | "line"> | undefined {
  const match = value.match(URL_RE);
  if (match === null) {
    return undefined;
  }
  const scheme = (match[1] ?? "").toLowerCase();
  const host = (match[2] ?? "").toLowerCase();
  const port = match[3];
  const query = match[4] ?? "";
  const pgbouncerParam = /(?:^|&)pgbouncer=true(?:&|$)/i.test(query);
  const base = { host, port, pgbouncerParam };
  if (scheme.startsWith("prisma") || /(?:^|\.)(?:accelerate\.prisma-data\.net|db\.prisma\.io)$/.test(host)) {
    return { ...base, route: "pooled" };
  }
  if (!host.includes(".") || /^(?:127\.|\[::1\]|0\.0\.0\.0)/.test(host) || host === "localhost") {
    // localhost or a docker-compose service name: says nothing about production.
    return { ...base, route: "local" };
  }
  if (pgbouncerParam || port === "6543" || /-pooler\./.test(host)) {
    return { ...base, route: "transaction" };
  }
  if (host.endsWith(".pooler.supabase.com")) {
    return { ...base, route: "session" };
  }
  if (/\.proxy-[a-z0-9]+\.[a-z0-9-]+\.rds\.amazonaws\.com$/.test(host)) {
    return { ...base, route: "pooled" };
  }
  if (/\.(?:supabase\.co|neon\.tech|rds\.amazonaws\.com)$/.test(host)) {
    // A template such as db.[YOUR-PROJECT-REF].supabase.co still names the direct host.
    return { ...base, route: "direct" };
  }
  // Any other placeholder host (<host>, ${DB_HOST}) says nothing either way.
  return { ...base, route: /[<>[\]{}$]/.test(host) ? "local" : "direct" };
}

/** True for committed env files (`.env`, `.env.example`, `.env.local.example`, ...). */
function isEnvFile(filePath: string): boolean {
  const basename = filePath.split("/").at(-1) ?? "";
  return basename === ".env" || basename.startsWith(".env.");
}

/** Every Postgres connection string assigned in a committed env file. */
function envEvidence(filePath: string, content: string): UrlEvidence[] {
  const evidence: UrlEvidence[] = [];
  const lines = content.split("\n");
  lines.forEach((text, index) => {
    // eslint-disable-next-line security/detect-unsafe-regex -- anchored, one unbounded run per group; benchmarked linear on 100k-char adversarial input
    const assignment = text.match(/^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*["']?([^"'\s#]+)/);
    if (assignment === null) {
      return;
    }
    const classified = classifyUrl(assignment[2] ?? "");
    if (classified !== undefined) {
      evidence.push({ ...classified, varName: assignment[1] ?? "", file: filePath, line: index + 1 });
    }
  });
  return evidence;
}

/** Repo-wide facts, computed once per scan (cached by fileSet identity). */
interface RepoFacts {
  serverless: boolean;
  evidence: UrlEvidence[];
  /** Prisma: the env var its datasource reads at runtime, if declared. */
  prismaUrlVar: string | undefined;
  /** Prisma: a `directUrl` is configured for migrations. */
  prismaDirectUrl: boolean;
  /** Prisma: provider is Postgres-compatible (or undeclared). False for MySQL, SQLite, MongoDB, SQL Server. */
  prismaPostgres: boolean;
}

const factsCache = new WeakMap<ReadonlyMap<string, string>, RepoFacts>();

/** Computes (once per fileSet) the serverless signal, every committed DB URL, and the Prisma datasource setup. */
function repoFacts(fileSet: ReadonlyMap<string, string>, stackHints: StackHints): RepoFacts {
  const cached = factsCache.get(fileSet);
  if (cached !== undefined) {
    return cached;
  }
  let serverless = stackHints.frameworks.has("nextjs");
  const evidence: UrlEvidence[] = [];
  let prismaUrlVar: string | undefined;
  let prismaDirectUrl = false;
  let prismaPostgres = true;
  let sawPrismaProvider = false;
  for (const [path, content] of fileSet) {
    if (isTestOrFixturePath(path)) {
      continue;
    }
    const basename = path.split("/").at(-1) ?? "";
    if (SERVERLESS_CONFIG_BASENAMES.has(basename) || /(?:^|\/)(?:supabase|netlify)\/(?:edge-)?functions\//.test(path)) {
      serverless = true;
    }
    if (basename === "package.json" && SERVERLESS_PACKAGES.some((name) => content.includes(`"${name}"`))) {
      serverless = true;
    }
    if (isEnvFile(path)) {
      evidence.push(...envEvidence(path, content));
    }
    if (basename.endsWith(".prisma")) {
      const datasource = content.match(/datasource\s+\w+\s*\{([^}]*)\}/);
      if (datasource !== null) {
        const block = datasource[1] ?? "";
        const provider = block.match(/provider\s*=\s*"(\w+)"/)?.[1];
        if (provider !== undefined) {
          // Several schemas (multi-file / multi-db) count as Postgres when any one is.
          prismaPostgres = (sawPrismaProvider && prismaPostgres) || /^(?:postgres(?:ql)?|cockroachdb)$/i.test(provider);
          sawPrismaProvider = true;
        }
        prismaUrlVar ??= block.match(/\burl\s*=\s*env\(\s*"([A-Za-z0-9_]+)"\s*\)/)?.[1];
        prismaDirectUrl ||= /\bdirectUrl\s*=/.test(block);
      }
    }
    if (/^prisma\.config\.(?:ts|mts|js|mjs)$/.test(basename)) {
      prismaUrlVar ??= content.match(/\burl\s*:\s*(?:env\(\s*["']|process\.env\.)([A-Za-z0-9_]+)/)?.[1];
      prismaDirectUrl ||= /\bdirectUrl\s*:/.test(content);
    }
  }
  const facts: RepoFacts = { serverless, evidence, prismaUrlVar, prismaDirectUrl, prismaPostgres };
  factsCache.set(fileSet, facts);
  return facts;
}

/** 1-indexed line of the first match of `pattern` in `content`, or undefined. */
function lineOf(content: string, pattern: RegExp): number | undefined {
  const match = content.match(pattern);
  return match === null ? undefined : content.slice(0, match.index).split("\n").length;
}

/** Module specifiers a file imports or requires (npm:, jsr: and Deno URL forms included). */
function importedModules(content: string): string[] {
  const modules: string[] = [];
  for (const match of content.matchAll(/\bfrom\s+["']([^"']+)["']|\brequire\(\s*["']([^"']+)["']\s*\)|\bimport\(\s*["']([^"']+)["']\s*\)/g)) {
    modules.push(match[1] ?? match[2] ?? match[3] ?? "");
  }
  return modules;
}

/** Normalizes `npm:pg@8.11.0` / `https://deno.land/x/postgresjs@v3.4.4/mod.js` to a bare package name. */
function packageName(specifier: string): string {
  if (/deno\.land\/x\/postgresjs/.test(specifier)) {
    return "postgres";
  }
  const bare = specifier.replace(/^(?:npm|jsr):/, "");
  const scoped = bare.match(/^(@[^/@]+\/[^/@]+)/);
  if (scoped !== null) {
    return scoped[1] ?? bare;
  }
  return (bare.match(/^([^/@]+)/)?.[1] ?? bare).toLowerCase();
}

/** Name the file binds postgres.js's default export to (`import postgres from "postgres"`, `const sql = require("postgres")`). */
function postgresJsBinding(content: string): string | undefined {
  const match = content.match(
    // eslint-disable-next-line security/detect-unsafe-regex -- anchored, one unbounded run per group; benchmarked linear on 100k-char adversarial input
    /\bimport\s+(\w+)\s+from\s+["'](?:postgres|npm:postgres(?:@[^"']*)?|https:\/\/deno\.land\/x\/postgresjs[^"']*)["']|\b(?:const|let|var)\s+(\w+)\s*=\s*require\(\s*["']postgres["']\s*\)/,
  );
  return match === null ? undefined : (match[1] ?? match[2]);
}

/* eslint-disable security/detect-non-literal-regexp -- built from an identifier the file itself declares (\w+ only), never free-form text */
/** A call of `name(` that is not its own import/declaration. */
function callPattern(name: string): RegExp {
  return new RegExp(String.raw`(?<![\w.])${name}\s*\(`);
}
/* eslint-enable security/detect-non-literal-regexp */

/** The direct Postgres client this file constructs, if any (the first one). */
function clientSite(content: string, facts: RepoFacts): ClientSite | undefined {
  const modules = importedModules(content).map(packageName);
  const imports = (name: string): boolean => modules.includes(name);

  const prismaLine = lineOf(content, /\bnew\s+PrismaClient\s*\(/);
  if (prismaLine !== undefined) {
    if (modules.some((name) => name.startsWith("@prisma/adapter-"))) {
      // A driver adapter decides the connection: node-postgres is still direct; Neon / PlanetScale / D1 / libSQL are not.
      return imports("@prisma/adapter-pg") ? { kind: "pg", label: "Prisma (@prisma/adapter-pg)", line: prismaLine } : undefined;
    }
    return facts.prismaPostgres ? { kind: "prisma", label: "Prisma", line: prismaLine } : undefined;
  }

  const drizzleLine = lineOf(content, /(?<![\w.])drizzle\s*\(/);
  if (imports("pg")) {
    // eslint-disable-next-line security/detect-unsafe-regex -- anchored, one unbounded run per group; benchmarked linear on 100k-char adversarial input
    const line = lineOf(content, /\bnew\s+(?:\w+\.)?(?:Pool|Client)\s*\(/) ?? (imports("drizzle-orm") ? drizzleLine : undefined);
    if (line !== undefined) {
      return { kind: "pg", label: imports("drizzle-orm") ? "Drizzle (node-postgres)" : "node-postgres (pg)", line };
    }
  }
  if (/drizzle-orm\/node-postgres/.test(content) && drizzleLine !== undefined) {
    return { kind: "pg", label: "Drizzle (node-postgres)", line: drizzleLine };
  }

  const postgresName = postgresJsBinding(content);
  const postgresLine = postgresName === undefined ? undefined : lineOf(content, callPattern(postgresName));
  if (postgresLine !== undefined) {
    return { kind: "postgres-js", label: /drizzle-orm/.test(content) ? "Drizzle (postgres.js)" : "postgres.js", line: postgresLine };
  }
  if (/drizzle-orm\/postgres-js/.test(content) && drizzleLine !== undefined) {
    return { kind: "postgres-js", label: "Drizzle (postgres.js)", line: drizzleLine };
  }

  const knexLine = /\bclient\s*:\s*["'](?:pg|postgres|postgresql|pgnative)["']/.test(content) ? lineOf(content, /(?<![\w.])knex\s*\(/i) : undefined;
  if (knexLine !== undefined) {
    return { kind: "pg", label: "Knex", line: knexLine };
  }
  const kyselyLine = lineOf(content, /\bnew\s+PostgresDialect\s*\(/);
  if (kyselyLine !== undefined) {
    return { kind: "pg", label: "Kysely", line: kyselyLine };
  }
  const sequelizeLine = /dialect\s*:\s*["']postgres["']|postgres(?:ql)?:\/\//.test(content) || imports("pg") ? lineOf(content, /\bnew\s+Sequelize\s*\(/) : undefined;
  if (sequelizeLine !== undefined) {
    return { kind: "pg", label: "Sequelize", line: sequelizeLine };
  }
  const typeormLine = /\btype\s*:\s*["'](?:postgres|cockroachdb)["']/.test(content)
    ? lineOf(content, /\bnew\s+DataSource\s*\(|\bcreateConnection\s*\(/)
    : undefined;
  if (typeormLine !== undefined) {
    return { kind: "other", label: "TypeORM", line: typeormLine };
  }
  return undefined;
}

/** DB-URL env vars the file reads (falls back to the Prisma datasource var for Prisma). */
function siteVars(content: string, site: ClientSite, facts: RepoFacts): string[] {
  const vars = new Set<string>();
  for (const match of content.matchAll(ENV_REFERENCE_RE)) {
    const name = match[1] ?? match[2] ?? match[3] ?? match[4] ?? match[5] ?? "";
    if (DB_VAR_RE.test(name)) {
      vars.add(name);
    }
  }
  if (site.kind === "prisma" && facts.prismaUrlVar !== undefined) {
    vars.add(facts.prismaUrlVar);
  }
  return [...vars];
}

/** The verdict for one client site: which committed URLs feed it and how they route. */
interface Routing {
  /** "unknown" when nothing in the repo shows the production URL. */
  route: Route | "unknown";
  evidence: UrlEvidence[];
  /** The env var the verdict is about, when one could be named. */
  varName: string | undefined;
}

/** Works out how the connection a site opens reaches the database. */
function routingFor(vars: string[], facts: RepoFacts): Routing {
  const runtimeVars = vars.length > 0 ? vars : [...new Set(facts.evidence.map((entry) => entry.varName))].filter((name) => DB_VAR_RE.test(name) && !MIGRATION_VAR_RE.test(name));
  const evidence = facts.evidence.filter((entry) => runtimeVars.includes(entry.varName) && entry.route !== "local");
  const varName = evidence.at(0)?.varName ?? runtimeVars.at(0);
  for (const route of ["transaction", "pooled"] as const) {
    const matching = evidence.filter((entry) => entry.route === route);
    if (matching.length > 0) {
      return { route, evidence: matching, varName: matching.at(0)?.varName };
    }
  }
  const unpooled = evidence.filter((entry) => entry.route === "direct" || entry.route === "session");
  if (unpooled.length > 0) {
    return { route: unpooled.some((entry) => entry.route === "direct") ? "direct" : "session", evidence: unpooled, varName: unpooled.at(0)?.varName };
  }
  if (runtimeVars.some((name) => POOLED_VAR_RE.test(name))) {
    return { route: "pooled", evidence: [], varName };
  }
  const directVar = runtimeVars.find((name) => DIRECT_VAR_RE.test(name));
  if (directVar !== undefined) {
    return { route: "direct", evidence: [], varName: directVar };
  }
  return { route: "unknown", evidence: [], varName };
}

/** How this file reads an env var: `Deno.env.get("X")` in Deno code, `process.env.X` elsewhere. */
function envAccess(varName: string, content: string): string {
  return /\bDeno\.env\.get\(/.test(content) ? `Deno.env.get("${varName}")` : `process.env.${varName}`;
}

/** The pooled URL to switch to, tailored to the host the repo shows. */
function pooledUrlAdvice(evidence: UrlEvidence | undefined, varName: string): string {
  if (varName === "SUPABASE_DB_URL") {
    return 'SUPABASE_DB_URL is always the direct connection: copy the transaction pooler URL (Dashboard → Connect → Transaction pooler, port 6543), store it with supabase secrets set POOLER_URL=..., and connect with Deno.env.get("POOLER_URL")';
  }
  const host = evidence?.host ?? "";
  const supabaseRef = host.match(/^db\.([^.]+)\.supabase\.co$/)?.[1];
  if (supabaseRef !== undefined) {
    return `Switch it to Supabase's transaction pooler (Dashboard → Connect → Transaction pooler): postgresql://postgres.${supabaseRef}:[YOUR-PASSWORD]@aws-0-[REGION].pooler.supabase.com:6543/postgres`;
  }
  if (host.endsWith(".pooler.supabase.com")) {
    return `Switch to transaction mode: same host (${host}), port 6543 instead of 5432 — session mode still gives every function instance its own connection`;
  }
  const neon = host.match(/^(ep-[a-z0-9-]+?)(\.[a-z0-9.-]+\.neon\.tech)$/);
  if (neon !== null) {
    return `Use Neon's pooled host: ${neon[1] ?? ""}-pooler${neon[2] ?? ""}`;
  }
  if (host.endsWith(".rds.amazonaws.com")) {
    return "Put RDS Proxy in front of the database and connect to its endpoint (<name>.proxy-<id>.<region>.rds.amazonaws.com)";
  }
  return "Point it at a connection pooler — your provider's pooled endpoint (Supabase port 6543, Neon -pooler host, RDS Proxy) or PgBouncer in transaction mode";
}

/** The code-side half of the fix for each client kind. */
function clientAdvice(site: ClientSite, rawVarName: string, facts: RepoFacts, content: string): string {
  const varName = rawVarName === "SUPABASE_DB_URL" ? "POOLER_URL" : rawVarName;
  const env = envAccess(varName, content);
  switch (site.kind) {
    case "prisma":
      return `For Prisma append ?pgbouncer=true&connection_limit=1 to that URL, and keep the direct URL for migrations: datasource db { url = env("${varName}") directUrl = env("DIRECT_URL") }${facts.prismaDirectUrl ? " (directUrl is already set)" : ""}.`;
    case "postgres-js":
      return `For postgres.js disable prepared statements and keep the pool small per instance: postgres(${env}, { prepare: false, max: 1 }).`;
    case "pg":
      return `Keep the per-instance pool small: new Pool({ connectionString: ${env}, max: 1 }) (raise it only on long-lived servers).`;
    case "other":
      return "Keep the per-instance pool small (max 1–5) and turn off named prepared statements if your ORM uses them.";
  }
}

/** Where a URL was seen, for messages: `DATABASE_URL → db.x.supabase.co:5432 in .env.example:3`. */
function describeEvidence(evidence: UrlEvidence): string {
  return `${evidence.varName} → ${evidence.host}${evidence.port === undefined ? "" : `:${evidence.port}`} in ${evidence.file}:${String(evidence.line)}`;
}

/** SCALE-01 for a serverless site whose connection is not pooled; undefined when it is. */
function poolingFinding(ctx: DetectorContext, site: ClientSite, routing: Routing, facts: RepoFacts): Finding | undefined {
  if (routing.route === "transaction" || routing.route === "pooled") {
    return undefined;
  }
  const varName = routing.varName ?? "DATABASE_URL";
  const first = routing.evidence.at(0);
  const supabase = (first !== undefined && /supabase\.com?$/.test(first.host)) || varName === "SUPABASE_DB_URL";
  const limit = supabase ? " (60 on Supabase's smallest plan)" : "";
  const fix = `${pooledUrlAdvice(first, varName)}. ${clientAdvice(site, varName, facts, ctx.content)} Or ask your AI: "Make sure every database connection in my app uses connection pooling and works in transaction mode."`;
  const base = {
    ruleId: "SCALE-01",
    category: "scale" as const,
    detectorName: "db-connections",
    file: ctx.filePath,
    line: site.line,
  };
  if (routing.route === "unknown") {
    return {
      ...base,
      severity: "LOW",
      confidence: "LOW",
      message: `Serverless functions open Postgres connections with ${site.label} and nothing in the repo shows a connection pooler — if ${varName} in your host points straight at the database, a traffic spike opens a connection per function copy until the database is full and requests fail with 500s.`,
      remediation: `Verify ${varName} in your hosting dashboard goes through a pooler. ${fix}`,
    };
  }
  const where =
    first !== undefined
      ? describeEvidence(first)
      : `${varName} is the platform's direct, unpooled connection`;
  const session = routing.route === "session" ? " through the session-mode pooler, which still holds one connection per function copy" : " directly";
  return {
    ...base,
    severity: "MEDIUM",
    confidence: "HIGH",
    message: `Serverless functions connect to Postgres${session} with ${site.label} (${where}) — every function copy opens its own connections, so a traffic spike exhausts the database's limit${limit} and requests fail with 500s.`,
    remediation: fix,
    ...(first === undefined ? {} : { matchedText: `${first.host}${first.port === undefined ? "" : `:${first.port}`}` }),
  };
}

/** SCALE-03 for a site that reaches a transaction-mode pooler with prepared statements still on; undefined otherwise. */
function transactionModeFinding(ctx: DetectorContext, site: ClientSite, routing: Routing, facts: RepoFacts): Finding | undefined {
  if (routing.route !== "transaction") {
    return undefined;
  }
  const varName = routing.varName ?? "DATABASE_URL";
  const base = {
    ruleId: "SCALE-03",
    category: "scale" as const,
    detectorName: "db-connections",
    file: ctx.filePath,
    line: site.line,
    severity: "MEDIUM" as Severity,
    confidence: "MEDIUM" as const,
  };
  if (site.kind === "prisma" && !routing.evidence.some((entry) => entry.pgbouncerParam) && !POOLED_VAR_RE.test(varName)) {
    const first = routing.evidence.at(0);
    return {
      ...base,
      message: `Prisma connects through a transaction-mode pooler${first === undefined ? "" : ` (${describeEvidence(first)})`} without ?pgbouncer=true — Prisma's prepared statements collide across pooled connections and requests fail with "prepared statement already exists" once traffic picks up.`,
      remediation: `Append ?pgbouncer=true&connection_limit=1 to ${varName}${facts.prismaDirectUrl ? "" : `, and add directUrl = env("DIRECT_URL") (the direct or session-pooler URL) to the datasource so prisma migrate does not run through the pooler`}.`,
    };
  }
  if (site.kind === "postgres-js" && !/\bprepare\s*:\s*false\b/.test(ctx.content)) {
    return {
      ...base,
      message: `${site.label} connects through a transaction-mode pooler with prepared statements on — statements prepared on one pooled connection are missing on the next, so queries fail intermittently under load.`,
      remediation: `Pass prepare: false: postgres(${envAccess(varName, ctx.content)}, { prepare: false }) — Drizzle users create the postgres.js client themselves with that option and hand it to drizzle(client).`,
    };
  }
  return undefined;
}

/** Request-handler export names: Next.js route methods, Lambda / Netlify `handler`, Remix `loader` / `action`. */
const HANDLER_NAMES = new Set(["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "handler", "loader", "action"]);

/** Route-registration methods whose callback runs per request. */
const ROUTE_METHODS = new Set(["get", "post", "put", "patch", "delete", "all", "use", "route"]);

/** True when `fn` runs once per request (see SCALE-02 in the module comment). */
function isRequestHandler(fn: NodePath, serverActions: boolean): boolean {
  const node = fn.node;
  const parent = fn.parentPath;
  if (parent === null) {
    return false;
  }
  if (parent.node.type === "ExportDefaultDeclaration") {
    return true;
  }
  if (node.type === "FunctionDeclaration" && parent.node.type === "ExportNamedDeclaration") {
    return serverActions || HANDLER_NAMES.has(node.id?.name ?? "");
  }
  if (parent.node.type === "VariableDeclarator" && parent.node.id.type === "Identifier") {
    const exported = parent.parentPath?.parentPath?.node.type === "ExportNamedDeclaration";
    return exported && (serverActions || HANDLER_NAMES.has(parent.node.id.name));
  }
  if (parent.node.type === "AssignmentExpression") {
    // exports.handler = async (event) => ... / module.exports = (req, res) => ...
    const target = parent.node.left;
    return (
      target.type === "MemberExpression" &&
      target.property.type === "Identifier" &&
      ((target.object.type === "Identifier" && target.object.name === "exports" && target.property.name === "handler") ||
        (target.object.type === "Identifier" && target.object.name === "module" && target.property.name === "exports"))
    );
  }
  if (parent.node.type === "CallExpression" && parent.node.arguments.includes(node as never)) {
    const callee = parent.node.callee;
    if (callee.type === "MemberExpression" && callee.property.type === "Identifier") {
      // Deno.serve(async (req) => ...) or app.get("/x", (req, res) => ...)
      if (callee.object.type === "Identifier" && callee.object.name === "Deno" && callee.property.name === "serve") {
        return true;
      }
      const firstArg = parent.node.arguments.at(0);
      return ROUTE_METHODS.has(callee.property.name) && (firstArg?.type === "StringLiteral" || firstArg?.type === "TemplateLiteral");
    }
    return callee.type === "Identifier" && callee.name === "serve";
  }
  return false;
}

/** True when the new client is cached somewhere that outlives the call (a global, a module variable, `??=`). */
function isCachedAssignment(path: NodePath<NewExpression | CallExpression>, fn: NodePath): boolean {
  for (let current: NodePath | null = path.parentPath; current !== null && current !== fn; current = current.parentPath) {
    const node = current.node;
    if (node.type === "AssignmentExpression") {
      if (node.left.type !== "Identifier") {
        return true;
      }
      // `db = new Pool()` caches only when `db` is declared outside this function.
      return current.scope.getBinding(node.left.name)?.scope !== fn.scope;
    }
    if (node.type === "LogicalExpression" && (node.operator === "??" || node.operator === "||")) {
      return true;
    }
    if (node.type === "VariableDeclarator" || node.type === "ExpressionStatement" || node.type === "ReturnStatement") {
      return false;
    }
  }
  return false;
}

/** Names this file constructs direct clients with: constructors (`new X()`) and factories (`x()`). */
interface ClientNames {
  constructors: Map<string, string>;
  factories: Map<string, string>;
}

/** Client constructors / factories the file can call, keyed by the local name used in code. */
function clientNames(content: string): ClientNames {
  const modules = importedModules(content).map(packageName);
  const constructors = new Map<string, string>([["PrismaClient", "PrismaClient"]]);
  const factories = new Map<string, string>();
  if (modules.includes("pg")) {
    constructors.set("Pool", "pg Pool");
    constructors.set("Client", "pg Client");
  }
  const postgresName = postgresJsBinding(content);
  if (postgresName !== undefined) {
    factories.set(postgresName, "postgres.js client");
  }
  if (/drizzle-orm\/(?:node-postgres|postgres-js)/.test(content)) {
    factories.set("drizzle", "Drizzle client");
  }
  if (modules.includes("knex")) {
    factories.set("knex", "Knex instance");
  }
  return { constructors, factories };
}

/** The client name a `new X()` / `x()` / `new pg.Pool()` node constructs, when it is one of `names`. */
function constructedClient(node: NewExpression | CallExpression, names: ClientNames): string | undefined {
  const callee = node.callee;
  const lookup = node.type === "NewExpression" ? names.constructors : names.factories;
  if (callee.type === "Identifier") {
    return lookup.get(callee.name);
  }
  if (node.type === "NewExpression" && callee.type === "MemberExpression" && callee.property.type === "Identifier") {
    return lookup.get(callee.property.name);
  }
  return undefined;
}

/** SCALE-02 findings: clients constructed inside a request handler instead of once per module. */
function perRequestFindings(ctx: DetectorContext, ast: File): Finding[] {
  const names = clientNames(ctx.content);
  const serverActions = /^\s*["']use server["']/m.test(ctx.content);
  const findings: Finding[] = [];
  const visit = (path: NodePath<NewExpression | CallExpression>): void => {
    const client = constructedClient(path.node, names);
    const fn = path.getFunctionParent();
    if (client === undefined || fn === null || !isRequestHandler(fn, serverActions) || isCachedAssignment(path, fn)) {
      return;
    }
    const prisma = client === "PrismaClient";
    findings.push({
      ruleId: "SCALE-02",
      category: "scale",
      detectorName: "db-connections",
      file: ctx.filePath,
      line: path.node.loc?.start.line ?? 1,
      severity: "MEDIUM",
      confidence: "HIGH",
      message: `A new ${client} is created inside a request handler — every request opens fresh database connections${prisma ? " (and Prisma never closes them)" : ""}, so under traffic they pile up until the database refuses new ones.`,
      remediation: prisma
        ? 'Create one client per module and reuse it: in lib/db.ts, const globalForPrisma = globalThis as unknown as { prisma?: PrismaClient }; export const prisma = globalForPrisma.prisma ?? new PrismaClient(); if (process.env.NODE_ENV !== "production") globalForPrisma.prisma = prisma; — then import { prisma } from "@/lib/db" here.'
        : `Move the ${client} to module scope (e.g. lib/db.ts) so warm function copies reuse it, import it here, and point it at a pooled connection string.`,
      matchedText: client,
    });
  };
  traverseAst(ast, {
    NewExpression: visit,
    CallExpression: visit,
  });
  return findings;
}

export const dbConnectionDetector: Detector = {
  config: {
    name: "db-connections",
    category: "scale",
    globs: ["**/*.{ts,tsx,js,jsx,mjs,cjs,mts,cts}"],
    usesAst: true,
  },

  // Not declared `async`: synchronous text/AST work wrapped in Promise.resolve().
  detect(ctx: DetectorContext): Promise<Finding[]> {
    try {
      if (isTestOrFixturePath(ctx.filePath) || isToolingFile(ctx.filePath) || /^\s*["']use client["']/m.test(ctx.content)) {
        return Promise.resolve([]);
      }
      const facts = repoFacts(ctx.fileSet, ctx.stackHints);
      const site = clientSite(ctx.content, facts);
      const findings: Finding[] = [];

      // Hyperdrive pools outside the process, and Cloudflare documents a client per request with it.
      const pooledInCode = CODE_POOLED_RE.test(ctx.content);
      if (isBabelFile(ctx.ast) && !pooledInCode && (site !== undefined || /\bnew\s+PrismaClient\s*\(/.test(ctx.content))) {
        findings.push(...perRequestFindings(ctx, ctx.ast));
      }
      if (site === undefined || pooledInCode) {
        return Promise.resolve(findings);
      }

      const routing = routingFor(siteVars(ctx.content, site, facts), facts);
      if (facts.serverless || isServerlessFunctionFile(ctx.filePath, ctx.content)) {
        const pooling = poolingFinding(ctx, site, routing, facts);
        if (pooling !== undefined) {
          findings.push(pooling);
        }
      }
      const transaction = transactionModeFinding(ctx, site, routing, facts);
      if (transaction !== undefined) {
        findings.push(transaction);
      }
      return Promise.resolve(findings);
    } catch {
      // No-throw contract (src/core/types.ts Detector.detect).
      return Promise.resolve([]);
    }
  },
};
