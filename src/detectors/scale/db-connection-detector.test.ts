import { describe, expect, it } from "vitest";

import { parseSource } from "../../core/parse/ast-cache.js";
import { dbConnectionDetector } from "./db-connection-detector.js";

import type { DetectorContext, Finding, StackHints } from "../../core/types.js";

function stack(frameworks: string[] = ["nextjs"]): StackHints {
  return {
    frameworks: new Set(frameworks),
    hasSupabase: false,
    hasFirebase: false,
    hasStripe: false,
    hasEnvFiles: false,
    hasMcpJson: false,
    hasClaudeSkills: false,
    hasCursorRules: false,
  };
}

const lines = (...parts: string[]): string => parts.join("\n");

async function run(
  filePath: string,
  content: string,
  otherFiles: Record<string, string> = {},
  frameworks: string[] = ["nextjs"],
): Promise<Finding[]> {
  const ctx: DetectorContext = {
    filePath,
    content,
    ast: parseSource(filePath, content).ast,
    stackHints: stack(frameworks),
    fileSet: new Map([[filePath, content], ...Object.entries(otherFiles)]),
  };
  return dbConnectionDetector.detect(ctx);
}

async function summarize(...args: Parameters<typeof run>): Promise<string[]> {
  return (await run(...args)).map((finding) => `${finding.ruleId} ${finding.severity}/${finding.confidence} L${String(finding.line)}`);
}

const PRISMA_LIB = lines('import { PrismaClient } from "@prisma/client";', "", "export const prisma = new PrismaClient();");
const PRISMA_SCHEMA = lines("datasource db {", '  provider = "postgresql"', '  url      = env("DATABASE_URL")', "}");
const SUPABASE_DIRECT = "DATABASE_URL=postgresql://postgres:[YOUR-PASSWORD]@db.abcdefghijkl.supabase.co:5432/postgres\n";
const SUPABASE_TRANSACTION =
  "DATABASE_URL=postgresql://postgres.abcdefghijkl:[YOUR-PASSWORD]@aws-0-us-east-1.pooler.supabase.com:6543/postgres\n";

describe("dbConnectionDetector — SCALE-01 unpooled connections in serverless apps", () => {
  it("flags Prisma on Next.js whose .env.example points at Supabase's direct host, with a tailored fix", async () => {
    const [finding, ...rest] = await run("lib/prisma.ts", PRISMA_LIB, {
      "prisma/schema.prisma": PRISMA_SCHEMA,
      ".env.example": SUPABASE_DIRECT,
    });
    expect(rest).toHaveLength(0);
    expect(finding).toMatchObject({ ruleId: "SCALE-01", category: "scale", severity: "MEDIUM", confidence: "HIGH", line: 3 });
    expect(finding?.message).toContain("db.abcdefghijkl.supabase.co:5432 in .env.example:1");
    expect(finding?.message).toContain("60 on Supabase's smallest plan");
    expect(finding?.remediation).toContain("postgres.abcdefghijkl:[YOUR-PASSWORD]@aws-0-[REGION].pooler.supabase.com:6543");
    expect(finding?.remediation).toContain("?pgbouncer=true&connection_limit=1");
    expect(finding?.remediation).toContain('directUrl = env("DIRECT_URL")');
    // Credentials never reach the report.
    expect(finding?.matchedText).toBe("db.abcdefghijkl.supabase.co:5432");
    expect(JSON.stringify(finding)).not.toContain("YOUR-PASSWORD]@db");
  });

  it("recognizes a templated Supabase host (db.[YOUR-PROJECT-REF].supabase.co) as direct", async () => {
    const result = await summarize("lib/prisma.ts", PRISMA_LIB, {
      "prisma/schema.prisma": PRISMA_SCHEMA,
      ".env.example": "DATABASE_URL=postgresql://postgres:[YOUR-PASSWORD]@db.[YOUR-PROJECT-REF].supabase.co:5432/postgres\n",
    });
    expect(result).toEqual(["SCALE-01 MEDIUM/HIGH L3"]);
  });

  it("flags Supabase's session-mode pooler (port 5432) and says to switch to 6543", async () => {
    const [finding] = await run("lib/prisma.ts", PRISMA_LIB, {
      "prisma/schema.prisma": PRISMA_SCHEMA,
      ".env.example": "DATABASE_URL=postgresql://postgres.ref:pw@aws-0-us-east-1.pooler.supabase.com:5432/postgres\n",
    });
    expect(finding?.ruleId).toBe("SCALE-01");
    expect(finding?.message).toContain("session-mode pooler");
    expect(finding?.remediation).toContain("port 6543 instead of 5432");
  });

  it("suggests Neon's -pooler host for a direct Neon endpoint", async () => {
    const code = lines('import postgres from "postgres";', "export const sql = postgres(process.env.DATABASE_URL!, { prepare: false });");
    const [finding] = await run("lib/db.ts", code, {
      ".env.example": "DATABASE_URL=postgresql://u:p@ep-cool-darkness-123456.us-east-2.aws.neon.tech/neondb?sslmode=require\n",
    });
    expect(finding?.ruleId).toBe("SCALE-01");
    expect(finding?.remediation).toContain("ep-cool-darkness-123456-pooler.us-east-2.aws.neon.tech");
    expect(finding?.remediation).toContain("prepare: false, max: 1");
  });

  it("suggests RDS Proxy for a direct RDS endpoint (pg Pool in a Lambda project)", async () => {
    const code = lines('import { Pool } from "pg";', "const pool = new Pool({ connectionString: process.env.DB_URL });");
    const [finding] = await run(
      "src/db.ts",
      code,
      { "serverless.yml": "service: api\n", ".env.example": "DB_URL=postgres://app:pw@mydb.c9akciq32.us-east-1.rds.amazonaws.com:5432/app\n" },
      [],
    );
    expect(finding?.ruleId).toBe("SCALE-01");
    expect(finding?.remediation).toContain("RDS Proxy");
    expect(finding?.remediation).toContain("max: 1");
  });

  it("treats SUPABASE_DB_URL in an Edge Function as the direct connection even with no env file", async () => {
    const code = lines(
      'import postgres from "https://deno.land/x/postgresjs@v3.4.4/mod.js";',
      'const sql = postgres(Deno.env.get("SUPABASE_DB_URL")!);',
      "Deno.serve(async () => Response.json(await sql`select 1`));",
    );
    const [finding] = await run("supabase/functions/stats/index.ts", code, {}, []);
    expect(finding).toMatchObject({ ruleId: "SCALE-01", severity: "MEDIUM", confidence: "HIGH" });
    expect(finding?.message).toContain("SUPABASE_DB_URL is the platform's direct, unpooled connection");
    expect(finding?.remediation).toContain("supabase secrets set POOLER_URL=");
    expect(finding?.remediation).toContain('postgres(Deno.env.get("POOLER_URL"), { prepare: false, max: 1 })');
  });

  it("flags a direct-by-name variable (POSTGRES_URL_NON_POOLING) used at runtime", async () => {
    const code = lines('import { drizzle } from "drizzle-orm/node-postgres";', "export const db = drizzle(process.env.POSTGRES_URL_NON_POOLING!);");
    expect(await summarize("lib/db.ts", code)).toEqual(["SCALE-01 MEDIUM/HIGH L2"]);
  });

  it("asks to verify (LOW/LOW) when no URL is visible in the repo", async () => {
    const result = await run("lib/prisma.ts", PRISMA_LIB, { "prisma/schema.prisma": PRISMA_SCHEMA, ".env.example": "DATABASE_URL=\n" });
    expect(result.map((finding) => `${finding.ruleId} ${finding.severity}/${finding.confidence}`)).toEqual(["SCALE-01 LOW/LOW"]);
    expect(result[0]?.remediation).toContain("Verify DATABASE_URL in your hosting dashboard");
  });

  it("treats a localhost-only .env as no evidence about production", async () => {
    const result = await summarize("lib/prisma.ts", PRISMA_LIB, {
      "prisma/schema.prisma": PRISMA_SCHEMA,
      ".env": "DATABASE_URL=postgres://postgres:postgres@localhost:5432/app\n",
    });
    expect(result).toEqual(["SCALE-01 LOW/LOW L3"]);
  });

  it.each([
    ["Supabase transaction pooler with pgbouncer=true", "DATABASE_URL=postgresql://p.ref:pw@aws-0-eu-west-1.pooler.supabase.com:6543/postgres?pgbouncer=true\n"],
    ["Neon pooled host", "DATABASE_URL=postgresql://u:p@ep-x-1-pooler.us-east-2.aws.neon.tech/db?pgbouncer=true\n"],
    ["RDS Proxy", "DATABASE_URL=postgresql://u:p@app.proxy-abc123.us-east-1.rds.amazonaws.com:5432/db\n"],
    ["Prisma Accelerate", "DATABASE_URL=prisma://accelerate.prisma-data.net/?api_key=x\n"],
  ])("does not flag a pooled URL: %s", async (_label, env) => {
    expect(await summarize("lib/prisma.ts", PRISMA_LIB, { "prisma/schema.prisma": PRISMA_SCHEMA, ".env.example": env })).toEqual([]);
  });

  it("does not flag the pooled-by-convention Vercel variable POSTGRES_PRISMA_URL", async () => {
    const schema = PRISMA_SCHEMA.replace('env("DATABASE_URL")', 'env("POSTGRES_PRISMA_URL")');
    expect(await summarize("lib/prisma.ts", PRISMA_LIB, { "prisma/schema.prisma": schema })).toEqual([]);
  });

  it("does not flag a long-running server (no serverless signal)", async () => {
    const code = lines('import { Pool } from "pg";', "export const pool = new Pool({ connectionString: process.env.DATABASE_URL });");
    expect(await summarize("server/db.ts", code, { ".env.example": SUPABASE_DIRECT }, ["express"])).toEqual([]);
  });

  it("does not flag supabase-js, serverless drivers, Hyperdrive or Prisma Accelerate", async () => {
    const cases = [
      lines('import { createClient } from "@supabase/supabase-js";', "export const supabase = createClient(url, key);"),
      lines('import { neon } from "@neondatabase/serverless";', 'import { drizzle } from "drizzle-orm/neon-http";', "export const db = drizzle(neon(process.env.DATABASE_URL!));"),
      lines('import { Pool } from "pg";', "export default { async fetch(req, env) { const pool = new Pool({ connectionString: env.HYPERDRIVE.connectionString }); } };"),
      lines('import { PrismaClient } from "@prisma/client/edge";', 'import { withAccelerate } from "@prisma/extension-accelerate";', "export const prisma = new PrismaClient().$extends(withAccelerate());"),
      lines('import { PrismaClient } from "@prisma/client";', 'import { PrismaNeon } from "@prisma/adapter-neon";', "export const prisma = new PrismaClient({ adapter: new PrismaNeon({ connectionString }) });"),
    ];
    for (const code of cases) {
      expect(await summarize("lib/db.ts", code, { ".env.example": SUPABASE_DIRECT })).toEqual([]);
    }
  });

  it("does not flag a Prisma schema on MySQL or SQLite", async () => {
    const schema = PRISMA_SCHEMA.replace('"postgresql"', '"sqlite"');
    expect(await summarize("lib/prisma.ts", PRISMA_LIB, { "prisma/schema.prisma": schema })).toEqual([]);
  });

  it("skips seed scripts, migrations, tooling config and tests", async () => {
    const code = lines('import { Pool } from "pg";', "const pool = new Pool();");
    for (const path of ["scripts/seed.ts", "prisma/seed.ts", "drizzle.config.ts", "lib/db.test.ts", "migrations/run.ts"]) {
      expect(await summarize(path, code, { ".env.example": SUPABASE_DIRECT })).toEqual([]);
    }
  });
});

describe("dbConnectionDetector — SCALE-02 a database client per request", () => {
  it("flags new PrismaClient() inside a Next.js route handler, with the singleton refactor", async () => {
    const code = lines(
      'import { PrismaClient } from "@prisma/client";',
      "export async function GET() {",
      "  const prisma = new PrismaClient();",
      "  return Response.json(await prisma.post.findMany());",
      "}",
    );
    const findings = await run("app/api/posts/route.ts", code, { "prisma/schema.prisma": PRISMA_SCHEMA });
    const perRequest = findings.find((finding) => finding.ruleId === "SCALE-02");
    expect(perRequest).toMatchObject({ severity: "MEDIUM", confidence: "HIGH", line: 3 });
    expect(perRequest?.message).toContain("Prisma never closes them");
    expect(perRequest?.remediation).toContain("globalForPrisma.prisma ?? new PrismaClient()");
  });

  it.each([
    ["an Express route", lines('import pg from "pg";', 'app.get("/users", async (req, res) => {', "  const client = new pg.Client();", "  await client.connect();", "});")],
    ["a Pages API route", lines('import { Pool } from "pg";', "export default async function handler(req, res) {", "  const pool = new Pool();", "}")],
    ["a Lambda handler", lines('const { Pool } = require("pg");', "exports.handler = async (event) => {", "  const pool = new Pool();", "};")],
    ["a Server Action", lines('"use server";', 'import postgres from "postgres";', "export async function save(data) {", "  const sql = postgres(process.env.DATABASE_URL);", "}")],
    ["a Deno.serve callback", lines('import postgres from "npm:postgres";', "Deno.serve(async (req) => {", '  const sql = postgres(Deno.env.get("DB_URL"));', "});")],
    ["a chained one-off client", lines('import { PrismaClient } from "@prisma/client";', "export async function POST() {", "  return Response.json(await new PrismaClient().user.count());", "}")],
  ])("flags %s", async (_label, code) => {
    const findings = await run("api/handler.ts", code, {}, ["express"]);
    expect(findings.filter((finding) => finding.ruleId === "SCALE-02")).toHaveLength(1);
  });

  it.each([
    ["a module-level client", PRISMA_LIB],
    ["a lazily cached module variable", lines('import { Pool } from "pg";', "let pool;", "export async function GET() {", "  pool ??= new Pool();", "  if (!pool) { pool = new Pool(); }", "}")],
    ["a globalThis cache", lines('import { PrismaClient } from "@prisma/client";', "export async function GET() {", "  const prisma = globalThis.prisma || new PrismaClient();", "  globalThis.prisma = prisma;", "}")],
    ["a non-handler helper", lines('import { Pool } from "pg";', "export function makePool() {", "  return new Pool();", "}")],
    ["a pg Client name from another library", lines('import { Client } from "@notionhq/client";', "export async function GET() {", "  const notion = new Client({ auth });", "}")],
  ])("does not flag %s", async (_label, code) => {
    const findings = await run("app/api/x/route.ts", code);
    expect(findings.filter((finding) => finding.ruleId === "SCALE-02")).toEqual([]);
  });
});

describe("dbConnectionDetector — SCALE-03 transaction-mode pooler with prepared statements", () => {
  it("flags Prisma through port 6543 without ?pgbouncer=true and asks for directUrl", async () => {
    const findings = await run("lib/prisma.ts", PRISMA_LIB, { "prisma/schema.prisma": PRISMA_SCHEMA, ".env.example": SUPABASE_TRANSACTION });
    expect(findings.map((finding) => `${finding.ruleId} ${finding.severity}/${finding.confidence}`)).toEqual(["SCALE-03 MEDIUM/MEDIUM"]);
    expect(findings[0]?.message).toContain("prepared statement already exists");
    expect(findings[0]?.remediation).toContain("?pgbouncer=true&connection_limit=1");
    expect(findings[0]?.remediation).toContain('directUrl = env("DIRECT_URL")');
  });

  it("does not repeat the directUrl advice when the schema already has one", async () => {
    const schema = PRISMA_SCHEMA.replace("}", '  directUrl = env("DIRECT_URL")\n}');
    const [finding] = await run("lib/prisma.ts", PRISMA_LIB, { "prisma/schema.prisma": schema, ".env.example": SUPABASE_TRANSACTION });
    expect(finding?.remediation).not.toContain("directUrl");
  });

  it("flags Drizzle over postgres.js through the pooler without prepare: false", async () => {
    const code = lines(
      'import { drizzle } from "drizzle-orm/postgres-js";',
      'import postgres from "postgres";',
      "const client = postgres(process.env.DATABASE_URL!);",
      "export const db = drizzle(client);",
    );
    const findings = await run("db/index.ts", code, { ".env.example": SUPABASE_TRANSACTION });
    expect(findings.map((finding) => `${finding.ruleId} L${String(finding.line)}`)).toEqual(["SCALE-03 L3"]);
    expect(findings[0]?.remediation).toContain("prepare: false");
  });

  it("is satisfied by prepare: false, and never fires for node-postgres", async () => {
    const postgresJs = lines('import postgres from "postgres";', "export const sql = postgres(process.env.DATABASE_URL!, { prepare: false });");
    const pg = lines('import { Pool } from "pg";', "export const pool = new Pool({ connectionString: process.env.DATABASE_URL });");
    expect(await summarize("lib/db.ts", postgresJs, { ".env.example": SUPABASE_TRANSACTION })).toEqual([]);
    expect(await summarize("lib/db.ts", pg, { ".env.example": SUPABASE_TRANSACTION })).toEqual([]);
  });
});

describe("dbConnectionDetector — robustness", () => {
  it("returns [] instead of throwing on garbage input", async () => {
    const ctx = { filePath: "lib/db.ts", content: "new PrismaClient(", stackHints: stack(), fileSet: null } as unknown as DetectorContext;
    await expect(dbConnectionDetector.detect(ctx)).resolves.toEqual([]);
  });
});
