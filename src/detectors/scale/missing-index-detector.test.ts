import { describe, expect, it } from "vitest";

import { missingIndexDetector } from "./missing-index-detector.js";

import type { DetectorContext, Finding, StackHints } from "../../core/types.js";

const STACK_HINTS: StackHints = {
  frameworks: new Set(["supabase"]),
  hasSupabase: true,
  hasFirebase: false,
  hasStripe: false,
  hasEnvFiles: false,
  hasMcpJson: false,
  hasClaudeSkills: false,
  hasCursorRules: false,
};

const lines = (...parts: string[]): string => parts.join("\n");

/** Runs the detector over every file of `files` (as the registry would) and returns all findings. */
async function scanFiles(files: Record<string, string>): Promise<Finding[]> {
  const fileSet = new Map(Object.entries(files));
  const findings: Finding[] = [];
  for (const [filePath, content] of fileSet) {
    const ctx: DetectorContext = { filePath, content, stackHints: STACK_HINTS, fileSet };
    findings.push(...(await missingIndexDetector.detect(ctx)));
  }
  return findings;
}

async function summarize(files: Record<string, string>): Promise<string[]> {
  return (await scanFiles(files)).map(
    (finding) => `${finding.ruleId} ${finding.severity}/${finding.confidence} ${finding.file}:${String(finding.line)} ${finding.matchedText ?? ""}`,
  );
}

const TODOS = lines(
  "create table public.todos (",
  "  id bigint generated always as identity primary key,",
  "  user_id uuid not null references auth.users (id) on delete cascade,",
  "  project_id bigint references public.projects (id),",
  "  title text not null",
  ");",
  "alter table public.todos enable row level security;",
  "",
  'create policy "own todos" on public.todos for select',
  "  using (auth.uid() = user_id);",
  'create policy "insert own todos" on public.todos for insert',
  "  with check ((select auth.uid()) = user_id);",
);

describe("missingIndexDetector — SCALE-04 RLS policy column without an index", () => {
  it("flags the policy column once (at its first policy) and the other foreign key separately", async () => {
    const findings = await scanFiles({ "supabase/migrations/0001_todos.sql": TODOS });
    expect(findings.map((finding) => `${finding.ruleId} ${finding.severity}/${finding.confidence} L${String(finding.line)} ${finding.matchedText ?? ""}`)).toEqual([
      "SCALE-04 LOW/HIGH L9 public.todos.user_id",
      "SCALE-05 LOW/MEDIUM L4 public.todos.project_id",
    ]);
    const [policy, foreignKey] = findings;
    expect(policy?.category).toBe("scale");
    expect(policy?.remediation).toContain("create index if not exists todos_user_id_idx on public.todos (user_id);");
    expect(policy?.remediation).toContain("(select auth.uid()) = user_id");
    expect(foreignKey?.remediation).toBe("Add a migration: create index if not exists todos_project_id_idx on public.todos (project_id);");
  });

  it("is satisfied by an index in a later migration, a composite index led by the column, or a unique constraint", async () => {
    for (const fix of [
      "create index todos_user_id_idx on public.todos using btree (user_id);",
      "create index concurrently if not exists on todos (user_id, created_at desc);",
      'alter table public.todos add constraint todos_user_project unique (user_id, project_id);',
    ]) {
      const result = await summarize({ "supabase/migrations/0001_todos.sql": TODOS, "supabase/migrations/0002_idx.sql": `${fix}\ncreate index on public.todos (project_id);` });
      expect(result, fix).toEqual([]);
    }
  });

  it("does not count an index that only has the column second, or an expression index", async () => {
    const result = await summarize({
      "supabase/migrations/0001_todos.sql": TODOS,
      "supabase/migrations/0002_idx.sql": "create index on public.todos (project_id, user_id);\ncreate index on public.todos ((lower(user_id::text)));",
    });
    expect(result).toEqual(["SCALE-04 LOW/HIGH supabase/migrations/0001_todos.sql:9 public.todos.user_id"]);
  });

  it("does not attribute a subquery's columns to the policy's table", async () => {
    const sql = lines(
      "create table public.docs (id uuid primary key, org_id uuid not null, owner_id uuid not null);",
      "create index on public.docs (org_id);",
      'create policy "org members" on public.docs for select using (',
      "  org_id in (select org_id from public.members where owner_id = auth.uid())",
      ");",
    );
    expect(await summarize({ "supabase/migrations/0001.sql": sql })).toEqual([]);
  });

  it("skips tables the repo never creates, primary keys, and non-uid predicates", async () => {
    const sql = lines(
      "alter table profiles enable row level security;",
      'create policy "own profile" on profiles for select using (auth.uid() = id);',
      "create table public.notes (id uuid primary key references auth.users, body text);",
      'create policy "own note" on public.notes using (auth.uid() = id);',
      'create policy "public read" on public.notes for select using (true);',
    );
    expect(await summarize({ "supabase/migrations/0001.sql": sql })).toEqual([]);
  });

  it("ignores statements inside comments and function bodies", async () => {
    const sql = lines(
      "-- create table public.ghost (owner_id uuid references auth.users);",
      "create function f() returns void as $$ create table public.inner_t (a_id uuid references public.a); $$ language sql;",
    );
    expect(await summarize({ "supabase/migrations/0001.sql": sql })).toEqual([]);
  });
});

describe("missingIndexDetector — SCALE-05 foreign key without an index", () => {
  it("flags table-level and ALTER TABLE foreign keys with their own lines", async () => {
    const sql = lines(
      "create table orders (",
      "  id serial primary key,",
      "  customer_id int not null,",
      "  constraint orders_customer_fk foreign key (customer_id) references customers (id)",
      ");",
      "alter table orders add column coupon_id int references coupons (id), add constraint fk_store foreign key (store_id) references stores (id);",
      "alter table orders add column store_id int;",
    );
    const findings = await scanFiles({ "db/schema.sql": sql });
    expect(findings.map((finding) => `${finding.ruleId} L${String(finding.line)}`)).toEqual(["SCALE-05 L4"]);
    expect(findings[0]?.message).toContain(
      "3 foreign keys here have no index (public.orders.customer_id (line 4), public.orders.coupon_id (line 6), public.orders.store_id (line 6))",
    );
    expect(findings[0]?.remediation).toBe(
      "Add a migration: create index if not exists orders_customer_id_idx on public.orders (customer_id); create index if not exists orders_coupon_id_idx on public.orders (coupon_id); create index if not exists orders_store_id_idx on public.orders (store_id);",
    );
  });

  it("reports once per migration file, so each finding is one ready-to-paste migration", async () => {
    const findings = await scanFiles({
      "supabase/migrations/0001.sql": "create table a (id int primary key, x_id int references x, y_id int references y);",
      "supabase/migrations/0002.sql": "create table b (id int primary key, z_id int references z);",
    });
    expect(findings.map((finding) => `${finding.file}:${String(finding.line)}`)).toEqual(["supabase/migrations/0001.sql:1", "supabase/migrations/0002.sql:1"]);
    expect(findings[0]?.remediation).toContain("a_x_id_idx");
    expect(findings[0]?.remediation).toContain("a_y_id_idx");
  });

  it("covers a join table's leading primary-key column but not the second one", async () => {
    const sql = "create table post_tags (post_id int references posts, tag_id int references tags, primary key (post_id, tag_id));";
    expect(await summarize({ "db/schema.sql": sql })).toEqual(["SCALE-05 LOW/MEDIUM db/schema.sql:1 public.post_tags.tag_id"]);
  });

  it("skips MySQL migrations (InnoDB indexes foreign keys itself)", async () => {
    const sql = "CREATE TABLE `orders` (`id` int AUTO_INCREMENT PRIMARY KEY, `user_id` int REFERENCES users(id)) ENGINE=InnoDB;";
    expect(await summarize({ "db/schema.sql": sql })).toEqual([]);
  });

  it("flags a Prisma relation field with no @@index and suggests the exact attribute", async () => {
    const schema = lines(
      "datasource db {",
      '  provider = "postgresql"',
      '  url      = env("DATABASE_URL")',
      "}",
      "model User {",
      "  id    String @id @default(cuid())",
      "  posts Post[]",
      "}",
      "model Post {",
      "  id       String @id @default(cuid())",
      "  authorId String",
      "  author   User   @relation(fields: [authorId], references: [id])",
      "  orgId    String",
      "  org      Org    @relation(fields: [orgId], references: [id])",
      "  @@index([orgId, createdAt(sort: Desc)])",
      "}",
    );
    const findings = await scanFiles({ "prisma/schema.prisma": schema, "prisma/migrations/0001/migration.sql": "create table posts (author_id text references users);" });
    expect(findings.map((finding) => `${finding.ruleId} L${String(finding.line)} ${finding.matchedText ?? ""}`)).toEqual(["SCALE-05 L12 Post.authorId"]);
    expect(findings[0]?.remediation).toBe("Add @@index([authorId]) to model Post in prisma/schema.prisma, then run prisma migrate dev.");
  });

  it("skips a Prisma schema on MySQL with foreign keys, but not one with relationMode = prisma", async () => {
    const model = lines("model Post {", "  id String @id", "  authorId String", "  author User @relation(fields: [authorId], references: [id])", "}");
    const mysql = lines("datasource db {", '  provider = "mysql"', '  url = env("DATABASE_URL")', "}", model);
    const emulated = mysql.replace('url = env("DATABASE_URL")', 'url = env("DATABASE_URL")\n  relationMode = "prisma"');
    expect(await summarize({ "prisma/schema.prisma": mysql })).toEqual([]);
    expect(await summarize({ "prisma/schema.prisma": emulated })).toHaveLength(1);
  });

  it("ignores migrations under test directories", async () => {
    expect(await summarize({ "tests/fixtures/schema.sql": "create table t (a_id int references a);" })).toEqual([]);
  });

  it("stays linear on a large hostile migration", async () => {
    const huge = `create table t (${"a ".repeat(30_000)}`;
    const policy = `create policy p on t using (${"auth.uid() = ".repeat(5_000)}`;
    const started = performance.now();
    await scanFiles({ "supabase/migrations/0001.sql": `${huge};\n${policy};` });
    expect(performance.now() - started).toBeLessThan(2_000);
  });
});
