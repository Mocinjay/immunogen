/**
 * Coverage for the first two items of "10 things that break at 10,000
 * users": #1 connection pooling and #2 the page that got slower while you
 * changed nothing (missing indexes). Each mistake has a deliberately broken
 * file in tests/fixtures/vulnerable-apps/scale-checklist (see its README)
 * and a fixed twin in tests/fixtures/clean-apps/scale-checklist-clean.
 *
 * Runs offline: queryOsvBatch is mocked at the module boundary, the same
 * pattern as hacker-checklist.test.ts.
 */
import { describe, expect, it, vi } from "vitest";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { computeScore } from "../../src/core/scoring.js";
import { promptReporter } from "../../src/reporters/prompt.js";

import type { OsvResult } from "../../src/detectors/deps/osv-client.js";

vi.mock("../../src/detectors/deps/osv-client.js", () => ({
  queryOsvBatch: (): Promise<OsvResult[]> => Promise.resolve([]),
}));

const { scan } = await import("../../src/index.js");

const __dirname = dirname(fileURLToPath(import.meta.url));
const VULNERABLE_ROOT = join(__dirname, "..", "fixtures", "vulnerable-apps", "scale-checklist");
const CLEAN_ROOT = join(__dirname, "..", "fixtures", "clean-apps", "scale-checklist-clean");

/** [what breaks, file, ruleId] — every row must fire. */
const CHECKLIST: Array<[string, string, string]> = [
  ["1. No pooler (Prisma, direct Supabase host)", "lib/prisma.ts", "SCALE-01"],
  ["1. No pooler (Edge Function on SUPABASE_DB_URL)", "supabase/functions/stats/index.ts", "SCALE-01"],
  ["1. A client per request", "app/api/posts/route.ts", "SCALE-02"],
  ["1. Prepared statements through the transaction pooler", "lib/analytics-db.ts", "SCALE-03"],
  ["2. RLS policy column without an index", "supabase/migrations/0001_todos.sql", "SCALE-04"],
  ["2. Foreign key without an index (SQL)", "supabase/migrations/0001_todos.sql", "SCALE-05"],
  ["2. Foreign key without an index (Prisma)", "prisma/schema.prisma", "SCALE-05"],
];

describe("scale checklist — every item is caught", async () => {
  const result = await scan(VULNERABLE_ROOT, { offline: true });

  it.each(CHECKLIST)("%s -> %s raises %s", (_item, file, ruleId) => {
    const hits = result.findings.filter((finding) => finding.file === file && finding.ruleId === ruleId);
    expect(hits.length, `${ruleId} on ${file}`).toBeGreaterThan(0);
  });

  it("files every finding under the scale category", () => {
    const scale = result.findings.filter((finding) => finding.ruleId.startsWith("SCALE-"));
    expect(scale.length).toBeGreaterThanOrEqual(CHECKLIST.length);
    expect(scale.every((finding) => finding.category === "scale")).toBe(true);
  });

  it("caps what scale findings cost: they lower the grade but cannot block the launch on their own", () => {
    const withoutScale = result.findings.filter((finding) => finding.category !== "scale");
    const scaleOnly = result.findings.filter((finding) => finding.category === "scale");
    expect(scaleOnly.length).toBeGreaterThan(5);
    expect(computeScore(withoutScale).score - result.score.score).toBe(20);
  });

  it("hands the coding agent a concrete refactor for each problem", () => {
    const brief = promptReporter.render(result);
    expect(brief).toContain("SCALE-01");
    expect(brief).toContain("aws-0-[REGION].pooler.supabase.com:6543");
    expect(brief).toContain("globalForPrisma.prisma ?? new PrismaClient()");
    expect(brief).toContain("prepare: false");
    expect(brief).toContain("create index if not exists todos_user_id_idx on public.todos (user_id);");
    expect(brief).toContain("@@index([authorId])");
    // The repo's own connection strings are echoed as host:port only; the
    // only URLs in the brief are fix templates with a password placeholder.
    for (const url of brief.match(/postgres(?:ql)?:\/\/\S*@/g) ?? []) {
      expect(url).toContain(":[YOUR-PASSWORD]@");
    }
    expect(brief).not.toContain("@db.abcdefghijklmnop.supabase.co");
  });
});

describe("scale checklist — the safe twin is clean", () => {
  it("raises no findings", async () => {
    const result = await scan(CLEAN_ROOT);
    expect(result.findings.map((finding) => `${finding.ruleId} ${finding.file}:${finding.line}`)).toEqual([]);
  });
});
