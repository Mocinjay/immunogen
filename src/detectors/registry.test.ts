import { describe, expect, it, vi } from "vitest";

import { DEFAULT_DETECTORS, matchesGlob, runDetectors, runDetectorsDetailed } from "./registry.js";
import { secretsDetector } from "./secrets/index.js";

import type { Detector, Finding, ScanContext, StackHints } from "../core/types.js";

/** Minimal StackHints fixture for an inline ScanContext literal. */
const STACK_HINTS: StackHints = {
  frameworks: new Set(),
  hasSupabase: false,
  hasFirebase: false,
  hasStripe: false,
  hasEnvFiles: false,
  hasMcpJson: false,
  hasClaudeSkills: false,
  hasCursorRules: false,
};

/** Builds a minimal ScanContext literal from a fileSet spec, without the ingestion layer. */
function makeScanContext(files: Record<string, string>): ScanContext {
  return {
    rootPath: "/repo",
    fileSet: new Map(Object.entries(files)),
    stackHints: STACK_HINTS,
    options: {},
    diagnostics: [],
  };
}

const STRIPE_KEY = "sk_live_4eC39HqLyjWDarjtT1zdp7dc";

describe("runDetectors — fan-out and aggregation", () => {
  it("returns findings with category 'secrets' for a file containing a sk_live_ secret", async () => {
    const ctx = makeScanContext({
      "src/config.ts": `const stripeKey = "${STRIPE_KEY}";`,
    });

    const findings = await runDetectors(ctx);

    expect(findings.length).toBeGreaterThanOrEqual(1);
    for (const finding of findings) {
      expect(finding.category).toBe("secrets");
    }
  });

  it("DEFAULT_DETECTORS contains the secretsDetector", () => {
    expect(DEFAULT_DETECTORS).toContain(secretsDetector);
  });

  it("DEFAULT_DETECTORS contains every expected detector by config.name (catches a future dropped registration)", () => {
    const names = new Set(DEFAULT_DETECTORS.map((detector) => detector.config.name));
    const expectedNames = [
      "secrets",
      "committed-env",
      "client-exposure",
      "config-debug",
      "cors",
      "csp",
      "stripe-webhook",
      "legal",
      "firebase-rules",
      "supabase",
      "supabase-rls",
      "route-auth",
      "server-route-auth",
      "py-go-route-auth",
      "xss",
      "dangerous-code",
      "py-go-code",
      "rate-limit",
      "osv",
      "prompt-injection",
      "exfiltration",
      "mcp-poisoning",
      "mcp-least-privilege",
      "agent-autorun",
      "package-registry",
      "idor",
      "admin-access",
      "mass-assignment",
      "insecure-random",
      "commerce-logic",
      "file-upload",
      "llm-app",
      "db-connections",
      "missing-index",
    ];

    for (const expectedName of expectedNames) {
      expect(names.has(expectedName)).toBe(true);
    }
    expect(DEFAULT_DETECTORS.length).toBe(expectedNames.length);
  });
});

describe("runDetectors — failure isolation (Promise.allSettled)", () => {
  it("isolates a detector whose detect() rejects and still returns the other detector's findings", async () => {
    const throwingDetector: Detector = {
      config: {
        name: "throwing-stub",
        category: "secrets",
        globs: ["**/*"],
      },
      detect: () => Promise.reject(new Error("simulated detector crash")),
    };

    const ctx = makeScanContext({
      "src/config.ts": `const stripeKey = "${STRIPE_KEY}";`,
    });

    const result = await runDetectors(ctx, [secretsDetector, throwingDetector]);

    expect(result.length).toBeGreaterThanOrEqual(1);
    expect(result.some((finding) => finding.ruleId === "SEC-01")).toBe(true);
  });

  it("never rejects even when every registered detector throws", async () => {
    const throwingDetector: Detector = {
      config: { name: "throwing-stub", category: "secrets", globs: ["**/*"] },
      detect: () => Promise.reject(new Error("simulated detector crash")),
    };

    const ctx = makeScanContext({ "src/config.ts": "const a = 1;" });

    await expect(runDetectors(ctx, [throwingDetector])).resolves.toEqual([]);
  });
});

describe("runDetectors — glob pre-filter", () => {
  it("only invokes a detector for files matching its config.globs", async () => {
    const detectSpy = vi.fn().mockResolvedValue([]);
    const scopedDetector: Detector = {
      config: { name: "scoped-stub", category: "secrets", globs: ["**/*.ts"] },
      detect: detectSpy,
    };

    const ctx = makeScanContext({
      "src/config.ts": "const a = 1;",
      "README.md": "# hello",
      "assets/logo.png": "binary-ish",
    });

    await runDetectors(ctx, [scopedDetector]);

    expect(detectSpy).toHaveBeenCalledTimes(1);
    expect(detectSpy).toHaveBeenCalledWith(expect.objectContaining({ filePath: "src/config.ts" }));
  });

  it("produces no detect() call for a detector when no file matches its globs", async () => {
    const detectSpy = vi.fn().mockResolvedValue([]);
    const noMatchDetector: Detector = {
      config: { name: "no-match-stub", category: "secrets", globs: ["**/*.py"] },
      detect: detectSpy,
    };

    const ctx = makeScanContext({ "src/config.ts": "const a = 1;" });

    await runDetectors(ctx, [noMatchDetector]);

    expect(detectSpy).not.toHaveBeenCalled();
  });
});

describe("runDetectors — deterministic sort order", () => {
  it("orders findings with the highest severity first", async () => {
    const ctx = makeScanContext({
      // SEC-06 (HIGH) on one line, SEC-01 (CRITICAL) on another, in low-to-high source order.
      "src/config.ts": [
        'const apiSecret = "aB3xQ9zK2mN7pL5wR8tY4vU6sD1fG0hJ2kM8nQ4r";',
        `const stripeKey = "${STRIPE_KEY}";`,
      ].join("\n"),
    });

    const findings = await runDetectors(ctx);

    expect(findings.length).toBeGreaterThanOrEqual(2);
    expect(findings[0]?.severity).toBe("CRITICAL");
    const ranks = findings.map((f) => f.severity);
    const criticalIndex = ranks.indexOf("CRITICAL");
    const highIndex = ranks.indexOf("HIGH");
    if (highIndex !== -1) {
      expect(criticalIndex).toBeLessThan(highIndex);
    }
  });
});

describe("matchesGlob", () => {
  it("'**/*.ts' matches a nested .ts file", () => {
    expect(matchesGlob("src/a/b.ts", ["**/*.ts"])).toBe(true);
  });

  it("'**/*.ts' matches a root-level .ts file (zero leading segments)", () => {
    expect(matchesGlob("a.ts", ["**/*.ts"])).toBe(true);
  });

  it("'**/*.ts' does not match a .js file", () => {
    expect(matchesGlob("src/a.js", ["**/*.ts"])).toBe(false);
  });

  it("supports '{a,b}' brace alternation", () => {
    expect(matchesGlob("a.ts", ["*.{ts,tsx}"])).toBe(true);
    expect(matchesGlob("a.tsx", ["*.{ts,tsx}"])).toBe(true);
    expect(matchesGlob("a.js", ["*.{ts,tsx}"])).toBe(false);
  });

  it("a single '*' does not cross a path separator", () => {
    expect(matchesGlob("a.ts", ["*.ts"])).toBe(true);
    expect(matchesGlob("src/a.ts", ["*.ts"])).toBe(false);
  });

  it("matches '**/.env*' against a nested dotenv-style file", () => {
    expect(matchesGlob("nested/.env.local", ["**/.env*"])).toBe(true);
    expect(matchesGlob(".env", ["**/.env*"])).toBe(true);
  });

  it("returns false when no glob in the list matches", () => {
    expect(matchesGlob("image.png", ["**/*.ts", "**/*.js"])).toBe(false);
  });
});

describe("runDetectors — inline immunogen-ignore suppression", () => {
  const flagEveryLine: Detector = {
    config: { name: "every-line", category: "secrets", globs: ["**/*"] },
    detect(ctx) {
      return Promise.resolve(
        ctx.content.split("\n").map((_, index) => ({
          ruleId: index % 2 === 0 ? "SEC-06" : "AUTH-01",
          category: "secrets" as const,
          detectorName: "every-line",
          file: ctx.filePath,
          line: index + 1,
          severity: "HIGH" as const,
          confidence: "HIGH" as const,
          message: "m",
          remediation: "r",
        })),
      );
    },
  };

  function makeScanContext(content: string, noIgnore = false): ScanContext {
    return {
      rootPath: "/repo",
      fileSet: new Map([["src/a.ts", content]]),
        stackHints: {
        frameworks: new Set(),
        hasSupabase: false,
        hasFirebase: false,
        hasStripe: false,
        hasEnvFiles: false,
        hasMcpJson: false,
        hasClaudeSkills: false,
        hasCursorRules: false,
      },
      options: noIgnore ? { noIgnore: true } : {},
      diagnostics: [],
    };
  }

  it("suppresses findings on the marker's own line and the line below it", async () => {
    const content = ["a // immunogen-ignore", "b", "c", "d"].join("\n");

    const findings = await runDetectors(makeScanContext(content), [flagEveryLine]);

    expect(findings.map((finding) => finding.line).sort()).toEqual([3, 4]);
  });

  it("returns the silenced findings with their suppression comment instead of dropping them", async () => {
    const content = ["a // immunogen-ignore — reviewed, public endpoint", "b", "c"].join("\n");

    const { findings, suppressed } = await runDetectorsDetailed(makeScanContext(content), [flagEveryLine]);

    expect(findings.map((finding) => finding.line)).toEqual([3]);
    expect(suppressed.map((finding) => finding.line)).toEqual([1, 2]);
    expect(suppressed[0]?.justification).toBe("immunogen-ignore — reviewed, public endpoint");
  });

  it("reports nothing as suppressed under --no-ignore", async () => {
    const content = ["a // immunogen-ignore", "b"].join("\n");

    const { findings, suppressed } = await runDetectorsDetailed(makeScanContext(content, true), [flagEveryLine]);

    expect(findings).toHaveLength(2);
    expect(suppressed).toEqual([]);
  });

  it("only suppresses the listed rule ids when ids are given", async () => {
    const content = ["// immunogen-ignore AUTH-01", "x", "// immunogen-ignore SEC-06, AUTH-01", "y"].join("\n");

    const findings = await runDetectors(makeScanContext(content), [flagEveryLine]);

    // line 1 (SEC-06) is not listed on its own marker; line 2 (AUTH-01) is
    // covered by the marker above; lines 3-4 are covered by both ids.
    expect(findings.map((finding) => `${finding.ruleId}@${String(finding.line)}`)).toEqual(["SEC-06@1"]);
  });

  it("keeps everything with noIgnore", async () => {
    const content = ["a // immunogen-ignore", "b"].join("\n");

    expect(await runDetectors(makeScanContext(content, true), [flagEveryLine])).toHaveLength(2);
  });
});

describe("runDetectors — lazy per-file parsing", () => {
  function recordingDetector(usesAst: boolean, seen: Array<{ file: string; hasAst: boolean }>): Detector {
    return {
      config: { name: usesAst ? "ast-stub" : "text-stub", category: "injection", globs: ["**/*.ts"], usesAst },
      detect(ctx) {
        seen.push({ file: ctx.filePath, hasAst: ctx.ast !== undefined });
        return Promise.resolve([]);
      },
    };
  }

  it("hands the parsed AST only to detectors that declare usesAst", async () => {
    const seen: Array<{ file: string; hasAst: boolean }> = [];
    const ctx = makeScanContext({ "src/a.ts": "export const a = 1;" });

    await runDetectors(ctx, [recordingDetector(true, seen), recordingDetector(false, seen)]);

    expect(seen).toEqual([
      { file: "src/a.ts", hasAst: true },
      { file: "src/a.ts", hasAst: false },
    ]);
  });

  it("records a PARSE_WARN diagnostic for an unparseable file an AST detector wanted", async () => {
    const ctx = makeScanContext({ "src/bad.ts": "export const = <<< broken(((" });

    await runDetectors(ctx, [recordingDetector(true, [])]);

    expect(ctx.diagnostics).toEqual([expect.objectContaining({ code: "PARSE_WARN", file: "src/bad.ts" })]);
  });

  it("never parses when no applicable detector uses the AST", async () => {
    const ctx = makeScanContext({ "src/bad.ts": "export const = <<< broken(((" });

    await runDetectors(ctx, [recordingDetector(false, [])]);

    expect(ctx.diagnostics).toEqual([]);
  });
});

describe("runDetectors — requiresStack gating", () => {
  it("skips a detector whose requiresStack frameworks are absent, and runs it when one is present", async () => {
    const detectSpy = vi.fn().mockResolvedValue([]);
    const gated: Detector = {
      config: { name: "gated", category: "auth", globs: ["**/*"], requiresStack: ["nextjs", "express"] },
      detect: detectSpy,
    };

    await runDetectors(makeScanContext({ "a.ts": "x" }), [gated]);
    expect(detectSpy).not.toHaveBeenCalled();

    const ctx = makeScanContext({ "a.ts": "x" });
    await runDetectors({ ...ctx, stackHints: { ...STACK_HINTS, frameworks: new Set(["express"]) } }, [gated]);
    expect(detectSpy).toHaveBeenCalledTimes(1);
  });
});

describe("runDetectors — dedupe and deterministic ordering", () => {
  const finding = (file: string, ruleId = "SEC-01"): Finding => ({
    ruleId,
    category: "secrets",
    detectorName: "stub",
    file,
    line: 1,
    severity: ruleId === "DEP-OFFLINE" ? "INFO" : "HIGH",
    confidence: "HIGH",
    message: "m",
    remediation: "r",
  });

  it("drops an exact duplicate reported twice for the same file and line", async () => {
    const twice: Detector = {
      config: { name: "twice", category: "secrets", globs: ["**/*"] },
      detect: (ctx) => Promise.resolve([finding(ctx.filePath), finding(ctx.filePath)]),
    };

    expect(await runDetectors(makeScanContext({ "a.ts": "x" }), [twice])).toHaveLength(1);
  });

  it("keeps a single DEP-OFFLINE sentinel per scan, however many manifests degraded", async () => {
    const offline: Detector = {
      config: { name: "offline", category: "deps", globs: ["**/package.json"] },
      detect: (ctx) => Promise.resolve([finding(ctx.filePath, "DEP-OFFLINE")]),
    };
    const ctx = makeScanContext({ "package.json": "{}", "apps/a/package.json": "{}", "apps/b/package.json": "{}" });

    const findings = await runDetectors(ctx, [offline]);

    expect(findings.filter((f) => f.ruleId === "DEP-OFFLINE")).toHaveLength(1);
  });

  it("orders files by code point, independent of the host locale", async () => {
    const each: Detector = {
      config: { name: "each", category: "secrets", globs: ["**/*"] },
      detect: (ctx) => Promise.resolve([finding(ctx.filePath)]),
    };
    const ctx = makeScanContext({ "b.ts": "x", "B.ts": "x", "_a.ts": "x", "a.ts": "x" });

    const files = (await runDetectors(ctx, [each])).map((f) => f.file);

    expect(files).toEqual(["B.ts", "_a.ts", "a.ts", "b.ts"]);
  });
});

describe("detector coverage — component and markup files", () => {
  it.each(["src/App.vue", "src/routes/+page.svelte", "src/pages/index.astro", "public/index.html", "Dockerfile"])(
    "runs the secrets detector on %s",
    (path) => {
      expect(matchesGlob(path, secretsDetector.config.globs)).toBe(true);
    },
  );

  it("finds a live key hardcoded in a Vue single-file component", async () => {
    const ctx = makeScanContext({
      "src/App.vue": `<script setup>\nconst stripe = "${STRIPE_KEY}";\n</script>\n<template><div /></template>\n`,
    });

    const findings = await runDetectors(ctx);

    expect(findings.some((finding) => finding.ruleId === "SEC-01" && finding.file === "src/App.vue")).toBe(true);
  });
});
