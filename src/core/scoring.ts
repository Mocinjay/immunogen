/**
 * Deterministic ScoringEngine — computes the 0–100 Ship Score from a scan's
 * `Finding[]`. SCORE-01 deliverable.
 *
 * Inverts SkillSpector's scoring direction: SkillSpector scores _risk_
 * (higher = worse); immunogen scores _ship-readiness_ (higher = safer). The
 * weight/cap formula is documented on `computeScore`; scores classify into
 * the action-oriented `Band` labels from src/core/types.ts.
 *
 * `computeScore` is a pure function: no I/O, no timing or randomness calls,
 * no reliance on input order. The CRITICAL hard cap and
 * overall determinism are both enforced here and proven by
 * scoring.test.ts.
 */
import type { Band, Category, Confidence, Finding, Grade, Severity, ShipScore, Verdict } from "./types.js";

/** Per-severity point weight contributing to `rawPoints`. INFO contributes nothing. */
const SEVERITY_WEIGHTS: Record<Severity, number> = {
  CRITICAL: 50,
  HIGH: 25,
  MEDIUM: 10,
  LOW: 5,
  INFO: 0,
};

/**
 * Multiplier on a finding's points by confidence. A LOW-confidence finding
 * (a heuristic that is often a false positive, e.g. "no privacy page found")
 * costs half; HIGH and MEDIUM cost full weight. Does not touch the CRITICAL
 * rule: any CRITICAL finding is still an automatic F, whatever its confidence.
 */
const CONFIDENCE_WEIGHTS: Record<Confidence, number> = {
  HIGH: 1,
  MEDIUM: 1,
  LOW: 0.5,
};

/**
 * Most risk points a category can contribute in total. Scalability findings
 * (connection pooling, missing indexes) describe how the app behaves at
 * 10,000 users, not a hole someone can walk through today: they can lower
 * the grade but never, on their own, push a project into the blocked range
 * — at most 20 points means a score of 80 or better from them alone.
 */
const CATEGORY_POINT_CAPS: ReadonlyMap<Category, number> = new Map([["scale", 20]]);

/** Risk floor applied when at least one CRITICAL finding is present — the critical hard cap. */
const CRITICAL_RISK_FLOOR = 80;

/** Maximum representable risk before inversion; also the score/risk clamp ceiling. */
const MAX_RISK = 100;

/** Inclusive lower score bound for the "Ready to ship" band. */
const BAND_READY_TO_SHIP_MIN = 90;

/** Inclusive lower score bound for the "Low risk" band. */
const BAND_LOW_RISK_MIN = 70;

/** Inclusive lower score bound for the "Moderate risk" band; also the verdict pass/blocked floor. */
const BAND_MODERATE_RISK_MIN = 40;

/** Inclusive lower score bound for grade `A`, when no CRITICAL finding is present. */
const GRADE_A_MIN = 90;

/** Inclusive lower score bound for grade `B`, when no CRITICAL finding is present. */
const GRADE_B_MIN = 75;

/** Inclusive lower score bound for grade `C`, when no CRITICAL finding is present. */
const GRADE_C_MIN = 55;

/** Inclusive lower score bound for grade `D`, when no CRITICAL finding is present. */
const GRADE_D_MIN = 35;

/**
 * Human-readable "health status" word paired with each `Grade` in reporter
 * output — the immune-system framing (Immune/Healthy/Symptomatic/Infected/
 * Critical) that reads as the headline alongside the numeric Ship Score.
 */
const GRADE_STATUS_LABELS: Record<Grade, string> = {
  A: "Immune",
  B: "Healthy",
  C: "Symptomatic",
  D: "Infected",
  F: "Critical",
};

/**
 * Classifies a 0–100 score into one of the four LOCKED action-oriented
 * `Band` labels from types.ts, at thresholds 90/70/40.
 */
function bandFor(score: number): Band {
  if (score >= BAND_READY_TO_SHIP_MIN) {
    return "Ready to ship";
  }
  if (score >= BAND_LOW_RISK_MIN) {
    return "Low risk";
  }
  if (score >= BAND_MODERATE_RISK_MIN) {
    return "Moderate risk";
  }
  return "High risk";
}

/**
 * Classifies a 0-100 score (plus the CRITICAL-present flag) into the
 * headline A-F `Grade`. Any CRITICAL finding is an automatic `F`,
 * regardless of score — mirroring the CRITICAL hard cap already applied to
 * the numeric score, so the grade can never read better than the score's
 * own risk floor implies. Otherwise the mapping is a pure score threshold:
 * >=90 A, >=75 B, >=55 C, >=35 D, else F.
 */
export function gradeFor(score: number, hasCritical: boolean): Grade {
  if (hasCritical) {
    return "F";
  }
  if (score >= GRADE_A_MIN) {
    return "A";
  }
  if (score >= GRADE_B_MIN) {
    return "B";
  }
  if (score >= GRADE_C_MIN) {
    return "C";
  }
  if (score >= GRADE_D_MIN) {
    return "D";
  }
  return "F";
}

/**
 * Computes the deterministic Ship Score for a scan's findings.
 *
 * Formula:
 *   rawPoints  = sum of SEVERITY_WEIGHTS[finding.severity] x CONFIDENCE_WEIGHTS[finding.confidence]
 *                across all findings (LOW confidence counts half), with each
 *                category in CATEGORY_POINT_CAPS contributing at most its cap
 *   hasCritical = at least one finding has severity "CRITICAL"
 *   cappedRisk = hasCritical ? max(rawPoints, 80) : min(rawPoints, 100)
 *   score      = 100 - cappedRisk   (inverted: 0 risk -> 100 Ship Score)
 *
 * The CRITICAL hard cap means cappedRisk is
 * floored at 80 whenever any CRITICAL finding exists, which floors `score`
 * at <= 20 regardless of how few other findings are present — well inside
 * the <= 25 acceptance bound. Verdict is "blocked" whenever a CRITICAL is
 * present OR the score falls into the "High risk" band (score < 40);
 * "pass" otherwise. `grade`/`gradeLabel` are then derived from the same
 * `score` + `hasCritical` via `gradeFor` — an additive headline rating,
 * layered on top of `band`/`verdict`, never a replacement for either.
 *
 * Pure and order-independent: reduces and counts iterate `findings` without
 * depending on array order, and the function performs no I/O, timing, or
 * randomness — calling this twice with the same findings,
 * in any order, returns a deep-equal `ShipScore`.
 */
export function computeScore(findings: Finding[]): ShipScore {
  let rawPoints = 0;
  let criticalCount = 0;
  let highCount = 0;
  const cappedPoints = new Map<Category, number>();

  for (const finding of findings) {
    const points = SEVERITY_WEIGHTS[finding.severity] * CONFIDENCE_WEIGHTS[finding.confidence];
    if (!CATEGORY_POINT_CAPS.has(finding.category)) {
      rawPoints += points;
    } else {
      cappedPoints.set(finding.category, (cappedPoints.get(finding.category) ?? 0) + points);
    }
    if (finding.severity === "CRITICAL") {
      criticalCount += 1;
    } else if (finding.severity === "HIGH") {
      highCount += 1;
    }
  }

  for (const [category, points] of cappedPoints) {
    rawPoints += Math.min(points, CATEGORY_POINT_CAPS.get(category) ?? points);
  }

  const hasCritical = criticalCount > 0;
  const cappedRisk = hasCritical
    ? Math.max(rawPoints, CRITICAL_RISK_FLOOR)
    : Math.min(rawPoints, MAX_RISK);

  const score = Math.round(Math.min(MAX_RISK, Math.max(0, MAX_RISK - cappedRisk)));
  const band = bandFor(score);
  const verdict: Verdict = hasCritical || score < BAND_MODERATE_RISK_MIN ? "blocked" : "pass";
  const grade = gradeFor(score, hasCritical);
  // eslint-disable-next-line security/detect-object-injection -- `grade` is typed as the closed `Grade` string-literal union returned by `gradeFor`, never arbitrary scanned-repo content
  const gradeLabel = GRADE_STATUS_LABELS[grade];

  return { score, band, verdict, criticalCount, highCount, grade, gradeLabel };
}
