/**
 * Barrel re-export of the scale family — what breaks at 10,000 users:
 * dbConnectionDetector (SCALE-01 unpooled connections, SCALE-02 a client
 * per request, SCALE-03 prepared statements through a transaction pooler)
 * and missingIndexDetector (SCALE-04 RLS policy column without an index,
 * SCALE-05 foreign key without an index).
 */
export { dbConnectionDetector } from "./db-connection-detector.js";
export { missingIndexDetector } from "./missing-index-detector.js";
