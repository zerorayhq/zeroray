// Directories the tour reads and writes.
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

/** test/e2e/tour */
export const tourRoot = resolve(fileURLToPath(new URL('.', import.meta.url)), '..');
/** Repository root, for the product files the generated scenarios read (nav.ts, operations.ts). */
export const repoRoot = resolve(tourRoot, '../../..');
/** Report, results and evidence (UXT_OUTPUT_DIR). */
export const outputDir = resolve(process.env.UXT_OUTPUT_DIR ?? resolve(tourRoot, 'tour-results'));
/**
 * Run state outside the repository and outside the artifacts (UXT_STATE_DIR):
 * enrolled TOTP secrets and security keys, cached sign-ins. Mode 0700.
 */
export const stateDir = resolve(process.env.UXT_STATE_DIR ?? resolve(repoRoot, 'bin/tour/state'));
