// packages/providers/supabase/src/enforcement/errors.ts

/**
 * @fileoverview Errors and guards of the Supabase enforcement
 * @description The enforcement entry runs inside the CLI (inlined by its bundle), with no
 * runtime import of `@donotdev/core`: its own error class carries the code the CLI reports
 * (the codes are `DoNotDevError` codes of the tooling).
 *
 * @version 0.1.0
 * @since 0.3.9
 * @author AMBROISE PARK Consulting
 */

/**
 * Error codes of the enforcement (same strings as the CLI's `DO_NOT_DEV_ERROR_CODES`).
 *
 * @version 0.1.0
 * @since 0.3.9
 */
export const ENFORCEMENT_ERROR_CODES = {
  CONFIGURATION_ERROR: 'configuration-error',
  GENERATION_ERROR: 'generation-error',
  VALIDATION_ERROR: 'validation-error',
  DEPLOYMENT_FAILED: 'deployment-failed',
} as const;

/** Code of an {@link EnforcementError}. */
export type EnforcementErrorCode =
  (typeof ENFORCEMENT_ERROR_CODES)[keyof typeof ENFORCEMENT_ERROR_CODES];

/**
 * An entity breaks a rule the database cannot enforce, the app layout is not found, or the
 * database refused the SQL. The message names the entity, field or table and the fix.
 *
 * @version 0.1.0
 * @since 0.3.9
 */
export class EnforcementError extends Error {
  constructor(
    message: string,
    readonly code: EnforcementErrorCode
  ) {
    super(message);
    this.name = 'EnforcementError';
  }
}

/** True when `value` is any non-null object, arrays included. */
export function isObjectLike(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null;
}

/** True when `value` is a plain object (not null, not an array). */
export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}
