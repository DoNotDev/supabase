// packages/providers/supabase/src/enforcement/__tests__/testRules.ts
// The rules of the workspace's @donotdev/core as an `EnforcementRules` (what tooling's
// `loadEnforcementRules` loads from an app's install), and a report collecting the warnings.

import type { EnforcementReport, EnforcementRules } from '@donotdev/core/server';
import {
  COMMON_TIER_CONFIGS,
  DEFAULT_STATUS_VALUE,
  HIDDEN_STATUSES,
  REMOVED_STATUS,
  SUBSCRIPTION_TIERS,
  USER_ROLES,
  describeEntity,
  uploadStorageOf,
} from '@donotdev/core/server';

/** The workspace core's rules. */
export function testRules(): EnforcementRules {
  return {
    // why: the descriptor of core is the contract's shape plus `editableFor`
    describeEntity: (entity) => describeEntity(entity as Parameters<typeof describeEntity>[0]) as never,
    uploadStorageOf,
    hiddenStatuses: [...HIDDEN_STATUSES],
    defaultStatus: DEFAULT_STATUS_VALUE,
    removedStatus: REMOVED_STATUS,
    userRoles: USER_ROLES,
    subscriptionTiers: SUBSCRIPTION_TIERS,
    tierLevels: Object.fromEntries(
      Object.entries(COMMON_TIER_CONFIGS).map(([tier, config]) => [tier, config.level])
    ),
  };
}

/** A report keeping what it is told. */
export function testReport(): EnforcementReport & { infos: string[]; warnings: string[] } {
  const infos: string[] = [];
  const warnings: string[] = [];
  return { infos, warnings, info: (m) => infos.push(m), warn: (m) => warnings.push(m) };
}
