// packages/providers/supabase/src/enforcement/__tests__/db/generateSql.ts
// Writes the SQL the Supabase enforcement builds (what `dn generate sql` writes and `dn deploy`
// applies) for the access test entities (row access rule, guest creates, create rate limit,
// unique keys, owner writes, editable guard, storage rules, read conditions and mirrors) into <outDir>/migrations, and the
// write access contract as SQL (<outDir>/contract.test.sql, contractSql.ts) and the script the
// deploy's apply sends (<outDir>/apply.sql), for the database
// test runner (run.sh). The entities and rules are the workspace's (the code under test), in
// the order an app's entities/ folder lists their files. Prints the entity SQL path last.
//   bun packages/providers/supabase/src/enforcement/__tests__/db/generateSql.ts <outDir>

import { mkdir, writeFile } from 'node:fs/promises';
import { join } from 'node:path';

import {
  contractNoteEntity,
  guestSubmissionEntity,
  memberNoteEntity,
  ownedNoteEntity,
  ownedTaskEntity,
  readBrandEntity,
  readCampaignEntity,
  readCampaignItemEntity,
  readNoticeEntity,
  readOrderEntity,
  readOrderLineEntity,
  readPairingEntity,
  readProductEntity,
  ruleTipEntity,
  uniqueCodeEntity,
} from '../../../../../../core/schemas/src/common/__tests__/fixtures/testEntities';
import { contractSql } from './contractSql';
import { storageGalleryEntity, storageReportEntity } from './storageEntities';
import { supabaseEnforcement } from '../../index';
import { HAND_WRITTEN_STORAGE_POLICIES_SQL } from '../../storageSql';
import { testRules } from '../testRules';

const outDir = process.argv[2];
if (!outDir) throw new Error('usage: generateSql.ts <outDir>');
const migrations = join(outDir, 'migrations');
await mkdir(migrations, { recursive: true });
// One entity per file of an app's entities/ folder, in file-name order
const entities = [
  ['contractNote', contractNoteEntity],
  ['guestSubmission', guestSubmissionEntity],
  ['memberNote', memberNoteEntity],
  ['ownedNote', ownedNoteEntity],
  ['ownedTask', ownedTaskEntity],
  ['readBrand', readBrandEntity],
  ['readCampaign', readCampaignEntity],
  ['readCampaignItem', readCampaignItemEntity],
  ['readNotice', readNoticeEntity],
  ['readOrder', readOrderEntity],
  ['readOrderLine', readOrderLineEntity],
  ['readPairing', readPairingEntity],
  ['readProduct', readProductEntity],
  ['ruleTip', ruleTipEntity],
  ['storageGallery', storageGalleryEntity],
  ['storageReport', storageReportEntity],
  ['uniqueCode', uniqueCodeEntity],
] as const;
const artifacts = await supabaseEnforcement.build({
  appDir: undefined,
  outDir: migrations,
  source: {
    entities: async () => entities.map(([source, entity]) => ({ entity, source })),
    rules: async () => testRules(),
  },
  report: { info: (m) => console.log(m), warn: (m) => console.warn(m) },
});
if (artifacts.length !== 1) throw new Error(`SQL generation: ${artifacts.length} artifacts, one expected`);
const [entitySql] = artifacts;
await writeFile(entitySql!.path, entitySql!.content);
await writeFile(join(outDir, 'contract.test.sql'), contractSql());
// The script the deploy sends (apply: one transaction under a lock timeout), captured from a rehearsal
let applyScript = '';
await supabaseEnforcement.apply(
  artifacts,
  {
    run: async (sql) => {
      applyScript = sql;
    },
    query: async () => [],
  },
  { dryRun: true, report: { info: (m) => console.log(m), warn: (m) => console.warn(m) } }
);
await writeFile(join(outDir, 'apply.sql'), `${applyScript}\n`);
// The read query dn deploy runs after the apply (hand-written storage policies on generated buckets)
await writeFile(join(outDir, 'hand_written_storage.sql'), `${HAND_WRITTEN_STORAGE_POLICIES_SQL};\n`);
console.log(entitySql!.path);
