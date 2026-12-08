// packages/providers/supabase/src/enforcement/__tests__/db/storageEntities.ts
// Entities with upload fields for the storage rules database test (run.sh, storage.test.sql).

import { defineEntity } from '@donotdev/core';

/**
 * Two image fields in bucket `gallery`: one rule (largest of the sizes, lowest writer).
 * `photos` follows the entity (signed-in users create, owners update), `cover` is admin-only
 * with a larger box (4000x3000: 1.2 x 12,000,000 = 14,400,000 bytes).
 */
export const storageGalleryEntity = defineEntity({
  name: 'StorageGallery',
  collection: 'storage_gallery',
  access: { create: 'user', read: 'guest', update: 'user', delete: 'admin' },
  ownership: { ownerFields: ['createdById'] },
  fields: {
    title: { name: 'title', label: 'title', type: 'text', visibility: 'guest', validation: { required: true } },
    photos: {
      name: 'photos',
      label: 'photos',
      type: 'images',
      visibility: 'guest',
      options: { fieldSpecific: { bucket: 'gallery' } },
    },
    cover: {
      name: 'cover',
      label: 'cover',
      type: 'image',
      visibility: 'guest',
      editable: 'admin',
      options: { fieldSpecific: { bucket: 'gallery', image: { maxWidth: 4000, maxHeight: 3000 } } },
    },
  },
});

/**
 * Private documents in bucket `reports`: one private rule. `report` (PDF only, 5 MB) is seen by
 * admins, `summary` (any type, 25 MiB default) by signed-in users; admins write both. Readers
 * (SELECT, they sign the URLs): users and above; writers: admins.
 */
export const storageReportEntity = defineEntity({
  name: 'StorageReport',
  collection: 'storage_reports',
  access: { create: 'admin', read: 'user', update: 'admin', delete: 'admin' },
  fields: {
    report: {
      name: 'report',
      label: 'report',
      type: 'document',
      visibility: 'admin',
      options: { fieldSpecific: { bucket: 'reports', private: true, accept: 'application/pdf', maxSize: 5_000_000 } },
    },
    summary: {
      name: 'summary',
      label: 'summary',
      type: 'documents',
      visibility: 'user',
      options: { fieldSpecific: { bucket: 'reports', private: true } },
    },
  },
});
