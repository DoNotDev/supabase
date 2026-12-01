// packages/providers/supabase/src/__tests__/storageContract.test.ts

/**
 * @fileoverview Contract tests for Supabase Storage Adapter (IStorageAdapter)
 * @description Verifies SupabaseStorageAdapter satisfies IStorageAdapter with a mocked client.
 * No network calls — mocks only.
 */

import { describe, it, expect, vi, beforeEach } from 'vitest';

import type { IStorageAdapter, UploadOptions } from '@donotdev/core';

import { SupabaseStorageAdapter } from '../client/storageAdapter';

// =============================================================================
// Mock Supabase client (storage only)
// =============================================================================

function createMockSupabaseClient(options?: { uploadRejects?: boolean }) {
  const bucketRef = {
    upload: vi
      .fn()
      .mockImplementation((path: string) =>
        options?.uploadRejects
          ? Promise.reject(new Error('Storage quota exceeded'))
          : Promise.resolve({ data: { path }, error: null })
      ),
    getPublicUrl: vi.fn().mockImplementation((path: string) => ({
      data: {
        publicUrl: `https://mock.supabase.co/storage/v1/object/public/uploads/${path}`,
      },
    })),
    remove: vi.fn().mockResolvedValue({ error: null }),
    createSignedUrl: vi
      .fn()
      .mockImplementation((path: string, expiresIn: number) =>
        Promise.resolve({
          data: {
            signedUrl: `https://mock.supabase.co/storage/v1/object/sign/private/${path}?token=t&expires=${expiresIn}`,
          },
          error: null,
        })
      ),
  };

  const from = vi.fn().mockReturnValue(bucketRef);

  const mockStorage = {
    from,
  };

  return {
    storage: mockStorage,
  } as unknown as import('@supabase/supabase-js').SupabaseClient;
}

// =============================================================================
// Contract tests
// =============================================================================

describe('SupabaseStorageAdapter — IStorageAdapter contract', () => {
  let client: ReturnType<typeof createMockSupabaseClient>;
  let adapter: SupabaseStorageAdapter;

  beforeEach(() => {
    client = createMockSupabaseClient();
    adapter = new SupabaseStorageAdapter(client, 'uploads');
  });

  it('satisfies IStorageAdapter type', () => {
    const typed: IStorageAdapter = adapter;
    expect(typed).toBeDefined();
    expect(typeof typed.upload).toBe('function');
    expect(typeof typed.delete).toBe('function');
    expect(typeof typed.getUrl).toBe('function');
  });

  it('upload() returns UploadResult with url and path', async () => {
    const file = new File(['hello'], 'hello.txt', { type: 'text/plain' });
    const result = await adapter.upload(file);

    expect(result).toHaveProperty('url');
    expect(result).toHaveProperty('path');
    expect(typeof result.url).toBe('string');
    expect(typeof result.path).toBe('string');
    expect(result.url.length).toBeGreaterThan(0);
    expect(result.path.length).toBeGreaterThan(0);
  });

  it('upload() calls onProgress(0) and onProgress(100)', async () => {
    const file = new File(['data'], 'photo.png', { type: 'image/png' });
    const onProgress = vi.fn();
    const options: UploadOptions = { onProgress };

    await adapter.upload(file, options);

    expect(onProgress).toHaveBeenCalledWith(0);
    expect(onProgress).toHaveBeenCalledWith(100);
  });

  it('upload() respects storagePath and filename options', async () => {
    const file = new File(['data'], 'original.png', { type: 'image/png' });
    const result = await adapter.upload(file, {
      storagePath: 'avatars',
      filename: 'user-1.png',
    });

    expect(result.path).toContain('avatars');
    expect(result.path).toContain('user-1.png');
    expect(result.url).toContain(result.path);
  });

  it('delete() resolves without error (by path)', async () => {
    await expect(adapter.delete('uploads/file.txt')).resolves.toBeUndefined();
    expect(client.storage.from).toHaveBeenCalledWith('uploads');
  });

  it('getUrl() returns a non-empty string', async () => {
    const url = await adapter.getUrl('path/to/file.jpg');
    expect(typeof url).toBe('string');
    expect(url.length).toBeGreaterThan(0);
    expect(url).toContain('path/to/file.jpg');
  });

  it('upload() accepts Blob', async () => {
    const blob = new Blob(['blob content'], { type: 'text/plain' });
    const result = await adapter.upload(blob);
    expect(result.url).toBeTruthy();
    expect(result.path).toBeTruthy();
  });

  it('delete() by full public URL resolves without error', async () => {
    const publicUrl =
      'https://mock.supabase.co/storage/v1/object/public/uploads/avatars/user.png';
    await expect(adapter.delete(publicUrl)).resolves.toBeUndefined();
    expect(client.storage.from).toHaveBeenCalledWith('uploads');
  });

  it('upload() propagates storage error', async () => {
    const failingClient = createMockSupabaseClient({ uploadRejects: true });
    const failingAdapter = new SupabaseStorageAdapter(failingClient, 'uploads');
    const file = new File(['x'], 'x.txt');
    await expect(failingAdapter.upload(file)).rejects.toThrow();
  });
});

describe('SupabaseStorageAdapter — private files', () => {
  const bucketOf = (client: ReturnType<typeof createMockSupabaseClient>) =>
    // why: the mock's from() returns the same bucket ref for every bucket
    (client.storage.from as ReturnType<typeof vi.fn>)('any');

  it('uploadPrivate() stores in the private bucket and returns the path only', async () => {
    const client = createMockSupabaseClient();
    const adapter = new SupabaseStorageAdapter(client, 'uploads', {
      privateBucket: 'private',
    });
    const file = new File(['proof'], 'proof.pdf', { type: 'application/pdf' });

    const result = await adapter.uploadPrivate(file, {
      storagePath: 'stock',
      filename: 'p.pdf',
    });

    expect(result).toEqual({ path: 'stock/p.pdf' });
    expect(client.storage.from).toHaveBeenCalledWith('private');
    expect(client.storage.from).not.toHaveBeenCalledWith('uploads');
    expect(bucketOf(client).getPublicUrl).not.toHaveBeenCalled();
  });

  it('getSignedUrl() signs the path in the private bucket with the given lifetime', async () => {
    const client = createMockSupabaseClient();
    const adapter = new SupabaseStorageAdapter(client, 'uploads', {
      privateBucket: 'private',
    });

    const url = await adapter.getSignedUrl('stock/p.pdf', 60);

    expect(url).toContain('/object/sign/private/stock/p.pdf');
    expect(client.storage.from).toHaveBeenCalledWith('private');
    expect(bucketOf(client).createSignedUrl).toHaveBeenCalledWith(
      'stock/p.pdf',
      60
    );
  });

  it('getSignedUrl() propagates a refused signature (RLS)', async () => {
    const client = createMockSupabaseClient();
    bucketOf(client).createSignedUrl.mockResolvedValueOnce({
      data: null,
      error: new Error('Object not found'),
    });
    const adapter = new SupabaseStorageAdapter(client, 'uploads', {
      privateBucket: 'private',
    });

    await expect(adapter.getSignedUrl('stock/p.pdf', 60)).rejects.toThrow(
      /getSignedUrl/
    );
  });

  it('deletePrivate() removes the path from the private bucket', async () => {
    const client = createMockSupabaseClient();
    const adapter = new SupabaseStorageAdapter(client, 'uploads', {
      privateBucket: 'private',
    });

    await adapter.deletePrivate('stock/p.pdf');

    expect(client.storage.from).toHaveBeenCalledWith('private');
    expect(bucketOf(client).remove).toHaveBeenCalledWith(['stock/p.pdf']);
  });

  it('fails loud without a private bucket (never stores a private file publicly)', async () => {
    const client = createMockSupabaseClient();
    const adapter = new SupabaseStorageAdapter(client, 'uploads');
    const file = new File(['proof'], 'proof.pdf');

    await expect(adapter.uploadPrivate(file)).rejects.toThrow(/privateBucket/);
    await expect(adapter.getSignedUrl('a.pdf', 60)).rejects.toThrow(
      /privateBucket/
    );
    await expect(adapter.deletePrivate('a.pdf')).rejects.toThrow(
      /privateBucket/
    );
    expect(bucketOf(client).upload).not.toHaveBeenCalled();
  });
});
