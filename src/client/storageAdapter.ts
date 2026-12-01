// packages/providers/supabase/src/client/storageAdapter.ts

/**
 * @fileoverview Supabase Storage Adapter
 * @description IStorageAdapter implementation using Supabase Storage.
 *
 * @version 0.1.0
 * @since 0.0.1
 * @author AMBROISE PARK Consulting
 */

import type { SupabaseClient } from '@supabase/supabase-js';

import type {
  IStorageAdapter,
  PrivateUploadResult,
  UploadOptions,
  UploadResult,
} from '@donotdev/core';
import { wrapStorageError } from '@donotdev/core';

/**
 * Options of {@link SupabaseStorageAdapter}.
 *
 * @version 0.1.0
 * @since 0.3.6
 */
export interface SupabaseStorageAdapterOptions {
  /**
   * Private bucket (`public = false`) for private files (file fields with
   * `options.fieldSpecific.private: true`). Read through signed URLs only; who may read,
   * write and delete is set by the app's storage.objects RLS policies on this bucket.
   * Without it, private uploads, deletes and signed URLs throw.
   */
  privateBucket?: string;
}

/**
 * Supabase Storage adapter implementing IStorageAdapter.
 *
 * Public bucket is set once at construction (required); the private bucket is the
 * `privateBucket` option. `storagePath` in upload options is an optional folder prefix
 * within the bucket.
 *
 * @example
 * ```ts
 * new SupabaseStorageAdapter(supabase, 'uploads', { privateBucket: 'private' });
 * ```
 *
 * @version 0.4.0
 * @since 0.0.1
 */
export class SupabaseStorageAdapter implements IStorageAdapter {
  constructor(
    private readonly client: SupabaseClient,
    private readonly bucket: string,
    private readonly options: SupabaseStorageAdapterOptions = {}
  ) {}

  async upload(
    file: File | Blob,
    options?: UploadOptions
  ): Promise<UploadResult> {
    const path = await this.putObject(this.bucket, 'upload', file, options);
    const {
      data: { publicUrl },
    } = this.client.storage.from(this.bucket).getPublicUrl(path);
    return {
      url: publicUrl,
      path,
    };
  }

  async uploadPrivate(
    file: File | Blob,
    options?: UploadOptions
  ): Promise<PrivateUploadResult> {
    const bucket = this.privateBucket('uploadPrivate', options?.storagePath);
    const path = await this.putObject(bucket, 'uploadPrivate', file, options);
    return { path };
  }

  async getSignedUrl(path: string, expiresInSeconds: number): Promise<string> {
    const bucket = this.privateBucket('getSignedUrl', path);
    try {
      const { data, error } = await this.client.storage
        .from(bucket)
        .createSignedUrl(path, expiresInSeconds);
      if (error) throw error;
      if (!data?.signedUrl) throw new Error('Signing returned no URL');
      return data.signedUrl;
    } catch (error) {
      throw wrapStorageError(
        error,
        'SupabaseStorageAdapter',
        'getSignedUrl',
        path
      );
    }
  }

  async deletePrivate(
    path: string,
    options?: { signal?: AbortSignal }
  ): Promise<void> {
    const bucket = this.privateBucket('deletePrivate', path);
    await this.removeObject(bucket, 'deletePrivate', path, options);
  }

  /** The private bucket, or a developer error naming the missing option */
  private privateBucket(operation: string, path = ''): string {
    if (this.options.privateBucket) return this.options.privateBucket;
    throw wrapStorageError(
      new Error(
        `No private bucket configured: private files need new SupabaseStorageAdapter(client, '${this.bucket}', { privateBucket: '<private bucket>' })`
      ),
      'SupabaseStorageAdapter',
      operation,
      path
    );
  }

  /** Upload `file` to `bucket` (upsert) and return its storage path */
  private async putObject(
    bucket: string,
    operation: string,
    file: File | Blob,
    options?: UploadOptions
  ): Promise<string> {
    if (options?.signal?.aborted) {
      throw wrapStorageError(
        new Error('Upload cancelled'),
        'SupabaseStorageAdapter',
        operation,
        ''
      );
    }
    try {
      options?.onProgress?.(0);
      const ext =
        file instanceof File && file.name?.includes('.')
          ? file.name.slice(file.name.lastIndexOf('.'))
          : '';
      const filename =
        options?.filename ??
        `${Date.now()}-${Math.random().toString(36).slice(2, 10)}${ext}`;
      const uploadPath = options?.storagePath
        ? `${options.storagePath}/${filename}`
        : filename;

      const { data, error } = await this.client.storage
        .from(bucket)
        .upload(uploadPath, file, { upsert: true, cacheControl: '31536000' });

      if (error)
        throw wrapStorageError(
          error,
          'SupabaseStorageAdapter',
          operation,
          uploadPath
        );
      if (!data)
        throw wrapStorageError(
          new Error('Upload returned no data'),
          'SupabaseStorageAdapter',
          operation,
          uploadPath
        );

      options?.onProgress?.(100);
      return data.path;
    } catch (error) {
      throw wrapStorageError(
        error,
        'SupabaseStorageAdapter',
        operation,
        options?.storagePath || ''
      );
    }
  }

  async delete(
    urlOrPath: string,
    options?: { signal?: AbortSignal }
  ): Promise<void> {
    const path: string = urlOrPath.startsWith('http')
      ? this.pathFromUrl(urlOrPath)
      : urlOrPath;
    await this.removeObject(this.bucket, 'delete', path, options, urlOrPath);
  }

  /** Remove `path` from `bucket` */
  private async removeObject(
    bucket: string,
    operation: string,
    path: string,
    options?: { signal?: AbortSignal },
    label: string = path
  ): Promise<void> {
    if (options?.signal?.aborted) {
      throw wrapStorageError(
        new Error('Delete cancelled'),
        'SupabaseStorageAdapter',
        operation,
        label
      );
    }
    try {
      const { error } = await this.client.storage.from(bucket).remove([path]);
      if (error)
        throw wrapStorageError(
          error,
          'SupabaseStorageAdapter',
          operation,
          path
        );
    } catch (error) {
      throw wrapStorageError(error, 'SupabaseStorageAdapter', operation, label);
    }
  }

  async getUrl(path: string): Promise<string> {
    const {
      data: { publicUrl },
    } = this.client.storage.from(this.bucket).getPublicUrl(path);
    return publicUrl;
  }

  private pathFromUrl(url: string): string {
    try {
      const u = new URL(url);

      // Try multiple patterns to extract path
      // Pattern 1: /storage/v1/object/public/{bucket}/{path}
      let match = u.pathname.match(
        /\/storage\/v1\/object\/public\/[^/]+\/(.+)/
      );
      if (match && match[1] != null) {
        return decodeURIComponent(match[1]);
      }

      // Pattern 2: /storage/v1/object/sign/{bucket}/{path} (signed URLs)
      match = u.pathname.match(/\/storage\/v1\/object\/sign\/[^/]+\/(.+)/);
      if (match && match[1] != null) {
        return decodeURIComponent(match[1]);
      }

      // Pattern 3: Custom domain/CDN - try to extract from pathname directly
      // If pathname looks like a file path, use it
      if (
        u.pathname &&
        u.pathname.length > 1 &&
        !u.pathname.startsWith('/api/')
      ) {
        return decodeURIComponent(u.pathname.slice(1)); // Remove leading /
      }

      // Fallback: return original URL if we can't parse it
      return url;
    } catch {
      // If URL parsing fails, return original
      return url;
    }
  }
}
