import { Android, Apple, type HybridObject } from 'nitro-core';
export * from '#nitro/Hkdf';

// RFC 5869 stage: 'full' (extract+expand), 'extract' (PRK only), or
// 'expand' (from an existing PRK).
export type HkdfMode = 'full' | 'extract' | 'expand';

@Apple({
  language: 'c++',
  implementation: { className: 'HybridHkdf', include: '"HybridHkdf.hpp"' },
})
@Android({
  language: 'c++',
  implementation: { className: 'HybridHkdf', include: '"HybridHkdf.hpp"' },
})
export declare class Hkdf extends HybridObject {
  static deriveKeySync(
    algorithm: string,
    key: ArrayBuffer,
    salt: ArrayBuffer,
    info: ArrayBuffer,
    length: number,
    mode: HkdfMode,
  ): ArrayBuffer;

  static deriveKey(
    algorithm: string,
    key: ArrayBuffer,
    salt: ArrayBuffer,
    info: ArrayBuffer,
    length: number,
    mode: HkdfMode,
  ): Promise<ArrayBuffer>;
}
