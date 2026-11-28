import { Android, Apple, type HybridObject } from 'nitro-core';
export * from '#nitro/Scrypt';

@Apple({
  language: 'c++',
  implementation: { className: 'HybridScrypt', include: '"HybridScrypt.hpp"' },
})
@Android({
  language: 'c++',
  implementation: { className: 'HybridScrypt', include: '"HybridScrypt.hpp"' },
})
export declare class Scrypt extends HybridObject {
  static deriveKey(
    password: ArrayBuffer,
    salt: ArrayBuffer,
    N: number,
    r: number,
    p: number,
    maxmem: number,
    keylen: number,
  ): Promise<ArrayBuffer>;

  static deriveKeySync(
    password: ArrayBuffer,
    salt: ArrayBuffer,
    N: number,
    r: number,
    p: number,
    maxmem: number,
    keylen: number,
  ): ArrayBuffer;
}
