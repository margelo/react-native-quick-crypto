import { Android, Apple, type HybridObject } from 'nitro-core';
export * from '#nitro/Pbkdf2';

@Apple({
  language: 'c++',
  implementation: { className: 'HybridPbkdf2', include: '"HybridPbkdf2.hpp"' },
})
@Android({
  language: 'c++',
  implementation: { className: 'HybridPbkdf2', include: '"HybridPbkdf2.hpp"' },
})
export declare class Pbkdf2 extends HybridObject {
  static pbkdf2(
    password: ArrayBuffer,
    salt: ArrayBuffer,
    iterations: number,
    keylen: number,
    digest: string,
  ): Promise<ArrayBuffer>;
  static pbkdf2Sync(
    password: ArrayBuffer,
    salt: ArrayBuffer,
    iterations: number,
    keylen: number,
    digest: string,
  ): ArrayBuffer;
}
