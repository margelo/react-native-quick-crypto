import { Android, Apple, type HybridObject } from 'nitro-core';
export * from '#nitro/Argon2';

@Apple({
  language: 'c++',
  implementation: { className: 'HybridArgon2', include: '"HybridArgon2.hpp"' },
})
@Android({
  language: 'c++',
  implementation: { className: 'HybridArgon2', include: '"HybridArgon2.hpp"' },
})
export declare class Argon2 extends HybridObject {
  static hash(
    algorithm: string,
    message: ArrayBuffer,
    nonce: ArrayBuffer,
    parallelism: number,
    tagLength: number,
    memory: number,
    passes: number,
    version: number,
    secret?: ArrayBuffer,
    associatedData?: ArrayBuffer,
  ): Promise<ArrayBuffer>;

  static hashSync(
    algorithm: string,
    message: ArrayBuffer,
    nonce: ArrayBuffer,
    parallelism: number,
    tagLength: number,
    memory: number,
    passes: number,
    version: number,
    secret?: ArrayBuffer,
    associatedData?: ArrayBuffer,
  ): ArrayBuffer;
}
