import { Android, Apple, type HybridObject } from 'nitro-core';
export * from '#nitro/Hash';

@Apple({
  language: 'c++',
  implementation: { className: 'HybridHash', include: '"HybridHash.hpp"' },
})
@Android({
  language: 'c++',
  implementation: { className: 'HybridHash', include: '"HybridHash.hpp"' },
})
export declare class Hash extends HybridObject {
  constructor();
  createHash(algorithm: string, outputLength?: number): void;
  update(data: ArrayBuffer | string): void;
  digest(encoding?: string): ArrayBuffer;
  copy(outputLength?: number): Hash;
  static getSupportedHashAlgorithms(): string[];
  static getOpenSSLVersion(): string;
}
