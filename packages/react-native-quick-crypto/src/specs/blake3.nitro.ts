import { Android, Apple, type HybridObject } from 'nitro-core';
export * from '#nitro/Blake3';

@Apple({
  language: 'c++',
  implementation: { className: 'HybridBlake3', include: '"HybridBlake3.hpp"' },
})
@Android({
  language: 'c++',
  implementation: { className: 'HybridBlake3', include: '"HybridBlake3.hpp"' },
})
export declare class Blake3 extends HybridObject {
  constructor();
  initHash(): void;
  initKeyed(key: ArrayBuffer): void;
  initDeriveKey(context: string): void;
  update(data: ArrayBuffer): void;
  digest(length?: number): ArrayBuffer;
  reset(): void;
  copy(): Blake3;
  static getVersion(): string;
}
