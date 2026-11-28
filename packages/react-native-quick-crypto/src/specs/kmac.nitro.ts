import { Android, Apple, type HybridObject } from 'nitro-core';
export * from '#nitro/Kmac';

@Apple({
  language: 'c++',
  implementation: { className: 'HybridKmac', include: '"HybridKmac.hpp"' },
})
@Android({
  language: 'c++',
  implementation: { className: 'HybridKmac', include: '"HybridKmac.hpp"' },
})
export declare class Kmac extends HybridObject {
  constructor();
  createKmac(
    algorithm: string,
    key: ArrayBuffer,
    outputLength: number,
    customization?: ArrayBuffer,
  ): void;
  update(data: ArrayBuffer): void;
  digest(): ArrayBuffer;
}
