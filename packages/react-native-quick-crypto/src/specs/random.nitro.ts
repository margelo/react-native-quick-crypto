import { Android, Apple, type HybridObject } from 'nitro-core';
export * from '#nitro/Random';

@Apple({
  language: 'c++',
  implementation: { className: 'HybridRandom', include: '"HybridRandom.hpp"' },
})
@Android({
  language: 'c++',
  implementation: { className: 'HybridRandom', include: '"HybridRandom.hpp"' },
})
export declare class Random extends HybridObject {
  static randomFill(
    buffer: ArrayBuffer,
    offset: number,
    size: number,
  ): Promise<ArrayBuffer>;
  static randomFillSync(
    buffer: ArrayBuffer,
    offset: number,
    size: number,
  ): ArrayBuffer;
}
