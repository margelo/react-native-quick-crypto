import { Android, Apple, type HybridObject } from 'nitro-core';
export * from '#nitro/Utils';

@Apple({
  language: 'c++',
  implementation: { className: 'HybridUtils', include: '"HybridUtils.hpp"' },
})
@Android({
  language: 'c++',
  implementation: { className: 'HybridUtils', include: '"HybridUtils.hpp"' },
})
export declare class Utils extends HybridObject {
  constructor();
  static timingSafeEqual(a: ArrayBuffer, b: ArrayBuffer): boolean;
}
