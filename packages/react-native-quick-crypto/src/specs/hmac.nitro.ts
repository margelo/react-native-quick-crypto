import { Android, Apple, type HybridObject } from 'nitro-core';
export * from '#nitro/Hmac';

@Apple({
  language: 'c++',
  implementation: { className: 'HybridHmac', include: '"HybridHmac.hpp"' },
})
@Android({
  language: 'c++',
  implementation: { className: 'HybridHmac', include: '"HybridHmac.hpp"' },
})
export declare class Hmac extends HybridObject {
  constructor();
  createHmac(algorithm: string, key: ArrayBuffer): void;
  update(data: ArrayBuffer | string): void;
  digest(): ArrayBuffer;
}
