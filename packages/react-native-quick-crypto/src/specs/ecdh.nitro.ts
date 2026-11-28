import { Android, Apple, type HybridObject } from 'nitro-core';
export * from '#nitro/ECDH';

@Apple({
  language: 'c++',
  implementation: { className: 'HybridECDH', include: '"HybridECDH.hpp"' },
})
@Android({
  language: 'c++',
  implementation: { className: 'HybridECDH', include: '"HybridECDH.hpp"' },
})
export declare class ECDH extends HybridObject {
  constructor();
  init(curveName: string): void;
  generateKeys(): ArrayBuffer;
  computeSecret(otherPublicKey: ArrayBuffer): ArrayBuffer;
  getPrivateKey(): ArrayBuffer;
  setPrivateKey(privateKey: ArrayBuffer): void;
  getPublicKey(): ArrayBuffer;
  setPublicKey(publicKey: ArrayBuffer): void;
  static convertKey(
    key: ArrayBuffer,
    curve: string,
    format: number,
  ): ArrayBuffer;
}
