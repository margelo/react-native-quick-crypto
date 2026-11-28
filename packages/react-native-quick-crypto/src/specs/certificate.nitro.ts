import { Android, Apple, type HybridObject } from 'nitro-core';
export * from '#nitro/Certificate';

@Apple({
  language: 'c++',
  implementation: {
    className: 'HybridCertificate',
    include: '"HybridCertificate.hpp"',
  },
})
@Android({
  language: 'c++',
  implementation: {
    className: 'HybridCertificate',
    include: '"HybridCertificate.hpp"',
  },
})
export declare class Certificate extends HybridObject {
  static verifySpkac(spkac: ArrayBuffer): boolean;
  static exportPublicKey(spkac: ArrayBuffer): ArrayBuffer;
  static exportChallenge(spkac: ArrayBuffer): ArrayBuffer;
}
