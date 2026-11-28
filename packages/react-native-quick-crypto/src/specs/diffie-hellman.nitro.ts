import { Android, Apple, type HybridObject } from 'nitro-core';
export * from '#nitro/DiffieHellman';

@Apple({
  language: 'c++',
  implementation: {
    className: 'HybridDiffieHellman',
    include: '"HybridDiffieHellman.hpp"',
  },
})
@Android({
  language: 'c++',
  implementation: {
    className: 'HybridDiffieHellman',
    include: '"HybridDiffieHellman.hpp"',
  },
})
export declare class DiffieHellman extends HybridObject {
  constructor();
  init(prime: ArrayBuffer, generator: ArrayBuffer): void;
  initWithSize(primeLength: number, generator: number): void;
  generateKeys(): ArrayBuffer;
  computeSecret(otherPublicKey: ArrayBuffer): ArrayBuffer;
  getPrime(): ArrayBuffer;
  getGenerator(): ArrayBuffer;
  getPublicKey(): ArrayBuffer;
  getPrivateKey(): ArrayBuffer;
  setPublicKey(publicKey: ArrayBuffer): void;
  setPrivateKey(privateKey: ArrayBuffer): void;
  getVerifyError(): number;
}
