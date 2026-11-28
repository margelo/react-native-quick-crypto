import { Android, Apple, type HybridObject } from 'nitro-core';
export * from '#nitro/EdKeyPair';

@Apple({
  language: 'c++',
  implementation: {
    className: 'HybridEdKeyPair',
    include: '"HybridEdKeyPair.hpp"',
  },
})
@Android({
  language: 'c++',
  implementation: {
    className: 'HybridEdKeyPair',
    include: '"HybridEdKeyPair.hpp"',
  },
})
export declare class EdKeyPair extends HybridObject {
  constructor();
  diffieHellman(privateKey: ArrayBuffer, publicKey: ArrayBuffer): ArrayBuffer;

  generateKeyPair(
    publicFormat: number,
    publicType: number,
    privateFormat: number,
    privateType: number,
    cipher?: string,
    passphrase?: ArrayBuffer,
  ): Promise<void>;

  generateKeyPairSync(
    publicFormat: number,
    publicType: number,
    privateFormat: number,
    privateType: number,
    cipher?: string,
    passphrase?: ArrayBuffer,
  ): void;

  getPublicKey(): ArrayBuffer;
  getPrivateKey(): ArrayBuffer;

  sign(message: ArrayBuffer, key?: ArrayBuffer): Promise<ArrayBuffer>;
  signSync(message: ArrayBuffer, key?: ArrayBuffer): ArrayBuffer;

  verify(
    signature: ArrayBuffer,
    message: ArrayBuffer,
    key?: ArrayBuffer,
  ): Promise<boolean>;
  verifySync(
    signature: ArrayBuffer,
    message: ArrayBuffer,
    key?: ArrayBuffer,
  ): boolean;

  setCurve(curve: string): void;
}
