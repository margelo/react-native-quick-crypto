import { Android, Apple, type HybridObject } from 'nitro-core';
export * from '#nitro/Cipher';
export * from '#nitro/CipherFactory';

type CipherArgs = {
  isCipher: boolean;
  cipherType: string;
  cipherKey: ArrayBuffer;
  iv: ArrayBuffer;
  authTagLen?: number;
};

interface CipherInfo {
  name: string;
  nid: number;
  mode: string;
  keyLength: number;
  blockSize?: number;
  ivLength?: number;
}

@Apple({
  language: 'c++',
  implementation: { className: 'HybridCipher', include: '"HybridCipher.hpp"' },
})
@Android({
  language: 'c++',
  implementation: { className: 'HybridCipher', include: '"HybridCipher.hpp"' },
})
export declare class Cipher extends HybridObject {
  update(data: ArrayBuffer): ArrayBuffer;
  final(): ArrayBuffer;
  setArgs(args: CipherArgs): void;
  setAAD(data: ArrayBuffer, plaintextLength?: number): boolean;
  setAutoPadding(autoPad: boolean): boolean;
  setAuthTag(tag: ArrayBuffer): boolean;
  getAuthTag(): ArrayBuffer;
  static getSupportedCiphers(): string[];
  static getCipherInfo(
    name: string,
    keyLength?: number,
    ivLength?: number,
  ): CipherInfo | undefined;
}

@Apple({
  language: 'c++',
  implementation: {
    className: 'HybridCipherFactory',
    include: '"HybridCipherFactory.hpp"',
  },
})
@Android({
  language: 'c++',
  implementation: {
    className: 'HybridCipherFactory',
    include: '"HybridCipherFactory.hpp"',
  },
})
export declare class CipherFactory extends HybridObject {
  static createCipher(args: CipherArgs): Cipher;
}
