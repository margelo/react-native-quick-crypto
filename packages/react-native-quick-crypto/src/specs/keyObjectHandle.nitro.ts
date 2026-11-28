import { Android, Apple, type HybridObject } from 'nitro-core';
export * from '#nitro/KeyObjectHandle';
import type {
  AsymmetricKeyType,
  JWK,
  KeyDetail,
  KeyEncoding,
  KeyType,
  KFormatType,
  NamedCurve,
} from '../utils';

@Apple({
  language: 'c++',
  implementation: {
    className: 'HybridKeyObjectHandle',
    include: '"HybridKeyObjectHandle.hpp"',
  },
})
@Android({
  language: 'c++',
  implementation: {
    className: 'HybridKeyObjectHandle',
    include: '"HybridKeyObjectHandle.hpp"',
  },
})
export declare class KeyObjectHandle extends HybridObject {
  constructor();
  exportKey(
    format?: KFormatType,
    type?: KeyEncoding,
    cipher?: string,
    passphrase?: ArrayBuffer,
  ): ArrayBuffer;
  exportJwk(key: JWK, handleRsaPss: boolean): JWK;
  exportRawPublic(): ArrayBuffer;
  exportRawPrivate(): ArrayBuffer;
  exportRawSeed(): ArrayBuffer;
  exportECPublicRaw(compressed: boolean): ArrayBuffer;
  exportECPrivateRaw(): ArrayBuffer;
  getAsymmetricKeyType(): AsymmetricKeyType;
  init(
    keyType: KeyType,
    key: string | ArrayBuffer,
    format?: KFormatType,
    type?: KeyEncoding,
    passphrase?: ArrayBuffer,
  ): boolean;
  initECRaw(namedCurve: string, keyData: ArrayBuffer): boolean;
  initPqcRaw(
    algorithmName: string,
    keyData: ArrayBuffer,
    isPublic: boolean,
  ): boolean;
  initRawPublic(
    asymmetricKeyType: string,
    keyData: ArrayBuffer,
    namedCurve?: string,
  ): boolean;
  initRawPrivate(
    asymmetricKeyType: string,
    keyData: ArrayBuffer,
    namedCurve?: string,
  ): boolean;
  initRawSeed(asymmetricKeyType: string, keyData: ArrayBuffer): boolean;
  initJwk(keyData: JWK, namedCurve?: NamedCurve): KeyType | undefined;
  keyDetail(): KeyDetail;
  keyEquals(other: KeyObjectHandle): boolean;
  getSymmetricKeySize(): number;
  checkEcKeyData(): boolean;
}
