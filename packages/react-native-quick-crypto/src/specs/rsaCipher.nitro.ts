import { Android, Apple, type HybridObject } from 'nitro-core';
export * from '#nitro/RsaCipher';
import type { KeyObjectHandle } from './keyObjectHandle.nitro';

@Apple({
  language: 'c++',
  implementation: {
    className: 'HybridRsaCipher',
    include: '"HybridRsaCipher.hpp"',
  },
})
@Android({
  language: 'c++',
  implementation: {
    className: 'HybridRsaCipher',
    include: '"HybridRsaCipher.hpp"',
  },
})
export declare class RsaCipher extends HybridObject {
  /**
   * Encrypt data using RSA with specified padding
   * @param keyHandle The public key handle
   * @param data The data to encrypt
   * @param padding RSA padding mode (1=PKCS1, 4=OAEP)
   * @param hashAlgorithm The hash algorithm for OAEP (e.g., 'SHA-256')
   * @param label Optional label for OAEP
   * @returns Encrypted data
   */
  static encrypt(
    keyHandle: KeyObjectHandle,
    data: ArrayBuffer,
    padding: number,
    hashAlgorithm: string,
    label?: ArrayBuffer,
  ): ArrayBuffer;

  /**
   * Decrypt data using RSA with specified padding
   * @param keyHandle The private key handle
   * @param data The data to decrypt
   * @param padding RSA padding mode (1=PKCS1, 4=OAEP)
   * @param hashAlgorithm The hash algorithm for OAEP (e.g., 'SHA-256')
   * @param label Optional label for OAEP
   * @returns Decrypted data
   */
  static decrypt(
    keyHandle: KeyObjectHandle,
    data: ArrayBuffer,
    padding: number,
    hashAlgorithm: string,
    label?: ArrayBuffer,
  ): ArrayBuffer;

  /**
   * Decrypt data using public key (inverse of privateEncrypt, for signature verification)
   * @param keyHandle The public key handle
   * @param data The data to decrypt
   * @param padding RSA padding mode (1=PKCS1)
   * @returns Decrypted data
   */
  static publicDecrypt(
    keyHandle: KeyObjectHandle,
    data: ArrayBuffer,
    padding: number,
  ): ArrayBuffer;

  /**
   * Encrypt data using private key (for signatures)
   * @param keyHandle The private key handle
   * @param data The data to encrypt
   * @param padding RSA padding mode (1=PKCS1)
   * @returns Encrypted data
   */
  static privateEncrypt(
    keyHandle: KeyObjectHandle,
    data: ArrayBuffer,
    padding: number,
  ): ArrayBuffer;

  /**
   * Decrypt data using private key (inverse of publicEncrypt)
   * @param keyHandle The private key handle
   * @param data The data to decrypt
   * @param padding RSA padding mode (1=PKCS1, 4=OAEP)
   * @param hashAlgorithm The hash algorithm for OAEP (e.g., 'SHA-256')
   * @param label Optional label for OAEP
   * @returns Decrypted data
   */
  static privateDecrypt(
    keyHandle: KeyObjectHandle,
    data: ArrayBuffer,
    padding: number,
    hashAlgorithm: string,
    label?: ArrayBuffer,
  ): ArrayBuffer;
}
