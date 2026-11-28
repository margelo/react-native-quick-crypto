import { Android, Apple, type HybridObject } from 'nitro-core';
export * from '#nitro/X509CertificateHandle';
import type { KeyObjectHandle } from './keyObjectHandle.nitro';

@Apple({
  language: 'c++',
  implementation: {
    className: 'HybridX509Certificate',
    include: '"HybridX509Certificate.hpp"',
  },
})
@Android({
  language: 'c++',
  implementation: {
    className: 'HybridX509Certificate',
    include: '"HybridX509Certificate.hpp"',
  },
})
export declare class X509CertificateHandle extends HybridObject {
  constructor();
  init(buffer: ArrayBuffer): void;

  subject(): string;
  subjectAltName(): string;
  issuer(): string;
  infoAccess(): string;
  validFrom(): string;
  validTo(): string;
  validFromDate(): number;
  validToDate(): number;
  signatureAlgorithm(): string;
  signatureAlgorithmOid(): string;
  serialNumber(): string;

  fingerprint(): string;
  fingerprint256(): string;
  fingerprint512(): string;

  raw(): ArrayBuffer;
  pem(): string;

  publicKey(): KeyObjectHandle;
  keyUsage(): string[];

  ca(): boolean;
  checkIssued(other: X509CertificateHandle): boolean;
  checkPrivateKey(key: KeyObjectHandle): boolean;
  verify(key: KeyObjectHandle): boolean;

  checkHost(name: string, flags: number): string | undefined;
  checkEmail(email: string, flags: number): string | undefined;
  checkIP(ip: string): string | undefined;
}
