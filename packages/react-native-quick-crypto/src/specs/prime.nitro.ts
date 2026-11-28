import { Android, Apple, type HybridObject } from 'nitro-core';
export * from '#nitro/Prime';

@Apple({
  language: 'c++',
  implementation: { className: 'HybridPrime', include: '"HybridPrime.hpp"' },
})
@Android({
  language: 'c++',
  implementation: { className: 'HybridPrime', include: '"HybridPrime.hpp"' },
})
export declare class Prime extends HybridObject {
  static generatePrime(
    size: number,
    safe: boolean,
    add?: ArrayBuffer,
    rem?: ArrayBuffer,
  ): Promise<ArrayBuffer>;
  static generatePrimeSync(
    size: number,
    safe: boolean,
    add?: ArrayBuffer,
    rem?: ArrayBuffer,
  ): ArrayBuffer;
  static checkPrime(candidate: ArrayBuffer, checks: number): Promise<boolean>;
  static checkPrimeSync(candidate: ArrayBuffer, checks: number): boolean;
}
