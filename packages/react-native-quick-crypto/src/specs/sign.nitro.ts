import { Android, Apple, type HybridObject } from 'nitro-core';
export * from '#nitro/SignHandle';
export * from '#nitro/VerifyHandle';
import type { KeyObjectHandle } from './keyObjectHandle.nitro';

@Apple({
  language: 'c++',
  implementation: {
    className: 'HybridSignHandle',
    include: '"HybridSignHandle.hpp"',
  },
})
@Android({
  language: 'c++',
  implementation: {
    className: 'HybridSignHandle',
    include: '"HybridSignHandle.hpp"',
  },
})
export declare class SignHandle extends HybridObject {
  constructor();
  init(algorithm: string): void;

  update(data: ArrayBuffer): void;

  sign(
    keyHandle: KeyObjectHandle,
    padding?: number,
    saltLength?: number,
    dsaEncoding?: number,
    context?: ArrayBuffer,
  ): ArrayBuffer;

  signOneShot(
    algorithm: string,
    data: ArrayBuffer,
    keyHandle: KeyObjectHandle,
    padding?: number,
    saltLength?: number,
    dsaEncoding?: number,
    context?: ArrayBuffer,
  ): Promise<ArrayBuffer>;
}

@Apple({
  language: 'c++',
  implementation: {
    className: 'HybridVerifyHandle',
    include: '"HybridVerifyHandle.hpp"',
  },
})
@Android({
  language: 'c++',
  implementation: {
    className: 'HybridVerifyHandle',
    include: '"HybridVerifyHandle.hpp"',
  },
})
export declare class VerifyHandle extends HybridObject {
  constructor();
  init(algorithm: string): void;

  update(data: ArrayBuffer): void;

  verify(
    keyHandle: KeyObjectHandle,
    signature: ArrayBuffer,
    padding?: number,
    saltLength?: number,
    dsaEncoding?: number,
    context?: ArrayBuffer,
  ): boolean;

  verifyOneShot(
    algorithm: string,
    data: ArrayBuffer,
    keyHandle: KeyObjectHandle,
    signature: ArrayBuffer,
    padding?: number,
    saltLength?: number,
    dsaEncoding?: number,
    context?: ArrayBuffer,
  ): Promise<boolean>;
}
