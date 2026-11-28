import { Android, Apple, type HybridObject } from 'nitro-core';
export * from '#nitro/TurboShake';

export type TurboShakeVariant = 'TurboSHAKE128' | 'TurboSHAKE256';
export type KangarooTwelveVariant = 'KT128' | 'KT256';

@Apple({
  language: 'c++',
  implementation: {
    className: 'HybridTurboShake',
    include: '"HybridTurboShake.hpp"',
  },
})
@Android({
  language: 'c++',
  implementation: {
    className: 'HybridTurboShake',
    include: '"HybridTurboShake.hpp"',
  },
})
export declare class TurboShake extends HybridObject {
  static turboShake(
    variant: TurboShakeVariant,
    domainSeparation: number,
    outputLength: number,
    data: ArrayBuffer,
  ): Promise<ArrayBuffer>;

  static kangarooTwelve(
    variant: KangarooTwelveVariant,
    outputLength: number,
    data: ArrayBuffer,
    customization?: ArrayBuffer,
  ): Promise<ArrayBuffer>;
}
