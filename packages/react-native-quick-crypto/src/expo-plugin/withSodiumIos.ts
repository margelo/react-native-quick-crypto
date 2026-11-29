import type { ConfigPlugin } from 'expo/config-plugins';
import { WarningAggregator } from 'expo/config-plugins';
import type { ConfigProps } from './@types';

// Package.swift reads SODIUM_ENABLED when the package is resolved, which a
// config plugin cannot reach, so point users at the build environment instead.
export const withSodiumIos: ConfigPlugin<ConfigProps> = config => {
  WarningAggregator.addWarningIOS(
    'sodiumEnabled',
    'Set SODIUM_ENABLED=1 in the environment of the iOS build (for example `SODIUM_ENABLED=1 npx expo run:ios`, or an EAS build environment variable) to link libsodium.',
  );
  return config;
};
