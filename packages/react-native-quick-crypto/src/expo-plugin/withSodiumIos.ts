import type { ConfigPlugin } from 'expo/config-plugins';
import { withDangerousMod } from 'expo/config-plugins';
import fs from 'fs';
import path from 'path';
import type { ConfigProps } from './@types';

const EXPORT_LINE = 'export SODIUM_ENABLED=1';

// Package.swift reads SODIUM_ENABLED from the environment of the build. React
// Native sources ios/.xcode.env in its build phases; package resolution still
// needs the variable in the environment of xcodebuild (see the setup docs).
export const withSodiumIos: ConfigPlugin<ConfigProps> = config => {
  return withDangerousMod(config, [
    'ios',
    config => {
      const envPath = path.join(
        config.modRequest.platformProjectRoot,
        '.xcode.env',
      );
      const contents = fs.existsSync(envPath)
        ? fs.readFileSync(envPath, 'utf-8')
        : '';

      if (!contents.includes(EXPORT_LINE)) {
        const separator =
          contents === '' || contents.endsWith('\n') ? '' : '\n';
        fs.writeFileSync(envPath, `${contents}${separator}${EXPORT_LINE}\n`);
      }

      return config;
    },
  ]);
};
