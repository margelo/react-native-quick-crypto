import 'react-native-nitro-modules';
import { toByteArray, fromByteArray } from 'react-native-quick-base64';
import QuickCrypto, { install as installShared } from './index';

declare global {
  // eslint-disable-next-line no-var
  var base64ToArrayBuffer: (
    s: string,
    removeLinebreaks?: boolean,
  ) => ArrayBuffer;
  // eslint-disable-next-line no-var
  var base64FromArrayBuffer: (b: ArrayBuffer, urlSafe?: boolean) => string;
}

export * from './index';

/**
 * Optional. Patch global.crypto with react-native-quick-crypto and
 * global.Buffer with react-native-buffer, and install the base64 globals.
 */
export const install = (): void => {
  installShared();

  // react-native-quick-base64 v3 no longer installs these globals on import.
  global.base64ToArrayBuffer = (s, removeLinebreaks) =>
    toByteArray(s, removeLinebreaks).buffer as ArrayBuffer;
  global.base64FromArrayBuffer = (b, urlSafe) =>
    fromByteArray(new Uint8Array(b), urlSafe);
};

export default { ...QuickCrypto, install };
