import { Buffer } from '@craftzdog/react-native-buffer';
import { Certificate as NativeCertificate } from './specs/certificate.nitro';
import type { BinaryLike } from './utils';
import { binaryLikeToArrayBuffer } from './utils';

function toArrayBuffer(
  spkac: BinaryLike,
  encoding?: BufferEncoding,
): ArrayBuffer {
  if (typeof spkac === 'string') {
    return binaryLikeToArrayBuffer(spkac, encoding || 'utf8');
  }
  return binaryLikeToArrayBuffer(spkac);
}

export class Certificate {
  static exportChallenge(spkac: BinaryLike, encoding?: BufferEncoding): Buffer {
    return Buffer.from(
      NativeCertificate.exportChallenge(toArrayBuffer(spkac, encoding)),
    );
  }

  static exportPublicKey(spkac: BinaryLike, encoding?: BufferEncoding): Buffer {
    return Buffer.from(
      NativeCertificate.exportPublicKey(toArrayBuffer(spkac, encoding)),
    );
  }

  static verifySpkac(spkac: BinaryLike, encoding?: BufferEncoding): boolean {
    return NativeCertificate.verifySpkac(toArrayBuffer(spkac, encoding));
  }
}
