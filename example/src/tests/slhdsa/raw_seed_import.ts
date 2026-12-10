import {
  Buffer,
  createPrivateKey,
  createPrivateKeyAsync,
  createPublicKey,
  sign,
  subtle,
  verify,
  type PrivateKeyObject,
  type SlhDsaKeyPairType,
  NativeKeyObjectHandle,
  isSlhDsaPrivateKeyFactoryHandle,
} from 'react-native-quick-crypto';
import { expect } from 'chai';
import { assertThrowsAsync, test } from '../util';
import { oneImportAtATime, vectors } from './raw_private_validation';

const SUITE = 'SLH-DSA raw seed import';
const error = 'SLH-DSA raw seed import failed';
const reference = vectors[1];

function seedHex(vector: (typeof vectors)[number]): string {
  return vector.privateKey.slice(0, (vector.privateKey.length / 4) * 3);
}

function bytes(hex: string): ArrayBuffer {
  return Uint8Array.from(Buffer.from(hex, 'hex')).buffer;
}

function importSeed(
  seed: ArrayBuffer,
  variant: string = reference.variant,
): Promise<PrivateKeyObject> {
  return createPrivateKeyAsync({
    key: seed,
    format: 'raw-seed',
    asymmetricKeyType: variant.toLowerCase() as SlhDsaKeyPairType,
  });
}

test(
  SUITE,
  'derives the NIST key pair for all twelve parameter sets',
  oneImportAtATime(async () => {
    for (const vector of vectors) {
      const label = `${vector.variant} NIST case ${vector.testCase}`;
      const seed = bytes(seedHex(vector));
      const pending = importSeed(seed, vector.variant);
      new Uint8Array(seed).fill(0);
      const key = await pending;
      try {
        expect(key.asymmetricKeyType, label).to.equal(
          vector.variant.toLowerCase(),
        );
        expect(
          key.export({ format: 'raw-private' }).toString('hex'),
          label,
        ).to.equal(vector.privateKey);
        expect(
          key.export({ format: 'raw-seed' }).toString('hex'),
          label,
        ).to.equal(seedHex(vector));
        const exported = await subtle.exportKey(
          'raw-seed',
          key.toCryptoKey({ name: vector.variant }, true, ['sign']),
        );
        expect(
          Buffer.from(exported as ArrayBuffer).toString('hex'),
          label,
        ).to.equal(seedHex(vector));
        const publicKey = createPublicKey(key);
        try {
          expect(
            publicKey.export({ format: 'raw-public' }).toString('hex'),
            label,
          ).to.equal(vector.publicKey);
        } finally {
          publicKey.handle.dispose();
        }
      } finally {
        key.handle.dispose();
      }
    }
  }),
);

test(
  SUITE,
  'rejects input that is not a seed of the exact length',
  async () => {
    const seed = seedHex(reference);
    const size = seed.length / 2;
    for (const length of [0, size - 1, size + 1, (size / 3) * 4, 129]) {
      await assertThrowsAsync(() => importSeed(new ArrayBuffer(length)), error);
    }
    for (const value of [null, 1, {}, seed, new Uint8Array(size)]) {
      await assertThrowsAsync(() => importSeed(value as ArrayBuffer), error);
    }
    await assertThrowsAsync(() => importSeed(bytes(seed), 'unknown'), error);

    const factory = new NativeKeyObjectHandle();
    if (!isSlhDsaPrivateKeyFactoryHandle(factory)) {
      throw new Error('SLH-DSA raw private key import is unavailable');
    }
    try {
      for (const value of [null, 1, {}, new Uint8Array(size)]) {
        await assertThrowsAsync(
          async () =>
            factory.importSlhDsaRawSeed(
              reference.variant,
              value as ArrayBuffer,
            ),
          error,
        );
      }
    } finally {
      factory.dispose();
    }
  },
);

test(
  SUITE,
  'synchronous imports point to createPrivateKeyAsync()',
  async () => {
    const asymmetricKeyType = reference.variant.toLowerCase();
    expect(() =>
      createPrivateKey({
        key: Buffer.from(seedHex(reference), 'hex'),
        format: 'raw-seed',
        asymmetricKeyType,
      }),
    ).to.throw('SLH-DSA raw seeds require createPrivateKeyAsync()');
    await assertThrowsAsync(
      () =>
        subtle.importKey(
          'raw-seed',
          bytes(seedHex(reference)),
          { name: reference.variant },
          true,
          ['sign'],
        ),
      'DataError',
    );
  },
);

test(
  SUITE,
  'overlapping imports across both formats succeed or report busy',
  oneImportAtATime(async () => {
    const imports = [
      { format: 'raw-seed', key: bytes(seedHex(reference)) },
      { format: 'raw-seed', key: bytes(seedHex(reference)) },
      { format: 'raw-private', key: bytes(reference.privateKey) },
    ] as const;
    const results = await Promise.allSettled(
      imports.map(({ format, key }) =>
        createPrivateKeyAsync({
          key,
          format,
          asymmetricKeyType:
            reference.variant.toLowerCase() as SlhDsaKeyPairType,
        }),
      ),
    );
    expect(results[0]?.status).to.equal('fulfilled');
    results.forEach((result, index) => {
      if (result.status === 'fulfilled') {
        expect(
          result.value.export({ format: 'raw-private' }).toString('hex'),
        ).to.equal(reference.privateKey);
        result.value.handle.dispose();
      } else {
        expect(result.reason).to.be.instanceOf(Error);
        expect((result.reason as Error).message).to.equal(
          imports[index]?.format === 'raw-seed'
            ? 'SLH-DSA raw seed import busy'
            : 'SLH-DSA raw private key import busy',
        );
      }
    });
    const again = await importSeed(bytes(seedHex(reference)));
    again.handle.dispose();
  }),
);

test(
  SUITE,
  'a seed-imported key signs through the callback form',
  oneImportAtATime(async () => {
    const key = await importSeed(bytes(seedHex(reference)));
    const publicKey = createPublicKey({
      key: Buffer.from(reference.publicKey, 'hex'),
      format: 'raw-public',
      asymmetricKeyType: reference.variant.toLowerCase(),
    });
    try {
      const message = Buffer.from('signed with a seed-imported SLH-DSA key');
      const signature = await new Promise<Buffer>((resolve, reject) => {
        sign(null, message, key, (err, result) => {
          if (err) reject(err);
          else resolve(result!);
        });
        key.handle.dispose();
      });
      expect(signature.length).to.equal(7856);
      expect(verify(null, message, publicKey, signature)).to.equal(true);
    } finally {
      publicKey.handle.dispose();
    }
  }),
);
