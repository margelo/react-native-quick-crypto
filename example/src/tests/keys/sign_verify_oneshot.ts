import {
  Buffer,
  sign,
  verify,
  generateKeyPair,
  generateKeyPairSync,
  createPrivateKey,
  createPublicKey,
  constants,
} from 'react-native-quick-crypto';
import { expect } from 'chai';
import { test } from '../util';
import { rsaPrivateKeyPem, rsaPublicKeyPem } from './fixtures';

const SUITE = 'keys.sign/verify';

const testData = 'Test message for signing';
const testDataBuffer = Buffer.from(testData);

// --- Basic One-Shot Sign/Verify Tests ---

test(SUITE, 'sign and verify with RSA SHA256', () => {
  const signature = sign('SHA256', testData, rsaPrivateKeyPem);
  expect(Buffer.isBuffer(signature)).to.equal(true);

  const isValid = verify('SHA256', testData, rsaPublicKeyPem, signature);
  expect(isValid).to.equal(true);
});

test(SUITE, 'sign and verify with Buffer data', () => {
  const signature = sign('SHA256', testDataBuffer, rsaPrivateKeyPem);
  const isValid = verify('SHA256', testDataBuffer, rsaPublicKeyPem, signature);
  expect(isValid).to.equal(true);
});

test(SUITE, 'sign and verify with null algorithm (key-dependent)', async () => {
  const { privateKey, publicKey } = await new Promise<{
    privateKey: string;
    publicKey: string;
  }>((resolve, reject) => {
    generateKeyPair(
      'ed25519',
      {
        publicKeyEncoding: { type: 'spki', format: 'pem' },
        privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
      },
      (err, pubKey, privKey) => {
        if (err) reject(err);
        else
          resolve({
            privateKey: privKey as string,
            publicKey: pubKey as string,
          });
      },
    );
  });

  const signature = sign(null, testData, privateKey);
  const isValid = verify(null, testData, publicKey, signature);
  expect(isValid).to.equal(true);
});

// --- Different Hash Algorithms ---

test(SUITE, 'sign and verify with SHA1', () => {
  const signature = sign('SHA1', testData, rsaPrivateKeyPem);
  const isValid = verify('SHA1', testData, rsaPublicKeyPem, signature);
  expect(isValid).to.equal(true);
});

test(SUITE, 'sign and verify with SHA384', () => {
  const signature = sign('SHA384', testData, rsaPrivateKeyPem);
  const isValid = verify('SHA384', testData, rsaPublicKeyPem, signature);
  expect(isValid).to.equal(true);
});

test(SUITE, 'sign and verify with SHA512', () => {
  const signature = sign('SHA512', testData, rsaPrivateKeyPem);
  const isValid = verify('SHA512', testData, rsaPublicKeyPem, signature);
  expect(isValid).to.equal(true);
});

// --- KeyObject Tests ---

test(SUITE, 'sign and verify with KeyObject', () => {
  const privateKey = createPrivateKey(rsaPrivateKeyPem);
  const publicKey = createPublicKey(rsaPublicKeyPem);

  const signature = sign('SHA256', testData, privateKey);
  const isValid = verify('SHA256', testData, publicKey, signature);
  expect(isValid).to.equal(true);
});

// --- RSA-PSS Tests ---

test(SUITE, 'RSA-PSS with padding and salt length options', () => {
  const signature = sign('SHA256', testData, {
    key: rsaPrivateKeyPem,
    padding: constants.RSA_PKCS1_PSS_PADDING,
    saltLength: 32,
  });

  const isValid = verify(
    'SHA256',
    testData,
    {
      key: rsaPublicKeyPem,
      padding: constants.RSA_PKCS1_PSS_PADDING,
      saltLength: 32,
    },
    signature,
  );

  expect(isValid).to.equal(true);
});

test(SUITE, 'RSA-PSS defaults saltLength to MAX_SIGN when undefined', () => {
  const signature = sign('SHA256', testData, {
    key: rsaPrivateKeyPem,
    padding: constants.RSA_PKCS1_PSS_PADDING,
  });

  const isValid = verify(
    'SHA256',
    testData,
    {
      key: rsaPublicKeyPem,
      padding: constants.RSA_PKCS1_PSS_PADDING,
    },
    signature,
  );

  expect(isValid).to.equal(true);

  const isValidExplicit = verify(
    'SHA256',
    testData,
    {
      key: rsaPublicKeyPem,
      padding: constants.RSA_PKCS1_PSS_PADDING,
      saltLength: constants.RSA_PSS_SALTLEN_MAX_SIGN,
    },
    signature,
  );

  expect(isValidExplicit).to.equal(true);
});

// --- ECDSA Tests ---

test(SUITE, 'ECDSA P-256 with DER encoding', async () => {
  const { privateKey, publicKey } = await new Promise<{
    privateKey: string;
    publicKey: string;
  }>((resolve, reject) => {
    generateKeyPair(
      'ec',
      {
        namedCurve: 'P-256',
        publicKeyEncoding: { type: 'spki', format: 'pem' },
        privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
      },
      (err, pubKey, privKey) => {
        if (err) reject(err);
        else
          resolve({
            privateKey: privKey as string,
            publicKey: pubKey as string,
          });
      },
    );
  });

  const signature = sign('SHA256', testData, {
    key: privateKey,
    dsaEncoding: 'der',
  });

  const isValid = verify(
    'SHA256',
    testData,
    {
      key: publicKey,
      dsaEncoding: 'der',
    },
    signature,
  );

  expect(isValid).to.equal(true);
});

test(SUITE, 'ECDSA P-256 with IEEE-P1363 encoding', async () => {
  const { privateKey, publicKey } = await new Promise<{
    privateKey: string;
    publicKey: string;
  }>((resolve, reject) => {
    generateKeyPair(
      'ec',
      {
        namedCurve: 'P-256',
        publicKeyEncoding: { type: 'spki', format: 'pem' },
        privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
      },
      (err, pubKey, privKey) => {
        if (err) reject(err);
        else
          resolve({
            privateKey: privKey as string,
            publicKey: pubKey as string,
          });
      },
    );
  });

  const signature = sign('SHA256', testData, {
    key: privateKey,
    dsaEncoding: 'ieee-p1363',
  });

  expect(signature.length).to.equal(64);

  const isValid = verify(
    'SHA256',
    testData,
    {
      key: publicKey,
      dsaEncoding: 'ieee-p1363',
    },
    signature,
  );

  expect(isValid).to.equal(true);
});

test(SUITE, 'ECDSA P-384 with IEEE-P1363 encoding', async () => {
  const { privateKey, publicKey } = await new Promise<{
    privateKey: string;
    publicKey: string;
  }>((resolve, reject) => {
    generateKeyPair(
      'ec',
      {
        namedCurve: 'P-384',
        publicKeyEncoding: { type: 'spki', format: 'pem' },
        privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
      },
      (err, pubKey, privKey) => {
        if (err) reject(err);
        else
          resolve({
            privateKey: privKey as string,
            publicKey: pubKey as string,
          });
      },
    );
  });

  const signature = sign('SHA384', testData, {
    key: privateKey,
    dsaEncoding: 'ieee-p1363',
  });

  expect(signature.length).to.equal(96);

  const isValid = verify(
    'SHA384',
    testData,
    {
      key: publicKey,
      dsaEncoding: 'ieee-p1363',
    },
    signature,
  );

  expect(isValid).to.equal(true);
});

test(SUITE, 'ECDSA P-521 with IEEE-P1363 encoding', async () => {
  const { privateKey, publicKey } = await new Promise<{
    privateKey: string;
    publicKey: string;
  }>((resolve, reject) => {
    generateKeyPair(
      'ec',
      {
        namedCurve: 'P-521',
        publicKeyEncoding: { type: 'spki', format: 'pem' },
        privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
      },
      (err, pubKey, privKey) => {
        if (err) reject(err);
        else
          resolve({
            privateKey: privKey as string,
            publicKey: pubKey as string,
          });
      },
    );
  });

  const signature = sign('SHA512', testData, {
    key: privateKey,
    dsaEncoding: 'ieee-p1363',
  });

  expect(signature.length).to.equal(132);

  const isValid = verify(
    'SHA512',
    testData,
    {
      key: publicKey,
      dsaEncoding: 'ieee-p1363',
    },
    signature,
  );

  expect(isValid).to.equal(true);
});

// --- Ed25519 Tests ---

test(SUITE, 'Ed25519 sign and verify', async () => {
  const { privateKey, publicKey } = await new Promise<{
    privateKey: string;
    publicKey: string;
  }>((resolve, reject) => {
    generateKeyPair(
      'ed25519',
      {
        publicKeyEncoding: { type: 'spki', format: 'pem' },
        privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
      },
      (err, pubKey, privKey) => {
        if (err) reject(err);
        else
          resolve({
            privateKey: privKey as string,
            publicKey: pubKey as string,
          });
      },
    );
  });

  // Ed25519 uses its own internal hashing, so algorithm should be null
  const signature = sign(null, testData, privateKey);
  const isValid = verify(null, testData, publicKey, signature);
  expect(isValid).to.equal(true);
});

// --- Callback API Tests ---

test(SUITE, 'sign with callback', async () => {
  await new Promise<void>(resolve => {
    sign(
      'SHA256',
      testData,
      rsaPrivateKeyPem,
      (err: Error | null, signature?: Buffer) => {
        expect(err).to.equal(null);
        expect(Buffer.isBuffer(signature)).to.equal(true);

        const isValid = verify('SHA256', testData, rsaPublicKeyPem, signature!);
        expect(isValid).to.equal(true);
        resolve();
      },
    );
  });
});

test(SUITE, 'verify with callback', async () => {
  const signature = sign('SHA256', testData, rsaPrivateKeyPem);

  await new Promise<void>(resolve => {
    verify(
      'SHA256',
      testData,
      rsaPublicKeyPem,
      signature!,
      (err: Error | null, result?: boolean) => {
        expect(err).to.equal(null);
        expect(result).to.equal(true);
        resolve();
      },
    );
  });
});

// --- Verification Failure Tests ---

test(SUITE, 'verify fails with wrong data', () => {
  const signature = sign('SHA256', testData, rsaPrivateKeyPem);
  const isValid = verify('SHA256', 'Wrong data', rsaPublicKeyPem, signature);
  expect(isValid).to.equal(false);
});

test(SUITE, 'verify fails with tampered signature', () => {
  const signature = sign('SHA256', testData, rsaPrivateKeyPem);

  const tamperedSig = Buffer.from(signature);
  tamperedSig[0] = (tamperedSig[0] ?? 0) ^ 0xff;

  const isValid = verify('SHA256', testData, rsaPublicKeyPem, tamperedSig);
  expect(isValid).to.equal(false);
});

// --- Error Cases ---

test(SUITE, 'sign throws with null key', () => {
  expect(() => {
    sign('SHA256', testData, null as unknown as string);
  }).to.throw('Private key is required');
});

test(SUITE, 'verify throws with null key', () => {
  const signature = sign('SHA256', testData, rsaPrivateKeyPem);
  expect(() => {
    verify('SHA256', testData, null as unknown as string, signature);
  }).to.throw('Key is required');
});

// --- Callback Error Handling Tests ---

test(SUITE, 'sign callback receives error for invalid key', async () => {
  await new Promise<void>(resolve => {
    sign(
      'SHA256',
      testData,
      null as unknown as string,
      (err: Error | null, signature?: Buffer) => {
        expect(err).to.be.instanceOf(Error);
        expect(err?.message).to.equal('Private key is required');
        expect(signature).to.equal(undefined);
        resolve();
      },
    );
  });
});

test(SUITE, 'verify callback receives error for invalid key', async () => {
  const validSignature = sign('SHA256', testData, rsaPrivateKeyPem);
  await new Promise<void>(resolve => {
    verify(
      'SHA256',
      testData,
      null as unknown as string,
      validSignature,
      (err: Error | null, result?: boolean) => {
        expect(err).to.be.instanceOf(Error);
        expect(err?.message).to.equal('Key is required');
        expect(result).to.equal(undefined);
        resolve();
      },
    );
  });
});

const slowSigningKeyType = 'slh-dsa-sha2-128s';

type SignKey = Parameters<typeof sign>[2];
type SignData = Parameters<typeof sign>[1];

function signWithCallback(
  algorithm: string | null,
  data: SignData,
  key: SignKey,
): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    sign(algorithm, data, key, (err, signature) => {
      if (err) reject(err);
      else resolve(signature!);
    });
  });
}

function verifyWithCallback(
  algorithm: string | null,
  data: SignData,
  key: SignKey,
  signature: SignData,
): Promise<boolean> {
  return new Promise((resolve, reject) => {
    verify(algorithm, data, key, signature, (err, result) => {
      if (err) reject(err);
      else resolve(result!);
    });
  });
}

function arrayBufferOf(bytes: Buffer): ArrayBuffer {
  return Uint8Array.from(bytes).buffer;
}

test(SUITE, 'callback results match the synchronous form', async () => {
  const ed = generateKeyPairSync('ed25519');
  const deterministicSchemes: [string | null, SignKey, SignKey][] = [
    ['SHA256', rsaPrivateKeyPem, rsaPublicKeyPem],
    [null, ed.privateKey, ed.publicKey],
  ];
  for (const [algorithm, privateKey, publicKey] of deterministicSchemes) {
    const expected = sign(algorithm, testDataBuffer, privateKey);
    const signature = await signWithCallback(
      algorithm,
      testDataBuffer,
      privateKey,
    );
    expect(signature.toString('hex')).to.equal(expected.toString('hex'));
    expect(
      await verifyWithCallback(algorithm, testDataBuffer, publicKey, signature),
    ).to.equal(true);
    expect(
      await verifyWithCallback(algorithm, 'Wrong data', publicKey, signature),
    ).to.equal(false);
  }
});

test(
  SUITE,
  'callback form applies padding, saltLength and dsaEncoding',
  async () => {
    const pss = { padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 };
    const pssSignature = await signWithCallback('SHA256', testData, {
      key: rsaPrivateKeyPem,
      ...pss,
    });
    const pssKey = { key: rsaPublicKeyPem, ...pss };
    expect(verify('SHA256', testData, pssKey, pssSignature)).to.equal(true);
    expect(
      await verifyWithCallback('SHA256', testData, pssKey, pssSignature),
    ).to.equal(true);
    expect(
      await verifyWithCallback(
        'SHA256',
        testData,
        rsaPublicKeyPem,
        pssSignature,
      ),
    ).to.equal(false);

    const ec = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const p1363Signature = await signWithCallback('SHA256', testData, {
      key: ec.privateKey,
      dsaEncoding: 'ieee-p1363',
    });
    const p1363Key = { key: ec.publicKey, dsaEncoding: 'ieee-p1363' as const };
    expect(p1363Signature.length).to.equal(64);
    expect(verify('SHA256', testData, p1363Key, p1363Signature)).to.equal(true);
    expect(
      await verifyWithCallback('SHA256', testData, p1363Key, p1363Signature),
    ).to.equal(true);
  },
);

test(
  SUITE,
  'callback form delivers native errors to the callback',
  async () => {
    const delivered: (Error | null)[] = [];
    const pending = new Promise<void>(resolve => {
      sign('not-a-digest', testData, rsaPrivateKeyPem, err => {
        delivered.push(err);
        resolve();
      });
    });
    const deliveredBeforeReturn = delivered.length;
    await pending;
    expect(deliveredBeforeReturn).to.equal(0);
    expect(delivered[0]).to.be.instanceOf(Error);
    expect(delivered[0]?.message).to.include('Unsupported hash algorithm');
  },
);

test(SUITE, 'callback form snapshots data and signature', async () => {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const expected = sign(null, testDataBuffer, privateKey);

  const data = arrayBufferOf(testDataBuffer);
  const signing = signWithCallback(null, data, privateKey);
  new Uint8Array(data).fill(0);
  const signature = await signing;
  expect(signature.toString('hex')).to.equal(expected.toString('hex'));

  const verifiedData = arrayBufferOf(testDataBuffer);
  const verifiedSignature = arrayBufferOf(signature);
  const verifying = verifyWithCallback(
    null,
    verifiedData,
    publicKey,
    verifiedSignature,
  );
  new Uint8Array(verifiedData).fill(0);
  new Uint8Array(verifiedSignature).fill(0);
  expect(await verifying).to.equal(true);
});

test(
  SUITE,
  'callback form finishes after the key object is disposed',
  async () => {
    const { privateKey, publicKey } = generateKeyPairSync(slowSigningKeyType);
    const verifyKey = createPublicKey(
      publicKey.export({ type: 'spki', format: 'pem' }),
    );
    const signing = signWithCallback(null, testDataBuffer, privateKey);
    privateKey.handle.dispose();
    const signature = await signing;

    const verifying = verifyWithCallback(
      null,
      testDataBuffer,
      publicKey,
      signature,
    );
    publicKey.handle.dispose();
    expect(await verifying).to.equal(true);
    expect(verify(null, testDataBuffer, verifyKey, signature)).to.equal(true);
  },
);

test(
  SUITE,
  'callback form returns before SLH-DSA signing finishes',
  async () => {
    const { privateKey, publicKey } = generateKeyPairSync(slowSigningKeyType);
    let started = Date.now();
    sign(null, testDataBuffer, privateKey);
    const blockedFor = Date.now() - started;

    started = Date.now();
    const signing = signWithCallback(null, testDataBuffer, privateKey);
    const returnedAfter = Date.now() - started;

    expect(returnedAfter).to.be.lessThan(blockedFor / 2);
    expect(verify(null, testDataBuffer, publicKey, await signing)).to.equal(
      true,
    );
  },
);
