import {
  Buffer,
  sign,
  verify,
  generateKeyPair,
  generateKeyPairSync,
  createSign,
  createPrivateKey,
  createPublicKey,
  constants,
  subtle,
  isCryptoKeyPair,
  CryptoKey,
} from 'react-native-quick-crypto';
import type { KeyObject } from 'react-native-quick-crypto';
import { expect } from 'chai';
import { test, assertThrowsAsync } from '../util';
import { rsaPrivateKeyPem, rsaPublicKeyPem } from './fixtures';
import {
  contextVectors,
  mlDsa44Context32Signature,
  mlDsa44Data,
  mlDsa44PublicKeyPem,
} from './signContextFixtures';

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

// --- Signature context (#1123) ---

const PKCS8_PREFIX = {
  Ed25519: '302e020100300506032b657004220420',
  Ed448: '3047020100300506032b6571043b0439',
};
const SPKI_PREFIX = {
  Ed25519: '302a300506032b6570032100',
  Ed448: '3043300506032b6571033a00',
};

function contextKeyPair(v: (typeof contextVectors)[number]) {
  return {
    privateKey: createPrivateKey({
      key: Buffer.from(PKCS8_PREFIX[v.algorithm] + v.secretKey, 'hex'),
      format: 'der',
      type: 'pkcs8',
    }),
    publicKey: createPublicKey({
      key: Buffer.from(SPKI_PREFIX[v.algorithm] + v.publicKey, 'hex'),
      format: 'der',
      type: 'spki',
    }),
  };
}

for (const v of contextVectors) {
  const name = v.algorithm === 'Ed25519' ? 'Ed25519ctx' : v.algorithm;
  test(SUITE, `${name} RFC 8032 vector with context`, async () => {
    const { privateKey, publicKey } = contextKeyPair(v);
    const message = Buffer.from(v.message, 'hex');
    const context = Buffer.from(v.context, 'hex');
    const expected = Buffer.from(v.signature, 'hex');
    const signKey = { key: privateKey, context };
    const verifyKey = { key: publicKey, context };

    expect(sign(null, message, signKey).toString('hex')).to.equal(v.signature);
    expect(verify(null, message, verifyKey, expected)).to.equal(true);
    expect(verify(null, message, publicKey, expected)).to.equal(false);
    expect(
      (await signWithCallback(null, message, signKey)).toString('hex'),
    ).to.equal(v.signature);
    expect(
      await verifyWithCallback(null, message, verifyKey, expected),
    ).to.equal(true);
  });
}

// RNQC's generateKeyPairSync has no ML-DSA support; generate through WebCrypto.
async function mlDsa44KeyPair(): Promise<{
  privateKey: KeyObject;
  publicKey: KeyObject;
}> {
  const pair = await subtle.generateKey({ name: 'ML-DSA-44' }, true, [
    'sign',
    'verify',
  ]);
  if (!isCryptoKeyPair(pair)) throw new Error('Expected key pair');
  const { privateKey, publicKey } = pair;
  if (!(privateKey instanceof CryptoKey && publicKey instanceof CryptoKey)) {
    throw new Error('Expected CryptoKeys');
  }
  return { privateKey: privateKey.keyObject, publicKey: publicKey.keyObject };
}

test(SUITE, 'ML-DSA-44 verifies the Node.js vector with a context', () => {
  const publicKey = createPublicKey(mlDsa44PublicKeyPem);
  const data = Buffer.from(mlDsa44Data, 'hex');
  const signature = Buffer.from(mlDsa44Context32Signature, 'hex');
  const context = new Uint8Array(32);
  expect(verify(null, data, { key: publicKey, context }, signature)).to.equal(
    true,
  );
  expect(verify(null, data, publicKey, signature)).to.equal(false);
  expect(
    verify(
      null,
      data,
      { key: publicKey, context: new Uint8Array(31) },
      signature,
    ),
  ).to.equal(false);
});

test(SUITE, 'ML-DSA signatures are bound to their context', async () => {
  const { privateKey, publicKey } = await mlDsa44KeyPair();
  const a = Buffer.from('context a');
  const b = Buffer.from('context b');
  const signature = sign(null, testDataBuffer, { key: privateKey, context: a });

  expect(
    verify(null, testDataBuffer, { key: publicKey, context: a }, signature),
  ).to.equal(true);
  expect(
    verify(null, testDataBuffer, { key: publicKey, context: b }, signature),
  ).to.equal(false);
  expect(verify(null, testDataBuffer, publicKey, signature)).to.equal(false);

  const callbackSignature = await signWithCallback(null, testDataBuffer, {
    key: privateKey,
    context: a,
  });
  expect(
    await verifyWithCallback(
      null,
      testDataBuffer,
      { key: publicKey, context: a },
      callbackSignature,
    ),
  ).to.equal(true);
  expect(
    await verifyWithCallback(
      null,
      testDataBuffer,
      { key: publicKey, context: b },
      callbackSignature,
    ),
  ).to.equal(false);
});

test(SUITE, 'streaming Sign.sign forwards the context', async () => {
  const { privateKey, publicKey } = await mlDsa44KeyPair();
  const context = Buffer.from('context a');
  const signature = createSign('')
    .update(testDataBuffer)
    .sign({ key: privateKey, context });

  expect(
    verify(null, testDataBuffer, { key: publicKey, context }, signature),
  ).to.equal(true);
  expect(verify(null, testDataBuffer, publicKey, signature)).to.equal(false);
});

test(SUITE, 'an empty context is the same as no context', async () => {
  const { privateKey, publicKey } = await mlDsa44KeyPair();
  const empty = new Uint8Array(0);
  const signature = sign(null, testDataBuffer, {
    key: privateKey,
    context: empty,
  });
  expect(verify(null, testDataBuffer, publicKey, signature)).to.equal(true);
  expect(
    verify(null, testDataBuffer, { key: publicKey, context: empty }, signature),
  ).to.equal(true);
});

test(SUITE, 'a context longer than 255 bytes throws a RangeError', async () => {
  const { privateKey, publicKey } = await mlDsa44KeyPair();
  const tooLong = new Uint8Array(256);
  const rsa = createPrivateKey(rsaPrivateKeyPem);
  const signature = sign(null, testDataBuffer, privateKey);

  expect(() =>
    sign(null, testDataBuffer, { key: privateKey, context: tooLong }),
  ).to.throw(RangeError, 'context string must be at most 255 bytes');
  expect(() =>
    verify(
      null,
      testDataBuffer,
      { key: publicKey, context: tooLong },
      signature,
    ),
  ).to.throw(RangeError);
  expect(() =>
    sign('SHA256', testDataBuffer, { key: rsa, context: tooLong }),
  ).to.throw(RangeError);

  let rejected: unknown;
  try {
    await signWithCallback(null, testDataBuffer, {
      key: privateKey,
      context: tooLong,
    });
  } catch (err) {
    rejected = err;
  }
  expect(rejected).to.be.instanceOf(RangeError);
});

test(
  SUITE,
  'a context that is not an ArrayBufferView throws a TypeError',
  async () => {
    const { privateKey } = await mlDsa44KeyPair();
    const notAView = 'context' as unknown as ArrayBufferView;
    expect(() =>
      sign(null, testDataBuffer, { key: privateKey, context: notAView }),
    ).to.throw(TypeError, 'options.context');
  },
);

test(
  SUITE,
  'a non-empty context on RSA and EC keys is unsupported',
  async () => {
    const context = Buffer.from('ctx');
    const rsaSignature = sign('SHA256', testDataBuffer, rsaPrivateKeyPem);
    const { privateKey: ecPrivate } = generateKeyPairSync('ec', {
      namedCurve: 'P-256',
    });

    expect(() =>
      sign('SHA256', testDataBuffer, {
        key: createPrivateKey(rsaPrivateKeyPem),
        context,
      }),
    ).to.throw('Context parameter is unsupported');
    expect(() =>
      verify(
        'SHA256',
        testDataBuffer,
        { key: createPublicKey(rsaPublicKeyPem), context },
        rsaSignature,
      ),
    ).to.throw('Context parameter is unsupported');
    expect(() =>
      sign('SHA256', testDataBuffer, { key: ecPrivate, context }),
    ).to.throw('Context parameter is unsupported');

    let rejected: unknown;
    try {
      await signWithCallback('SHA256', testDataBuffer, {
        key: ecPrivate,
        context,
      });
    } catch (err) {
      rejected = err;
    }
    expect(rejected).to.be.instanceOf(Error);
  },
);

test(
  SUITE,
  'pure signature keys reject a digest, as Node.js does',
  async () => {
    const keyPairs = [
      generateKeyPairSync('ed25519'),
      generateKeyPairSync('slh-dsa-sha2-128f'),
      await mlDsa44KeyPair(),
    ];
    const unsupported = 'Unsupported crypto operation';
    for (const { privateKey, publicKey } of keyPairs) {
      const signature = sign(null, testDataBuffer, privateKey);
      expect(() => sign('SHA256', testDataBuffer, privateKey)).to.throw(
        unsupported,
      );
      expect(() =>
        verify('SHA256', testDataBuffer, publicKey, signature),
      ).to.throw(unsupported);
      expect(() =>
        createSign('SHA256').update(testData).sign(privateKey),
      ).to.throw(unsupported);
      await assertThrowsAsync(
        () => signWithCallback('SHA256', testDataBuffer, privateKey),
        unsupported,
      );
      await assertThrowsAsync(
        () =>
          verifyWithCallback('SHA256', testDataBuffer, publicKey, signature),
        unsupported,
      );
    }
  },
);
