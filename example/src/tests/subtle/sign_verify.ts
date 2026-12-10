import {
  Buffer,
  normalizeHashName,
  subtle,
  isCryptoKeyPair,
  CryptoKey,
  ab2str,
  Ed,
  randomBytes,
  createPublicKey,
} from 'react-native-quick-crypto';
import type {
  CryptoKeyPair,
  WebCryptoKeyPair,
} from 'react-native-quick-crypto';
import { test } from '../util';
import { expect } from 'chai';
import {
  contextVectors,
  mlDsa44Context32Signature,
  mlDsa44Data,
  mlDsa44PublicKeyPem,
} from '../keys/signContextFixtures';

const encoder = new TextEncoder();

const SUITE = 'subtle.sign/verify';

const testData = encoder.encode('Test message for WebCrypto signing');
const emptyData = new Uint8Array(0);

async function generateKeyPairChecked(
  ...args: Parameters<typeof subtle.generateKey>
): Promise<WebCryptoKeyPair> {
  const result = await subtle.generateKey(...args);
  if (!isCryptoKeyPair(result)) throw new Error('Expected key pair');
  return result as WebCryptoKeyPair;
}

async function generateSymmetricKeyChecked(
  ...args: Parameters<typeof subtle.generateKey>
): Promise<CryptoKey> {
  const result = await subtle.generateKey(...args);
  if (isCryptoKeyPair(result)) throw new Error('Expected single key');
  return result;
}

test(SUITE, 'ECDSA P-384', async () => {
  const pair = await subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-384' },
    true,
    ['sign', 'verify'],
  );
  const { publicKey, privateKey } = pair as CryptoKeyPair;

  const data = 'hello world';
  const signature = await subtle.sign(
    { name: 'ECDSA', hash: 'SHA-384' },
    privateKey as CryptoKey,
    encoder.encode(data),
  );

  expect(
    await subtle.verify(
      { name: 'ECDSA', hash: 'SHA-384' },
      publicKey as CryptoKey,
      signature,
      encoder.encode(data),
    ),
  ).to.equal(true);
});

test(SUITE, 'ECDSA with HashAlgorithmIdentifier', async () => {
  const pair = await subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify'],
  );
  const { publicKey, privateKey } = pair as CryptoKeyPair;
  const data = 'hello world';
  const signature = await subtle.sign(
    { name: 'ECDSA', hash: normalizeHashName('SHA-256') },
    privateKey as CryptoKey,
    encoder.encode(data),
  );
  expect(
    await subtle.verify(
      { name: 'ECDSA', hash: normalizeHashName('SHA-256') },
      publicKey as CryptoKey,
      signature,
      encoder.encode(data),
    ),
  ).to.equal(true);
});

// --- RSASSA-PKCS1-v1_5 Tests ---

test(SUITE, 'RSASSA-PKCS1-v1_5 with SHA-256 sign/verify', async () => {
  const keyPair = await generateKeyPairChecked(
    {
      name: 'RSASSA-PKCS1-v1_5',
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-256',
    },
    true,
    ['sign', 'verify'],
  );

  const signature = await subtle.sign(
    { name: 'RSASSA-PKCS1-v1_5' },
    keyPair.privateKey,
    testData,
  );

  const isValid = await subtle.verify(
    { name: 'RSASSA-PKCS1-v1_5' },
    keyPair.publicKey,
    signature,
    testData,
  );

  expect(isValid).to.equal(true);
});

test(SUITE, 'RSASSA-PKCS1-v1_5 with SHA-384 sign/verify', async () => {
  const keyPair = await generateKeyPairChecked(
    {
      name: 'RSASSA-PKCS1-v1_5',
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-384',
    },
    true,
    ['sign', 'verify'],
  );

  const signature = await subtle.sign(
    { name: 'RSASSA-PKCS1-v1_5' },
    keyPair.privateKey,
    testData,
  );

  const isValid = await subtle.verify(
    { name: 'RSASSA-PKCS1-v1_5' },
    keyPair.publicKey,
    signature,
    testData,
  );

  expect(isValid).to.equal(true);
});

test(SUITE, 'RSASSA-PKCS1-v1_5 with SHA-512 sign/verify', async () => {
  const keyPair = await generateKeyPairChecked(
    {
      name: 'RSASSA-PKCS1-v1_5',
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-512',
    },
    true,
    ['sign', 'verify'],
  );

  const signature = await subtle.sign(
    { name: 'RSASSA-PKCS1-v1_5' },
    keyPair.privateKey,
    testData,
  );

  const isValid = await subtle.verify(
    { name: 'RSASSA-PKCS1-v1_5' },
    keyPair.publicKey,
    signature,
    testData,
  );

  expect(isValid).to.equal(true);
});

test(
  SUITE,
  'RSASSA-PKCS1-v1_5 verify fails with tampered signature',
  async () => {
    const keyPair = await generateKeyPairChecked(
      {
        name: 'RSASSA-PKCS1-v1_5',
        modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: 'SHA-256',
      },
      true,
      ['sign', 'verify'],
    );

    const signature = await subtle.sign(
      { name: 'RSASSA-PKCS1-v1_5' },
      keyPair.privateKey,
      testData,
    );

    // Tamper with the signature
    const tamperedSig = new Uint8Array(signature);
    tamperedSig[0] = (tamperedSig[0] ?? 0) ^ 0xff;

    const isValid = await subtle.verify(
      { name: 'RSASSA-PKCS1-v1_5' },
      keyPair.publicKey,
      tamperedSig,
      testData,
    );

    expect(isValid).to.equal(false);
  },
);

test(SUITE, 'RSASSA-PKCS1-v1_5 verify fails with wrong data', async () => {
  const keyPair = await generateKeyPairChecked(
    {
      name: 'RSASSA-PKCS1-v1_5',
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-256',
    },
    true,
    ['sign', 'verify'],
  );

  const signature = await subtle.sign(
    { name: 'RSASSA-PKCS1-v1_5' },
    keyPair.privateKey,
    testData,
  );

  const wrongData = encoder.encode('Different message');
  const isValid = await subtle.verify(
    { name: 'RSASSA-PKCS1-v1_5' },
    keyPair.publicKey,
    signature,
    wrongData,
  );

  expect(isValid).to.equal(false);
});

// --- RSA-PSS Tests ---

test(SUITE, 'RSA-PSS with SHA-256 sign/verify', async () => {
  const keyPair = await generateKeyPairChecked(
    {
      name: 'RSA-PSS',
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-256',
    },
    true,
    ['sign', 'verify'],
  );

  const signature = await subtle.sign(
    { name: 'RSA-PSS', saltLength: 32 },
    keyPair.privateKey,
    testData,
  );

  const isValid = await subtle.verify(
    { name: 'RSA-PSS', saltLength: 32 },
    keyPair.publicKey,
    signature,
    testData,
  );

  expect(isValid).to.equal(true);
});

test(SUITE, 'RSA-PSS with different salt lengths', async () => {
  const keyPair = await generateKeyPairChecked(
    {
      name: 'RSA-PSS',
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-256',
    },
    true,
    ['sign', 'verify'],
  );

  // Test with salt length 0
  const sig0 = await subtle.sign(
    { name: 'RSA-PSS', saltLength: 0 },
    keyPair.privateKey,
    testData,
  );
  const valid0 = await subtle.verify(
    { name: 'RSA-PSS', saltLength: 0 },
    keyPair.publicKey,
    sig0,
    testData,
  );
  expect(valid0).to.equal(true);

  // Test with salt length 64
  const sig64 = await subtle.sign(
    { name: 'RSA-PSS', saltLength: 64 },
    keyPair.privateKey,
    testData,
  );
  const valid64 = await subtle.verify(
    { name: 'RSA-PSS', saltLength: 64 },
    keyPair.publicKey,
    sig64,
    testData,
  );
  expect(valid64).to.equal(true);
});

test(SUITE, 'RSA-PSS with SHA-512 sign/verify', async () => {
  const keyPair = await generateKeyPairChecked(
    {
      name: 'RSA-PSS',
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-512',
    },
    true,
    ['sign', 'verify'],
  );

  const signature = await subtle.sign(
    { name: 'RSA-PSS', saltLength: 64 },
    keyPair.privateKey,
    testData,
  );

  const isValid = await subtle.verify(
    { name: 'RSA-PSS', saltLength: 64 },
    keyPair.publicKey,
    signature,
    testData,
  );

  expect(isValid).to.equal(true);
});

// --- ECDSA Tests ---

test(SUITE, 'ECDSA P-256 with SHA-256 sign/verify', async () => {
  const keyPair = await generateKeyPairChecked(
    {
      name: 'ECDSA',
      namedCurve: 'P-256',
    },
    true,
    ['sign', 'verify'],
  );

  const signature = await subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    keyPair.privateKey,
    testData,
  );

  // IEEE P1363 format: r (32 bytes) || s (32 bytes) = 64 bytes
  expect(signature.byteLength).to.equal(64);

  const isValid = await subtle.verify(
    { name: 'ECDSA', hash: 'SHA-256' },
    keyPair.publicKey,
    signature,
    testData,
  );

  expect(isValid).to.equal(true);
});

test(SUITE, 'ECDSA P-384 with SHA-384 sign/verify', async () => {
  const keyPair = await generateKeyPairChecked(
    {
      name: 'ECDSA',
      namedCurve: 'P-384',
    },
    true,
    ['sign', 'verify'],
  );

  const signature = await subtle.sign(
    { name: 'ECDSA', hash: 'SHA-384' },
    keyPair.privateKey,
    testData,
  );

  // IEEE P1363 format: r (48 bytes) || s (48 bytes) = 96 bytes
  expect(signature.byteLength).to.equal(96);

  const isValid = await subtle.verify(
    { name: 'ECDSA', hash: 'SHA-384' },
    keyPair.publicKey,
    signature,
    testData,
  );

  expect(isValid).to.equal(true);
});

test(SUITE, 'ECDSA P-521 with SHA-512 sign/verify', async () => {
  const keyPair = await generateKeyPairChecked(
    {
      name: 'ECDSA',
      namedCurve: 'P-521',
    },
    true,
    ['sign', 'verify'],
  );

  const signature = await subtle.sign(
    { name: 'ECDSA', hash: 'SHA-512' },
    keyPair.privateKey,
    testData,
  );

  // IEEE P1363 format: r (66 bytes) || s (66 bytes) = 132 bytes
  expect(signature.byteLength).to.equal(132);

  const isValid = await subtle.verify(
    { name: 'ECDSA', hash: 'SHA-512' },
    keyPair.publicKey,
    signature,
    testData,
  );

  expect(isValid).to.equal(true);
});

test(SUITE, 'ECDSA verify fails with tampered signature', async () => {
  const keyPair = await generateKeyPairChecked(
    {
      name: 'ECDSA',
      namedCurve: 'P-256',
    },
    true,
    ['sign', 'verify'],
  );

  const signature = await subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    keyPair.privateKey,
    testData,
  );

  // Tamper with the signature
  const tamperedSig = new Uint8Array(signature);
  tamperedSig[10] = (tamperedSig[10] ?? 0) ^ 0xff;

  const isValid = await subtle.verify(
    { name: 'ECDSA', hash: 'SHA-256' },
    keyPair.publicKey,
    tamperedSig,
    testData,
  );

  expect(isValid).to.equal(false);
});

// --- Ed25519 Tests ---

test(SUITE, 'Ed25519 sign/verify', async () => {
  const keyPair = await generateKeyPairChecked({ name: 'Ed25519' }, true, [
    'sign',
    'verify',
  ]);

  const signature = await subtle.sign(
    { name: 'Ed25519' },
    keyPair.privateKey,
    testData,
  );

  // Ed25519 signature is always 64 bytes
  expect(signature.byteLength).to.equal(64);

  const isValid = await subtle.verify(
    { name: 'Ed25519' },
    keyPair.publicKey,
    signature,
    testData,
  );

  expect(isValid).to.equal(true);
});

test(SUITE, 'Ed25519 sign/verify with empty data', async () => {
  const keyPair = await generateKeyPairChecked({ name: 'Ed25519' }, true, [
    'sign',
    'verify',
  ]);

  const signature = await subtle.sign(
    { name: 'Ed25519' },
    keyPair.privateKey,
    emptyData,
  );

  const isValid = await subtle.verify(
    { name: 'Ed25519' },
    keyPair.publicKey,
    signature,
    emptyData,
  );

  expect(isValid).to.equal(true);
});

test(SUITE, 'Ed25519 verify fails with tampered signature', async () => {
  const keyPair = await generateKeyPairChecked({ name: 'Ed25519' }, true, [
    'sign',
    'verify',
  ]);

  const signature = await subtle.sign(
    { name: 'Ed25519' },
    keyPair.privateKey,
    testData,
  );

  const tamperedSig = new Uint8Array(signature);
  tamperedSig[0] = (tamperedSig[0] ?? 0) ^ 0xff;

  const isValid = await subtle.verify(
    { name: 'Ed25519' },
    keyPair.publicKey,
    tamperedSig,
    testData,
  );

  expect(isValid).to.equal(false);
});

test(SUITE, 'Ed25519 verify fails with wrong public key', async () => {
  const keyPair1 = await generateKeyPairChecked({ name: 'Ed25519' }, true, [
    'sign',
    'verify',
  ]);

  const keyPair2 = await generateKeyPairChecked({ name: 'Ed25519' }, true, [
    'sign',
    'verify',
  ]);

  const signature = await subtle.sign(
    { name: 'Ed25519' },
    keyPair1.privateKey,
    testData,
  );

  const isValid = await subtle.verify(
    { name: 'Ed25519' },
    keyPair2.publicKey, // Wrong public key
    signature,
    testData,
  );

  expect(isValid).to.equal(false);
});

// --- Ed448 Tests ---

test(SUITE, 'Ed448 sign/verify', async () => {
  const keyPair = await generateKeyPairChecked({ name: 'Ed448' }, true, [
    'sign',
    'verify',
  ]);

  const signature = await subtle.sign(
    { name: 'Ed448' },
    keyPair.privateKey,
    testData,
  );

  // Ed448 signature is always 114 bytes
  expect(signature.byteLength).to.equal(114);

  const isValid = await subtle.verify(
    { name: 'Ed448' },
    keyPair.publicKey,
    signature,
    testData,
  );

  expect(isValid).to.equal(true);
});

test(SUITE, 'Ed448 sign/verify with empty data', async () => {
  const keyPair = await generateKeyPairChecked({ name: 'Ed448' }, true, [
    'sign',
    'verify',
  ]);

  const signature = await subtle.sign(
    { name: 'Ed448' },
    keyPair.privateKey,
    emptyData,
  );

  const isValid = await subtle.verify(
    { name: 'Ed448' },
    keyPair.publicKey,
    signature,
    emptyData,
  );

  expect(isValid).to.equal(true);
});

// --- HMAC Tests ---

test(SUITE, 'HMAC SHA-256 sign/verify', async () => {
  const key = await generateSymmetricKeyChecked(
    { name: 'HMAC', hash: 'SHA-256' },
    true,
    ['sign', 'verify'],
  );

  const signature = await subtle.sign({ name: 'HMAC' }, key, testData);

  // HMAC-SHA-256 produces 32 bytes
  expect(signature.byteLength).to.equal(32);

  const isValid = await subtle.verify(
    { name: 'HMAC' },
    key,
    signature,
    testData,
  );

  expect(isValid).to.equal(true);
});

test(SUITE, 'HMAC SHA-512 sign/verify', async () => {
  const key = await generateSymmetricKeyChecked(
    { name: 'HMAC', hash: 'SHA-512' },
    true,
    ['sign', 'verify'],
  );

  const signature = await subtle.sign({ name: 'HMAC' }, key, testData);

  // HMAC-SHA-512 produces 64 bytes
  expect(signature.byteLength).to.equal(64);

  const isValid = await subtle.verify(
    { name: 'HMAC' },
    key,
    signature,
    testData,
  );

  expect(isValid).to.equal(true);
});

test(SUITE, 'HMAC verify fails with different key', async () => {
  const key1 = await generateSymmetricKeyChecked(
    { name: 'HMAC', hash: 'SHA-256' },
    true,
    ['sign', 'verify'],
  );

  const key2 = await generateSymmetricKeyChecked(
    { name: 'HMAC', hash: 'SHA-256' },
    true,
    ['sign', 'verify'],
  );

  const signature = await subtle.sign({ name: 'HMAC' }, key1, testData);

  const isValid = await subtle.verify(
    { name: 'HMAC' },
    key2, // Different key
    signature,
    testData,
  );

  expect(isValid).to.equal(false);
});

test(SUITE, 'HMAC verify fails with tampered signature', async () => {
  const key = await generateSymmetricKeyChecked(
    { name: 'HMAC', hash: 'SHA-256' },
    true,
    ['sign', 'verify'],
  );

  const signature = await subtle.sign({ name: 'HMAC' }, key, testData);

  const tamperedSig = new Uint8Array(signature);
  tamperedSig[0] = (tamperedSig[0] ?? 0) ^ 0xff;

  const isValid = await subtle.verify(
    { name: 'HMAC' },
    key,
    tamperedSig,
    testData,
  );

  expect(isValid).to.equal(false);
});

// --- Key Import/Export and Sign/Verify ---

// --- ML-DSA Tests ---

type MlDsaVariant = 'ML-DSA-44' | 'ML-DSA-65' | 'ML-DSA-87';
const MLDSA_VARIANTS: MlDsaVariant[] = ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'];
const MLDSA_SIGNATURE_SIZES: Record<MlDsaVariant, number> = {
  'ML-DSA-44': 2420,
  'ML-DSA-65': 3309,
  'ML-DSA-87': 4627,
};

for (const variant of MLDSA_VARIANTS) {
  test(SUITE, `${variant} sign/verify`, async () => {
    const keyPair = await generateKeyPairChecked({ name: variant }, true, [
      'sign',
      'verify',
    ]);

    const signature = await subtle.sign(
      { name: variant },
      keyPair.privateKey,
      testData,
    );

    expect(signature.byteLength).to.equal(MLDSA_SIGNATURE_SIZES[variant]);

    const isValid = await subtle.verify(
      { name: variant },
      keyPair.publicKey,
      signature,
      testData,
    );

    expect(isValid).to.equal(true);
  });

  test(SUITE, `${variant} sign/verify with empty data`, async () => {
    const keyPair = await generateKeyPairChecked({ name: variant }, true, [
      'sign',
      'verify',
    ]);

    const signature = await subtle.sign(
      { name: variant },
      keyPair.privateKey,
      emptyData,
    );

    expect(signature.byteLength).to.equal(MLDSA_SIGNATURE_SIZES[variant]);

    const isValid = await subtle.verify(
      { name: variant },
      keyPair.publicKey,
      signature,
      emptyData,
    );

    expect(isValid).to.equal(true);
  });

  test(SUITE, `${variant} verify fails with tampered signature`, async () => {
    const keyPair = await generateKeyPairChecked({ name: variant }, true, [
      'sign',
      'verify',
    ]);

    const signature = await subtle.sign(
      { name: variant },
      keyPair.privateKey,
      testData,
    );

    const tamperedSig = new Uint8Array(signature);
    tamperedSig[0] = (tamperedSig[0] ?? 0) ^ 0xff;

    const isValid = await subtle.verify(
      { name: variant },
      keyPair.publicKey,
      tamperedSig,
      testData,
    );

    expect(isValid).to.equal(false);
  });

  test(SUITE, `${variant} verify fails with wrong public key`, async () => {
    const keyPair1 = await generateKeyPairChecked({ name: variant }, true, [
      'sign',
      'verify',
    ]);
    const keyPair2 = await generateKeyPairChecked({ name: variant }, true, [
      'sign',
      'verify',
    ]);

    const signature = await subtle.sign(
      { name: variant },
      keyPair1.privateKey,
      testData,
    );

    const isValid = await subtle.verify(
      { name: variant },
      keyPair2.publicKey,
      signature,
      testData,
    );

    expect(isValid).to.equal(false);
  });
}

// --- Phase 4.1: ML-DSA NIST-style robustness checks ---
//
// OpenSSL does not expose seeded ML-DSA keygen, so we cannot anchor to
// FIPS 204 KAT outputs deterministically. The checks below pin the
// FIPS 204 properties we *can* observe at a black-box level:
//
//   (a) Cross-variant: a signature produced by ML-DSA-44 must NOT verify
//       under an ML-DSA-65 or ML-DSA-87 public key (parameter sets are
//       independent — even on the same secret seed, the public bytes,
//       signing matrix dimensions, and challenge sets differ). A bug
//       that accidentally accepted cross-variant signatures would silently
//       weaken the parameter-set abstraction.
//   (b) Tampered message: signing M1 and verifying M2 must return false.
//   (c) Export → import → sign+verify round-trip must produce a verifying
//       signature, against both the originally-generated public key and
//       the re-imported public key.

for (const variant of MLDSA_VARIANTS) {
  test(SUITE, `${variant} verify rejects tampered message`, async () => {
    const keyPair = await generateKeyPairChecked({ name: variant }, true, [
      'sign',
      'verify',
    ]);
    const sig = await subtle.sign(
      { name: variant },
      keyPair.privateKey,
      testData,
    );
    const tamperedMsg = new Uint8Array(testData);
    tamperedMsg[0] = (tamperedMsg[0] ?? 0) ^ 0x01;
    const ok = await subtle.verify(
      { name: variant },
      keyPair.publicKey,
      sig,
      tamperedMsg,
    );
    expect(ok).to.equal(false);
  });

  test(SUITE, `${variant} export → import → sign+verify`, async () => {
    const original = await generateKeyPairChecked({ name: variant }, true, [
      'sign',
      'verify',
    ]);

    const pkcs8 = (await subtle.exportKey(
      'pkcs8',
      original.privateKey,
    )) as ArrayBuffer;
    const spki = (await subtle.exportKey(
      'spki',
      original.publicKey,
    )) as ArrayBuffer;

    const importedPriv = await subtle.importKey(
      'pkcs8',
      pkcs8,
      { name: variant },
      true,
      ['sign'],
    );
    const importedPub = await subtle.importKey(
      'spki',
      spki,
      { name: variant },
      true,
      ['verify'],
    );

    const sig = await subtle.sign({ name: variant }, importedPriv, testData);
    expect(sig.byteLength).to.equal(MLDSA_SIGNATURE_SIZES[variant]);

    // The imported signature must verify under both the imported public
    // key and the original public key.
    const okImported = await subtle.verify(
      { name: variant },
      importedPub,
      sig,
      testData,
    );
    expect(okImported).to.equal(true);
    const okOriginal = await subtle.verify(
      { name: variant },
      original.publicKey,
      sig,
      testData,
    );
    expect(okOriginal).to.equal(true);
  });
}

// Cross-variant rejection: an ML-DSA-44 signature must not verify under an
// ML-DSA-65 public key. This catches a bug class where the verifier
// accepts any ML-DSA signature whose first bytes happen to look right.
test(SUITE, 'ML-DSA cross-variant: 44 sig under 65 pub rejected', async () => {
  const kp44 = await generateKeyPairChecked({ name: 'ML-DSA-44' }, true, [
    'sign',
    'verify',
  ]);
  const kp65 = await generateKeyPairChecked({ name: 'ML-DSA-65' }, true, [
    'sign',
    'verify',
  ]);

  const sig = await subtle.sign(
    { name: 'ML-DSA-44' },
    kp44.privateKey,
    testData,
  );

  // Verify must return false (or throw — both are acceptable per spec; the
  // bug class we care about is "returns true").
  let result: boolean | Error;
  try {
    result = await subtle.verify(
      { name: 'ML-DSA-65' },
      kp65.publicKey,
      sig,
      testData,
    );
  } catch (e) {
    result = e as Error;
  }

  if (typeof result === 'boolean') {
    expect(result).to.equal(false);
  } else {
    expect(result).to.be.instanceOf(Error);
  }
});

// --- SLH-DSA Tests (FIPS 205) ---
//
// SLH-DSA signature sizes (bytes), per FIPS 205 §11:
//   128s: 7856   128f: 17088
//   192s: 16224  192f: 35664
//   256s: 29792  256f: 49856

type SlhDsaVariant =
  | 'SLH-DSA-SHA2-128s'
  | 'SLH-DSA-SHA2-128f'
  | 'SLH-DSA-SHA2-192s'
  | 'SLH-DSA-SHA2-192f'
  | 'SLH-DSA-SHA2-256s'
  | 'SLH-DSA-SHA2-256f'
  | 'SLH-DSA-SHAKE-128s'
  | 'SLH-DSA-SHAKE-128f'
  | 'SLH-DSA-SHAKE-192s'
  | 'SLH-DSA-SHAKE-192f'
  | 'SLH-DSA-SHAKE-256s'
  | 'SLH-DSA-SHAKE-256f';

const SLHDSA_SIGNATURE_SIZES: Record<SlhDsaVariant, number> = {
  'SLH-DSA-SHA2-128s': 7856,
  'SLH-DSA-SHA2-128f': 17088,
  'SLH-DSA-SHA2-192s': 16224,
  'SLH-DSA-SHA2-192f': 35664,
  'SLH-DSA-SHA2-256s': 29792,
  'SLH-DSA-SHA2-256f': 49856,
  'SLH-DSA-SHAKE-128s': 7856,
  'SLH-DSA-SHAKE-128f': 17088,
  'SLH-DSA-SHAKE-192s': 16224,
  'SLH-DSA-SHAKE-192f': 35664,
  'SLH-DSA-SHAKE-256s': 29792,
  'SLH-DSA-SHAKE-256f': 49856,
};

// SLH-DSA keygen for the larger parameter sets is fast, but signing —
// especially the `s` (small-signature) variants — is significantly slower
// than ML-DSA. Tests are intentionally minimal per variant: one round-trip
// each, plus a single tampered-signature check on the smallest variant to
// guard the negative path.
const SLHDSA_VARIANTS: SlhDsaVariant[] = [
  'SLH-DSA-SHA2-128s',
  'SLH-DSA-SHA2-128f',
  'SLH-DSA-SHA2-192s',
  'SLH-DSA-SHA2-192f',
  'SLH-DSA-SHA2-256s',
  'SLH-DSA-SHA2-256f',
  'SLH-DSA-SHAKE-128s',
  'SLH-DSA-SHAKE-128f',
  'SLH-DSA-SHAKE-192s',
  'SLH-DSA-SHAKE-192f',
  'SLH-DSA-SHAKE-256s',
  'SLH-DSA-SHAKE-256f',
];

for (const variant of SLHDSA_VARIANTS) {
  test(SUITE, `${variant} sign/verify`, async () => {
    const keyPair = await generateKeyPairChecked({ name: variant }, true, [
      'sign',
      'verify',
    ]);

    const signature = await subtle.sign(
      { name: variant },
      keyPair.privateKey,
      testData,
    );

    expect(signature.byteLength).to.equal(SLHDSA_SIGNATURE_SIZES[variant]);

    const isValid = await subtle.verify(
      { name: variant },
      keyPair.publicKey,
      signature,
      testData,
    );

    expect(isValid).to.equal(true);
  });

  test(SUITE, `${variant} export → import → sign+verify`, async () => {
    const original = await generateKeyPairChecked({ name: variant }, true, [
      'sign',
      'verify',
    ]);

    const pkcs8 = (await subtle.exportKey(
      'pkcs8',
      original.privateKey,
    )) as ArrayBuffer;
    const spki = (await subtle.exportKey(
      'spki',
      original.publicKey,
    )) as ArrayBuffer;

    const importedPriv = await subtle.importKey(
      'pkcs8',
      pkcs8,
      { name: variant },
      true,
      ['sign'],
    );
    const importedPub = await subtle.importKey(
      'spki',
      spki,
      { name: variant },
      true,
      ['verify'],
    );

    const sig = await subtle.sign({ name: variant }, importedPriv, testData);
    expect(sig.byteLength).to.equal(SLHDSA_SIGNATURE_SIZES[variant]);

    const ok = await subtle.verify(
      { name: variant },
      importedPub,
      sig,
      testData,
    );
    expect(ok).to.equal(true);
  });
}

test(SUITE, 'SLH-DSA-SHA2-128f verify rejects tampered signature', async () => {
  const variant: SlhDsaVariant = 'SLH-DSA-SHA2-128f';
  const keyPair = await generateKeyPairChecked({ name: variant }, true, [
    'sign',
    'verify',
  ]);

  const signature = await subtle.sign(
    { name: variant },
    keyPair.privateKey,
    testData,
  );

  const tampered = new Uint8Array(signature);
  tampered[0] = (tampered[0] ?? 0) ^ 0xff;

  const ok = await subtle.verify(
    { name: variant },
    keyPair.publicKey,
    tampered,
    testData,
  );
  expect(ok).to.equal(false);
});

// Cross-variant: an SLH-DSA-SHA2-128f signature must not verify under an
// SLH-DSA-SHAKE-128f public key — the parameter sets share signature length
// but use different hash families and unrelated keys.
test(
  SUITE,
  'SLH-DSA cross-variant: sha2-128f sig under shake-128f pub rejected',
  async () => {
    const kpSha2 = await generateKeyPairChecked(
      { name: 'SLH-DSA-SHA2-128f' },
      true,
      ['sign', 'verify'],
    );
    const kpShake = await generateKeyPairChecked(
      { name: 'SLH-DSA-SHAKE-128f' },
      true,
      ['sign', 'verify'],
    );

    const sig = await subtle.sign(
      { name: 'SLH-DSA-SHA2-128f' },
      kpSha2.privateKey,
      testData,
    );

    let result: boolean | Error;
    try {
      result = await subtle.verify(
        { name: 'SLH-DSA-SHAKE-128f' },
        kpShake.publicKey,
        sig,
        testData,
      );
    } catch (e) {
      result = e as Error;
    }

    if (typeof result === 'boolean') {
      expect(result).to.equal(false);
    } else {
      expect(result).to.be.instanceOf(Error);
    }
  },
);

// --- Key Import/Export and Sign/Verify ---

test(SUITE, 'Sign with imported Ed25519 key', async () => {
  const keyPair = await generateKeyPairChecked({ name: 'Ed25519' }, true, [
    'sign',
    'verify',
  ]);

  // Export and reimport private key
  const pkcs8 = await subtle.exportKey('pkcs8', keyPair.privateKey);
  const reimportedPrivate = await subtle.importKey(
    'pkcs8',
    pkcs8,
    { name: 'Ed25519' },
    true,
    ['sign'],
  );

  // Export and reimport public key
  const spki = await subtle.exportKey('spki', keyPair.publicKey);
  const reimportedPublic = await subtle.importKey(
    'spki',
    spki,
    { name: 'Ed25519' },
    true,
    ['verify'],
  );

  // Sign with reimported private key
  const signature = await subtle.sign(
    { name: 'Ed25519' },
    reimportedPrivate,
    testData,
  );

  // Verify with reimported public key
  const isValid = await subtle.verify(
    { name: 'Ed25519' },
    reimportedPublic,
    signature,
    testData,
  );

  expect(isValid).to.equal(true);
});

// --- Ed25519 Legacy API Tests (from cfrg suite) ---

const data1 = Buffer.from('hello world');

test(SUITE, 'ed25519 - sign/verify - round trip happy', async () => {
  const ed = new Ed('ed25519', {});
  await ed.generateKeyPair();
  const signature = await ed.sign(data1.buffer);
  const verified = await ed.verify(signature, data1.buffer);
  expect(verified).to.equal(true);
});

test(SUITE, 'ed25519 - sign/verify - round trip sad', async () => {
  const data2 = Buffer.from('goodbye cruel world');
  const ed = new Ed('ed25519', {});
  await ed.generateKeyPair();
  const signature = await ed.sign(data1.buffer);
  const verified = await ed.verify(signature, data2.buffer);
  expect(verified).to.equal(false);
});

test(
  SUITE,
  'ed25519 - sign/verify - bad signature does not verify',
  async () => {
    const ed = new Ed('ed25519', {});
    await ed.generateKeyPair();
    const signature = await ed.sign(data1.buffer);
    const signature2 = randomBytes(64).buffer;
    expect(ab2str(signature2)).not.to.equal(ab2str(signature));
    const verified = await ed.verify(signature2, data1.buffer);
    expect(verified).to.equal(false);
  },
);

test(
  SUITE,
  'ed25519 - sign/verify - switched args does not verify',
  async () => {
    const ed = new Ed('ed25519', {});
    await ed.generateKeyPair();
    const signature = await ed.sign(data1.buffer);
    const verified = await ed.verify(data1.buffer, signature);
    expect(verified).to.equal(false);
  },
);

test(
  SUITE,
  'ed25519 - sign/verify - non-internally generated private key',
  async () => {
    const pub = Buffer.from(
      'e106bf015ad54a64022295c7af2c35f9511eb37264a7722a9642eaac6c59a494',
      'hex',
    );
    const priv = Buffer.from(
      '5f27e170afc5091c4933d980c5fe86af997b91375115c6ee2c0fe4ea12400ed0',
      'hex',
    );

    const ed2 = new Ed('ed25519', {});
    const signature = await ed2.sign(data1.buffer, priv);
    const verified = await ed2.verify(signature, data1.buffer, pub);
    expect(verified).to.equal(true);
  },
);

test(SUITE, 'ed25519 - sign/verify - bad signature', async () => {
  let ed1: Ed | null = new Ed('ed25519', {});
  await ed1.generateKeyPair();
  const pub = ed1.getPublicKey();
  const priv = ed1.getPrivateKey();
  ed1 = null;

  const ed2 = new Ed('ed25519', {});
  const signature = await ed2.sign(data1.buffer, priv);
  const signature2 = randomBytes(64).buffer;
  expect(ab2str(signature2)).not.to.equal(ab2str(signature));
  const verified = await ed2.verify(signature2, data1.buffer, pub);
  expect(verified).to.equal(false);
});

test(
  SUITE,
  'ed25519 - sign/verify - bad verify with private key, not public',
  async () => {
    let ed1: Ed | null = new Ed('ed25519', {});
    await ed1.generateKeyPair();
    const priv = ed1.getPrivateKey();
    ed1 = null;

    const ed2 = new Ed('ed25519', {});
    const signature = await ed2.sign(data1.buffer, priv);
    const verified = await ed2.verify(signature, data1.buffer, priv);
    expect(verified).to.equal(false);
  },
);

test(SUITE, 'ed25519 - sign/verify - Uint8Arrays', () => {
  const data = { b: 'world', a: 'hello' };
  const encoder2 = new TextEncoder();
  const encode = (data: unknown): Uint8Array =>
    encoder2.encode(JSON.stringify(data));

  const ed1 = new Ed('ed25519', {});
  ed1.generateKeyPairSync();
  const pub = new Uint8Array(ed1.getPublicKey());
  const priv = new Uint8Array(ed1.getPrivateKey());

  const ed2 = new Ed('ed25519', {});
  const signature = new Uint8Array(ed2.signSync(encode(data), priv));
  const verified = ed2.verifySync(signature, encode(data), pub);
  expect(verified).to.equal(true);
});

// --- KMAC Tests ---

// NIST SP 800-185 test vectors
// https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/KMAC_samples.pdf
const kmacNistVectors = [
  {
    name: 'KMAC128, no customization',
    algorithm: 'KMAC128' as const,
    key: new Uint8Array([
      0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b,
      0x4c, 0x4d, 0x4e, 0x4f, 0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
      0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f,
    ]),
    data: new Uint8Array([0x00, 0x01, 0x02, 0x03]),
    customization: undefined as Uint8Array | undefined,
    length: 256,
    expected:
      'e5780b0d3ea6f7d3a429c5706aa43a00fadbd7d49628839e3187243f456ee14e',
  },
  {
    name: 'KMAC128, with customization',
    algorithm: 'KMAC128' as const,
    key: new Uint8Array([
      0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b,
      0x4c, 0x4d, 0x4e, 0x4f, 0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
      0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f,
    ]),
    data: new Uint8Array([0x00, 0x01, 0x02, 0x03]),
    customization: new TextEncoder().encode('My Tagged Application'),
    length: 256,
    expected:
      '3b1fba963cd8b0b59e8c1a6d71888b7143651af8ba0a7070c0979e2811324aa5',
  },
  {
    name: 'KMAC128, large data, with customization',
    algorithm: 'KMAC128' as const,
    key: new Uint8Array([
      0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b,
      0x4c, 0x4d, 0x4e, 0x4f, 0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
      0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f,
    ]),
    data: new Uint8Array(Array.from({ length: 200 }, (_, i) => i)),
    customization: new TextEncoder().encode('My Tagged Application'),
    length: 256,
    expected:
      '1f5b4e6cca02209e0dcb5ca635b89a15e271ecc760071dfd805faa38f9729230',
  },
  {
    name: 'KMAC256, with customization, 512-bit output',
    algorithm: 'KMAC256' as const,
    key: new Uint8Array([
      0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b,
      0x4c, 0x4d, 0x4e, 0x4f, 0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
      0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f,
    ]),
    data: new Uint8Array([0x00, 0x01, 0x02, 0x03]),
    customization: new TextEncoder().encode('My Tagged Application'),
    length: 512,
    expected:
      '20c570c31346f703c9ac36c61c03cb64c3970d0cfc787e9b79599d273a68d2f7' +
      'f69d4cc3de9d104a351689f27cf6f5951f0103f33f4f24871024d9c27773a8dd',
  },
  {
    name: 'KMAC256, large data, no customization, 512-bit output',
    algorithm: 'KMAC256' as const,
    key: new Uint8Array([
      0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b,
      0x4c, 0x4d, 0x4e, 0x4f, 0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
      0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f,
    ]),
    data: new Uint8Array(Array.from({ length: 200 }, (_, i) => i)),
    customization: undefined as Uint8Array | undefined,
    length: 512,
    expected:
      '75358cf39e41494e949707927cee0af20a3ff553904c86b08f21cc414bcfd691' +
      '589d27cf5e15369cbbff8b9a4c2eb17800855d0235ff635da82533ec6b759b69',
  },
  {
    name: 'KMAC256, large data, with customization, 512-bit output',
    algorithm: 'KMAC256' as const,
    key: new Uint8Array([
      0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b,
      0x4c, 0x4d, 0x4e, 0x4f, 0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
      0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f,
    ]),
    data: new Uint8Array(Array.from({ length: 200 }, (_, i) => i)),
    customization: new TextEncoder().encode('My Tagged Application'),
    length: 512,
    expected:
      'b58618f71f92e1d56c1b8c55ddd7cd188b97b4ca4d99831eb2699a837da2e4d9' +
      '70fbacfde50033aea585f1a2708510c32d07880801bd182898fe476876fc8965',
  },
];

for (const vec of kmacNistVectors) {
  test(SUITE, `NIST KMAC sign: ${vec.name}`, async () => {
    // KMAC accepts only 'raw-secret' (Node mac.js:141-145).
    const key = await subtle.importKey(
      'raw-secret',
      vec.key,
      { name: vec.algorithm },
      false,
      ['sign'],
    );

    const signature = await subtle.sign(
      {
        name: vec.algorithm,
        outputLength: vec.length,
        customization: vec.customization,
      },
      key,
      vec.data,
    );

    expect(ab2str(signature, 'hex')).to.equal(vec.expected);
  });
}

for (const vec of kmacNistVectors) {
  test(SUITE, `NIST KMAC verify: ${vec.name}`, async () => {
    const key = await subtle.importKey(
      'raw-secret',
      vec.key,
      { name: vec.algorithm },
      false,
      ['verify'],
    );

    const expectedSig = new Uint8Array(
      vec.expected.match(/.{2}/g)!.map(h => parseInt(h, 16)),
    );

    const result = await subtle.verify(
      {
        name: vec.algorithm,
        outputLength: vec.length,
        customization: vec.customization,
      },
      key,
      expectedSig,
      vec.data,
    );

    expect(result).to.equal(true);
  });
}

for (const algorithm of ['KMAC128', 'KMAC256'] as const) {
  test(SUITE, `KMAC generateKey + sign/verify (${algorithm})`, async () => {
    const key = await subtle.generateKey({ name: algorithm }, true, [
      'sign',
      'verify',
    ]);

    const data = new TextEncoder().encode('Hello KMAC!');
    const outputLength = algorithm === 'KMAC128' ? 256 : 512;

    const signature = await subtle.sign(
      { name: algorithm, outputLength },
      key as CryptoKey,
      data,
    );

    expect(signature.byteLength).to.equal(outputLength / 8);

    const valid = await subtle.verify(
      { name: algorithm, outputLength },
      key as CryptoKey,
      signature,
      data,
    );

    expect(valid).to.equal(true);
  });
}

test(SUITE, 'KMAC verify returns false for wrong signature', async () => {
  const key = await subtle.generateKey({ name: 'KMAC256' }, false, [
    'sign',
    'verify',
  ]);

  const data = new TextEncoder().encode('test data');

  const signature = await subtle.sign(
    { name: 'KMAC256', outputLength: 256 },
    key as CryptoKey,
    data,
  );

  const corrupted = new Uint8Array(signature);
  corrupted[0] = corrupted[0]! ^ 0xff;

  const valid = await subtle.verify(
    { name: 'KMAC256', outputLength: 256 },
    key as CryptoKey,
    corrupted,
    data,
  );

  expect(valid).to.equal(false);
});

test(
  SUITE,
  'KMAC different customization produces different output',
  async () => {
    const key = await subtle.generateKey({ name: 'KMAC128' }, false, ['sign']);

    const data = new TextEncoder().encode('same data');

    const sig1 = await subtle.sign(
      {
        name: 'KMAC128',
        outputLength: 256,
        customization: new TextEncoder().encode('App A'),
      },
      key as CryptoKey,
      data,
    );

    const sig2 = await subtle.sign(
      {
        name: 'KMAC128',
        outputLength: 256,
        customization: new TextEncoder().encode('App B'),
      },
      key as CryptoKey,
      data,
    );

    expect(ab2str(sig1, 'hex')).to.not.equal(ab2str(sig2, 'hex'));
  },
);

// --- Signature context (#1123) ---

const ED448_PKCS8_PREFIX = '3047020100300506032b6571043b0439';
const ED448_SPKI_PREFIX = '3043300506032b6571033a00';
const ed448Vector = contextVectors.find(v => v.algorithm === 'Ed448')!;

async function importEd448Vector(): Promise<WebCryptoKeyPair> {
  const privateKey = await subtle.importKey(
    'pkcs8',
    Buffer.from(ED448_PKCS8_PREFIX + ed448Vector.secretKey, 'hex'),
    { name: 'Ed448' },
    true,
    ['sign'],
  );
  const publicKey = await subtle.importKey(
    'spki',
    Buffer.from(ED448_SPKI_PREFIX + ed448Vector.publicKey, 'hex'),
    { name: 'Ed448' },
    true,
    ['verify'],
  );
  return { privateKey, publicKey };
}

test(SUITE, 'Ed448 RFC 8032 vector with context', async () => {
  const { privateKey, publicKey } = await importEd448Vector();
  const message = Buffer.from(ed448Vector.message, 'hex');
  const context = Buffer.from(ed448Vector.context, 'hex');
  const algorithm = { name: 'Ed448', context } as const;

  const signature = await subtle.sign(algorithm, privateKey, message);
  expect(ab2str(signature, 'hex')).to.equal(ed448Vector.signature);
  expect(
    await subtle.verify(algorithm, publicKey, signature, message),
  ).to.equal(true);
  expect(
    await subtle.verify(
      { name: 'Ed448', context: Buffer.from('bar') },
      publicKey,
      signature,
      message,
    ),
  ).to.equal(false);
  expect(
    await subtle.verify({ name: 'Ed448' }, publicKey, signature, message),
  ).to.equal(false);
});

test(SUITE, 'Ed448 empty context equals no context', async () => {
  const { privateKey, publicKey } = await importEd448Vector();
  const message = Buffer.from(ed448Vector.message, 'hex');
  const signature = await subtle.sign(
    { name: 'Ed448', context: new ArrayBuffer(0) },
    privateKey,
    message,
  );
  expect(
    await subtle.verify({ name: 'Ed448' }, publicKey, signature, message),
  ).to.equal(true);
});

test(SUITE, 'Ed25519 ignores a WebCrypto context', async () => {
  const keyPair = await generateKeyPairChecked({ name: 'Ed25519' }, true, [
    'sign',
    'verify',
  ]);
  const signature = await subtle.sign(
    { name: 'Ed25519' },
    keyPair.privateKey,
    testData,
  );
  expect(
    await subtle.verify(
      { name: 'Ed25519', context: encoder.encode('ctx') },
      keyPair.publicKey,
      signature,
      testData,
    ),
  ).to.equal(true);
});

interface ContextRangeCause {
  code?: unknown;
  message?: unknown;
}

function expectContextTooLong(error: unknown): void {
  expect(error).to.be.instanceOf(Error);
  const failure = error as Error & { cause?: ContextRangeCause };
  expect(failure.name).to.equal('OperationError');
  expect(failure.cause?.code).to.equal('ERR_OUT_OF_RANGE');
  expect(failure.cause?.message).to.equal(
    'context string must be at most 255 bytes',
  );
}

async function rejection(run: () => Promise<unknown>): Promise<unknown> {
  try {
    await run();
  } catch (e) {
    return e;
  }
  return undefined;
}

test(SUITE, 'Ed448 context over 255 bytes is rejected', async () => {
  const { privateKey, publicKey } = await importEd448Vector();
  const tooLong = { name: 'Ed448' as const, context: new Uint8Array(256) };
  const signature = await subtle.sign({ name: 'Ed448' }, privateKey, testData);
  expectContextTooLong(
    await rejection(() => subtle.sign(tooLong, privateKey, testData)),
  );
  expectContextTooLong(
    await rejection(() =>
      subtle.verify(tooLong, publicKey, signature, testData),
    ),
  );
});

test(
  SUITE,
  'ML-DSA-44 verifies the Node.js vector with a context',
  async () => {
    const spki = createPublicKey(mlDsa44PublicKeyPem).export({
      format: 'der',
      type: 'spki',
    });
    const publicKey = await subtle.importKey(
      'spki',
      spki,
      { name: 'ML-DSA-44' },
      true,
      ['verify'],
    );
    const data = Buffer.from(mlDsa44Data, 'hex');
    const signature = Buffer.from(mlDsa44Context32Signature, 'hex');
    expect(
      await subtle.verify(
        { name: 'ML-DSA-44', context: new Uint8Array(32) },
        publicKey,
        signature,
        data,
      ),
    ).to.equal(true);
    expect(
      await subtle.verify({ name: 'ML-DSA-44' }, publicKey, signature, data),
    ).to.equal(false);
  },
);

for (const variant of MLDSA_VARIANTS) {
  test(SUITE, `${variant} context sign/verify`, async () => {
    const keyPair = await generateKeyPairChecked({ name: variant }, true, [
      'sign',
      'verify',
    ]);
    const ctxA = { name: variant, context: encoder.encode('A') };
    const ctxB = { name: variant, context: encoder.encode('B') };
    const signature = await subtle.sign(ctxA, keyPair.privateKey, testData);

    expect(
      await subtle.verify(ctxA, keyPair.publicKey, signature, testData),
    ).to.equal(true);
    expect(
      await subtle.verify(ctxB, keyPair.publicKey, signature, testData),
    ).to.equal(false);
    expect(
      await subtle.verify(
        { name: variant },
        keyPair.publicKey,
        signature,
        testData,
      ),
    ).to.equal(false);
  });

  test(SUITE, `${variant} empty context equals no context`, async () => {
    const keyPair = await generateKeyPairChecked({ name: variant }, true, [
      'sign',
      'verify',
    ]);
    const signature = await subtle.sign(
      { name: variant, context: new Uint8Array(0) },
      keyPair.privateKey,
      testData,
    );
    expect(
      await subtle.verify(
        { name: variant },
        keyPair.publicKey,
        signature,
        testData,
      ),
    ).to.equal(true);
  });
}

test(SUITE, 'ML-DSA-44 context over 255 bytes is rejected', async () => {
  const keyPair = await generateKeyPairChecked({ name: 'ML-DSA-44' }, true, [
    'sign',
    'verify',
  ]);
  const tooLong = { name: 'ML-DSA-44' as const, context: new Uint8Array(256) };
  const signature = await subtle.sign(
    { name: 'ML-DSA-44' },
    keyPair.privateKey,
    testData,
  );
  expectContextTooLong(
    await rejection(() => subtle.sign(tooLong, keyPair.privateKey, testData)),
  );
  expectContextTooLong(
    await rejection(() =>
      subtle.verify(tooLong, keyPair.publicKey, signature, testData),
    ),
  );
});

test(SUITE, 'SLH-DSA-SHA2-128f context sign/verify', async () => {
  const name = 'SLH-DSA-SHA2-128f' as const;
  const keyPair = await generateKeyPairChecked({ name }, true, [
    'sign',
    'verify',
  ]);
  const ctxA = { name, context: encoder.encode('A') };
  const signature = await subtle.sign(ctxA, keyPair.privateKey, testData);

  expect(
    await subtle.verify(ctxA, keyPair.publicKey, signature, testData),
  ).to.equal(true);
  expect(
    await subtle.verify(
      { name, context: encoder.encode('B') },
      keyPair.publicKey,
      signature,
      testData,
    ),
  ).to.equal(false);
  expect(
    await subtle.verify({ name }, keyPair.publicKey, signature, testData),
  ).to.equal(false);
});
