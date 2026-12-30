import {
  generateKeyPair,
  generateKeyPairSync,
  createSign,
  createVerify,
  createPrivateKey,
  createPublicKey,
  sign,
  verify,
  encapsulate,
  decapsulate,
  Buffer,
  PrivateKeyObject,
  PublicKeyObject,
} from 'react-native-quick-crypto';
import type { JWK } from 'react-native-quick-crypto';
import { expect } from 'chai';
import { test } from '../util';

const SUITE = 'keys.generateKeyPair';

// --- RSA Key Generation Tests ---

test(SUITE, 'generateKeyPair RSA 2048-bit with PEM encoding', async () => {
  const { privateKey, publicKey } = await new Promise<{
    privateKey: string;
    publicKey: string;
  }>((resolve, reject) => {
    generateKeyPair(
      'rsa',
      {
        modulusLength: 2048,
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

  expect(privateKey).to.match(/^-----BEGIN PRIVATE KEY-----/);
  expect(publicKey).to.match(/^-----BEGIN PUBLIC KEY-----/);
});

test(SUITE, 'generateKeyPair RSA 4096-bit', async () => {
  const { privateKey, publicKey } = await new Promise<{
    privateKey: string;
    publicKey: string;
  }>((resolve, reject) => {
    generateKeyPair(
      'rsa',
      {
        modulusLength: 4096,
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

  expect(privateKey).to.match(/^-----BEGIN PRIVATE KEY-----/);
  expect(publicKey).to.match(/^-----BEGIN PUBLIC KEY-----/);
});

test(SUITE, 'generateKeyPair RSA with DER encoding', async () => {
  const { privateKey, publicKey } = await new Promise<{
    privateKey: ArrayBuffer;
    publicKey: ArrayBuffer;
  }>((resolve, reject) => {
    generateKeyPair(
      'rsa',
      {
        modulusLength: 2048,
        publicKeyEncoding: { type: 'spki', format: 'der' },
        privateKeyEncoding: { type: 'pkcs8', format: 'der' },
      },
      (err, pubKey, privKey) => {
        if (err) reject(err);
        else
          resolve({
            privateKey: privKey as ArrayBuffer,
            publicKey: pubKey as ArrayBuffer,
          });
      },
    );
  });

  expect(privateKey instanceof ArrayBuffer).to.equal(true);
  expect(publicKey instanceof ArrayBuffer).to.equal(true);
  expect(privateKey.byteLength).to.be.greaterThan(0);
  expect(publicKey.byteLength).to.be.greaterThan(0);
});

test(SUITE, 'generateKeyPair RSA keys work for signing', async () => {
  const { privateKey, publicKey } = await new Promise<{
    privateKey: string;
    publicKey: string;
  }>((resolve, reject) => {
    generateKeyPair(
      'rsa',
      {
        modulusLength: 2048,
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

  const testData = 'Test data for signing';
  const signature = createSign('SHA256').update(testData).sign(privateKey);
  const isValid = createVerify('SHA256')
    .update(testData)
    .verify(publicKey, signature);

  expect(isValid).to.equal(true);
});

// --- RSA-PSS Key Generation Tests ---

test(SUITE, 'generateKeyPair RSA-PSS', async () => {
  const { privateKey, publicKey } = await new Promise<{
    privateKey: string;
    publicKey: string;
  }>((resolve, reject) => {
    generateKeyPair(
      'rsa-pss',
      {
        modulusLength: 2048,
        hashAlgorithm: 'SHA-256',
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

  expect(privateKey).to.match(/^-----BEGIN PRIVATE KEY-----/);
  expect(publicKey).to.match(/^-----BEGIN PUBLIC KEY-----/);
});

// --- EC Key Generation Tests ---

test(SUITE, 'generateKeyPair EC P-256', async () => {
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

  expect(privateKey).to.match(/^-----BEGIN PRIVATE KEY-----/);
  expect(publicKey).to.match(/^-----BEGIN PUBLIC KEY-----/);

  const key = createPrivateKey(privateKey);
  expect(key.asymmetricKeyType).to.equal('ec');
});

test(SUITE, 'generateKeyPair EC P-384', async () => {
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

  expect(privateKey).to.match(/^-----BEGIN PRIVATE KEY-----/);
  expect(publicKey).to.match(/^-----BEGIN PUBLIC KEY-----/);
});

test(SUITE, 'generateKeyPair EC P-521', async () => {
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

  expect(privateKey).to.match(/^-----BEGIN PRIVATE KEY-----/);
  expect(publicKey).to.match(/^-----BEGIN PUBLIC KEY-----/);
});

test(SUITE, 'generateKeyPair EC keys work for signing', async () => {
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

  const testData = 'Test data for ECDSA signing';
  const signature = createSign('SHA256').update(testData).sign(privateKey);
  const isValid = createVerify('SHA256')
    .update(testData)
    .verify(publicKey, signature);

  expect(isValid).to.equal(true);
});

// --- Ed25519 Key Generation Tests ---

test(SUITE, 'generateKeyPair Ed25519 with PEM encoding', async () => {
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

  expect(privateKey).to.match(/^-----BEGIN PRIVATE KEY-----/);
  expect(publicKey).to.match(/^-----BEGIN PUBLIC KEY-----/);

  const key = createPrivateKey(privateKey);
  expect(key.asymmetricKeyType).to.equal('ed25519');
});

test(SUITE, 'generateKeyPair Ed25519 with DER encoding', async () => {
  const { privateKey, publicKey } = await new Promise<{
    privateKey: ArrayBuffer;
    publicKey: ArrayBuffer;
  }>((resolve, reject) => {
    generateKeyPair(
      'ed25519',
      {
        publicKeyEncoding: { type: 'spki', format: 'der' },
        privateKeyEncoding: { type: 'pkcs8', format: 'der' },
      },
      (err, pubKey, privKey) => {
        if (err) reject(err);
        else
          resolve({
            privateKey: privKey as ArrayBuffer,
            publicKey: pubKey as ArrayBuffer,
          });
      },
    );
  });

  expect(privateKey instanceof ArrayBuffer).to.equal(true);
  expect(publicKey instanceof ArrayBuffer).to.equal(true);
});

// --- Ed448 Key Generation Tests ---

test(SUITE, 'generateKeyPair Ed448 with PEM encoding', async () => {
  const { privateKey, publicKey } = await new Promise<{
    privateKey: string;
    publicKey: string;
  }>((resolve, reject) => {
    generateKeyPair(
      'ed448',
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

  expect(privateKey).to.match(/^-----BEGIN PRIVATE KEY-----/);
  expect(publicKey).to.match(/^-----BEGIN PUBLIC KEY-----/);

  const key = createPrivateKey(privateKey);
  expect(key.asymmetricKeyType).to.equal('ed448');
});

// --- X25519 Key Generation Tests ---

test(SUITE, 'generateKeyPair X25519 with PEM encoding', async () => {
  const { privateKey, publicKey } = await new Promise<{
    privateKey: string;
    publicKey: string;
  }>((resolve, reject) => {
    generateKeyPair(
      'x25519',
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

  expect(privateKey).to.match(/^-----BEGIN PRIVATE KEY-----/);
  expect(publicKey).to.match(/^-----BEGIN PUBLIC KEY-----/);

  const key = createPrivateKey(privateKey);
  expect(key.asymmetricKeyType).to.equal('x25519');
});

// --- X448 Key Generation Tests ---

test(SUITE, 'generateKeyPair X448 with PEM encoding', async () => {
  const { privateKey, publicKey } = await new Promise<{
    privateKey: string;
    publicKey: string;
  }>((resolve, reject) => {
    generateKeyPair(
      'x448',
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

  expect(privateKey).to.match(/^-----BEGIN PRIVATE KEY-----/);
  expect(publicKey).to.match(/^-----BEGIN PUBLIC KEY-----/);

  const key = createPrivateKey(privateKey);
  expect(key.asymmetricKeyType).to.equal('x448');
});

// --- generateKeyPairSync Tests ---

test(SUITE, 'generateKeyPairSync Ed25519', () => {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });

  expect(typeof privateKey).to.equal('string');
  expect(typeof publicKey).to.equal('string');
  expect(privateKey).to.match(/^-----BEGIN PRIVATE KEY-----/);
  expect(publicKey).to.match(/^-----BEGIN PUBLIC KEY-----/);
});

test(SUITE, 'generateKeyPairSync X25519', () => {
  const { privateKey, publicKey } = generateKeyPairSync('x25519', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });

  expect(typeof privateKey).to.equal('string');
  expect(typeof publicKey).to.equal('string');
});

test(SUITE, 'generateKeyPairSync Ed448', () => {
  const { privateKey, publicKey } = generateKeyPairSync('ed448', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });

  expect(typeof privateKey).to.equal('string');
  expect(typeof publicKey).to.equal('string');
});

test(SUITE, 'generateKeyPairSync X448', () => {
  const { privateKey, publicKey } = generateKeyPairSync('x448', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });

  expect(typeof privateKey).to.equal('string');
  expect(typeof publicKey).to.equal('string');
});

// --- Error Cases ---

test(
  SUITE,
  'generateKeyPair with invalid type throws and never calls back',
  () => {
    let called = false;
    let thrown: (Error & { code?: string }) | undefined;
    try {
      generateKeyPair('invalid-type' as 'rsa', { modulusLength: 2048 }, () => {
        called = true;
      });
    } catch (e) {
      thrown = e as Error & { code?: string };
    }
    expect(thrown?.code).to.equal('ERR_INVALID_ARG_VALUE');
    expect(thrown?.message).to.equal(
      "The argument 'type' must be a supported key type. Received 'invalid-type'",
    );
    expect(called).to.equal(false);
  },
);

test(SUITE, 'generateKeyPairSync with invalid type throws', () => {
  let thrown: (Error & { code?: string }) | undefined;
  try {
    generateKeyPairSync('invalid-type' as 'rsa', { modulusLength: 2048 });
  } catch (e) {
    thrown = e as Error & { code?: string };
  }
  expect(thrown?.code).to.equal('ERR_INVALID_ARG_VALUE');
  expect(thrown?.message).to.equal(
    "The argument 'type' must be a supported key type. Received 'invalid-type'",
  );
});

// --- generateKeyPairSync RSA Tests ---

test(SUITE, 'generateKeyPairSync RSA 2048-bit with PEM encoding', () => {
  const { privateKey, publicKey } = generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });

  expect(typeof privateKey).to.equal('string');
  expect(typeof publicKey).to.equal('string');
  expect(privateKey).to.match(/^-----BEGIN PRIVATE KEY-----/);
  expect(publicKey).to.match(/^-----BEGIN PUBLIC KEY-----/);
});

test(SUITE, 'generateKeyPairSync RSA with DER encoding', () => {
  const { privateKey, publicKey } = generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'der' },
    privateKeyEncoding: { type: 'pkcs8', format: 'der' },
  });

  expect(privateKey instanceof ArrayBuffer).to.equal(true);
  expect(publicKey instanceof ArrayBuffer).to.equal(true);
  expect((privateKey as ArrayBuffer).byteLength).to.be.greaterThan(0);
  expect((publicKey as ArrayBuffer).byteLength).to.be.greaterThan(0);
});

test(SUITE, 'generateKeyPairSync RSA keys work for signing', () => {
  const { privateKey, publicKey } = generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });

  const testData = 'Test data for sync RSA signing';
  const signature = createSign('SHA256')
    .update(testData)
    .sign(privateKey as string);
  const isValid = createVerify('SHA256')
    .update(testData)
    .verify(publicKey as string, signature);

  expect(isValid).to.equal(true);
});

test(SUITE, 'generateKeyPairSync RSA-PSS', () => {
  const { privateKey, publicKey } = generateKeyPairSync('rsa-pss', {
    modulusLength: 2048,
    hashAlgorithm: 'SHA-256',
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });

  expect(typeof privateKey).to.equal('string');
  expect(typeof publicKey).to.equal('string');
  expect(privateKey).to.match(/^-----BEGIN PRIVATE KEY-----/);
  expect(publicKey).to.match(/^-----BEGIN PUBLIC KEY-----/);
});

// --- generateKeyPairSync EC Tests ---

test(SUITE, 'generateKeyPairSync EC P-256', () => {
  const { privateKey, publicKey } = generateKeyPairSync('ec', {
    namedCurve: 'P-256',
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });

  expect(typeof privateKey).to.equal('string');
  expect(typeof publicKey).to.equal('string');
  expect(privateKey).to.match(/^-----BEGIN PRIVATE KEY-----/);
  expect(publicKey).to.match(/^-----BEGIN PUBLIC KEY-----/);

  const key = createPrivateKey(privateKey as string);
  expect(key.asymmetricKeyType).to.equal('ec');
});

test(SUITE, 'generateKeyPairSync EC P-384', () => {
  const { privateKey, publicKey } = generateKeyPairSync('ec', {
    namedCurve: 'P-384',
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });

  expect(typeof privateKey).to.equal('string');
  expect(typeof publicKey).to.equal('string');
  expect(privateKey).to.match(/^-----BEGIN PRIVATE KEY-----/);
  expect(publicKey).to.match(/^-----BEGIN PUBLIC KEY-----/);
});

test(SUITE, 'generateKeyPairSync EC P-521', () => {
  const { privateKey, publicKey } = generateKeyPairSync('ec', {
    namedCurve: 'P-521',
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });

  expect(typeof privateKey).to.equal('string');
  expect(typeof publicKey).to.equal('string');
  expect(privateKey).to.match(/^-----BEGIN PRIVATE KEY-----/);
  expect(publicKey).to.match(/^-----BEGIN PUBLIC KEY-----/);
});

test(SUITE, 'generateKeyPairSync EC keys work for signing', () => {
  const { privateKey, publicKey } = generateKeyPairSync('ec', {
    namedCurve: 'P-256',
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });

  const testData = 'Test data for sync ECDSA signing';
  const signature = createSign('SHA256')
    .update(testData)
    .sign(privateKey as string);
  const isValid = createVerify('SHA256')
    .update(testData)
    .verify(publicKey as string, signature);

  expect(isValid).to.equal(true);
});

test(SUITE, 'generateKeyPairSync EC with DER encoding', () => {
  const { privateKey, publicKey } = generateKeyPairSync('ec', {
    namedCurve: 'P-256',
    publicKeyEncoding: { type: 'spki', format: 'der' },
    privateKeyEncoding: { type: 'pkcs8', format: 'der' },
  });

  expect(privateKey instanceof ArrayBuffer).to.equal(true);
  expect(publicKey instanceof ArrayBuffer).to.equal(true);
  expect((privateKey as ArrayBuffer).byteLength).to.be.greaterThan(0);
  expect((publicKey as ArrayBuffer).byteLength).to.be.greaterThan(0);
});

// --- DSA Key Generation Tests ---

test(SUITE, 'generateKeyPair DSA 2048-bit with PEM encoding', async () => {
  const { privateKey, publicKey } = await new Promise<{
    privateKey: string;
    publicKey: string;
  }>((resolve, reject) => {
    generateKeyPair(
      'dsa',
      {
        modulusLength: 2048,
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

  expect(privateKey).to.match(/^-----BEGIN PRIVATE KEY-----/);
  expect(publicKey).to.match(/^-----BEGIN PUBLIC KEY-----/);
});

test(SUITE, 'generateKeyPair DSA with custom divisorLength', async () => {
  const { privateKey, publicKey } = await new Promise<{
    privateKey: string;
    publicKey: string;
  }>((resolve, reject) => {
    generateKeyPair(
      'dsa',
      {
        modulusLength: 2048,
        divisorLength: 256,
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

  expect(privateKey).to.match(/^-----BEGIN PRIVATE KEY-----/);
  expect(publicKey).to.match(/^-----BEGIN PUBLIC KEY-----/);
});

test(SUITE, 'generateKeyPair DSA with DER encoding', async () => {
  const { privateKey, publicKey } = await new Promise<{
    privateKey: ArrayBuffer;
    publicKey: ArrayBuffer;
  }>((resolve, reject) => {
    generateKeyPair(
      'dsa',
      {
        modulusLength: 2048,
        publicKeyEncoding: { type: 'spki', format: 'der' },
        privateKeyEncoding: { type: 'pkcs8', format: 'der' },
      },
      (err, pubKey, privKey) => {
        if (err) reject(err);
        else
          resolve({
            privateKey: privKey as ArrayBuffer,
            publicKey: pubKey as ArrayBuffer,
          });
      },
    );
  });

  expect(privateKey instanceof ArrayBuffer).to.equal(true);
  expect(publicKey instanceof ArrayBuffer).to.equal(true);
  expect(privateKey.byteLength).to.be.greaterThan(0);
  expect(publicKey.byteLength).to.be.greaterThan(0);
});

test(SUITE, 'generateKeyPairSync DSA 2048-bit', () => {
  const { privateKey, publicKey } = generateKeyPairSync('dsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });

  expect(typeof privateKey).to.equal('string');
  expect(typeof publicKey).to.equal('string');
  expect(privateKey).to.match(/^-----BEGIN PRIVATE KEY-----/);
  expect(publicKey).to.match(/^-----BEGIN PUBLIC KEY-----/);
});

// Phase 3.3 regression: 1024-bit RSA is below modern minimums (NIST
// SP 800-131A; RFC 8017). Must be rejected at the JS boundary.
test(SUITE, 'generateKeyPairSync RSA: rejects modulusLength = 1024', () => {
  expect(() => {
    generateKeyPairSync('rsa', {
      modulusLength: 1024,
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    });
  }).to.throw(RangeError, /RSA modulusLength must be at least 2048/);
});

// Phase 3.4 regression: DSA below 1024-bit modulus must be rejected at
// the JS boundary (FIPS 186-4 § 4.2 sanctions only 1024 / 2048 / 3072).
test(SUITE, 'generateKeyPairSync DSA: rejects modulusLength < 1024', () => {
  expect(() => {
    generateKeyPairSync('dsa', {
      modulusLength: 512,
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    });
  }).to.throw(RangeError, /DSA modulusLength must be at least 1024/);
});

test(SUITE, 'generateKeyPairSync DSA: rejects modulusLength = 0', () => {
  expect(() => {
    generateKeyPairSync('dsa', {
      modulusLength: 0,
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    });
  }).to.throw(/DSA modulusLength must be at least 1024/);
});

test(SUITE, 'generateKeyPairSync DSA keys work for signing', () => {
  const { privateKey, publicKey } = generateKeyPairSync('dsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });

  const testData = 'Test data for DSA signing';
  const signature = createSign('SHA256')
    .update(testData)
    .sign(privateKey as string);
  const isValid = createVerify('SHA256')
    .update(testData)
    .verify(publicKey as string, signature);

  expect(isValid).to.equal(true);
});

// --- DH Key Generation Tests ---

test(SUITE, 'generateKeyPair DH with named group modp14', async () => {
  const { privateKey, publicKey } = await new Promise<{
    privateKey: string;
    publicKey: string;
  }>((resolve, reject) => {
    generateKeyPair(
      'dh',
      {
        groupName: 'modp14',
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

  expect(privateKey).to.match(/^-----BEGIN PRIVATE KEY-----/);
  expect(publicKey).to.match(/^-----BEGIN PUBLIC KEY-----/);
});

test(SUITE, 'generateKeyPair DH with primeLength', async () => {
  const { privateKey, publicKey } = await new Promise<{
    privateKey: string;
    publicKey: string;
  }>((resolve, reject) => {
    generateKeyPair(
      'dh',
      {
        primeLength: 512,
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

  expect(privateKey).to.match(/^-----BEGIN PRIVATE KEY-----/);
  expect(publicKey).to.match(/^-----BEGIN PUBLIC KEY-----/);
});

test(SUITE, 'generateKeyPairSync DH with named group', () => {
  const { privateKey, publicKey } = generateKeyPairSync('dh', {
    groupName: 'modp14',
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });

  expect(typeof privateKey).to.equal('string');
  expect(typeof publicKey).to.equal('string');
  expect(privateKey).to.match(/^-----BEGIN PRIVATE KEY-----/);
  expect(publicKey).to.match(/^-----BEGIN PUBLIC KEY-----/);
});

test(SUITE, 'generateKeyPairSync DH with DER encoding', () => {
  const { privateKey, publicKey } = generateKeyPairSync('dh', {
    groupName: 'modp14',
    publicKeyEncoding: { type: 'spki', format: 'der' },
    privateKeyEncoding: { type: 'pkcs8', format: 'der' },
  });

  expect(privateKey instanceof ArrayBuffer).to.equal(true);
  expect(publicKey instanceof ArrayBuffer).to.equal(true);
  expect((privateKey as ArrayBuffer).byteLength).to.be.greaterThan(0);
  expect((publicKey as ArrayBuffer).byteLength).to.be.greaterThan(0);
});

// --- ML-DSA Key Generation Tests ---

const ML_DSA_SIZES = [
  { type: 'ml-dsa-44', publicKey: 1312 },
  { type: 'ml-dsa-65', publicKey: 1952 },
  { type: 'ml-dsa-87', publicKey: 2592 },
] as const;

for (const { type, publicKey: publicKeySize } of ML_DSA_SIZES) {
  test(SUITE, `generateKeyPairSync ${type} returns KeyObjects`, () => {
    const { publicKey, privateKey } = generateKeyPairSync(type);

    expect(publicKey).to.be.instanceOf(PublicKeyObject);
    expect(privateKey).to.be.instanceOf(PrivateKeyObject);
    expect(publicKey.asymmetricKeyType).to.equal(type);
    expect(privateKey.asymmetricKeyType).to.equal(type);
    expect(publicKey.export({ format: 'raw-public' }).length).to.equal(
      publicKeySize,
    );
    expect(privateKey.export({ format: 'raw-seed' }).length).to.equal(32);

    const data = Buffer.from('ml-dsa generateKeyPairSync');
    const signature = sign(null, data, privateKey);
    expect(verify(null, data, publicKey, signature)).to.equal(true);
  });

  test(SUITE, `generateKeyPair ${type} with PEM encoding`, async () => {
    const { publicKey, privateKey } = await new Promise<{
      publicKey: string;
      privateKey: string;
    }>((resolve, reject) => {
      generateKeyPair(
        type,
        {
          publicKeyEncoding: { type: 'spki', format: 'pem' },
          privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
        },
        (err, pubKey, privKey) => {
          if (err) reject(err);
          else
            resolve({
              publicKey: pubKey as string,
              privateKey: privKey as string,
            });
        },
      );
    });

    expect(publicKey).to.match(/^-----BEGIN PUBLIC KEY-----/);
    expect(privateKey).to.match(/^-----BEGIN PRIVATE KEY-----/);

    const data = Buffer.from('ml-dsa generateKeyPair');
    const signature = sign(null, data, privateKey);
    expect(verify(null, data, publicKey, signature)).to.equal(true);
  });
}

test(SUITE, 'generateKeyPairSync ml-dsa-65 with DER encoding', () => {
  const { publicKey, privateKey } = generateKeyPairSync('ml-dsa-65', {
    publicKeyEncoding: { type: 'spki', format: 'der' },
    privateKeyEncoding: { type: 'pkcs8', format: 'der' },
  });

  const pub = createPublicKey({
    key: Buffer.from(publicKey as ArrayBuffer),
    format: 'der',
    type: 'spki',
  });
  const priv = createPrivateKey({
    key: Buffer.from(privateKey as ArrayBuffer),
    format: 'der',
    type: 'pkcs8',
  });
  expect(pub.asymmetricKeyType).to.equal('ml-dsa-65');
  expect(priv.asymmetricKeyType).to.equal('ml-dsa-65');
});

test(SUITE, 'generateKeyPairSync ml-dsa-44 with raw encodings', () => {
  const { publicKey, privateKey } = generateKeyPairSync('ml-dsa-44', {
    publicKeyEncoding: { format: 'raw-public' },
    privateKeyEncoding: { format: 'raw-seed' },
  });

  expect((publicKey as Buffer).length).to.equal(1312);
  expect((privateKey as Buffer).length).to.equal(32);

  const priv = createPrivateKey({
    key: privateKey as Buffer,
    format: 'raw-seed',
    asymmetricKeyType: 'ml-dsa-44',
  });
  const pub = createPublicKey(priv);
  const reExported = pub.export({ format: 'raw-public' });
  expect(Buffer.compare(reExported, publicKey as Buffer)).to.equal(0);
});

test(SUITE, 'generateKeyPairSync ml-dsa-87 with JWK encoding', () => {
  const { publicKey, privateKey } = generateKeyPairSync('ml-dsa-87', {
    publicKeyEncoding: { format: 'jwk' },
    privateKeyEncoding: { format: 'jwk' },
  });
  const pubJwk = publicKey as JWK;
  const privJwk = privateKey as JWK;

  expect(pubJwk.kty).to.equal('AKP');
  expect(pubJwk.alg).to.equal('ML-DSA-87');
  expect(pubJwk.priv).to.equal(undefined);
  expect(privJwk.kty).to.equal('AKP');
  expect(privJwk.pub).to.equal(pubJwk.pub);
  expect(Buffer.from(privJwk.priv!, 'base64url').length).to.equal(32);
});

test(SUITE, 'generateKeyPairSync ml-dsa-44 PKCS#8 PEM with passphrase', () => {
  const { privateKey } = generateKeyPairSync('ml-dsa-44', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: {
      type: 'pkcs8',
      format: 'pem',
      cipher: 'aes-256-cbc',
      passphrase: 'top secret',
    },
  });

  expect(privateKey).to.match(/^-----BEGIN ENCRYPTED PRIVATE KEY-----/);
  const priv = createPrivateKey({
    key: privateKey as string,
    format: 'pem',
    passphrase: 'top secret',
  });
  expect(priv.asymmetricKeyType).to.equal('ml-dsa-44');
});

test(SUITE, 'generateKeyPairSync ml-dsa-44 rejects raw-private', () => {
  expect(() =>
    generateKeyPairSync('ml-dsa-44', {
      privateKeyEncoding: { format: 'raw-private' },
    }),
  ).to.throw(/raw-private is not supported for ML-DSA-44 keys/);
});

test(SUITE, 'generateKeyPairSync ml-dsa-44 rejects encrypted JWK', () => {
  expect(() =>
    generateKeyPairSync('ml-dsa-44', {
      publicKeyEncoding: { format: 'jwk' },
      privateKeyEncoding: {
        format: 'jwk',
        cipher: 'aes-256-cbc',
        passphrase: 'top secret',
      },
    }),
  ).to.throw(/jwk does not support encryption/);
});

test(SUITE, 'generateKeyPairSync slh-dsa-sha2-128f public JWK', () => {
  const { publicKey } = generateKeyPairSync('slh-dsa-sha2-128f', {
    publicKeyEncoding: { format: 'jwk' },
  });
  const pubJwk = publicKey as JWK;

  expect(pubJwk.kty).to.equal('AKP');
  expect(pubJwk.alg).to.equal('SLH-DSA-SHA2-128f');
  expect(pubJwk.priv).to.equal(undefined);
});

test(SUITE, 'generateKeyPairSync slh-dsa-sha2-128f rejects private JWK', () => {
  expect(() =>
    generateKeyPairSync('slh-dsa-sha2-128f', {
      privateKeyEncoding: { format: 'jwk' },
    }),
  ).to.throw(/SLH-DSA private keys do not support JWK export/);
});

test(SUITE, 'generateKeyPairSync ml-dsa-44 rejects pkcs1 encoding', () => {
  expect(() =>
    generateKeyPairSync('ml-dsa-44', {
      publicKeyEncoding: { type: 'pkcs1', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    }),
  ).to.throw(/pkcs1 can only be used for RSA keys/);
});

// --- ML-KEM Key Generation Tests ---

const ML_KEM_SIZES = [
  { type: 'ml-kem-512', publicKey: 800, ciphertext: 768 },
  { type: 'ml-kem-768', publicKey: 1184, ciphertext: 1088 },
  { type: 'ml-kem-1024', publicKey: 1568, ciphertext: 1568 },
] as const;

function expectSharedKeyRoundTrip(
  publicKey: PublicKeyObject | string,
  privateKey: PrivateKeyObject | string,
  ciphertextSize: number,
): void {
  const { sharedKey, ciphertext } = encapsulate(publicKey);
  expect(ciphertext.byteLength).to.equal(ciphertextSize);
  expect(sharedKey.byteLength).to.equal(32);

  const decapsulated = decapsulate(privateKey, ciphertext);
  expect(Buffer.from(decapsulated).toString('hex')).to.equal(
    Buffer.from(sharedKey).toString('hex'),
  );
}

for (const { type, publicKey: publicKeySize, ciphertext } of ML_KEM_SIZES) {
  test(SUITE, `generateKeyPairSync ${type} returns KeyObjects`, () => {
    const { publicKey, privateKey } = generateKeyPairSync(type);

    expect(publicKey).to.be.instanceOf(PublicKeyObject);
    expect(privateKey).to.be.instanceOf(PrivateKeyObject);
    expect(publicKey.asymmetricKeyType).to.equal(type);
    expect(privateKey.asymmetricKeyType).to.equal(type);
    expect(publicKey.export({ format: 'raw-public' }).length).to.equal(
      publicKeySize,
    );
    expect(privateKey.export({ format: 'raw-seed' }).length).to.equal(64);

    expectSharedKeyRoundTrip(publicKey, privateKey, ciphertext);
  });

  test(SUITE, `generateKeyPair ${type} with PEM encoding`, async () => {
    const { publicKey, privateKey } = await new Promise<{
      publicKey: string;
      privateKey: string;
    }>((resolve, reject) => {
      generateKeyPair(
        type,
        {
          publicKeyEncoding: { type: 'spki', format: 'pem' },
          privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
        },
        (err, pubKey, privKey) => {
          if (err) reject(err);
          else
            resolve({
              publicKey: pubKey as string,
              privateKey: privKey as string,
            });
        },
      );
    });

    expect(publicKey).to.match(/^-----BEGIN PUBLIC KEY-----/);
    expect(privateKey).to.match(/^-----BEGIN PRIVATE KEY-----/);

    expectSharedKeyRoundTrip(publicKey, privateKey, ciphertext);
  });
}

test(SUITE, 'generateKeyPairSync ml-kem-768 with DER encoding', () => {
  const { publicKey, privateKey } = generateKeyPairSync('ml-kem-768', {
    publicKeyEncoding: { type: 'spki', format: 'der' },
    privateKeyEncoding: { type: 'pkcs8', format: 'der' },
  });

  const pub = createPublicKey({
    key: Buffer.from(publicKey as ArrayBuffer),
    format: 'der',
    type: 'spki',
  });
  const priv = createPrivateKey({
    key: Buffer.from(privateKey as ArrayBuffer),
    format: 'der',
    type: 'pkcs8',
  });
  expect(pub.asymmetricKeyType).to.equal('ml-kem-768');
  expect(priv.asymmetricKeyType).to.equal('ml-kem-768');
  expectSharedKeyRoundTrip(pub, priv, 1088);
});

test(SUITE, 'generateKeyPairSync ml-kem-512 with raw encodings', () => {
  const { publicKey, privateKey } = generateKeyPairSync('ml-kem-512', {
    publicKeyEncoding: { format: 'raw-public' },
    privateKeyEncoding: { format: 'raw-seed' },
  });

  expect((publicKey as Buffer).length).to.equal(800);
  expect((privateKey as Buffer).length).to.equal(64);

  const priv = createPrivateKey({
    key: privateKey as Buffer,
    format: 'raw-seed',
    asymmetricKeyType: 'ml-kem-512',
  });
  const pub = createPublicKey(priv);
  const reExported = pub.export({ format: 'raw-public' });
  expect(Buffer.compare(reExported, publicKey as Buffer)).to.equal(0);
});

test(SUITE, 'generateKeyPairSync ml-kem-1024 with JWK encoding', () => {
  const { publicKey, privateKey } = generateKeyPairSync('ml-kem-1024', {
    publicKeyEncoding: { format: 'jwk' },
    privateKeyEncoding: { format: 'jwk' },
  });
  const pubJwk = publicKey as JWK;
  const privJwk = privateKey as JWK;

  expect(pubJwk.kty).to.equal('AKP');
  expect(pubJwk.alg).to.equal('ML-KEM-1024');
  expect(pubJwk.priv).to.equal(undefined);
  expect(privJwk.kty).to.equal('AKP');
  expect(privJwk.pub).to.equal(pubJwk.pub);
  expect(Buffer.from(privJwk.priv!, 'base64url').length).to.equal(64);

  const pub = createPublicKey({ key: pubJwk, format: 'jwk' });
  const priv = createPrivateKey({ key: privJwk, format: 'jwk' });
  expectSharedKeyRoundTrip(pub, priv, 1568);
});

test(SUITE, 'generateKeyPairSync ml-kem-512 PKCS#8 PEM with passphrase', () => {
  const { privateKey } = generateKeyPairSync('ml-kem-512', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: {
      type: 'pkcs8',
      format: 'pem',
      cipher: 'aes-256-cbc',
      passphrase: 'top secret',
    },
  });

  expect(privateKey).to.match(/^-----BEGIN ENCRYPTED PRIVATE KEY-----/);
  const priv = createPrivateKey({
    key: privateKey as string,
    format: 'pem',
    passphrase: 'top secret',
  });
  expect(priv.asymmetricKeyType).to.equal('ml-kem-512');
});

test(SUITE, 'generateKeyPairSync ml-kem-512 rejects raw-private', () => {
  expect(() =>
    generateKeyPairSync('ml-kem-512', {
      privateKeyEncoding: { format: 'raw-private' },
    }),
  ).to.throw(/raw-private is not supported for ML-KEM-512 keys/);
});

test(SUITE, 'generateKeyPairSync ml-kem-512 rejects encrypted JWK', () => {
  expect(() =>
    generateKeyPairSync('ml-kem-512', {
      publicKeyEncoding: { format: 'jwk' },
      privateKeyEncoding: {
        format: 'jwk',
        cipher: 'aes-256-cbc',
        passphrase: 'top secret',
      },
    }),
  ).to.throw(/jwk does not support encryption/);
});

test(SUITE, 'generateKeyPairSync ml-kem-512 rejects pkcs1 encoding', () => {
  expect(() =>
    generateKeyPairSync('ml-kem-512', {
      publicKeyEncoding: { type: 'pkcs1', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    }),
  ).to.throw(/pkcs1 can only be used for RSA keys/);
});

test(
  SUITE,
  'generateKeyPair ml-kem-768 without options returns KeyObjects',
  async () => {
    const { publicKey, privateKey } = await new Promise<{
      publicKey: PublicKeyObject;
      privateKey: PrivateKeyObject;
    }>((resolve, reject) => {
      generateKeyPair('ml-kem-768', (err, pubKey, privKey) => {
        if (err) reject(err);
        else
          resolve({
            publicKey: pubKey!,
            privateKey: privKey!,
          });
      });
    });

    expect(publicKey).to.be.instanceOf(PublicKeyObject);
    expect(privateKey).to.be.instanceOf(PrivateKeyObject);
    expect(publicKey.asymmetricKeyType).to.equal('ml-kem-768');
    expect(privateKey.asymmetricKeyType).to.equal('ml-kem-768');
    expectSharedKeyRoundTrip(publicKey, privateKey, 1088);

    const fromUndefinedOpts = await new Promise<{
      publicKey: PublicKeyObject;
      privateKey: PrivateKeyObject;
    }>((resolve, reject) => {
      generateKeyPair('ml-kem-768', undefined, (err, pubKey, privKey) => {
        if (err) reject(err);
        else
          resolve({
            publicKey: pubKey!,
            privateKey: privKey!,
          });
      });
    });
    expect(fromUndefinedOpts.publicKey).to.be.instanceOf(PublicKeyObject);
    expect(fromUndefinedOpts.privateKey).to.be.instanceOf(PrivateKeyObject);
  },
);

test(SUITE, 'generateKeyPair 2-arg form throws on unsupported type', () => {
  expect(() =>
    // @ts-expect-error testing unsupported key type
    generateKeyPair('unsupported-scheme', () => {}),
  ).to.throw(TypeError, "The argument 'type' must be a supported key type");
});

test(SUITE, 'generateKeyPair rejects missing callback', () => {
  // @ts-expect-error testing invalid callback
  expect(() => generateKeyPair('ml-kem-768', null)).to.throw(TypeError);
});
