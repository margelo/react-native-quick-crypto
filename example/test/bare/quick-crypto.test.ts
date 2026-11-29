import { expect } from 'chai';
import { sha256, sha512 } from 'multiformats/hashes/sha2';
import {
  Buffer,
  createDecipheriv,
  createCipheriv,
  createHash,
  getRandomValues,
  randomBytes,
  randomFillSync,
  sign,
  verify,
  generateKeyPairSync,
  createSign,
  createVerify,
} from 'react-native-quick-crypto';

const hex = (bytes: Uint8Array): string => Buffer.from(bytes).toString('hex');

const SHA256_EMPTY =
  'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
const SHA256_ABC =
  'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad';
const SHA512_ABC =
  'ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a' +
  '2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f';

function abcSlice(): Uint8Array {
  return new Uint8Array(Buffer.from('xxabcxx')).subarray(2, 5);
}

function isNonZero(bytes: Uint8Array): boolean {
  return bytes.some(b => b !== 0);
}

export async function multiformatsSha256OnSubarray(): Promise<void> {
  const view = abcSlice();
  expect(view.byteOffset).to.equal(2);
  const digest = await sha256.digest(view);
  expect(hex(digest.digest)).to.equal(SHA256_ABC);
}

export async function multiformatsSha512OnSubarray(): Promise<void> {
  const digest = await sha512.digest(abcSlice());
  expect(hex(digest.digest)).to.equal(SHA512_ABC);
}

export async function hashEmptyInput(): Promise<void> {
  expect(createHash('sha256').digest('hex')).to.equal(SHA256_EMPTY);
}

export async function hashIncrementalEqualsOneShot(): Promise<void> {
  const incremental = createHash('sha256')
    .update('a')
    .update(new Uint8Array([0x62]))
    .update('c')
    .digest('hex');
  expect(incremental).to.equal(SHA256_ABC);
  expect(createHash('sha256').update('abc').digest('hex')).to.equal(
    incremental,
  );
}

export async function hashRejectsReuseAfterDigest(): Promise<void> {
  const hash = createHash('sha256').update('abc');
  hash.digest();
  expect(() => hash.update('x')).to.throw();
  expect(() => hash.digest()).to.throw();
}

// NIST/McGrew-Viega GCM test case 16 (AES-256, 96-bit IV, AAD).
const GCM_KEY =
  'feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308';
const GCM_IV = 'cafebabefacedbaddecaf888';
const GCM_AAD = 'feedfacedeadbeeffeedfacedeadbeefabaddad2';
const GCM_PT =
  'd9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72' +
  '1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39';
const GCM_CT =
  '522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa' +
  '8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662';
const GCM_TAG = '76fc6ece0f4e1768cddf8853bb2d551b';

function gcmDecrypt(tagHex: string): Buffer {
  const decipher = createDecipheriv(
    'aes-256-gcm',
    Buffer.from(GCM_KEY, 'hex'),
    Buffer.from(GCM_IV, 'hex'),
  );
  decipher.setAAD(Buffer.from(GCM_AAD, 'hex'));
  decipher.setAuthTag(Buffer.from(tagHex, 'hex'));
  return Buffer.concat([
    decipher.update(Buffer.from(GCM_CT, 'hex')),
    decipher.final(),
  ]);
}

export async function aes256GcmEncryptMatchesVector(): Promise<void> {
  const cipher = createCipheriv(
    'aes-256-gcm',
    Buffer.from(GCM_KEY, 'hex'),
    Buffer.from(GCM_IV, 'hex'),
  );
  cipher.setAAD(Buffer.from(GCM_AAD, 'hex'));
  const ct = Buffer.concat([
    cipher.update(Buffer.from(GCM_PT, 'hex')),
    cipher.final(),
  ]);
  expect(ct.toString('hex')).to.equal(GCM_CT);
  expect(cipher.getAuthTag().toString('hex')).to.equal(GCM_TAG);
}

export async function aes256GcmDecryptRoundTrip(): Promise<void> {
  expect(gcmDecrypt(GCM_TAG).toString('hex')).to.equal(GCM_PT);
}

export async function aes256GcmRejectsTamperedTag(): Promise<void> {
  const bad = (GCM_TAG[0] === '0' ? '1' : '0') + GCM_TAG.slice(1);
  expect(() => gcmDecrypt(bad)).to.throw();
}

// RFC 8032 section 7.1, TEST 1 (empty message).
const ED_SEED =
  '9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60';
const ED_PUB =
  'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a';
const ED_SIG =
  'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b';

function pem(label: string, headerHex: string, bodyHex: string): string {
  const der = Buffer.from(headerHex + bodyHex, 'hex').toString('base64');
  return `-----BEGIN ${label}-----\n${der}\n-----END ${label}-----\n`;
}

const edPrivate = (): string =>
  pem('PRIVATE KEY', '302e020100300506032b657004220420', ED_SEED);
const edPublic = (): string =>
  pem('PUBLIC KEY', '302a300506032b6570032100', ED_PUB);

export async function ed25519MatchesRfc8032Vector(): Promise<void> {
  const message = new Uint8Array(0);
  const signature = sign(null, message, edPrivate());
  expect(signature.toString('hex')).to.equal(ED_SIG);
  expect(verify(null, message, edPublic(), signature)).to.equal(true);
}

export async function ed25519RejectsTamperedSignature(): Promise<void> {
  const signature = Buffer.from(ED_SIG, 'hex');
  signature[0] = (signature[0] ?? 0) ^ 0x01;
  expect(verify(null, new Uint8Array(0), edPublic(), signature)).to.equal(
    false,
  );
}

export async function p256SignVerify(): Promise<void> {
  const { publicKey, privateKey } = generateKeyPairSync('ec', {
    namedCurve: 'P-256',
  });
  const message = Buffer.from('bare host p256');
  const signature = createSign('SHA256').update(message).sign(privateKey);
  expect(
    createVerify('SHA256').update(message).verify(publicKey, signature),
  ).to.equal(true);
  const tampered = Buffer.from('bare host p257');
  expect(
    createVerify('SHA256').update(tampered).verify(publicKey, signature),
  ).to.equal(false);
}

export async function randomBytesSync(): Promise<void> {
  const bytes = randomBytes(32);
  expect(bytes.length).to.equal(32);
  expect(isNonZero(bytes)).to.equal(true);
}

export async function randomBytesCallback(): Promise<void> {
  const bytes = await new Promise<Uint8Array>((resolve, reject) => {
    randomBytes(32, (err, buf) => {
      if (err || buf === undefined) reject(err ?? new Error('no bytes'));
      else resolve(buf);
    });
  });
  expect(bytes.length).to.equal(32);
  expect(isNonZero(bytes)).to.equal(true);
}

export async function randomFillSyncFillsView(): Promise<void> {
  const target = new Uint8Array(32);
  randomFillSync(target);
  expect(isNonZero(target)).to.equal(true);
}

export async function getRandomValuesFillsView(): Promise<void> {
  const target = new Uint32Array(8);
  const result = getRandomValues(target);
  expect(result).to.equal(target);
  expect(isNonZero(new Uint8Array(target.buffer))).to.equal(true);
}
