import { ed_generateKeyPair } from '../ed';
import { Buffer } from '@craftzdog/react-native-buffer';
import { rsa_generateKeyPairNode, rsa_generateKeyPairNodeSync } from '../rsa';
import { ec_generateKeyPairNode, ec_generateKeyPairNodeSync } from '../ec';
import { dsa_generateKeyPairNode, dsa_generateKeyPairNodeSync } from '../dsa';
import {
  dh_generateKeyPairNode,
  dh_generateKeyPairNodeSync,
} from '../dhKeyPair';
import { SlhDsa, type SlhDsaVariant } from '../slhdsa';
import { MlDsa, type MlDsaVariant } from '../mldsa';
import { MlKem, type MlKemVariant } from '../mlkem';
import {
  kEmptyObject,
  validateFunction,
  type CryptoKeyPair,
  type GenerateKeyPairCallback,
  type GenerateKeyPairOptions,
  type GenerateKeyPairPromiseReturn,
  type GenerateKeyPairReturn,
  type JWK,
  type KeyPairGenConfig,
  type KeyPairKey,
  type KeyPairType,
  type PQCKeyPairType,
  type SlhDsaKeyPairType,
  KFormatType,
  KeyEncoding,
} from '../utils';
import {
  KeyObject,
  type PublicKeyObject,
  type PrivateKeyObject,
} from './classes';
import { parsePrivateKeyEncoding, parsePublicKeyEncoding } from './utils';

const SLH_DSA_TYPE_TO_VARIANT: Readonly<
  Record<SlhDsaKeyPairType, SlhDsaVariant>
> = {
  'slh-dsa-sha2-128s': 'SLH-DSA-SHA2-128s',
  'slh-dsa-sha2-128f': 'SLH-DSA-SHA2-128f',
  'slh-dsa-sha2-192s': 'SLH-DSA-SHA2-192s',
  'slh-dsa-sha2-192f': 'SLH-DSA-SHA2-192f',
  'slh-dsa-sha2-256s': 'SLH-DSA-SHA2-256s',
  'slh-dsa-sha2-256f': 'SLH-DSA-SHA2-256f',
  'slh-dsa-shake-128s': 'SLH-DSA-SHAKE-128s',
  'slh-dsa-shake-128f': 'SLH-DSA-SHAKE-128f',
  'slh-dsa-shake-192s': 'SLH-DSA-SHAKE-192s',
  'slh-dsa-shake-192f': 'SLH-DSA-SHAKE-192f',
  'slh-dsa-shake-256s': 'SLH-DSA-SHAKE-256s',
  'slh-dsa-shake-256f': 'SLH-DSA-SHAKE-256f',
};

type MlDsaKeyPairType = Extract<PQCKeyPairType, `ml-dsa-${string}`>;
type MlKemKeyPairType = Extract<PQCKeyPairType, `ml-kem-${string}`>;
type PqcKeyPair = MlDsa | MlKem | SlhDsa;
type PqcKeyPairOutput = {
  publicKey: PublicKeyObject | string | ArrayBuffer | Buffer | JWK;
  privateKey: PrivateKeyObject | string | ArrayBuffer | Buffer | JWK;
};

const ML_DSA_TYPE_TO_VARIANT: Readonly<Record<MlDsaKeyPairType, MlDsaVariant>> =
  {
    'ml-dsa-44': 'ML-DSA-44',
    'ml-dsa-65': 'ML-DSA-65',
    'ml-dsa-87': 'ML-DSA-87',
  };

const ML_KEM_TYPE_TO_VARIANT: Readonly<Record<MlKemKeyPairType, MlKemVariant>> =
  {
    'ml-kem-512': 'ML-KEM-512',
    'ml-kem-768': 'ML-KEM-768',
    'ml-kem-1024': 'ML-KEM-1024',
  };

const hasOwn = (map: object, key: string): boolean =>
  Object.prototype.hasOwnProperty.call(map, key);

function isMlDsaType(type: string): type is MlDsaKeyPairType {
  return hasOwn(ML_DSA_TYPE_TO_VARIANT, type);
}

function isMlKemType(type: string): type is MlKemKeyPairType {
  return hasOwn(ML_KEM_TYPE_TO_VARIANT, type);
}

function isPqcType(type: string): type is PQCKeyPairType {
  return (
    isMlDsaType(type) ||
    isMlKemType(type) ||
    hasOwn(SLH_DSA_TYPE_TO_VARIANT, type)
  );
}

function createPqcKeyPair(type: PQCKeyPairType): PqcKeyPair {
  if (isMlDsaType(type)) return new MlDsa(ML_DSA_TYPE_TO_VARIANT[type]);
  if (isMlKemType(type)) return new MlKem(ML_KEM_TYPE_TO_VARIANT[type]);
  return new SlhDsa(SLH_DSA_TYPE_TO_VARIANT[type]);
}

function pqcFormatKeyPairOutput(
  keyPair: PqcKeyPair,
  encoding: KeyPairGenConfig,
): PqcKeyPairOutput {
  const { publicFormat, privateFormat, cipher, passphrase } = encoding;

  const publicKey = KeyObject.createKeyObject(
    'public',
    keyPair.getPublicKey(),
    KFormatType.DER,
    KeyEncoding.SPKI,
  ) as PublicKeyObject;
  const privateKey = KeyObject.createKeyObject(
    'private',
    keyPair.getPrivateKey(),
    KFormatType.DER,
    KeyEncoding.PKCS8,
  ) as PrivateKeyObject;

  let publicKeyOutput: PqcKeyPairOutput['publicKey'];
  let privateKeyOutput: PqcKeyPairOutput['privateKey'];

  if (publicFormat === -1) {
    publicKeyOutput = publicKey;
  } else if (publicFormat === 'raw-public') {
    publicKeyOutput = Buffer.from(publicKey.handle.exportRawPublic());
  } else if (publicFormat === KFormatType.JWK) {
    publicKeyOutput = publicKey.handle.exportJwk({}, false);
  } else {
    const format =
      publicFormat === KFormatType.PEM ? KFormatType.PEM : KFormatType.DER;
    const exported = publicKey.handle.exportKey(format, KeyEncoding.SPKI);
    if (format === KFormatType.PEM) {
      publicKeyOutput = Buffer.from(new Uint8Array(exported)).toString('utf-8');
    } else {
      publicKeyOutput = exported;
    }
  }

  if (privateFormat === -1) {
    privateKeyOutput = privateKey;
  } else if (privateFormat === 'raw-private') {
    // Node allows raw-private for SLH-DSA but not ML-DSA or ML-KEM (use raw-seed).
    if (!(keyPair instanceof SlhDsa)) {
      throw new Error(
        `Incompatible key options: raw-private is not supported for ${keyPair.variant} keys`,
      );
    }
    privateKeyOutput = Buffer.from(privateKey.handle.exportRawPrivate());
  } else if (privateFormat === 'raw-seed') {
    privateKeyOutput = Buffer.from(privateKey.handle.exportRawSeed());
  } else if (privateFormat === KFormatType.JWK) {
    if (cipher != null) {
      throw new Error('jwk does not support encryption');
    }
    privateKeyOutput = privateKey.handle.exportJwk({}, false);
  } else {
    const format =
      privateFormat === KFormatType.PEM ? KFormatType.PEM : KFormatType.DER;
    const exported = privateKey.handle.exportKey(
      format,
      KeyEncoding.PKCS8,
      cipher,
      passphrase,
    );
    if (format === KFormatType.PEM) {
      privateKeyOutput = Buffer.from(new Uint8Array(exported)).toString(
        'utf-8',
      );
    } else {
      privateKeyOutput = exported;
    }
  }

  return { publicKey: publicKeyOutput, privateKey: privateKeyOutput };
}

function pqcGenerateKeyPairNodeSync(
  type: PQCKeyPairType,
  encoding: KeyPairGenConfig,
): PqcKeyPairOutput {
  const keyPair = createPqcKeyPair(type);
  keyPair.generateKeyPairSync();
  return pqcFormatKeyPairOutput(keyPair, encoding);
}

async function pqcGenerateKeyPairNode(
  type: PQCKeyPairType,
  encoding: KeyPairGenConfig,
): Promise<PqcKeyPairOutput> {
  const keyPair = createPqcKeyPair(type);
  await keyPair.generateKeyPair();
  return pqcFormatKeyPairOutput(keyPair, encoding);
}

export type KeyObjectKeyPair = {
  publicKey: PublicKeyObject;
  privateKey: PrivateKeyObject;
};

export type KeyObjectGenerateKeyPairCallback = (
  error?: Error,
  publicKey?: PublicKeyObject,
  privateKey?: PrivateKeyObject,
) => GenerateKeyPairReturn | void;

type KeyObjectGenerateKeyPairOptions = Omit<
  GenerateKeyPairOptions,
  'publicKeyEncoding' | 'privateKeyEncoding'
> & {
  publicKeyEncoding?: undefined;
  privateKeyEncoding?: undefined;
};

export function generateKeyPair(
  type: KeyPairType,
  callback: KeyObjectGenerateKeyPairCallback,
): void;
export function generateKeyPair(
  type: KeyPairType,
  options: undefined,
  callback: KeyObjectGenerateKeyPairCallback,
): void;
export function generateKeyPair(
  type: KeyPairType,
  options: GenerateKeyPairOptions | undefined,
  callback: GenerateKeyPairCallback,
): void;
export function generateKeyPair(
  type: KeyPairType,
  optionsOrCallback:
    | GenerateKeyPairOptions
    | GenerateKeyPairCallback
    | KeyObjectGenerateKeyPairCallback
    | undefined,
  maybeCallback?: GenerateKeyPairCallback | KeyObjectGenerateKeyPairCallback,
): void {
  const options =
    typeof optionsOrCallback === 'function' ? undefined : optionsOrCallback;
  const callback =
    typeof optionsOrCallback === 'function' ? optionsOrCallback : maybeCallback;
  if (!validateFunction(callback)) {
    throw new TypeError('The "callback" argument must be of type function');
  }
  internalGenerateKeyPair(
    true,
    type,
    options,
    callback as GenerateKeyPairCallback,
  );
}

// Promisify generateKeyPair
// (attempted to use util.promisify, to no avail)
export const generateKeyPairPromise = (
  type: KeyPairType,
  options?: GenerateKeyPairOptions,
): Promise<GenerateKeyPairPromiseReturn> => {
  return new Promise((resolve, reject) => {
    generateKeyPair(type, options, (err, publicKey, privateKey) => {
      if (err) {
        reject([err, undefined]);
      } else {
        resolve([undefined, { publicKey, privateKey }]);
      }
    });
  });
};

export function generateKeyPairSync(type: KeyPairType): KeyObjectKeyPair;
export function generateKeyPairSync(
  type: KeyPairType,
  options: KeyObjectGenerateKeyPairOptions,
): KeyObjectKeyPair;
export function generateKeyPairSync(
  type: KeyPairType,
  options: GenerateKeyPairOptions,
): CryptoKeyPair;
export function generateKeyPairSync(
  type: KeyPairType,
  options?: GenerateKeyPairOptions,
): CryptoKeyPair {
  const [err, publicKey, privateKey] = internalGenerateKeyPair(
    false,
    type,
    options,
    undefined,
  )!;

  if (err) {
    throw err;
  }

  return {
    publicKey,
    privateKey,
  };
}

function parseKeyPairEncoding(
  keyType: string,
  options: GenerateKeyPairOptions = kEmptyObject,
): KeyPairGenConfig {
  const { publicKeyEncoding, privateKeyEncoding } = options;

  let publicFormat, publicType;
  if (publicKeyEncoding == null) {
    publicFormat = publicType = -1;
  } else if (typeof publicKeyEncoding === 'object') {
    ({ format: publicFormat, type: publicType } = parsePublicKeyEncoding(
      publicKeyEncoding,
      keyType,
      'publicKeyEncoding',
    ));
  } else {
    throw new Error(
      'Invalid argument options.publicKeyEncoding',
      publicKeyEncoding,
    );
  }

  let privateFormat, privateType, cipher, passphrase;
  if (privateKeyEncoding == null) {
    privateFormat = privateType = -1;
  } else if (typeof privateKeyEncoding === 'object') {
    ({
      format: privateFormat,
      type: privateType,
      cipher,
      passphrase,
    } = parsePrivateKeyEncoding(
      privateKeyEncoding,
      keyType,
      'privateKeyEncoding',
    ));
  } else {
    throw new Error(
      'Invalid argument options.privateKeyEncoding',
      publicKeyEncoding as ErrorOptions,
    );
  }

  return {
    publicFormat: publicFormat as KeyPairGenConfig['publicFormat'],
    publicType: publicType as KeyPairGenConfig['publicType'],
    privateFormat: privateFormat as KeyPairGenConfig['privateFormat'],
    privateType: privateType as KeyPairGenConfig['privateType'],
    cipher,
    passphrase,
  };
}

function internalGenerateKeyPair(
  isAsync: boolean,
  type: KeyPairType,
  options: GenerateKeyPairOptions | undefined,
  callback: GenerateKeyPairCallback | undefined,
): GenerateKeyPairReturn | void {
  const encoding = parseKeyPairEncoding(type, options);

  switch (type) {
    case 'ed25519':
    case 'ed448':
    case 'x25519':
    case 'x448':
      return ed_generateKeyPair(isAsync, type, encoding, callback);
    case 'rsa':
    case 'rsa-pss':
    case 'dsa':
    case 'ec':
    case 'dh':
      break;
    default: {
      if (isPqcType(type)) {
        break;
      }
      const err = new Error(`
        Invalid Argument options: '${type}' scheme not supported for
        generateKeyPair(). Currently not all encryption methods are supported in
        this library.  Check docs/implementation_coverage.md for status.
      `);
      if (isAsync) {
        process.nextTick(callback!, err, undefined, undefined);
        return;
      }
      return [err, undefined, undefined];
    }
  }

  if (isAsync) {
    const impl = async (): Promise<GenerateKeyPairReturn> => {
      try {
        let result;
        if (type === 'rsa' || type === 'rsa-pss') {
          result = await rsa_generateKeyPairNode(type, options, encoding);
        } else if (type === 'ec') {
          result = await ec_generateKeyPairNode(options, encoding);
        } else if (type === 'dsa') {
          result = await dsa_generateKeyPairNode(options, encoding);
        } else if (type === 'dh') {
          result = await dh_generateKeyPairNode(options, encoding);
        } else if (isPqcType(type)) {
          result = await pqcGenerateKeyPairNode(type, encoding);
        } else {
          throw new Error(`Unsupported key type: ${type}`);
        }
        return [
          undefined,
          result.publicKey as KeyPairKey,
          result.privateKey as KeyPairKey,
        ];
      } catch (error) {
        return [error as Error, undefined, undefined];
      }
    };

    impl().then(result => {
      const [err, publicKey, privateKey] = result;
      callback!(err, publicKey, privateKey);
    });
    return;
  }

  try {
    let result;
    if (type === 'rsa' || type === 'rsa-pss') {
      result = rsa_generateKeyPairNodeSync(type, options, encoding);
    } else if (type === 'ec') {
      result = ec_generateKeyPairNodeSync(options, encoding);
    } else if (type === 'dsa') {
      result = dsa_generateKeyPairNodeSync(options, encoding);
    } else if (type === 'dh') {
      result = dh_generateKeyPairNodeSync(options, encoding);
    } else if (isPqcType(type)) {
      result = pqcGenerateKeyPairNodeSync(type, encoding);
    } else {
      throw new Error(`Unsupported key type: ${type}`);
    }
    return [
      undefined,
      result.publicKey as KeyPairKey,
      result.privateKey as KeyPairKey,
    ];
  } catch (error) {
    return [error as Error, undefined, undefined];
  }
}
