/**
 * ML-DSA-65 (FIPS 204, the pure variant) through Node's built-in node:crypto, and the byte form of the hybrid
 * public key. Internal: not exported from the package; signing, keys and address build on it.
 *
 * The private key is the 32-byte seed of FIPS 204 key generation; the expanded key is rebuilt from the seed
 * for every use and never stored. The public key and the signature are the raw FIPS 204 encodings.
 * Signing is hedged, so two signatures of the same data differ and both verify.
 */

import { createPrivateKey, createPublicKey, sign as cryptoSign, verify as cryptoVerify } from 'node:crypto';
import type { KeyObject } from 'node:crypto';
import { hexToBytes, base64ToBytes, concat } from './encoding';

export const MLDSA_SEED_LENGTH = 32;
export const MLDSA_PUBLIC_KEY_LENGTH = 1952;
export const MLDSA_SIGNATURE_LENGTH = 3309;
export const SECP256K1_PUBLIC_KEY_LENGTH = 33;

/** PKCS#8 header of an ML-DSA-65 private key given as its seed; the 32 seed bytes follow. */
const PKCS8_SEED_PREFIX = hexToBytes('3034020100300b060960864801650304031204228020');

/** SubjectPublicKeyInfo header of an ML-DSA-65 public key; the 1,952 raw key bytes follow. */
const SPKI_PREFIX = hexToBytes('308207b2300b0609608648016503040312038207a100');

function privateKeyObject(seed: Uint8Array): KeyObject {
    if (seed.length !== MLDSA_SEED_LENGTH) {
        throw new Error('ML-DSA seed must be 32 bytes');
    }
    return createPrivateKey({ key: Buffer.from(concat(PKCS8_SEED_PREFIX, seed)), format: 'der', type: 'pkcs8' });
}

function publicKeyObject(publicKey: Uint8Array): KeyObject {
    if (publicKey.length !== MLDSA_PUBLIC_KEY_LENGTH) {
        throw new Error('ML-DSA public key must be 1952 bytes');
    }
    return createPublicKey({ key: Buffer.from(concat(SPKI_PREFIX, publicKey)), format: 'der', type: 'spki' });
}

/** The raw public key (1,952 bytes) of a seed: the last 1,952 bytes of its SubjectPublicKeyInfo. */
export function mldsaPublicKey(seed: Uint8Array): Uint8Array {
    const spki = createPublicKey(privateKeyObject(seed)).export({ format: 'der', type: 'spki' });
    if (spki.length !== SPKI_PREFIX.length + MLDSA_PUBLIC_KEY_LENGTH) {
        throw new Error('ML-DSA public key export failed');
    }
    return new Uint8Array(spki.subarray(SPKI_PREFIX.length));
}

/** The raw signature (3,309 bytes) over the data bytes themselves, with the context string. */
export function mldsaSign(data: Uint8Array, seed: Uint8Array, context: Uint8Array): Uint8Array {
    return new Uint8Array(cryptoSign(null, data, { key: privateKeyObject(seed), context }));
}

/** True when the raw signature verifies over the data with the raw public key and the context string. */
export function mldsaVerify(data: Uint8Array, signature: Uint8Array, publicKey: Uint8Array, context: Uint8Array): boolean {
    if (signature.length !== MLDSA_SIGNATURE_LENGTH) {
        return false;
    }
    return cryptoVerify(null, data, { key: publicKeyObject(publicKey), context }, signature);
}

/**
 * The two keys of a hybrid public key list as bytes: [0] the compressed secp256k1 key, 66 lower-case hex
 * characters, [1] the ML-DSA-65 key, Base64 as bytesToBase64 writes it. Throws on any other form.
 */
export function hybridPublicKeyBytes(publicKey: string[]): { secp256k1: Uint8Array; mldsa: Uint8Array } {
    if (!Array.isArray(publicKey) || publicKey.length !== 2 || typeof publicKey[0] !== 'string' || typeof publicKey[1] !== 'string') {
        throw new Error('Public key must be a list of two entries: the secp256k1 key and the ML-DSA key');
    }
    const secp256k1 = hexToBytes(publicKey[0]);
    if (secp256k1.length !== SECP256K1_PUBLIC_KEY_LENGTH) {
        throw new Error('secp256k1 public key must be 66 hex characters (33 bytes compressed)');
    }
    const mldsa = base64ToBytes(publicKey[1]);
    if (mldsa.length !== MLDSA_PUBLIC_KEY_LENGTH) {
        throw new Error('ML-DSA public key must be 1952 bytes');
    }
    return { secp256k1, mldsa };
}
