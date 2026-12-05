/**
 * Utility functions: the forms in which a key is written and compared outside the signing operations.
 *
 * A person handles a key as one string: where a key is typed, printed or kept in a file (an environment
 * variable, a command line, a configuration file), it is
 *   the private key: 128 lower-case hex characters, the secp256k1 private key (64) directly followed by the
 *                    ML-DSA seed (64);
 *   the public key:  2,648 Base64 characters, the Base64 of the 1,985 key bytes, the compressed secp256k1 key
 *                    (33 bytes) followed by the ML-DSA-65 key (1,952 bytes).
 * encodePrivateKey / decodePrivateKey and encodePublicKey / decodePublicKey write and read these strings. The
 * software itself keeps the two secrets apart and the public key as the list [secp256k1 key (66 hex), ML-DSA
 * key (Base64)], in the signature envelope and in every stored key; the interface that takes a key from a
 * person translates.
 *
 * joinPublicKey is the public key as one field of a contract statement, and samePublicKey compares two stored
 * keys.
 */

import { SCHEME_SECP256K1_MLDSA65 } from 'streembit-bc-types';
import type { SignerPublicKey } from 'streembit-bc-types';
import { bytesToHex, bytesToBase64, base64ToBytes, concat } from './encoding';
import { hybridPublicKeyBytes, SECP256K1_PUBLIC_KEY_LENGTH, MLDSA_PUBLIC_KEY_LENGTH } from './mldsa';

const SECRET_HEX = /^[0-9a-f]{64}$/;
const PRIVATE_KEY_STRING = /^[0-9a-f]{128}$/;

/** The private key as one string: the secp256k1 private key (64 hex) directly followed by the ML-DSA seed (64 hex), 128 characters. */
export function encodePrivateKey(privateKeyHex: string, mldsaSeedHex: string): string {
    if (typeof privateKeyHex !== 'string' || !SECRET_HEX.test(privateKeyHex)) {
        throw new Error('Private key must be 64 lower-case hex characters (32 bytes)');
    }
    if (typeof mldsaSeedHex !== 'string' || !SECRET_HEX.test(mldsaSeedHex)) {
        throw new Error('ML-DSA seed must be 64 lower-case hex characters (32 bytes)');
    }
    return privateKeyHex + mldsaSeedHex;
}

/** The two secrets of a private key string. Checks the form only: 128 lower-case hex characters; validateKeyPair tests a key pair. */
export function decodePrivateKey(key: string): { privateKey: string; mldsaSeed: string } {
    if (typeof key !== 'string' || !PRIVATE_KEY_STRING.test(key)) {
        throw new Error('Private key must be 128 lower-case hex characters: the secp256k1 private key followed by the ML-DSA seed');
    }
    return { privateKey: key.slice(0, 64), mldsaSeed: key.slice(64) };
}

/** The public key list as one string: the Base64 of the secp256k1 key (33 bytes) followed by the ML-DSA key (1,952 bytes), 2,648 characters. */
export function encodePublicKey(publicKey: string[]): string {
    const keys = hybridPublicKeyBytes(publicKey);
    return bytesToBase64(concat(keys.secp256k1, keys.mldsa));
}

/** The stored key, { publickey: [secp256k1 key (66 hex), ML-DSA key (Base64)], scheme }, of a public key string. Throws unless it is the Base64, as bytesToBase64 writes it, of exactly 1,985 bytes. */
export function decodePublicKey(key: string): SignerPublicKey {
    let bytes: Uint8Array;
    try {
        bytes = base64ToBytes(key);
    } catch {
        throw new Error('Public key must be the Base64 of the secp256k1 key followed by the ML-DSA key');
    }
    if (bytes.length !== SECP256K1_PUBLIC_KEY_LENGTH + MLDSA_PUBLIC_KEY_LENGTH) {
        throw new Error('Public key must be the Base64 of 1985 bytes: the secp256k1 key (33) followed by the ML-DSA key (1952)');
    }
    const publickey = [bytesToHex(bytes.subarray(0, SECP256K1_PUBLIC_KEY_LENGTH)), bytesToBase64(bytes.subarray(SECP256K1_PUBLIC_KEY_LENGTH))];
    return { publickey, scheme: SCHEME_SECP256K1_MLDSA65 };
}

/**
 * The public key list as one string, for a field of a contract statement: the secp256k1 key in hex directly
 * followed by the ML-DSA key in Base64, 2,670 characters. Throws when the list is not a valid public key.
 */
export function joinPublicKey(publicKey: string[]): string {
    hybridPublicKeyBytes(publicKey);
    return publicKey[0] + publicKey[1];
}

/** True when two public keys are the same key: the same scheme and equal publickey lists. */
export function samePublicKey(a: SignerPublicKey, b: SignerPublicKey): boolean {
    if (!a || !b || a.scheme !== b.scheme || !Array.isArray(a.publickey) || !Array.isArray(b.publickey) || a.publickey.length !== b.publickey.length) {
        return false;
    }
    return a.publickey.every((entry, index) => entry === b.publickey[index]);
}
