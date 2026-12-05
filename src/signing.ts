/**
 * Hybrid signing, scheme secp256k1+ml-dsa-65: one ECDSA secp256k1 signature and one ML-DSA-65 signature over
 * the same data, and both must verify.
 *
 * ECDSA: SHA-256 of the data, @noble/curves, DER output, low-S, RFC 6979 nonce hedged with extra entropy
 * (RFC 6979 section 3.6). ML-DSA-65: the data bytes themselves, with the context string, through node:crypto
 * (./mldsa); hedged, so two signatures of the same data differ.
 *
 * A private key is two secrets, each 64 hex characters: the secp256k1 private key and the ML-DSA seed. A public
 * key is the list [secp256k1 key (66 hex), ML-DSA key (Base64)], and a signature the list [ECDSA DER (hex),
 * ML-DSA (Base64)], in that order everywhere. The one-string forms a person handles, and the comparison of two
 * keys, are in ./utility.
 *
 * verify() accepts one written form only: lower-case hex, Base64 exactly as bytesToBase64 produces it, and a
 * low-S ECDSA signature. Any other spelling of a valid key or signature is rejected, so nobody can give a signed
 * transaction a second transaction id.
 *
 * Everything that signs goes through the Signer interface: the in-memory SoftwareSigner or a hardware
 * device. SoftwareSigner holds the private key for the lifetime of the object; create one for one action
 * and dispose it.
 */

import { secp256k1 } from '@noble/curves/secp256k1.js';
import { SCHEME_SECP256K1_MLDSA65 } from 'streembit-bc-types';
import type { TransactionSignature } from 'streembit-bc-types';
import { sha256 } from './hashing';
import { bytesToHex, hexToBytes, utf8ToBytes, bytesToBase64, base64ToBytes, randomBytes } from './encoding';
import { createUserAddress } from './address';
import { mldsaPublicKey, mldsaSign, mldsaVerify, hybridPublicKeyBytes, MLDSA_SEED_LENGTH } from './mldsa';

/** The ML-DSA context string: a signature made without it, or with another context, does not verify. */
const MLDSA_CONTEXT = utf8ToBytes('streembit');

/** Anything that can sign for an address: the in-memory SoftwareSigner or a hardware device. */
export interface Signer {
    /** [secp256k1 public key (66 hex chars, compressed), ML-DSA-65 public key (Base64)] */
    readonly publicKey: string[];
    /** 'S' address derived from publicKey */
    readonly address: string;
    /** [DER ECDSA signature (hex), ML-DSA-65 signature (Base64)] over the raw data (hex) */
    sign(dataHex: string): Promise<string[]>;
}

function requireSecrets(privateKeyHex: string, mldsaSeedHex: string): void {
    if (typeof privateKeyHex !== 'string' || privateKeyHex.length !== 64) {
        throw new Error('Private key must be 64 hex characters (32 bytes)');
    }
    if (typeof mldsaSeedHex !== 'string' || mldsaSeedHex.length !== 64) {
        throw new Error('ML-DSA seed must be 64 hex characters (32 bytes)');
    }
}

/** Sign raw data (hex) with the two secrets (hex). Returns [DER ECDSA signature (hex), ML-DSA-65 signature (Base64)]. */
export function sign(dataHex: string, privateKeyHex: string, mldsaSeedHex: string): string[] {
    requireSecrets(privateKeyHex, mldsaSeedHex);
    const data = hexToBytes(dataHex);
    const compact = secp256k1.sign(sha256(data), hexToBytes(privateKeyHex), { prehash: false, lowS: true, extraEntropy: true });
    const der = secp256k1.Signature.fromBytes(compact, 'compact').toBytes('der');
    const mldsa = mldsaSign(data, hexToBytes(mldsaSeedHex), MLDSA_CONTEXT);
    return [bytesToHex(der), bytesToBase64(mldsa)];
}

/**
 * Verify a signature list over raw data (hex) with a public key list: both lists have exactly two entries in
 * the written form, the ECDSA signature is low-S and verifies with the first key, and the ML-DSA signature
 * verifies with the second key and the context string.
 */
export function verify(dataHex: string, signature: string[], publicKey: string[]): boolean {
    try {
        if (!Array.isArray(signature) || signature.length !== 2 || typeof signature[0] !== 'string' || typeof signature[1] !== 'string') {
            return false;
        }
        const keys = hybridPublicKeyBytes(publicKey);
        const data = hexToBytes(dataHex);
        if (!secp256k1.verify(hexToBytes(signature[0]), sha256(data), keys.secp256k1, { prehash: false, format: 'der', lowS: true })) {
            return false;
        }
        return mldsaVerify(data, base64ToBytes(signature[1]), keys.mldsa, MLDSA_CONTEXT);
    } catch {
        return false;
    }
}

/** Verify a signature envelope over raw data (hex): the scheme is secp256k1+ml-dsa-65 and its signature verifies with its public key. */
export function verifyEnvelope(dataHex: string, envelope: TransactionSignature): boolean {
    if (!envelope || envelope.scheme !== SCHEME_SECP256K1_MLDSA65) {
        return false;
    }
    return verify(dataHex, envelope.signature, envelope.publickey);
}

/** The public key list [secp256k1 key (66 hex, compressed), ML-DSA-65 key (Base64)] of the two secrets (hex). */
export function getPublicKey(privateKeyHex: string, mldsaSeedHex: string): string[] {
    requireSecrets(privateKeyHex, mldsaSeedHex);
    return [bytesToHex(secp256k1.getPublicKey(hexToBytes(privateKeyHex), true)), bytesToBase64(mldsaPublicKey(hexToBytes(mldsaSeedHex)))];
}

/** New random key pair: the two secrets as hex and the public key list. */
export function generateKeyPair(): { privateKey: string; mldsaSeed: string; publicKey: string[] } {
    const privateKey = bytesToHex(secp256k1.utils.randomSecretKey());
    const mldsaSeed = bytesToHex(randomBytes(MLDSA_SEED_LENGTH));
    return { privateKey, mldsaSeed, publicKey: getPublicKey(privateKey, mldsaSeed) };
}

/** Sign-and-verify self test of a key pair; false on a malformed key, throws when signing itself fails. */
export function validateKeyPair(publicKey: string[], privateKeyHex: string, mldsaSeedHex: string): boolean {
    if (typeof privateKeyHex !== 'string' || !/^[0-9a-f]{64}$/.test(privateKeyHex)) {
        return false;
    }
    if (typeof mldsaSeedHex !== 'string' || !/^[0-9a-f]{64}$/.test(mldsaSeedHex)) {
        return false;
    }
    try {
        hybridPublicKeyBytes(publicKey);
    } catch {
        return false;
    }
    const payloadHex = bytesToHex(utf8ToBytes('validateKeyPair-test'));
    let signature: string[];
    try {
        signature = sign(payloadHex, privateKeyHex, mldsaSeedHex);
    } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        throw new Error(`validateKeyPair failed to sign self-test payload with NODE_PRIVATE_KEY: ${message}`);
    }
    return verify(payloadHex, signature, publicKey);
}

/** In-memory signer over the two secrets. Call dispose() as soon as the signing action is complete. */
export class SoftwareSigner implements Signer {
    private privateKey: string;
    private mldsaSeed: string;
    public readonly publicKey: string[];
    public readonly address: string;

    constructor(privateKeyHex: string, mldsaSeedHex: string) {
        requireSecrets(privateKeyHex, mldsaSeedHex);
        this.privateKey = privateKeyHex;
        this.mldsaSeed = mldsaSeedHex;
        this.publicKey = getPublicKey(privateKeyHex, mldsaSeedHex);
        this.address = createUserAddress(this.publicKey);
    }

    public async sign(dataHex: string): Promise<string[]> {
        if (!this.privateKey || !this.mldsaSeed) {
            throw new Error('Signer has been disposed');
        }
        return sign(dataHex, this.privateKey, this.mldsaSeed);
    }

    /** Drops the key references. JavaScript cannot guarantee the bytes are erased; this limits the window. */
    public dispose(): void {
        this.privateKey = '';
        this.mldsaSeed = '';
    }
}
