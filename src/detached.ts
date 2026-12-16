/**
 * The compact form of a signature envelope and what it stands for.
 *
 * A transaction and a block header carry every envelope in the compact form: keysource 'location' with one
 * publickey entry, the signer's address, and signaturesource 'hash' with one signature entry, the signature hash.
 * The public key and the signature entries themselves travel beside the transaction, the set or the block, in one
 * DetachedSignatures collection of streembit-bc-types: the public keys by signer address, the signature entries by
 * signature hash. Nothing here reads a stored key: whoever sends a compact envelope sends its key and signatures
 * with it.
 *
 * Signature bytes: the deterministic JSON of the signature entries. They are the bytes a node keeps under
 * NSkey.signature(hash); createSignatureBytes writes them and readSignatureBytes reads them back, and nothing else
 * names their encoding. Signature hash: Blake2b-256 over the signature bytes, as 64 lower-case hex characters, so
 * the stored value and the hash come from the same bytes.
 *
 * signDetached signs and gives the compact envelope with its detached part in one call, for an envelope that is not
 * a transaction's: a set attestation. detachEnvelope turns a full envelope into the compact one and its detached part;
 * resolveEnvelope puts the two together again and checks that they belong together: the key gives the address the
 * envelope names and the entries give the hash it names. Both keep every other field of the envelope and the order
 * of its fields, so they serve a transaction's envelope, a set attestation and a creator approval alike.
 */

import type { DetachedSignatures, SignatureEnvelope, SignerPublicKey, TxSignParam } from 'streembit-bc-types';
import { encodeDeterministicJSON, decodeDeterministicJSON, bytesToHex } from './encoding';
import { blake2b256 } from './hashing';
import { createUserAddress } from './address';
import { sign } from './signing';

/** A compact envelope with the public key and the signatures it stands for */
export interface DetachedEnvelope<T extends SignatureEnvelope = SignatureEnvelope> {
    envelope: T;
    detached: DetachedSignatures;
}

/** True when the value is a list of one or more non-empty strings */
function isEntries(value: unknown): value is string[] {
    return Array.isArray(value) && value.length > 0 && value.every(entry => typeof entry === 'string' && entry.length > 0);
}

/** The signature bytes of the signature entries of an envelope: their deterministic JSON, the value a node keeps under NSkey.signature(hash). */
export function createSignatureBytes(entries: string[]): Uint8Array {
    return encodeDeterministicJSON(entries);
}

/** The signature entries of signature bytes, as createSignatureBytes wrote them. Throws for bytes that are not a list of one or more non-empty strings. */
export function readSignatureBytes(bytes: Uint8Array): string[] {
    let entries: unknown;
    try {
        entries = decodeDeterministicJSON<unknown>(bytes);
    } catch {
        throw new Error('The signature bytes are not a list of signature entries');
    }
    if (!isEntries(entries)) {
        throw new Error('The signature bytes are not a list of signature entries');
    }
    return entries;
}

/** The signature hash of the signature entries of an envelope: Blake2b-256 of their signature bytes. 64 hex chars. */
export function signatureHash(entries: string[]): string {
    return bytesToHex(blake2b256(createSignatureBytes(entries)));
}

/**
 * The compact form of a full envelope, with the detached part that holds its public key under the signer's address
 * and its signature entries under their hash. Throws for an envelope that does not carry its key and its
 * signatures themselves, and for a key that is not well formed.
 */
export function detachEnvelope<T extends SignatureEnvelope>(envelope: T): DetachedEnvelope<T> {
    if (!envelope || envelope.keysource !== 'key' || envelope.signaturesource !== 'signature') {
        throw new Error('The signature envelope does not carry its public key and its signatures themselves');
    }
    if (!isEntries(envelope.signature)) {
        throw new Error('The signature envelope has no signature entries');
    }
    const key: SignerPublicKey = { keysource: 'key', publickey: [...envelope.publickey], scheme: envelope.scheme };
    const address = createUserAddress(key);
    const entries = [...envelope.signature];
    const hash = signatureHash(entries);
    return {
        envelope: { ...envelope, keysource: 'location', publickey: [address], signature: [hash], signaturesource: 'hash' },
        detached: { publicKeys: { [address]: key }, signatures: { [hash]: entries } }
    };
}

/**
 * Signs the data (hex) with the key pair, as sign does, and gives the compact envelope with the detached part that
 * holds the public key and the signatures. Throws while no network is stated, and for a scheme the protocol version
 * of the stated network does not accept.
 */
export async function signDetached(dataHex: string, key: TxSignParam): Promise<DetachedEnvelope> {
    return detachEnvelope(await sign(dataHex, key));
}

/**
 * The full envelope of a compact one: its public key and its signature entries taken from the detached part.
 * Throws, with the reason, for an envelope that is not compact, for a key or signature entries that are not
 * supplied, for a key of another scheme or one that does not give the address the envelope names, and for
 * signature entries that do not give the hash the envelope names.
 */
export function resolveEnvelope<T extends SignatureEnvelope>(envelope: T, detached: DetachedSignatures): T {
    if (!envelope || envelope.keysource !== 'location' || envelope.signaturesource !== 'hash') {
        throw new Error('The signature envelope is not compact: its keysource is not "location" or its signaturesource is not "hash"');
    }
    if (!isEntries(envelope.publickey) || envelope.publickey.length !== 1 || !isEntries(envelope.signature) || envelope.signature.length !== 1) {
        throw new Error('The signature envelope is not compact: it has not one address and one signature hash');
    }
    const address = envelope.publickey[0];
    const hash = envelope.signature[0];
    const key = detached && detached.publicKeys && Object.hasOwn(detached.publicKeys, address) ? detached.publicKeys[address] : undefined;
    if (!key) {
        throw new Error(`The public key of ${address} is not supplied`);
    }
    if (key.keysource !== 'key' || key.scheme !== envelope.scheme || !isEntries(key.publickey)) {
        throw new Error(`The public key supplied for ${address} is not a key of the scheme "${String(envelope.scheme)}"`);
    }
    let keyAddress: string;
    try {
        keyAddress = createUserAddress(key);
    } catch {
        throw new Error(`The public key supplied for ${address} is not well formed`);
    }
    if (keyAddress !== address) {
        throw new Error(`The public key supplied for ${address} does not give that address`);
    }
    const entries = detached.signatures && Object.hasOwn(detached.signatures, hash) ? detached.signatures[hash] : undefined;
    if (!isEntries(entries)) {
        throw new Error(`The signatures of the signature hash ${hash} are not supplied`);
    }
    if (signatureHash(entries) !== hash) {
        throw new Error(`The signatures supplied for the signature hash ${hash} do not give that hash`);
    }
    return { ...envelope, keysource: 'key', publickey: [...key.publickey], signature: [...entries], signaturesource: 'signature' };
}

/** One detached collection of several: the public keys by address and the signature entries by hash of all of them, each once. */
export function mergeDetached(...parts: DetachedSignatures[]): DetachedSignatures {
    const merged: DetachedSignatures = { publicKeys: {}, signatures: {} };
    for (const part of parts) {
        for (const address of Object.keys(part.publicKeys)) {
            merged.publicKeys[address] = part.publicKeys[address];
        }
        for (const hash of Object.keys(part.signatures)) {
            merged.signatures[hash] = part.signatures[hash];
        }
    }
    return merged;
}
