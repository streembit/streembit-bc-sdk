/**
 * Key creation and HD derivation: BIP39 24-word English mnemonic, BIP32 derivation of the two secrets of an
 * address, the hybrid public key and the 'S' address.
 *
 * secp256k1 key: m/44'/19640701'/<account>'/0/<index>
 * ML-DSA seed:   m/44'/19640701'/<account>'/1'/<index>', the 32-byte private key of that node. The path is
 *                hardened at every level, so its value cannot be computed from the secp256k1 key of the same
 *                account, only from the mnemonic; it is never used as an elliptic-curve key.
 * Implemented with @scure/bip39 and @scure/bip32 (Uint8Array only, no native code).
 */

import * as bip39 from '@scure/bip39';
import { wordlist } from '@scure/bip39/wordlists/english.js';
import { HDKey } from '@scure/bip32';
import { bytesToHex, bytesToBase64 } from './encoding';
import { createUserAddress } from './address';
import { mldsaPublicKey } from './mldsa';

/** Streembit coin type (unregistered; SLIP-44 registration is a prerequisite for device apps). */
export const STREEMBIT_COIN_TYPE = 19640701;

/** 24 words = 256 bits of entropy. A mnemonic of any other length is refused. */
const MNEMONIC_STRENGTH = 256;
const MNEMONIC_WORDS = 24;

export interface DerivedAccount {
    /** path of the secp256k1 key */
    path: string;
    /** path of the ML-DSA seed */
    mldsaPath: string;
    /** secp256k1 private key, 64 hex chars */
    privateKey: string;
    /** ML-DSA-65 seed, 64 hex chars */
    mldsaSeed: string;
    /** [secp256k1 public key (66 hex chars, compressed), ML-DSA-65 public key (Base64)] */
    publicKey: string[];
    /** 'S' address */
    address: string;
}

export interface DerivedAddress {
    path: string;
    mldsaPath: string;
    publicKey: string[];
    address: string;
}

function requireIndexes(accountIndex: number, addressIndex: number): void {
    if (!Number.isInteger(accountIndex) || accountIndex < 0 || !Number.isInteger(addressIndex) || addressIndex < 0) {
        throw new Error('Account and address indexes must be non-negative integers');
    }
}

/** BIP44 path of the secp256k1 key; change is always 0 (account model, no change addresses). */
export function derivationPath(accountIndex: number, addressIndex: number): string {
    requireIndexes(accountIndex, addressIndex);
    return `m/44'/${STREEMBIT_COIN_TYPE}'/${accountIndex}'/0/${addressIndex}`;
}

/** Path of the ML-DSA seed of the same address, hardened at every level. */
export function mldsaDerivationPath(accountIndex: number, addressIndex: number): string {
    requireIndexes(accountIndex, addressIndex);
    return `m/44'/${STREEMBIT_COIN_TYPE}'/${accountIndex}'/1'/${addressIndex}'`;
}

/** New 24-word mnemonic from Web Crypto randomness. */
export function generateMnemonic(): string {
    return bip39.generateMnemonic(wordlist, MNEMONIC_STRENGTH);
}

/** True for a valid BIP39 mnemonic of 24 words; a 12-word mnemonic is refused. */
export function validateMnemonic(mnemonic: string): boolean {
    const normalized = normalizeMnemonic(mnemonic);
    return normalized.split(' ').length === MNEMONIC_WORDS && bip39.validateMnemonic(normalized, wordlist);
}

/** Lower-cases and collapses whitespace so a pasted phrase validates like a typed one. */
export function normalizeMnemonic(mnemonic: string): string {
    return String(mnemonic || '').trim().toLowerCase().split(/\s+/).join(' ');
}

/**
 * BIP39 seed (64 bytes). PBKDF2 with 2048 rounds; derive once and keep the seed for the session rather
 * than calling this per address. The optional BIP39 passphrase is part of the seed, not of the wallet file.
 */
export function seedFromMnemonic(mnemonic: string, passphrase = ''): Uint8Array {
    const normalized = normalizeMnemonic(mnemonic);
    if (!validateMnemonic(normalized)) {
        throw new Error('Invalid mnemonic phrase');
    }
    return bip39.mnemonicToSeedSync(normalized, passphrase);
}

/** Derive one account/address from a seed. */
export function deriveFromSeed(seed: Uint8Array, accountIndex = 0, addressIndex = 0): DerivedAccount {
    const path = derivationPath(accountIndex, addressIndex);
    const mldsaPath = mldsaDerivationPath(accountIndex, addressIndex);
    const root = HDKey.fromMasterSeed(seed);
    const node = root.derive(path);
    const mldsaNode = root.derive(mldsaPath);
    if (!node.privateKey || !node.publicKey || !mldsaNode.privateKey) {
        throw new Error('Derived node has no private key');
    }
    const publicKey = [bytesToHex(node.publicKey), bytesToBase64(mldsaPublicKey(mldsaNode.privateKey))];
    return { path, mldsaPath, privateKey: bytesToHex(node.privateKey), mldsaSeed: bytesToHex(mldsaNode.privateKey), publicKey, address: createUserAddress(publicKey) };
}

/** Convenience for one-off use (restore flows, tests). For interactive use derive the seed once. */
export function deriveAccount(mnemonic: string, accountIndex = 0, addressIndex = 0, passphrase = ''): DerivedAccount {
    return deriveFromSeed(seedFromMnemonic(mnemonic, passphrase), accountIndex, addressIndex);
}

/** Derivation for display and address discovery: the public key and the address, no secret is returned. */
export function deriveAddressOnly(seed: Uint8Array, accountIndex = 0, addressIndex = 0): DerivedAddress {
    const path = derivationPath(accountIndex, addressIndex);
    const mldsaPath = mldsaDerivationPath(accountIndex, addressIndex);
    const root = HDKey.fromMasterSeed(seed);
    const node = root.derive(path);
    const mldsaNode = root.derive(mldsaPath);
    if (!node.publicKey || !mldsaNode.privateKey) {
        throw new Error('Derived node has no public key');
    }
    const publicKey = [bytesToHex(node.publicKey), bytesToBase64(mldsaPublicKey(mldsaNode.privateKey))];
    return { path, mldsaPath, publicKey, address: createUserAddress(publicKey) };
}
