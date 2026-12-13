/**
 * Key creation from a mnemonic: BIP39 24-word English mnemonic, its seed, and the key pair and address of an
 * account and address index for a signature scheme.
 *
 * How the secret of a scheme is derived from the seed, its derivation path included, is the scheme's own rule in
 * the crypto package streembit-bc-crypto (deriveSecret of the scheme's provider). The SDK gives the coin type,
 * the account index and the address index. The mnemonic is handled with @scure/bip39.
 *
 * A wallet derives every key with one scheme, the scheme of its wallet file. findWalletAccount and
 * findWalletAddress give the key pair, or the public key, of an address of the wallet: the search every client
 * makes the same way, over the accounts the wallet's metadata tracks.
 */

import * as bip39 from '@scure/bip39';
import { wordlist } from '@scure/bip39/wordlists/english.js';
import { getCrypto } from 'streembit-bc-crypto';
import type { SignatureScheme, SignerPublicKey, TxSignParam } from 'streembit-bc-types';
import { createUserAddress } from './address';
import { keyPairOf } from './signing';
import { trackedAccounts, addressSearchBound } from './metadata';
import type { WalletMetadata } from './metadata';

/** Streembit coin type (unregistered; SLIP-44 registration is a prerequisite for device apps). */
export const STREEMBIT_COIN_TYPE = 19640701;

/** 24 words = 256 bits of entropy. A mnemonic of any other length is refused. */
const MNEMONIC_STRENGTH = 256;
const MNEMONIC_WORDS = 24;

/** The key pair of an account and address index, with its address */
export interface DerivedAccount extends TxSignParam {
    /** user address of the public key */
    address: string;
}

/** The public key of an account and address index, with its address; no secret */
export interface DerivedAddress extends SignerPublicKey {
    /** user address of the public key */
    address: string;
}

/** The key pair of an address of a wallet, with the account and address index it is derived at */
export interface WalletAccount extends DerivedAccount {
    accountIndex: number;
    addressIndex: number;
}

/** The public key of an address of a wallet, with the account and address index it is derived at; no secret */
export interface WalletAddress extends DerivedAddress {
    accountIndex: number;
    addressIndex: number;
}

function requireIndexes(accountIndex: number, addressIndex: number): void {
    if (!Number.isInteger(accountIndex) || accountIndex < 0 || !Number.isInteger(addressIndex) || addressIndex < 0) {
        throw new Error('Account and address indexes must be non-negative integers');
    }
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

/** The key pair and the address of an account and address index of a seed, for the scheme. */
export function deriveFromSeed(seed: Uint8Array, scheme: SignatureScheme, accountIndex = 0, addressIndex = 0): DerivedAccount {
    requireIndexes(accountIndex, addressIndex);
    const secret = getCrypto(scheme).deriveSecret(seed, STREEMBIT_COIN_TYPE, accountIndex, addressIndex);
    const pair = keyPairOf(secret.keysecret, scheme);
    return { ...pair, address: createUserAddress(pair) };
}

/** Convenience for one-off use (restore flows, tests). For interactive use derive the seed once. */
export function deriveAccount(mnemonic: string, scheme: SignatureScheme, accountIndex = 0, addressIndex = 0, passphrase = ''): DerivedAccount {
    return deriveFromSeed(seedFromMnemonic(mnemonic, passphrase), scheme, accountIndex, addressIndex);
}

/** Derivation for display and address discovery: the public key and the address, no secret is returned. */
export function deriveAddressOnly(seed: Uint8Array, scheme: SignatureScheme, accountIndex = 0, addressIndex = 0): DerivedAddress {
    const { keysource, publickey, scheme: derivedScheme, address } = deriveFromSeed(seed, scheme, accountIndex, addressIndex);
    return { keysource, publickey, scheme: derivedScheme, address };
}

/**
 * The key pair of an address of the wallet, with its account and address index, or null when the address is not
 * the wallet's. The search covers every account the metadata tracks, each from index 0 to its last tracked index
 * plus the gap limit (addressSearchBound), so an address just beyond the tracked range is found too.
 * @param seed The wallet's seed (seedFromMnemonic)
 * @param scheme The scheme of the wallet's keys, the scheme field of its wallet file
 * @param metadata The metadata of the wallet file
 * @param address The address to find
 */
export function findWalletAccount(seed: Uint8Array, scheme: SignatureScheme, metadata: WalletMetadata | undefined, address: string): WalletAccount | null {
    for (const accountIndex of trackedAccounts(metadata)) {
        const bound = addressSearchBound(metadata, accountIndex);
        for (let addressIndex = 0; addressIndex <= bound; addressIndex++) {
            const account = deriveFromSeed(seed, scheme, accountIndex, addressIndex);
            if (account.address === address) {
                return { ...account, accountIndex, addressIndex };
            }
        }
    }
    return null;
}

/** As findWalletAccount, for display and for the indexes of an address: the public key and the address, no secret is returned. */
export function findWalletAddress(seed: Uint8Array, scheme: SignatureScheme, metadata: WalletMetadata | undefined, address: string): WalletAddress | null {
    const found = findWalletAccount(seed, scheme, metadata, address);
    if (!found) {
        return null;
    }
    return { keysource: found.keysource, publickey: found.publickey, scheme: found.scheme, address: found.address, accountIndex: found.accountIndex, addressIndex: found.addressIndex };
}
