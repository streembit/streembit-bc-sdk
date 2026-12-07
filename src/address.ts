/**
 * Streembit addresses: derivation, validation and the contract identity.
 *
 * An address is Base58Check(two version bytes || 32-byte payload); it has 52 characters.
 * User address     payload = Blake2b-256("SB-ADDR" || len(scheme) || scheme || public key bytes)  -> starts with 'SB'
 * Contract address payload = Blake2b-256(contract preimage)                                      -> starts with 'CB'
 * The public key bytes are those the key's scheme defines (publicKeyBytes); the address commits to the scheme
 * name too, so the same key bytes under another scheme give another address. The version bytes come from
 * streembit-bc-types.
 */

import { ADDRESS_PREFIX_USER, ADDRESS_PREFIX_CONTRACT } from 'streembit-bc-types';
import type { SignerPublicKey } from 'streembit-bc-types';
import { blake2b256 } from './hashing';
import { base58Decode, base58checkDecode, base58checkEncode, base58checkDecodeWithVersion } from './base58';
import { utf8ToBytes, concat } from './encoding';
import { publicKeyBytes } from './signing';
import { bech32, bech32m } from '@scure/base';

export type AddressType = 'user' | 'contract';

/** Two version bytes, then the payload, then the 4-byte checksum */
const ADDRESS_VERSION_LENGTH = 2;
const ADDRESS_PAYLOAD_LENGTH = 32;
const ADDRESS_RAW_LENGTH = ADDRESS_VERSION_LENGTH + ADDRESS_PAYLOAD_LENGTH + 4;

/**
 * User address of a public key. The address commits to the scheme and to every byte of the key: another scheme
 * or another key gives another address. Throws when the key is not carried itself or not well formed.
 */
export function createUserAddress(publicKey: SignerPublicKey): string {
    const keyBytes = publicKeyBytes(publicKey);
    const scheme = utf8ToBytes(publicKey.scheme);
    const preimage = concat(utf8ToBytes('SB-ADDR'), new Uint8Array([scheme.length]), scheme, keyBytes);
    return base58checkEncode(ADDRESS_PREFIX_USER, blake2b256(preimage), ADDRESS_VERSION_LENGTH);
}

/**
 * Contract address of a deployed contract: Blake2b-256(filePath || deployer public key || chainId), the
 * deployer's public key as the bytes its scheme defines, chainId as 4 bytes big-endian. The file path is
 * the contract's canonical path under the node's contract folder, so a contract keeps its identity across
 * code upgrades.
 */
export function createContractAddress(filePath: string, deployerPubKey: SignerPublicKey, chainId: number): string {
    if (!filePath || filePath.trim().length === 0) {
        throw new Error('File path is required to derive contract address');
    }
    if (!filePath.startsWith('dist/node/smart-contracts/')) {
        throw new Error(`Contract path must start with dist/node/smart-contracts/ - got: ${filePath}`);
    }
    let keyBytes: Uint8Array;
    try {
        keyBytes = publicKeyBytes(deployerPubKey);
    } catch {
        throw new Error('Deployer public key must be a well-formed public key of its scheme');
    }
    if (!Number.isInteger(chainId) || chainId < 0 || chainId > 0xffffffff) {
        throw new Error('chainId must be an unsigned 32-bit integer');
    }
    const chainIdBytes = new Uint8Array(4);
    new DataView(chainIdBytes.buffer).setUint32(0, chainId, false);
    const preimage = concat(utf8ToBytes(filePath), keyBytes, chainIdBytes);
    return base58checkEncode(ADDRESS_PREFIX_CONTRACT, blake2b256(preimage), ADDRESS_VERSION_LENGTH);
}

/**
 * Contract address from a 32-byte contract id: Blake2b-256("SB-CID" || chainId || cid32), chainId as
 * 4 bytes little-endian.
 */
export function encodeContractAddress(chainId: number, cid: Uint8Array): string {
    if (!Number.isInteger(chainId) || chainId < 0 || chainId > 0xffffffff) {
        throw new Error('chainId must be an unsigned 32-bit integer');
    }
    const chainIdBytes = new Uint8Array(4);
    new DataView(chainIdBytes.buffer).setUint32(0, chainId, true);
    const preimage = concat(utf8ToBytes('SB-CID'), chainIdBytes, cid);
    return base58checkEncode(ADDRESS_PREFIX_CONTRACT, blake2b256(preimage), ADDRESS_VERSION_LENGTH);
}

/** The two version bytes of a raw address as one number, the first byte high. */
function rawVersion(rawData: Uint8Array): number {
    return (rawData[0] << 8) | rawData[1];
}

/** Base58Check with known version bytes and a 32-byte payload. */
export function validateAddress(address: string): boolean {
    try {
        const rawData = base58Decode(address);
        if (rawData.length !== ADDRESS_RAW_LENGTH) return false;
        const version = rawVersion(rawData);
        if (version !== ADDRESS_PREFIX_USER && version !== ADDRESS_PREFIX_CONTRACT) return false;
        const payload = base58checkDecode(address, ADDRESS_VERSION_LENGTH);
        return payload.length === ADDRESS_PAYLOAD_LENGTH;
    } catch {
        return false;
    }
}

export function isUserAddress(address: string): boolean {
    try {
        const rawData = base58Decode(address);
        if (rawData.length !== ADDRESS_RAW_LENGTH) return false;
        if (rawVersion(rawData) !== ADDRESS_PREFIX_USER) return false;
        const payload = base58checkDecode(address, ADDRESS_VERSION_LENGTH);
        return payload.length === ADDRESS_PAYLOAD_LENGTH;
    } catch {
        return false;
    }
}

export function isContractAddress(address: string): boolean {
    try {
        const rawData = base58Decode(address);
        if (rawData.length !== ADDRESS_RAW_LENGTH) return false;
        if (rawVersion(rawData) !== ADDRESS_PREFIX_CONTRACT) return false;
        const payload = base58checkDecode(address, ADDRESS_VERSION_LENGTH);
        return payload.length === ADDRESS_PAYLOAD_LENGTH;
    } catch {
        return false;
    }
}

/** Type and 32-byte payload of a valid address; throws on an invalid one. */
export function decodeAddress(address: string): { type: AddressType; hash: Uint8Array } {
    const { version, payload } = base58checkDecodeWithVersion(address, ADDRESS_VERSION_LENGTH);
    if (payload.length !== ADDRESS_PAYLOAD_LENGTH) {
        throw new Error('Invalid address payload length');
    }
    if (version === ADDRESS_PREFIX_USER) {
        return { type: 'user', hash: payload };
    }
    if (version === ADDRESS_PREFIX_CONTRACT) {
        return { type: 'contract', hash: payload };
    }
    throw new Error(`Unknown address version: 0x${version.toString(16)}`);
}

export function getAddressType(address: string): AddressType | 'invalid' {
    try {
        return decodeAddress(address).type;
    } catch {
        return 'invalid';
    }
}

/**
 * True when the address is the user address of the public key. The node enforces the same rule on every
 * transaction, so a wallet checks it before signing.
 */
export function publicKeyOwnsAddress(address: string, publicKey: SignerPublicKey): boolean {
    try {
        return createUserAddress(publicKey) === address;
    } catch {
        return false;
    }
}

// ============================================================================
// Bitcoin address format check, for the external payment contract (the Accountable Node settles SBRIT
// sales against Bitcoin payments). Syntax only: a well-formed address of the given network, nothing about
// who controls it. Legacy addresses are Base58Check with the network's P2PKH or P2SH version byte and a
// 20-byte payload (BIP 13); segwit addresses are bech32 for witness version 0 (BIP 173) and bech32m for
// versions 1 to 16 (BIP 350).
// ============================================================================

export type BitcoinNetwork = 'mainnet' | 'testnet' | 'regtest';

const BITCOIN_LEGACY_VERSIONS: Record<BitcoinNetwork, number[]> = {
    mainnet: [0x00, 0x05],
    testnet: [0x6f, 0xc4],
    regtest: [0x6f, 0xc4]
};

const BITCOIN_HRP: Record<BitcoinNetwork, string> = {
    mainnet: 'bc',
    testnet: 'tb',
    regtest: 'bcrt'
};

function isSegwitAddress(address: string, hrp: string): boolean {
    const lower = address.toLowerCase();
    if (address !== lower && address !== address.toUpperCase()) {
        return false;
    }
    if (!lower.startsWith(`${hrp}1`)) {
        return false;
    }
    let version: number;
    let program: Uint8Array;
    try {
        const decoded = bech32.decode(lower, 90);
        if (decoded.prefix !== hrp || decoded.words.length === 0) {
            return false;
        }
        version = decoded.words[0];
        if (version !== 0) {
            return false;
        }
        program = bech32.fromWords(decoded.words.slice(1));
        return program.length === 20 || program.length === 32;
    } catch {
        // not bech32: a witness version above 0 is bech32m
    }
    try {
        const decoded = bech32m.decode(lower, 90);
        if (decoded.prefix !== hrp || decoded.words.length === 0) {
            return false;
        }
        version = decoded.words[0];
        if (version < 1 || version > 16) {
            return false;
        }
        program = bech32m.fromWords(decoded.words.slice(1));
        return program.length >= 2 && program.length <= 40;
    } catch {
        return false;
    }
}

/** True when the string is a well-formed Bitcoin address of the network: legacy Base58Check, bech32 or bech32m. */
export function isBitcoinAddress(address: string, network: BitcoinNetwork): boolean {
    if (typeof address !== 'string' || address.length === 0 || address.length > 90) {
        return false;
    }
    const hrp = BITCOIN_HRP[network];
    const versions = BITCOIN_LEGACY_VERSIONS[network];
    if (!hrp || !versions) {
        return false;
    }
    if (address.toLowerCase().startsWith(`${hrp}1`)) {
        return isSegwitAddress(address, hrp);
    }
    try {
        const { version, payload } = base58checkDecodeWithVersion(address);
        return payload.length === 20 && versions.includes(version);
    } catch {
        return false;
    }
}
