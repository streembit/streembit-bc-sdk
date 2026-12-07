/**
 * Base58 and Base58Check encoding for Streembit addresses (BigInt arithmetic, Bitcoin alphabet).
 */

import { doubleHash256 } from './hashing';

const ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const BASE = BigInt(ALPHABET.length);

const alphabetMap = new Map<string, number>();
for (let i = 0; i < ALPHABET.length; i++) {
    alphabetMap.set(ALPHABET[i], i);
}

export function base58Encode(data: Uint8Array): string {
    if (data.length === 0) return '';

    let num = BigInt(0);
    for (let i = 0; i < data.length; i++) {
        num = num * BigInt(256) + BigInt(data[i]);
    }

    let encoded = '';
    while (num > BigInt(0)) {
        const remainder = num % BASE;
        num = num / BASE;
        encoded = ALPHABET[Number(remainder)] + encoded;
    }

    for (let i = 0; i < data.length; i++) {
        if (data[i] === 0) {
            encoded = '1' + encoded;
        } else {
            break;
        }
    }

    return encoded;
}

export function base58Decode(str: string): Uint8Array {
    if (str.length === 0) return new Uint8Array(0);

    let num = BigInt(0);
    for (const char of str) {
        const value = alphabetMap.get(char);
        if (value === undefined) {
            throw new Error(`Invalid Base58 character: ${char}`);
        }
        num = num * BASE + BigInt(value);
    }

    const bytes: number[] = [];
    while (num > BigInt(0)) {
        bytes.unshift(Number(num % BigInt(256)));
        num = num / BigInt(256);
    }

    for (const char of str) {
        if (char === '1') {
            bytes.unshift(0);
        } else {
            break;
        }
    }

    return new Uint8Array(bytes);
}

/** The version as versionLength bytes, the first byte high. */
function versionBytes(version: number, versionLength: 1 | 2): Uint8Array {
    if (versionLength !== 1 && versionLength !== 2) {
        throw new Error('Version length must be 1 or 2 bytes');
    }
    if (!Number.isInteger(version) || version < 0 || version >= 256 ** versionLength) {
        throw new Error(`Version must fit ${versionLength} byte(s)`);
    }
    return versionLength === 1 ? new Uint8Array([version]) : new Uint8Array([version >>> 8, version & 0xff]);
}

/**
 * [version][payload][4-byte checksum] to Base58. The version is one byte, or two bytes with versionLength 2:
 * a Streembit address has two version bytes, a Bitcoin address has one.
 */
export function base58checkEncode(version: number, payload: Uint8Array, versionLength: 1 | 2 = 1): string {
    const prefix = versionBytes(version, versionLength);
    const data = new Uint8Array(prefix.length + payload.length);
    data.set(prefix);
    data.set(payload, prefix.length);

    const checksum = doubleHash256(data).slice(0, 4);

    const fullData = new Uint8Array(data.length + 4);
    fullData.set(data);
    fullData.set(checksum, data.length);

    return base58Encode(fullData);
}

/** Verifies the checksum and returns the payload without the version byte or, with versionLength 2, the two version bytes. */
export function base58checkDecode(str: string, versionLength: 1 | 2 = 1): Uint8Array {
    return base58checkDecodeWithVersion(str, versionLength).payload;
}

export function base58checkDecodeWithVersion(str: string, versionLength: 1 | 2 = 1): { version: number; payload: Uint8Array } {
    if (versionLength !== 1 && versionLength !== 2) {
        throw new Error('Version length must be 1 or 2 bytes');
    }
    const data = base58Decode(str);

    if (data.length < versionLength + 4) {
        throw new Error('Invalid Base58Check string: too short');
    }

    const version = versionLength === 1 ? data[0] : (data[0] << 8) | data[1];
    const payload = data.slice(versionLength, -4);
    const checksum = data.slice(-4);

    const toHash = data.slice(0, -4);
    const expectedChecksum = doubleHash256(toHash).slice(0, 4);

    for (let i = 0; i < 4; i++) {
        if (checksum[i] !== expectedChecksum[i]) {
            throw new Error('Invalid Base58Check checksum');
        }
    }

    return { version, payload };
}
