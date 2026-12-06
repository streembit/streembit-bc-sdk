/**
 * Deterministic encoding.
 *
 * The bytes a wallet signs and hashes must be identical to the bytes the node signs and hashes.
 * Every function here defines those bytes; the node and every wallet use this module.
 *
 * The byte and text helpers (hex, Base32, Base64, UTF-8, concat, random bytes) exist once, in the crypto package
 * streembit-bc-crypto; they are passed on from here, so a caller of the SDK needs no other package for them.
 */

import { bytesToHex, bytesToUtf8 } from 'streembit-bc-crypto';

export { bytesToHex, hexToBytes, bytesToBase32, base32ToBytes, bytesToBase64, base64ToBytes, utf8ToBytes, bytesToUtf8, concat, randomBytes } from 'streembit-bc-crypto';

export interface EncodeJSONOptions {
    asString?: boolean;
    asHex?: boolean;
}

/** Canonical string to UTF-8 bytes: rejects BOM and NUL, NFC-normalizes, LF line endings. */
export function encodeDeterministic(input: string): Uint8Array {
    if (input.length > 0 && input.charCodeAt(0) === 0xfeff) {
        throw new Error('BOM not allowed');
    }
    if (input.indexOf('\0') !== -1) {
        throw new Error('Binary NULL not allowed');
    }
    let normalized = input.normalize('NFC');
    normalized = normalized.replace(/\r\n?/g, '\n');
    return new TextEncoder().encode(normalized);
}

/** Canonical UTF-8 bytes to string. */
export function decodeDeterministic(bytes: Uint8Array): string {
    const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    if (text.indexOf('\0') !== -1) {
        throw new Error('Binary NULL not allowed');
    }
    return text.normalize('NFC');
}

function bigIntReplacer(_key: string, value: unknown): unknown {
    if (typeof value === 'bigint') {
        return value.toString() + 'n';
    }
    return value;
}

function bigIntReviver(_key: string, value: unknown): unknown {
    if (typeof value === 'string' && /^\d+n$/.test(value)) {
        return BigInt(value.slice(0, -1));
    }
    return value;
}

function sortObjectKeys(obj: unknown): unknown {
    if (obj === null || obj === undefined) {
        return obj;
    }
    if (Array.isArray(obj)) {
        return obj.map(sortObjectKeys);
    }
    if (typeof obj === 'object') {
        const source = obj as Record<string, unknown>;
        const sorted: Record<string, unknown> = {};
        const keys = Object.keys(source).sort();
        for (const key of keys) {
            sorted[key] = sortObjectKeys(source[key]);
        }
        return sorted;
    }
    return obj;
}

/**
 * Deterministic JSON: keys sorted at every level, BigInt as "<digits>n", undefined dropped,
 * no whitespace. The signing preimage, the contract call data and the transaction salt are built with it.
 */
export function encodeDeterministicJSON(obj: unknown): Uint8Array;
export function encodeDeterministicJSON(obj: unknown, options: { asString: true } | { asHex: true }): string;
export function encodeDeterministicJSON(obj: unknown, options?: EncodeJSONOptions): Uint8Array | string {
    const sorted = sortObjectKeys(obj);
    const json = JSON.stringify(sorted, bigIntReplacer);
    const bytes = new TextEncoder().encode(json);
    if (options && options.asString) {
        return bytesToUtf8(bytes);
    }
    if (options && options.asHex) {
        return bytesToHex(bytes);
    }
    return bytes;
}

export function decodeDeterministicJSON<T = any>(data: Uint8Array): T {
    const json = new TextDecoder().decode(data);
    return JSON.parse(json, bigIntReviver) as T;
}

/** Unsigned 32-bit integer as 4 little-endian bytes; the chain id in the creator signature preimage. */
export function encodeU32LE(value: number): Uint8Array<ArrayBuffer> {
    if (!Number.isInteger(value) || value < 0 || value > 0xFFFFFFFF) {
        throw new Error('Value must be valid u32 (0 to 4294967295)');
    }
    const buf = new Uint8Array(4);
    new DataView(buf.buffer).setUint32(0, value >>> 0, true);
    return buf;
}

/** Unsigned 64-bit integer as 8 little-endian bytes; the timestamp in the creator signature preimage. */
export function encodeU64LE(value: bigint): Uint8Array<ArrayBuffer> {
    if (value < BigInt(0) || value > BigInt('0xFFFFFFFFFFFFFFFF')) {
        throw new Error('Value must be valid u64');
    }
    const buf = new Uint8Array(8);
    new DataView(buf.buffer).setBigUint64(0, value, true);
    return buf;
}
