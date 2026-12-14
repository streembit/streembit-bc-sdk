/**
 * The encrypted wallet file, wallet.json version 1.
 *
 * Layout (WalletData): { version: 1, encrypted, salt, iv, authTag (base64), network, scheme, createdAt,
 *   kdf: "scrypt", kdfParams: { N, r, p, dkLen }, metadata }
 * The encrypted payload is the UTF-8 JSON {"mnemonic": "..."}, a BIP39 mnemonic of 24 words.
 * Scheme: the signature scheme of the wallet's keys, written when the file is created and never changed. Every
 * address of the wallet is derived with it, so every client that opens the file derives the same keys and
 * addresses from the same phrase. A recovery phrase carries no scheme: a wallet restored from its phrase gets
 * walletSchemeOf(network), the scheme of a new wallet of its network, unless the scheme of the wallet is given. A file without a scheme is refused.
 * Network: the network the wallet belongs to, one of NETWORKS of streembit-bc-types, given when the file is created.
 * It decides which schemes a new wallet may have: the protocol version of the network (NETWORK_VERSION) and the
 * schemes that version accepts (CHAIN_SCHEMES). A file is not created with any other scheme, because a key of
 * such a scheme could sign nothing on that network.
 * Key derivation: scrypt (RFC 7914) with the stored parameters; the 32-byte output is the AES key.
 * Password: checked and derived from in its Unicode NFC form, so the same visible password opens the file
 * whether its accented letters were typed or pasted precomposed or as a letter and a combining mark.
 * Cipher: AES-256-GCM, 16-byte IV, 16-byte tag.
 *
 * scrypt runs through @noble/hashes (pure JavaScript, audited) and AES-GCM through Web Crypto, in Node,
 * in the browser and in NW.js. The parameters are read from the file, so a file written with one
 * parameter set opens with any client. The derivation yields to the event loop while it runs, so a page
 * stays responsive; it takes a few hundred milliseconds at the default cost.
 */

import { scryptAsync } from '@noble/hashes/scrypt.js';
import { CHAIN_SCHEMES, NETWORK_VERSION } from 'streembit-bc-types';
import type { SignatureScheme, NetworkName } from 'streembit-bc-types';
import { bytesToBase64, base64ToBytes, utf8ToBytes, bytesToUtf8, randomBytes } from './encoding';
import { validateMnemonic, normalizeMnemonic } from './keys';
import { isSchemeImplemented } from './signing';
import { isSchemeAccepted, isNetworkName, unknownNetworkText } from './versioned';
import type { WalletMetadata } from './metadata';

export const WALLET_VERSION = 1;
export const WALLET_KDF = 'scrypt';

/**
 * The signature scheme of a new wallet of the network, and of a wallet restored from its phrase when no scheme is
 * given: the first scheme the protocol version of the network accepts, CHAIN_SCHEMES and NETWORK_VERSION of
 * streembit-bc-types. A client derives the keys of a wallet it is about to create with it. Throws for a name that
 * is not one of NETWORKS.
 */
export function walletSchemeOf(network: NetworkName): SignatureScheme {
    if (!isNetworkName(network)) {
        throw new Error(unknownNetworkText(network));
    }
    const accepted = CHAIN_SCHEMES[NETWORK_VERSION[network]];
    if (!Array.isArray(accepted) || accepted.length === 0) {
        throw new Error(`The protocol version ${NETWORK_VERSION[network]} of ${network} accepts no signature scheme`);
    }
    return accepted[0];
}

const SALT_LENGTH = 32;
const IV_LENGTH = 16;
const TAG_LENGTH_BYTES = 16;
const KEY_LENGTH = 32;
const MAX_N = 2 ** 22;

export interface ScryptParams {
    /** CPU and memory cost, a power of two; memory is 128 * r * N bytes */
    N: number;
    /** block size */
    r: number;
    /** parallelism; JavaScript derives the lanes one after another, so it adds time, not strength */
    p: number;
    /** output length in bytes, 32 */
    dkLen: number;
}

/** The sealed payload as stored in the file. */
export interface EncryptedPayload {
    encrypted: string;
    salt: string;
    iv: string;
    authTag: string;
    kdf: typeof WALLET_KDF;
    kdfParams: ScryptParams;
}

/** wallet.json version 1. */
export interface WalletData extends EncryptedPayload {
    version: number;
    network: string;
    /** the signature scheme of the wallet's keys: every address of the wallet is derived with it */
    scheme: SignatureScheme;
    createdAt: string;
    metadata: WalletMetadata;
}

export interface WalletFileOptions {
    /** the network the wallet belongs to; its protocol version decides which schemes the wallet may have */
    network: NetworkName;
    /** the signature scheme of the wallet's keys; walletSchemeOf(network) when left out. One the protocol version of the network accepts */
    scheme?: SignatureScheme;
    kdfParams?: ScryptParams;
    metadata?: WalletMetadata;
}

export interface PasswordValidation {
    isValid: boolean;
    error?: string;
}

/** N=2^17, r=8, p=1: 128 MiB, the OWASP minimum for scrypt; about 0.3 s on a desktop CPU. */
export const DEFAULT_SCRYPT_PARAMS: Readonly<ScryptParams> = Object.freeze({
    N: 2 ** 17,
    r: 8,
    p: 1,
    dkLen: KEY_LENGTH
});

export const PASSWORD_MIN_LENGTH = 12;
const PASSWORD_REGEX = /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&#^()_+=\-{}[\]|\\:;"'<>,.\/~`])/;

/** The password as it is checked and derived from: its Unicode NFC form. */
function normalizePassword(password: string): string {
    return password.normalize('NFC');
}

/** Minimum 12 characters with a lowercase letter, an uppercase letter, a digit and a special character, counted in the NFC form. */
export function validatePassword(password: string): PasswordValidation {
    if (!password) {
        return { isValid: false, error: 'Password is required' };
    }
    const text = normalizePassword(password);
    if (text.length < PASSWORD_MIN_LENGTH) {
        return { isValid: false, error: `Password must be at least ${PASSWORD_MIN_LENGTH} characters` };
    }
    if (!PASSWORD_REGEX.test(text)) {
        const missing: string[] = [];
        if (!/[a-z]/.test(text)) missing.push('lowercase letter');
        if (!/[A-Z]/.test(text)) missing.push('uppercase letter');
        if (!/\d/.test(text)) missing.push('number');
        if (!/[@$!%*?&#^()_+=\-{}[\]|\\:;"'<>,.\/~`]/.test(text)) missing.push('special character');
        return { isValid: false, error: `Password must contain at least one ${missing.join(', ')}` };
    }
    return { isValid: true };
}

function validateScryptParams(params: ScryptParams): void {
    if (!params || !Number.isInteger(params.N) || params.N < 2 || params.N > MAX_N || (params.N & (params.N - 1)) !== 0) {
        throw new Error(`scrypt N must be a power of two between 2 and ${MAX_N}`);
    }
    if (!Number.isInteger(params.r) || params.r < 1 || !Number.isInteger(params.p) || params.p < 1) {
        throw new Error('scrypt r and p must be positive integers');
    }
    if (params.dkLen !== KEY_LENGTH) {
        throw new Error(`scrypt dkLen must be ${KEY_LENGTH}`);
    }
}

/** The AES-256 key: scrypt of the UTF-8 bytes of the password's NFC form and the salt, with the given parameters. */
export async function deriveKey(password: string, salt: Uint8Array, params: ScryptParams): Promise<Uint8Array<ArrayBuffer>> {
    validateScryptParams(params);
    const key = await scryptAsync(utf8ToBytes(normalizePassword(password)), salt, { N: params.N, r: params.r, p: params.p, dkLen: params.dkLen, maxmem: 128 * params.r * (params.N + params.p + 1) + 1024 });
    return new Uint8Array(key);
}

/** Encrypt a string with a password. */
export async function aesEncryptScrypt(data: string, password: string, params: Readonly<ScryptParams> = DEFAULT_SCRYPT_PARAMS): Promise<EncryptedPayload> {
    const salt = randomBytes(SALT_LENGTH);
    const iv = randomBytes(IV_LENGTH);
    const keyBytes = await deriveKey(password, salt, params);
    const key = await globalThis.crypto.subtle.importKey('raw', keyBytes, 'AES-GCM', false, ['encrypt']);
    const sealed = new Uint8Array(await globalThis.crypto.subtle.encrypt(
        { name: 'AES-GCM', iv, tagLength: TAG_LENGTH_BYTES * 8 },
        key,
        utf8ToBytes(data)
    ));
    const ciphertext = sealed.slice(0, sealed.length - TAG_LENGTH_BYTES);
    const authTag = sealed.slice(sealed.length - TAG_LENGTH_BYTES);
    return {
        encrypted: bytesToBase64(ciphertext),
        salt: bytesToBase64(salt),
        iv: bytesToBase64(iv),
        authTag: bytesToBase64(authTag),
        kdf: WALLET_KDF,
        kdfParams: { ...params }
    };
}

/** Decrypt a payload produced by aesEncryptScrypt with any parameter set. */
export async function aesDecryptScrypt(encryptedData: EncryptedPayload, password: string): Promise<string> {
    if (encryptedData.kdf !== WALLET_KDF) {
        throw new Error(`Unsupported key derivation: ${encryptedData.kdf}`);
    }
    const ciphertext = base64ToBytes(encryptedData.encrypted);
    const salt = base64ToBytes(encryptedData.salt);
    const iv = base64ToBytes(encryptedData.iv);
    const authTag = base64ToBytes(encryptedData.authTag);
    const keyBytes = await deriveKey(password, salt, encryptedData.kdfParams);
    const key = await globalThis.crypto.subtle.importKey('raw', keyBytes, 'AES-GCM', false, ['decrypt']);
    const sealed = new Uint8Array(ciphertext.length + authTag.length);
    sealed.set(ciphertext);
    sealed.set(authTag, ciphertext.length);
    let plain: ArrayBuffer;
    try {
        plain = await globalThis.crypto.subtle.decrypt({ name: 'AES-GCM', iv, tagLength: TAG_LENGTH_BYTES * 8 }, key, sealed);
    } catch {
        throw new Error('Decryption failed: wrong password or corrupted wallet file');
    }
    return bytesToUtf8(new Uint8Array(plain));
}

/** Throws unless the value is the name of a scheme a wallet's keys can be derived with here */
function requireWalletScheme(scheme: unknown): asserts scheme is SignatureScheme {
    if (typeof scheme !== 'string' || scheme.length === 0) {
        throw new Error('Wallet file does not contain a signature scheme');
    }
    if (!isSchemeImplemented(scheme as SignatureScheme)) {
        throw new Error(`The signature scheme "${scheme}" of the wallet is not implemented`);
    }
}

/** Throws unless the protocol version of the network accepts the scheme: NETWORK_VERSION and CHAIN_SCHEMES of streembit-bc-types */
function requireAcceptedScheme(scheme: SignatureScheme, network: unknown): void {
    if (!isNetworkName(network)) {
        throw new Error(unknownNetworkText(network));
    }
    const version = NETWORK_VERSION[network];
    if (!isSchemeAccepted(scheme, version)) {
        throw new Error(`The signature scheme "${scheme}" of the wallet is not accepted on ${network}, protocol version ${version}`);
    }
}

/**
 * Build a wallet.json document from a mnemonic, for a new wallet and for one restored from its phrase; the phrase
 * is validated and stored in its canonical form. The file records the scheme of the wallet's keys: options.scheme,
 * or walletSchemeOf(options.network) when none is given. The scheme has to be one the protocol version of options.network
 * accepts; a file is not created with any other, nor for a network that is not one of NETWORKS.
 */
export async function createWalletFile(mnemonic: string, password: string, options: WalletFileOptions): Promise<WalletData> {
    if (!validateMnemonic(mnemonic)) {
        throw new Error('Invalid mnemonic phrase');
    }
    if (!options || !isNetworkName(options.network)) {
        throw new Error(unknownNetworkText(options?.network));
    }
    const scheme: unknown = options.scheme ?? walletSchemeOf(options.network);
    requireWalletScheme(scheme);
    requireAcceptedScheme(scheme, options.network);
    const validation = validatePassword(password);
    if (!validation.isValid) {
        throw new Error(validation.error);
    }
    const enc = await aesEncryptScrypt(JSON.stringify({ mnemonic: normalizeMnemonic(mnemonic) }), password, options.kdfParams ?? DEFAULT_SCRYPT_PARAMS);
    return {
        version: WALLET_VERSION,
        encrypted: enc.encrypted,
        salt: enc.salt,
        iv: enc.iv,
        authTag: enc.authTag,
        kdf: enc.kdf,
        kdfParams: enc.kdfParams,
        network: options.network,
        scheme,
        createdAt: new Date().toISOString(),
        metadata: { ...(options.metadata ?? {}), kind: 'mnemonic' }
    };
}

/** Decrypt a wallet.json document and return its payload object. */
async function openPayload(walletData: WalletData, password: string): Promise<Record<string, unknown>> {
    const validation = validatePassword(password);
    if (!validation.isValid) {
        throw new Error(validation.error);
    }
    if (!walletData || walletData.version !== WALLET_VERSION) {
        throw new Error(`Unsupported wallet version: ${walletData && walletData.version}`);
    }
    requireWalletScheme(walletData.scheme);
    const decrypted = await aesDecryptScrypt(walletData, password);
    const payload = JSON.parse(decrypted) as unknown;
    if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
        throw new Error('Wallet file payload is not an object');
    }
    return payload as Record<string, unknown>;
}

/** Open a wallet.json document and return the mnemonic. The scheme of the wallet's keys is the scheme field of the document. */
export async function openWalletFile(walletData: WalletData, password: string): Promise<string> {
    const { mnemonic } = await openPayload(walletData, password);
    if (typeof mnemonic !== 'string' || !mnemonic) {
        throw new Error('Wallet file does not contain a mnemonic');
    }
    if (!validateMnemonic(mnemonic)) {
        throw new Error('Invalid mnemonic phrase');
    }
    return mnemonic;
}

/** Re-encrypt a wallet file under a new password, keeping network, scheme, createdAt and metadata. */
export async function changeWalletPassword(walletData: WalletData, currentPassword: string, newPassword: string, kdfParams: Readonly<ScryptParams> = DEFAULT_SCRYPT_PARAMS): Promise<WalletData> {
    const validation = validatePassword(newPassword);
    if (!validation.isValid) {
        throw new Error(validation.error);
    }
    const payload = await openPayload(walletData, currentPassword);
    if (typeof payload.mnemonic !== 'string' || !payload.mnemonic) {
        throw new Error('Wallet file does not contain a mnemonic');
    }
    if (!validateMnemonic(payload.mnemonic)) {
        throw new Error('Invalid mnemonic phrase');
    }
    const enc = await aesEncryptScrypt(JSON.stringify({ mnemonic: payload.mnemonic }), newPassword, kdfParams);
    return { ...walletData, encrypted: enc.encrypted, salt: enc.salt, iv: enc.iv, authTag: enc.authTag, kdf: enc.kdf, kdfParams: enc.kdfParams };
}
