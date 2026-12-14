/**
 * npm run vectors
 *
 * Writes tests/wallet-vectors.json: the values the wallet core must reproduce byte for byte, for the signature
 * schemes secp256k1, ed25519 and ed25519+ml-dsa-65, and the creator approvals of tests/block-vectors.json. Everything that has an implementation outside this package and outside the crypto
 * package is produced by that implementation, not by src/: the keys by bip39, bip32 and tiny-secp256k1; the ECDSA
 * signatures by tiny-secp256k1, which emits low-S; SHA-256 and RIPEMD-160 by node:crypto (OpenSSL); Blake2b by blakejs; Base32 and the key strings by the code written out below. Only the deterministic
 * JSON and the Base58Check encoding, which exist nowhere else, come from src/.
 *
 * ed25519, the scheme of a new wallet: the secret of an address is derived by SLIP-0010, written out below on
 * the HMAC-SHA512 of node:crypto (the crypto package derives with @noble/hashes); the public key and the signature
 * are made by @noble/curves (the crypto package makes both with node:crypto). An ed25519 signature is
 * deterministic, so the vectors hold the signature and the transaction id of a signed transfer, and the tests
 * compare them as they are.
 *
 * ed25519+ml-dsa-65, the scheme protocol version 1 accepts and so the scheme of a new wallet: a key has two parts.
 * The Ed25519 part is the ed25519 key above, at the same path. The ML-DSA-65 part: its 32-byte seed is the private
 * key of the BIP32 node at m/44'/<coin type>'/<account>'/1'/<index>', derived by bip32 and tiny-secp256k1, and its
 * public key and signature are made by @noble/post-quantum (the crypto package makes both with node:crypto). The
 * secret and the key strings hold the two parts as fields, written out below. An ML-DSA signature is hedged, two
 * signatures of the same data differ, so the vectors hold a signature made here that the SDK must verify, and the
 * tests verify a signature of the SDK with the implementations used here. Both parts sign with the context
 * "streembit"; Ed25519 takes none.
 *
 * tests/block-vectors.json: the cases of the file keep their transactions' amounts, timestamps and placeholder
 * signatures. This script writes everything that follows from them and from the chain id: the chain id of the
 * header and of each transaction, the transaction ids, the verdicts of the attestation, the creator signature
 * preimage, its hash and the block hash, each written out below without the SDK's block code, and the creator's
 * key and approval: an ed25519+ml-dsa-65 signature over the preimage hash, made as above. The transaction
 * signatures and the attestation key and signature of those blocks are placeholders.
 *
 * The chain id of every vector is CHAIN_ID.DEVNET_1 of streembit-bc-types; no chain id is written here as a number.
 *
 * The mnemonic and keys below are public test values. Never use them for anything but tests.
 *
 *   npx tsx scripts/vectors.ts [output path]
 */

import * as fs from 'node:fs';
import * as path from 'node:path';
import { createHash, createHmac, createCipheriv, randomBytes, scryptSync } from 'node:crypto';
import * as blake from 'blakejs';
import { ed25519 } from '@noble/curves/ed25519.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { mnemonicToSeedSync } from 'bip39';
import { BIP32Factory } from 'bip32';
import * as ecc from 'tiny-secp256k1';
import { ADDRESS_PREFIX_USER, ADDRESS_PREFIX_CONTRACT, AssetId, CHAIN_ID, ContractLocation, SBRIT_FEE_AMOUNT, TxType } from 'streembit-bc-types';
import type { Transaction, ContractCallTransaction, TransactionSignature, TxSignParam } from 'streembit-bc-types';

import { encodeDeterministicJSON, base58checkEncode, serializeForSigning, STREEMBIT_COIN_TYPE, WALLET_KDF } from '../src';

const TEST_MNEMONIC = `${'abandon '.repeat(23)}art`;
const REFUSED_MNEMONIC = `${'abandon '.repeat(11)}about`;
const TEST_PASSWORD = 'Wallet-Vectors#2026';
/** The chain of the vectors: the first chain of devnet */
const CHAIN = CHAIN_ID.DEVNET_1;
const VERSION = 1;
const SCHEME = 'secp256k1';
const ED25519 = 'ed25519';
const HYBRID = 'ed25519+ml-dsa-65';
/** The context every signature is made with; a scheme that takes none ignores it */
const CONTEXT = Buffer.from('streembit', 'utf8');
const BLOCK_VECTORS_PATH = path.join('tests', 'block-vectors.json');
const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

interface Account {
    account: number;
    index: number;
    path: string;
    /** the private key and the compressed public key in hex, for reference */
    privateKeyHex: string;
    publicKeyHex: string;
    /** the key pair as the SDK holds it */
    key: TxSignParam;
    address: string;
    /** the key strings a person handles */
    publicKeyString: string;
    secretString: string;
}

const sha256 = (data: Uint8Array): Buffer => createHash('sha256').update(data).digest();
const ripemd160 = (data: Buffer): Buffer => createHash('ripemd160').update(data).digest();
const hash160 = (data: Buffer): Buffer => ripemd160(sha256(data));
const blake2b256 = (data: Buffer): Buffer => Buffer.from(blake.blake2b(data, undefined, 32));
const hex = (bytes: Uint8Array): string => Buffer.from(bytes).toString('hex');

/** Base32 of RFC 4648 in upper case, without padding */
function b32(bytes: Uint8Array): string {
    let bits = '';
    for (const byte of bytes) bits += byte.toString(2).padStart(8, '0');
    let out = '';
    for (let i = 0; i < bits.length; i += 5) out += BASE32[parseInt(bits.slice(i, i + 5).padEnd(5, '0'), 2)];
    return out;
}

/** The key string: kind (1) | format version (1) | scheme name length (1) | scheme name | key length (2, big-endian) | key bytes | checksum (4) */
function keyString(kind: number, keyBytes: Uint8Array, scheme: string = SCHEME): string {
    const fields = Buffer.concat([Buffer.from([kind, 1, scheme.length]), Buffer.from(scheme, 'ascii'), Buffer.from([keyBytes.length >>> 8, keyBytes.length & 0xff]), keyBytes]);
    return b32(Buffer.concat([fields, sha256(sha256(fields)).subarray(0, 4)]));
}

/** Blake2b-256("SB-ADDR" || len(scheme) || scheme || public key bytes) under the two user version bytes. */
function userAddress(publicKey: Uint8Array, scheme: string = SCHEME): string {
    const preimage = Buffer.concat([Buffer.from('SB-ADDR', 'utf8'), Buffer.from([scheme.length]), Buffer.from(scheme, 'utf8'), publicKey]);
    return base58checkEncode(ADDRESS_PREFIX_USER, blake2b256(preimage), 2);
}

/**
 * SLIP-0010 for ed25519: the 32-byte private key of the node at a path whose every index is hardened.
 * I = HMAC-SHA512("ed25519 seed", seed); for each index, I = HMAC-SHA512(right half of I, 0x00 || left half of I || index + 2^31 as 4 bytes big-endian).
 */
function slip10Ed25519(seed: Buffer, indexes: number[]): Buffer {
    let node = createHmac('sha512', 'ed25519 seed').update(seed).digest();
    for (const index of indexes) {
        const data = Buffer.alloc(37);
        node.copy(data, 1, 0, 32);
        data.writeUInt32BE(index + 0x80000000, 33);
        node = createHmac('sha512', node.subarray(32)).update(data).digest();
    }
    return Buffer.from(node.subarray(0, 32));
}

/** The ed25519 account at m/44'/<coin type>'/<account>'/0'/<index>': the derived 32 bytes are the RFC 8032 seed, the secret of the key. */
function deriveEd25519Account(seed: Buffer, accountIndex: number, addressIndex: number): Account {
    const derivationPath = `m/44'/${STREEMBIT_COIN_TYPE}'/${accountIndex}'/0'/${addressIndex}'`;
    const secret = slip10Ed25519(seed, [44, STREEMBIT_COIN_TYPE, accountIndex, 0, addressIndex]);
    const publicKey = ed25519.getPublicKey(secret);
    return {
        account: accountIndex,
        index: addressIndex,
        path: derivationPath,
        privateKeyHex: hex(secret),
        publicKeyHex: hex(publicKey),
        key: { keysecret: b32(secret), keysource: 'key', publickey: [b32(publicKey)], scheme: ED25519 },
        address: userAddress(publicKey, ED25519),
        publicKeyString: keyString(0x78, publicKey, ED25519),
        secretString: keyString(0x90, secret, ED25519)
    };
}

/** @noble/curves Ed25519 (RFC 8032, pure) over the data as it is, in Base32. */
function ed25519Sign(dataHex: string, secretHex: string): string {
    return b32(ed25519.sign(Buffer.from(dataHex, 'hex'), Buffer.from(secretHex, 'hex')));
}

/** An account of the scheme ed25519+ml-dsa-65: the two parts of its key, each with its path, and the key as the SDK holds it */
interface HybridAccount {
    account: number;
    index: number;
    /** the path of the Ed25519 part, then of the ML-DSA-65 part */
    paths: [string, string];
    ed25519SeedHex: string;
    ed25519PublicKeyHex: string;
    mldsaSeedHex: string;
    /** Blake2b-256 of the 1,952 bytes of the ML-DSA-65 public key */
    mldsaPublicKeyHash: string;
    key: TxSignParam;
    address: string;
    publicKeyString: string;
    secretString: string;
}

/** Entries as fields: their count (1 byte), then each entry with its length (2 bytes, big-endian). The secret of a hybrid scheme and the body of its key strings. */
function entryFields(entries: Uint8Array[]): Buffer {
    return Buffer.concat([Buffer.from([entries.length]), ...entries.flatMap(entry => [Buffer.from([entry.length >>> 8, entry.length & 0xff]), Buffer.from(entry)])]);
}

/** The key string of a hybrid scheme, format version 2: kind (1) | format version (1) | scheme name length (1) | scheme name | the entries as fields | checksum (4) */
function entriesKeyString(kind: number, entries: Uint8Array[], scheme: string): string {
    const fields = Buffer.concat([Buffer.from([kind, 2, scheme.length]), Buffer.from(scheme, 'ascii'), entryFields(entries)]);
    return b32(Buffer.concat([fields, sha256(sha256(fields)).subarray(0, 4)]));
}

/**
 * The ed25519+ml-dsa-65 account: the Ed25519 seed by SLIP-0010 at m/44'/<coin type>'/<account>'/0'/<index>', the
 * ML-DSA-65 seed the BIP32 private key at m/44'/<coin type>'/<account>'/1'/<index>'. The public key has the two
 * keys as its entries, Ed25519 first; the address is hashed from the two keys joined in that order.
 */
function deriveHybridAccount(seed: Buffer, accountIndex: number, addressIndex: number): HybridAccount {
    const ed25519Path = `m/44'/${STREEMBIT_COIN_TYPE}'/${accountIndex}'/0'/${addressIndex}'`;
    const mldsaPath = `m/44'/${STREEMBIT_COIN_TYPE}'/${accountIndex}'/1'/${addressIndex}'`;
    const ed25519Seed = slip10Ed25519(seed, [44, STREEMBIT_COIN_TYPE, accountIndex, 0, addressIndex]);
    const ed25519PublicKey = ed25519.getPublicKey(ed25519Seed);
    const node = BIP32Factory(ecc).fromSeed(seed).derivePath(mldsaPath);
    if (!node.privateKey) throw new Error(`[vectors] No private key at ${mldsaPath}`);
    const mldsaSeed = Buffer.from(node.privateKey);
    const mldsaPublicKey = ml_dsa65.keygen(mldsaSeed).publicKey;
    return {
        account: accountIndex,
        index: addressIndex,
        paths: [ed25519Path, mldsaPath],
        ed25519SeedHex: hex(ed25519Seed),
        ed25519PublicKeyHex: hex(ed25519PublicKey),
        mldsaSeedHex: hex(mldsaSeed),
        mldsaPublicKeyHash: blake2b256(Buffer.from(mldsaPublicKey)).toString('hex'),
        key: { keysecret: b32(entryFields([ed25519Seed, mldsaSeed])), keysource: 'key', publickey: [b32(ed25519PublicKey), b32(mldsaPublicKey)], scheme: HYBRID },
        address: userAddress(Buffer.concat([ed25519PublicKey, mldsaPublicKey]), HYBRID),
        publicKeyString: entriesKeyString(0x78, [ed25519PublicKey, mldsaPublicKey], HYBRID),
        secretString: entriesKeyString(0x90, [ed25519Seed, mldsaSeed], HYBRID)
    };
}

/** The two signatures of the hybrid over the data as it is, in Base32: Ed25519 by @noble/curves, ML-DSA-65 by @noble/post-quantum with the context. */
function hybridSign(dataHex: string, account: HybridAccount): string[] {
    const data = Buffer.from(dataHex, 'hex');
    const secretKey = ml_dsa65.keygen(Buffer.from(account.mldsaSeedHex, 'hex')).secretKey;
    return [b32(ed25519.sign(data, Buffer.from(account.ed25519SeedHex, 'hex'))), b32(ml_dsa65.sign(data, secretKey, { context: CONTEXT }))];
}

function deriveAccount(seed: Buffer, accountIndex: number, addressIndex: number): Account {
    const derivationPath = `m/44'/${STREEMBIT_COIN_TYPE}'/${accountIndex}'/0/${addressIndex}`;
    const node = BIP32Factory(ecc).fromSeed(seed).derivePath(derivationPath);
    if (!node.privateKey) throw new Error(`[vectors] No private key at ${derivationPath}`);
    return {
        account: accountIndex,
        index: addressIndex,
        path: derivationPath,
        privateKeyHex: hex(node.privateKey),
        publicKeyHex: hex(node.publicKey),
        key: { keysecret: b32(node.privateKey), keysource: 'key', publickey: [b32(node.publicKey)], scheme: SCHEME },
        address: userAddress(node.publicKey),
        publicKeyString: keyString(0x78, node.publicKey),
        secretString: keyString(0x90, node.privateKey)
    };
}

/** Blake2b-256("SB-CID" || chainId LE || cid32) under the two contract version bytes. */
function contractAddress(chainId: number, cid: Buffer): string {
    const chainIdLE = Buffer.alloc(4);
    chainIdLE.writeUInt32LE(chainId, 0);
    return base58checkEncode(ADDRESS_PREFIX_CONTRACT, blake2b256(Buffer.concat([Buffer.from('SB-CID', 'utf8'), chainIdLE, cid])), 2);
}

/** Blake2b-256(file path || deployer public key bytes || chainId BE) under the two contract version bytes. */
function deployedContractAddress(filePath: string, deployer: Account, chainId: number): string {
    const chainIdBE = Buffer.alloc(4);
    chainIdBE.writeUInt32BE(chainId, 0);
    return base58checkEncode(ADDRESS_PREFIX_CONTRACT, blake2b256(Buffer.concat([Buffer.from(filePath, 'utf8'), Buffer.from(deployer.publicKeyHex, 'hex'), chainIdBE])), 2);
}

/** One DER integer: minimal, with a leading zero byte when the high bit is set. */
function derInteger(value: Uint8Array): Buffer {
    let start = 0;
    while (start < value.length - 1 && value[start] === 0) start++;
    const trimmed = Buffer.from(value.subarray(start));
    const body = trimmed[0] & 0x80 ? Buffer.concat([Buffer.from([0]), trimmed]) : trimmed;
    return Buffer.concat([Buffer.from([0x02, body.length]), body]);
}

/** tiny-secp256k1 ECDSA over SHA-256 of the data (low-S), DER, in Base32. */
function ecdsaSign(dataHex: string, privateKeyHex: string): string {
    const compact = ecc.sign(sha256(Buffer.from(dataHex, 'hex')), Buffer.from(privateKeyHex, 'hex'));
    const body = Buffer.concat([derInteger(compact.subarray(0, 32)), derInteger(compact.subarray(32, 64))]);
    return b32(Buffer.concat([Buffer.from([0x30, body.length]), body]));
}

/** The signature envelope of an account over the data, made with the scheme of the account's key; its fields in the order keysource, publickey, scheme, signature, signaturesource. */
function envelope(dataHex: string, account: Account | HybridAccount): TransactionSignature {
    if ('mldsaSeedHex' in account) {
        return { keysource: 'key', publickey: account.key.publickey, scheme: account.key.scheme, signature: hybridSign(dataHex, account), signaturesource: 'signature' };
    }
    const signature = account.key.scheme === ED25519 ? ed25519Sign(dataHex, account.privateKeyHex) : ecdsaSign(dataHex, account.privateKeyHex);
    return { keysource: 'key', publickey: account.key.publickey, scheme: account.key.scheme, signature: [signature], signaturesource: 'signature' };
}

/** Blake2b-256 over chainId || timestamp || payload || JSON(signature) || salt || sequence. */
function txid(tx: Transaction): string {
    const payload: Record<string, unknown> = { version: tx.version, chainid: tx.chainId, type: tx.type, from: tx.from, to: tx.to, amount: tx.amount, asset: tx.asset };
    if (tx.type === TxType.CONTRACT_CALL) {
        payload.method = (tx as ContractCallTransaction).method;
        payload.data = (tx as ContractCallTransaction).data;
    }
    const image = Buffer.concat([
        Buffer.from(String(tx.chainId)),
        Buffer.from(String(tx.timestamp)),
        Buffer.from(JSON.stringify(payload, Object.keys(payload).sort())),
        Buffer.from(JSON.stringify(tx.signature)),
        Buffer.from(tx.salt),
        Buffer.from(String(tx.sequence))
    ]);
    return blake2b256(image).toString('hex');
}

function createSalt(saltData: string): string {
    return blake2b256(Buffer.from(encodeDeterministicJSON(saltData))).toString('hex').substring(0, 32);
}

function signedTransaction(tx: Transaction, signer: Account | HybridAccount): { tx: Transaction; preimageHex: string; txid: string } {
    const preimageHex = serializeForSigning(tx);
    tx.signature = [envelope(preimageHex, signer)];
    return { tx, preimageHex, txid: txid(tx) };
}

/** A second signer's detached signature over the same preimage, and the pending-store id of the unsigned call. */
function cosigned(call: { tx: Transaction; preimageHex: string; txid: string }, cosigner: Account | HybridAccount): { tx: Transaction; preimageHex: string; txid: string; cosignature: TransactionSignature; pendingTxId: string } {
    return {
        ...call,
        cosignature: envelope(call.preimageHex, cosigner),
        pendingTxId: blake2b256(Buffer.from(call.preimageHex, 'hex')).toString('hex')
    };
}

/** JSON with the keys sorted at every level and no whitespace: the deterministic JSON of the chain, written out here */
function sortedJson(value: unknown): string {
    if (Array.isArray(value)) {
        return `[${value.map(item => sortedJson(item)).join(',')}]`;
    }
    if (value !== null && typeof value === 'object') {
        const record = value as Record<string, unknown>;
        const keys = Object.keys(record).filter(key => record[key] !== undefined).sort();
        return `{${keys.map(key => `${JSON.stringify(key)}:${sortedJson(record[key])}`).join(',')}}`;
    }
    return JSON.stringify(value);
}

interface BlockCase {
    amounts: string[];
    txids: string[];
    totalValue: string;
    preimageHex: string;
    preimageHashHex: string;
    blockHash: string;
    signature: string[];
    block: {
        header: {
            chainId: number;
            version: number;
            txRoot: string;
            timestamp: number;
            parentHash: string;
            attestation: { verdicts: { txid: string; valid: boolean }[] } & Record<string, unknown>;
            creatorApproval: Record<string, unknown>;
        };
        transactions: Transaction[];
    };
}

/**
 * Writes the block vectors for the chain of the vectors. Of each case the amounts, the timestamps, the parent hash
 * and the placeholder signatures stay; everything computed from them is written again:
 *   transaction id            as txid above
 *   attestation hash          Blake2b-256 of the sorted JSON of the header's attestation
 *   creator signature preimage  chainId (u32 LE) || timestamp (u64 LE) || the transaction ids as text || total value
 *                             || creator id || parentHash (32 bytes) || attestation hash (32 bytes)
 *   block hash                Blake2b-256 of the sorted JSON of chainId, version, txRoot, timestamp, parentHash
 *                             and attestation
 * and the creator approval, a signature of the creator over the Blake2b-256 of the preimage.
 */
function writeBlockVectors(creator: HybridAccount): void {
    const blockVectorsPath = path.resolve(__dirname, '..', BLOCK_VECTORS_PATH);
    const blockVectors = JSON.parse(fs.readFileSync(blockVectorsPath, 'utf8')) as { key: TxSignParam; creatorId: string; note: string; cases: Record<string, BlockCase> };
    blockVectors.key = creator.key;
    blockVectors.note = `The chain id is CHAIN_ID.DEVNET_1 of streembit-bc-types. The transaction ids, the preimage, its hash and the block hash are computed by scripts/vectors.ts without the SDK's block code. The creator approval is a signature envelope of the scheme ${HYBRID}, made by scripts/vectors.ts with @noble/curves and @noble/post-quantum over the preimage hash of the case; the transaction signatures and the attestation key and signature are placeholders, opaque to the SDK. The key is a public test value.`;
    for (const blockCase of Object.values(blockVectors.cases)) {
        const header = blockCase.block.header;
        header.chainId = CHAIN;
        const before = blockCase.block.transactions.map(tx => txid(tx));
        for (const tx of blockCase.block.transactions) {
            tx.chainId = CHAIN;
        }
        const txids = blockCase.block.transactions.map(tx => txid(tx));
        blockCase.txids = txids;
        // a verdict names a transaction of the block by its id
        header.attestation.verdicts = header.attestation.verdicts.map(verdict => {
            const index = before.indexOf(verdict.txid);
            const known = index >= 0 ? index : blockCase.txids.indexOf(verdict.txid);
            if (known < 0) {
                throw new Error(`A verdict of the block vectors names no transaction of its block: ${verdict.txid}`);
            }
            return { ...verdict, txid: txids[known] };
        });
        const attestationHash = blake2b256(Buffer.from(sortedJson(header.attestation), 'utf8'));
        const chainIdLE = Buffer.alloc(4);
        chainIdLE.writeUInt32LE(header.chainId, 0);
        const timestampLE = Buffer.alloc(8);
        timestampLE.writeBigUInt64LE(BigInt(header.timestamp), 0);
        const preimage = Buffer.concat([
            chainIdLE,
            timestampLE,
            Buffer.from(txids.join(''), 'utf8'),
            Buffer.from(blockCase.totalValue, 'utf8'),
            Buffer.from(blockVectors.creatorId, 'utf8'),
            Buffer.from(header.parentHash, 'hex'),
            attestationHash
        ]);
        blockCase.preimageHex = preimage.toString('hex');
        blockCase.preimageHashHex = blake2b256(preimage).toString('hex');
        blockCase.blockHash = blake2b256(Buffer.from(sortedJson({ chainId: header.chainId, version: header.version, txRoot: header.txRoot, timestamp: header.timestamp, parentHash: header.parentHash, attestation: header.attestation }), 'utf8')).toString('hex');
        const approval = envelope(blockCase.preimageHashHex, creator);
        blockCase.signature = approval.signature;
        header.creatorApproval = { creatorId: blockVectors.creatorId, keysource: approval.keysource, publickey: approval.publickey, scheme: approval.scheme, signature: approval.signature, signaturesource: approval.signaturesource };
    }
    fs.writeFileSync(blockVectorsPath, JSON.stringify(blockVectors, null, 2) + '\n');
    console.log(`[vectors] Wrote the blocks and the creator approvals of ${BLOCK_VECTORS_PATH} for chain id ${CHAIN}`);
}

/**
 * The key derivation setting of the sealed payload below: a light one. The tests that open the payload check a rule
 * of the SDK, which does not depend on the strength of the setting.
 */
const LIGHT_KDF = { N: 16, r: 1, p: 1, dkLen: 32 };

/** A sealed payload of a wallet file, made with node:crypto: scrypt with the light setting and AES-256-GCM. */
function encryptPayload(data: string, password: string): Record<string, unknown> {
    const salt = randomBytes(32);
    const iv = randomBytes(16);
    const params = LIGHT_KDF;
    const key = scryptSync(password, salt, params.dkLen, { N: params.N, r: params.r, p: params.p, maxmem: 128 * params.r * (params.N + params.p + 1) + 1024 });
    const cipher = createCipheriv('aes-256-gcm', key, iv);
    const encrypted = Buffer.concat([cipher.update(data, 'utf8'), cipher.final()]);
    return { encrypted: encrypted.toString('base64'), salt: salt.toString('base64'), iv: iv.toString('base64'), authTag: cipher.getAuthTag().toString('base64'), kdf: WALLET_KDF, kdfParams: { ...params } };
}

async function main(): Promise<void> {
    const outputPath = path.resolve(process.cwd(), process.argv[2] ?? path.join('tests', 'wallet-vectors.json'));
    const pkg = JSON.parse(fs.readFileSync(path.resolve(__dirname, '..', 'package.json'), 'utf8')) as { name: string; version: string };

    const seed = mnemonicToSeedSync(TEST_MNEMONIC, '');
    const accounts = [deriveAccount(seed, 0, 0), deriveAccount(seed, 0, 1), deriveAccount(seed, 1, 0)];
    const sender = accounts[0];
    const recipient = accounts[1];
    const cid32 = 'ef'.repeat(32);
    const contract = contractAddress(CHAIN, Buffer.from(cid32, 'hex'));
    const deployedPath = 'dist/node/smart-contracts/governance/governance_v1.js';
    const specCid32 = '11'.repeat(32);

    const encodingInput = { z: 1, a: { d: 'x', c: [3, { b: 2, a: 1 }] }, u: undefined, big: 10n };
    const hashInput = 'streembit hashing vector';
    const hashBytes = Buffer.from(hashInput, 'utf8');
    const signatureDataHex = Buffer.from('{"a":1}', 'utf8').toString('hex');

    const transfer = signedTransaction({
        version: VERSION,
        chainId: CHAIN,
        type: TxType.TRANSFER,
        from: sender.address,
        to: recipient.address,
        amount: '12.5',
        asset: AssetId.SBRIT,
        sequence: 1,
        timestamp: 1760000000000,
        salt: createSalt('wallet-vectors transfer'),
        fee: { amount: SBRIT_FEE_AMOUNT, asset: AssetId.SBRIT },
        signature: []
    } as unknown as Transaction, sender);

    const contractCall = cosigned(signedTransaction({
        version: VERSION,
        chainId: CHAIN,
        type: TxType.CONTRACT_CALL,
        from: sender.address,
        to: contract,
        amount: '0',
        asset: AssetId.SBRIT,
        sequence: 2,
        timestamp: 1760000001000,
        salt: createSalt('wallet-vectors contract call'),
        fee: { amount: SBRIT_FEE_AMOUNT, asset: AssetId.SBRIT },
        signature: [],
        data: encodeDeterministicJSON({ validatorId: 'v1' }, { asHex: true }),
        method: 'register',
        codeHash: 'ab'.repeat(32),
        sandboxHash: 'cd'.repeat(32),
        cid: contract,
        location: ContractLocation.FS
    } as unknown as Transaction, sender), recipient);

    const ed25519Accounts = [deriveEd25519Account(seed, 0, 0), deriveEd25519Account(seed, 0, 1), deriveEd25519Account(seed, 1, 0)];
    const ed25519Transfer = signedTransaction({
        version: VERSION,
        chainId: CHAIN,
        type: TxType.TRANSFER,
        from: ed25519Accounts[0].address,
        to: ed25519Accounts[1].address,
        amount: '12.5',
        asset: AssetId.SBRIT,
        sequence: 1,
        timestamp: 1760000000000,
        salt: createSalt('wallet-vectors ed25519 transfer'),
        fee: { amount: SBRIT_FEE_AMOUNT, asset: AssetId.SBRIT },
        signature: []
    } as unknown as Transaction, ed25519Accounts[0]);

    const hybridAccounts = [deriveHybridAccount(seed, 0, 0), deriveHybridAccount(seed, 0, 1), deriveHybridAccount(seed, 1, 0)];
    const hybridTransfer = signedTransaction({
        version: VERSION,
        chainId: CHAIN,
        type: TxType.TRANSFER,
        from: hybridAccounts[0].address,
        to: hybridAccounts[1].address,
        amount: '12.5',
        asset: AssetId.SBRIT,
        sequence: 1,
        timestamp: 1760000000000,
        salt: createSalt('wallet-vectors hybrid transfer'),
        fee: { amount: SBRIT_FEE_AMOUNT, asset: AssetId.SBRIT },
        signature: []
    } as unknown as Transaction, hybridAccounts[0]);
    const hybridContractCall = cosigned(signedTransaction({
        version: VERSION,
        chainId: CHAIN,
        type: TxType.CONTRACT_CALL,
        from: hybridAccounts[0].address,
        to: contract,
        amount: '0',
        asset: AssetId.SBRIT,
        sequence: 2,
        timestamp: 1760000001000,
        salt: createSalt('wallet-vectors hybrid contract call'),
        fee: { amount: SBRIT_FEE_AMOUNT, asset: AssetId.SBRIT },
        signature: [],
        data: encodeDeterministicJSON({ validatorId: 'v1' }, { asHex: true }),
        method: 'register',
        codeHash: 'ab'.repeat(32),
        sandboxHash: 'cd'.repeat(32),
        cid: contract,
        location: ContractLocation.FS
    } as unknown as Transaction, hybridAccounts[0]), hybridAccounts[1]);

    const vectors = {
        generatedBy: { repository: pkg.name, version: pkg.version, generatedAt: new Date().toISOString() },
        chainId: CHAIN,
        version: VERSION,
        scheme: SCHEME,
        mnemonic: TEST_MNEMONIC,
        refusedMnemonic: REFUSED_MNEMONIC,
        seed: seed.toString('hex'),
        accounts,
        contractAddress: { cid32, address: contract },
        deployedContractAddress: { filePath: deployedPath, address: deployedContractAddress(deployedPath, sender, CHAIN) },
        idContractAddress: { cid32: specCid32, address: contractAddress(CHAIN, Buffer.from(specCid32, 'hex')) },
        encoding: { input: { z: 1, a: { d: 'x', c: [3, { b: 2, a: 1 }] }, big: '10n' }, note: 'input.big is the BigInt 10n and input.u is undefined in the encoder call', json: encodeDeterministicJSON(encodingInput, { asString: true }) },
        hashes: {
            input: hashInput,
            blake2b256: blake2b256(hashBytes).toString('hex'),
            sha256: sha256(hashBytes).toString('hex'),
            ripemd160: ripemd160(hashBytes).toString('hex'),
            hash160: hash160(hashBytes).toString('hex'),
            doubleSha256: sha256(sha256(hashBytes)).toString('hex')
        },
        salt: { input: 'wallet-vectors salt', salt: createSalt('wallet-vectors salt') },
        signature: { dataHex: signatureDataHex, envelope: envelope(signatureDataHex, sender) },
        transfer,
        contractCall,
        ed25519: {
            scheme: ED25519,
            accounts: ed25519Accounts,
            signature: { dataHex: signatureDataHex, envelope: envelope(signatureDataHex, ed25519Accounts[0]) },
            transfer: ed25519Transfer
        },
        hybrid: {
            scheme: HYBRID,
            accounts: hybridAccounts,
            signature: { dataHex: signatureDataHex, envelope: envelope(signatureDataHex, hybridAccounts[0]) },
            transfer: hybridTransfer,
            contractCall: hybridContractCall
        },
        walletFile: {
            password: TEST_PASSWORD,
            mnemonic: TEST_MNEMONIC,
            refusedPayload: encryptPayload(JSON.stringify({ mnemonic: REFUSED_MNEMONIC }), TEST_PASSWORD)
        }
    };

    fs.mkdirSync(path.dirname(outputPath), { recursive: true });
    fs.writeFileSync(outputPath, JSON.stringify(vectors, null, 2) + '\n');
    console.log(`[vectors] Wrote ${path.relative(process.cwd(), outputPath)} for ${pkg.name} ${pkg.version}`);
    writeBlockVectors(hybridAccounts[0]);
}

main().catch((err: unknown) => {
    console.error(`[vectors] Failed: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
});
