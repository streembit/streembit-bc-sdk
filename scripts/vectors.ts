/**
 * npm run vectors
 *
 * Writes tests/wallet-vectors.json: the values the wallet core must reproduce byte for byte, for the signature
 * schemes secp256k1 and ed25519. Everything that has an implementation outside this package and outside the crypto
 * package is produced by that implementation, not by src/: the keys by bip39, bip32 and tiny-secp256k1; the ECDSA
 * signatures by tiny-secp256k1, which emits low-S; SHA-256, RIPEMD-160, the scrypt key and AES-256-GCM by node:crypto
 * (OpenSSL); Blake2b by blakejs; Base32 and the key strings by the code written out below. Only the deterministic
 * JSON and the Base58Check encoding, which exist nowhere else, come from src/.
 *
 * ed25519, the scheme of a new wallet: the secret of an address is derived by SLIP-0010, written out below on
 * the HMAC-SHA512 of node:crypto (the crypto package derives with @noble/hashes); the public key and the signature
 * are made by @noble/curves (the crypto package makes both with node:crypto). An ed25519 signature is
 * deterministic, so the vectors hold the signature and the transaction id of a signed transfer, and the tests
 * compare them as they are.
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
import { mnemonicToSeedSync } from 'bip39';
import { BIP32Factory } from 'bip32';
import * as ecc from 'tiny-secp256k1';
import { ADDRESS_PREFIX_USER, ADDRESS_PREFIX_CONTRACT, AssetId, ContractLocation, SBRIT_FEE_AMOUNT, TxType } from 'streembit-bc-types';
import type { Transaction, ContractCallTransaction, TransactionSignature, TxSignParam } from 'streembit-bc-types';

import { encodeDeterministicJSON, base58checkEncode, serializeForSigning, STREEMBIT_COIN_TYPE, DEFAULT_SCRYPT_PARAMS, WALLET_KDF } from '../src';

const TEST_MNEMONIC = `${'abandon '.repeat(23)}art`;
const REFUSED_MNEMONIC = `${'abandon '.repeat(11)}about`;
const TEST_PASSWORD = 'Wallet-Vectors#2026';
const CHAIN_ID = 1337;
const VERSION = 1;
const SCHEME = 'secp256k1';
const ED25519 = 'ed25519';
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
function envelope(dataHex: string, account: Account): TransactionSignature {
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

function signedTransaction(tx: Transaction, signer: Account): { tx: Transaction; preimageHex: string; txid: string } {
    const preimageHex = serializeForSigning(tx);
    tx.signature = [envelope(preimageHex, signer)];
    return { tx, preimageHex, txid: txid(tx) };
}

/** A second signer's detached signature over the same preimage, and the pending-store id of the unsigned call. */
function cosigned(call: { tx: Transaction; preimageHex: string; txid: string }, cosigner: Account): { tx: Transaction; preimageHex: string; txid: string; cosignature: TransactionSignature; pendingTxId: string } {
    return {
        ...call,
        cosignature: envelope(call.preimageHex, cosigner),
        pendingTxId: blake2b256(Buffer.from(call.preimageHex, 'hex')).toString('hex')
    };
}

/** OpenSSL scrypt with the default parameters and AES-256-GCM. */
function encryptPayload(data: string, password: string): Record<string, unknown> {
    const salt = randomBytes(32);
    const iv = randomBytes(16);
    const params = DEFAULT_SCRYPT_PARAMS;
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
    const contract = contractAddress(CHAIN_ID, Buffer.from(cid32, 'hex'));
    const deployedPath = 'dist/node/smart-contracts/governance/governance_v1.js';
    const specCid32 = '11'.repeat(32);

    const encodingInput = { z: 1, a: { d: 'x', c: [3, { b: 2, a: 1 }] }, u: undefined, big: 10n };
    const hashInput = 'streembit hashing vector';
    const hashBytes = Buffer.from(hashInput, 'utf8');
    const signatureDataHex = Buffer.from('{"a":1}', 'utf8').toString('hex');

    const transfer = signedTransaction({
        version: VERSION,
        chainId: CHAIN_ID,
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
        chainId: CHAIN_ID,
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
        chainId: CHAIN_ID,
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

    const vectors = {
        generatedBy: { repository: pkg.name, version: pkg.version, generatedAt: new Date().toISOString() },
        chainId: CHAIN_ID,
        version: VERSION,
        scheme: SCHEME,
        mnemonic: TEST_MNEMONIC,
        refusedMnemonic: REFUSED_MNEMONIC,
        seed: seed.toString('hex'),
        accounts,
        contractAddress: { cid32, address: contract },
        deployedContractAddress: { filePath: deployedPath, address: deployedContractAddress(deployedPath, sender, CHAIN_ID) },
        idContractAddress: { cid32: specCid32, address: contractAddress(CHAIN_ID, Buffer.from(specCid32, 'hex')) },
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
        walletFile: {
            password: TEST_PASSWORD,
            mnemonic: TEST_MNEMONIC,
            payload: encryptPayload(JSON.stringify({ mnemonic: TEST_MNEMONIC }), TEST_PASSWORD),
            refusedPayload: encryptPayload(JSON.stringify({ mnemonic: REFUSED_MNEMONIC }), TEST_PASSWORD)
        }
    };

    fs.mkdirSync(path.dirname(outputPath), { recursive: true });
    fs.writeFileSync(outputPath, JSON.stringify(vectors, null, 2) + '\n');
    console.log(`[vectors] Wrote ${path.relative(process.cwd(), outputPath)} for ${pkg.name} ${pkg.version}`);
}

main().catch((err: unknown) => {
    console.error(`[vectors] Failed: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
});
