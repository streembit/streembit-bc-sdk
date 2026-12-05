/**
 * npm run vectors
 *
 * Writes tests/wallet-vectors.json: the values the wallet core must reproduce byte for byte. Everything
 * that has an implementation outside this package is produced by that implementation, not by src/:
 * the secp256k1 keys and the ML-DSA seeds by bip39, bip32 and tiny-secp256k1; the ML-DSA public keys and the
 * ML-DSA signatures by @noble/post-quantum; the ECDSA signatures by tiny-secp256k1, which emits low-S;
 * SHA-256, RIPEMD-160, the scrypt key and AES-256-GCM by node:crypto (OpenSSL); Blake2b by blakejs. Only the
 * deterministic JSON and the Base58Check encoding, which exist nowhere else, come from src/.
 *
 * The mnemonic and keys below are public test values. Never use them for anything but tests.
 *
 *   npx tsx scripts/vectors.ts [output path]
 */

import * as fs from 'node:fs';
import * as path from 'node:path';
import { createHash, createCipheriv, randomBytes, scryptSync } from 'node:crypto';
import * as blake from 'blakejs';
import { mnemonicToSeedSync } from 'bip39';
import { BIP32Factory } from 'bip32';
import * as ecc from 'tiny-secp256k1';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { ADDRESS_PREFIX_USER, ADDRESS_PREFIX_CONTRACT, AssetId, ContractLocation, SBRIT_FEE_AMOUNT, TxType } from 'streembit-bc-types';
import type { Transaction, ContractCallTransaction, TransactionSignature } from 'streembit-bc-types';

import { encodeDeterministicJSON, base58checkEncode, serializeForSigning, STREEMBIT_COIN_TYPE, DEFAULT_SCRYPT_PARAMS, WALLET_KDF } from '../src';

const TEST_MNEMONIC = `${'abandon '.repeat(23)}art`;
const REFUSED_MNEMONIC = `${'abandon '.repeat(11)}about`;
const TEST_PASSWORD = 'Wallet-Vectors#2026';
const CHAIN_ID = 1337;
const VERSION = 1;
const SCHEME = 'secp256k1+ml-dsa-65';
const MLDSA_CONTEXT = Buffer.from('streembit', 'utf8');

interface Account {
    path: string;
    mldsaPath: string;
    privateKey: string;
    mldsaSeed: string;
    publicKey: string[];
    address: string;
}

const sha256 = (data: Buffer): Buffer => createHash('sha256').update(data).digest();
const ripemd160 = (data: Buffer): Buffer => createHash('ripemd160').update(data).digest();
const hash160 = (data: Buffer): Buffer => ripemd160(sha256(data));
const blake2b256 = (data: Buffer): Buffer => Buffer.from(blake.blake2b(data, undefined, 32));
const hex = (bytes: Uint8Array): string => Buffer.from(bytes).toString('hex');

/** The two keys of a public key list joined: the secp256k1 key (33 bytes), then the ML-DSA key (1,952 bytes). */
function keyBytes(publicKey: string[]): Buffer {
    return Buffer.concat([Buffer.from(publicKey[0], 'hex'), Buffer.from(publicKey[1], 'base64')]);
}

/** Blake2b-256("SB-ADDR" || len(scheme) || scheme || secp256k1 key || ML-DSA key) under the two user version bytes. */
function userAddress(publicKey: string[]): string {
    const preimage = Buffer.concat([Buffer.from('SB-ADDR', 'utf8'), Buffer.from([SCHEME.length]), Buffer.from(SCHEME, 'utf8'), keyBytes(publicKey)]);
    return base58checkEncode(ADDRESS_PREFIX_USER, blake2b256(preimage), 2);
}

function deriveAccount(seed: Buffer, accountIndex: number, addressIndex: number): Account {
    const derivationPath = `m/44'/${STREEMBIT_COIN_TYPE}'/${accountIndex}'/0/${addressIndex}`;
    const mldsaPath = `m/44'/${STREEMBIT_COIN_TYPE}'/${accountIndex}'/1'/${addressIndex}'`;
    const root = BIP32Factory(ecc).fromSeed(seed);
    const node = root.derivePath(derivationPath);
    const mldsaNode = root.derivePath(mldsaPath);
    if (!node.privateKey) throw new Error(`[vectors] No private key at ${derivationPath}`);
    if (!mldsaNode.privateKey) throw new Error(`[vectors] No private key at ${mldsaPath}`);
    const mldsaSeed = Buffer.from(mldsaNode.privateKey);
    const publicKey = [hex(node.publicKey), Buffer.from(ml_dsa65.keygen(mldsaSeed).publicKey).toString('base64')];
    return { path: derivationPath, mldsaPath, privateKey: hex(node.privateKey), mldsaSeed: hex(mldsaSeed), publicKey, address: userAddress(publicKey) };
}

/** Blake2b-256("SB-CID" || chainId LE || cid32) under the two contract version bytes. */
function contractAddress(chainId: number, cid: Buffer): string {
    const chainIdLE = Buffer.alloc(4);
    chainIdLE.writeUInt32LE(chainId, 0);
    return base58checkEncode(ADDRESS_PREFIX_CONTRACT, blake2b256(Buffer.concat([Buffer.from('SB-CID', 'utf8'), chainIdLE, cid])), 2);
}

/** Blake2b-256(file path || deployer keys || chainId BE) under the two contract version bytes. */
function deployedContractAddress(filePath: string, deployer: string[], chainId: number): string {
    const chainIdBE = Buffer.alloc(4);
    chainIdBE.writeUInt32BE(chainId, 0);
    return base58checkEncode(ADDRESS_PREFIX_CONTRACT, blake2b256(Buffer.concat([Buffer.from(filePath, 'utf8'), keyBytes(deployer), chainIdBE])), 2);
}

/** One DER integer: minimal, with a leading zero byte when the high bit is set. */
function derInteger(value: Uint8Array): Buffer {
    let start = 0;
    while (start < value.length - 1 && value[start] === 0) start++;
    const trimmed = Buffer.from(value.subarray(start));
    const body = trimmed[0] & 0x80 ? Buffer.concat([Buffer.from([0]), trimmed]) : trimmed;
    return Buffer.concat([Buffer.from([0x02, body.length]), body]);
}

/** tiny-secp256k1 ECDSA over SHA-256 of the data (low-S), DER output. */
function ecdsaSign(dataHex: string, privateKeyHex: string): string {
    const compact = ecc.sign(sha256(Buffer.from(dataHex, 'hex')), Buffer.from(privateKeyHex, 'hex'));
    const body = Buffer.concat([derInteger(compact.subarray(0, 32)), derInteger(compact.subarray(32, 64))]);
    return Buffer.concat([Buffer.from([0x30, body.length]), body]).toString('hex');
}

/** @noble/post-quantum ML-DSA-65 over the data bytes with the context string, Base64 output. */
function mldsaSign(dataHex: string, mldsaSeedHex: string): string {
    const { secretKey } = ml_dsa65.keygen(Buffer.from(mldsaSeedHex, 'hex'));
    return Buffer.from(ml_dsa65.sign(Buffer.from(dataHex, 'hex'), secretKey, { context: MLDSA_CONTEXT })).toString('base64');
}

/** The signature envelope of an account over the data, its fields in the order publickey, scheme, signature. */
function envelope(dataHex: string, account: Account): TransactionSignature {
    return { publickey: account.publicKey, scheme: SCHEME, signature: [ecdsaSign(dataHex, account.privateKey), mldsaSign(dataHex, account.mldsaSeed)] };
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

    const vectors = {
        generatedBy: { repository: pkg.name, version: pkg.version, generatedAt: new Date().toISOString() },
        chainId: CHAIN_ID,
        version: VERSION,
        mnemonic: TEST_MNEMONIC,
        refusedMnemonic: REFUSED_MNEMONIC,
        seed: seed.toString('hex'),
        accounts,
        contractAddress: { cid32, address: contract },
        deployedContractAddress: { filePath: deployedPath, address: deployedContractAddress(deployedPath, sender.publicKey, CHAIN_ID) },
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
        signature: { dataHex: signatureDataHex, privateKey: sender.privateKey, mldsaSeed: sender.mldsaSeed, publicKey: sender.publicKey, signature: envelope(signatureDataHex, sender).signature },
        transfer,
        contractCall,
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
