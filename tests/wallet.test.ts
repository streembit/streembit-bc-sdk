/**
 * The wallet core against the committed vectors and against independent implementations.
 *
 *   npm test
 *
 * tests/wallet-vectors.json is written by `npm run vectors` (scripts/vectors.ts) from implementations that
 * do not share code with src/: bip39, bip32 and tiny-secp256k1 for the secp256k1 keys, the ML-DSA seeds and the
 * ECDSA signatures, @noble/post-quantum for the ML-DSA public keys and signatures, node:crypto (OpenSSL) for
 * SHA-256, RIPEMD-160, scrypt and AES-256-GCM, and blakejs for Blake2b. The tests here also call those
 * libraries directly on fresh values. The protocol constants and transaction
 * types are not compared: the SDK imports them from streembit-bc-types, as the node does.
 *
 * The values of section 9 of the hybrid signature and address specification are written out below (SPEC) and
 * compared with the vectors and with src/; its signature cases 1 to 16 are the last group of tests.
 *
 * Optional: WALLET_TEST_MNEMONIC and WALLET_TEST_ADDRESS (account 0, index 0, as printed by the CLI
 * wallet) compare this implementation with a real wallet.
 */
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash, createVerify, createPublicKey, ECDH, scryptSync } from 'node:crypto';
import path from 'node:path';

import { mnemonicToSeedSync } from 'bip39';
import { BIP32Factory } from 'bip32';
import * as ecc from 'tiny-secp256k1';
import * as blake from 'blakejs';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { AssetId, SBRIT_FEE_AMOUNT, SCHEME_SECP256K1_MLDSA65 } from 'streembit-bc-types';
import type { TransferTransaction, ContractCallTransaction, TransactionSignature } from 'streembit-bc-types';

import * as W from '../src';

interface Vectors {
    generatedBy: { repository: string; version: string; generatedAt: string };
    chainId: number;
    version: number;
    mnemonic: string;
    refusedMnemonic: string;
    seed: string;
    accounts: Array<{ path: string; mldsaPath: string; privateKey: string; mldsaSeed: string; publicKey: string[]; address: string }>;
    contractAddress: { cid32: string; address: string };
    deployedContractAddress: { filePath: string; address: string };
    idContractAddress: { cid32: string; address: string };
    encoding: { json: string };
    hashes: { input: string; blake2b256: string; sha256: string; ripemd160: string; hash160: string; doubleSha256: string };
    salt: { input: string; salt: string };
    signature: { dataHex: string; privateKey: string; mldsaSeed: string; publicKey: string[]; signature: string[] };
    transfer: { tx: TransferTransaction; preimageHex: string; txid: string };
    contractCall: { tx: ContractCallTransaction; preimageHex: string; txid: string; cosignature: TransactionSignature; pendingTxId: string };
    walletFile: { password: string; mnemonic: string; payload: W.EncryptedPayload; refusedPayload: W.EncryptedPayload };
}

const vectors = JSON.parse(readFileSync(path.join(__dirname, 'wallet-vectors.json'), 'utf8')) as Vectors;
const hex = (bytes: Uint8Array): string => Buffer.from(bytes).toString('hex');
const blake2b256 = (data: Uint8Array): Buffer => Buffer.from(blake.blake2b(data, undefined, 32));
const MLDSA_CONTEXT = Buffer.from('streembit', 'utf8');

/** Section 9 of the specification: the mnemonic, the seed, the keys and the addresses an implementation must reproduce. */
const SPEC = {
    mnemonic: `${'abandon '.repeat(23)}art`,
    refusedMnemonic: `${'abandon '.repeat(11)}about`,
    seed: '408b285c123836004f4b8842c89324c1f01382450c0d439af345ba7fc49acf705489c6fc77dbd4e3dc1dd8cc6bc9f043db8ada1e243c4a0eafb290d399480840',
    accounts: [
        {
            path: "m/44'/19640701'/0'/0/0",
            privateKey: '26cf91088c641af09588d845ff7c1c354c6b2c0d911010adfaf44a4447e15860',
            publicKey: '039d8e8e9816a8b76818b0efb635577785c026be5d3b46e18241930ab9dd2136cd',
            mldsaPath: "m/44'/19640701'/0'/1'/0'",
            mldsaSeed: '0e3177d3fe7fcbd7caa5b7f0fdd2e208da818fa1f32fb637b772ab40ccf6579a',
            mldsaPublicKeyHash: 'a3f0231f25f1e30da179c9b40f456a03bc5275dc4c63c4935c7cd86cd0138d58',
            mldsaPublicKeyEnds: ['da6c28a1b2c760f6', 'c9b0bda052491d1a'],
            address: 'SB2nKF6vFo9r5MFAakEfaQLLNNT7mxnSEf3QRXB9jjmE2hfFXHzz'
        },
        {
            path: "m/44'/19640701'/0'/0/1",
            privateKey: '65548c4e30c1a15dab3fc3272fe6a59f3629296a485c6a375bc03d51972c05d9',
            publicKey: '03314ffa45cd5604a12f520aa60948038823cc2ef401fd3b12ae6eccc36ca63b35',
            mldsaPath: "m/44'/19640701'/0'/1'/1'",
            mldsaSeed: '335f588bb3274e28c4fcfab9709235a23a00bcc960f09f499640f29b881251b1',
            mldsaPublicKeyHash: '3d50be99f0e8b03e08e1b6c544e28bf121ab481d4e7ca8f979835d85afb9b138',
            mldsaPublicKeyEnds: ['fac995de00ff2a0a', '4d09b5ac82b97a6b'],
            address: 'SB1xHChLdsU33amYNcUBmmHJzyx93DvKpqZmgYnWhsTwLegXSaUh'
        },
        {
            path: "m/44'/19640701'/1'/0/0",
            privateKey: '6a2abefdddd3c49c482455fd13dae01dadf4f3f152ffcbed40d48df65ca1a99a',
            publicKey: '02ae61cd47996178bd44124a87ff43cc956a5bc2650d3d6316b6dc154c82b1bf70',
            mldsaPath: "m/44'/19640701'/1'/1'/0'",
            mldsaSeed: '49780fc2019910f217f90fe97134cad0c1c311b4242f7a37daff7b1363ecb36b',
            mldsaPublicKeyHash: '2f7225d2b586cf85f87ac2e88939fe4e1a619cf771399487dc6ce6766ac53e52',
            mldsaPublicKeyEnds: ['94ca358fb244d6f4', '84366736748ebadf'],
            address: 'SB3E3WA5vMGC1vR8R3aXVFo9jQK7iMgUqMB8AUsqPK5cV9T4jU9V'
        }
    ],
    addressPayload: '83f08eaad9b51357a0d4dd4e67363b84d3a1babf5a8e2e29d3ac915039d728a7',
    chainId: 1337,
    deployedContract: { filePath: 'dist/node/smart-contracts/governance/governance_v1.js', address: 'CB2yEyW7jEgWH4rpD3jmNyJX4gPJ8yp4wdhsRkYHKtKVcuEz1gwn' },
    idContract: { cid32: '11'.repeat(32), address: 'CB3CFEe4VomJTFPaCmZt2uageVKGMmXR8nZypgfsqpEoMa5jHoCZ' }
};

function pad32(part: Buffer): Buffer {
    const trimmed = part[0] === 0 && part.length > 32 ? part.subarray(1) : part;
    return Buffer.concat([Buffer.alloc(32 - trimmed.length), trimmed]);
}

/** The r and s of a DER ECDSA signature, each 32 bytes. */
function derParts(signatureDerHex: string): { r: Buffer; s: Buffer } {
    const der = Buffer.from(signatureDerHex, 'hex');
    // DER: 30 len 02 rlen r 02 slen s
    const rLen = der[3];
    const sLen = der[5 + rLen];
    return { r: pad32(der.subarray(4, 4 + rLen)), s: pad32(der.subarray(6 + rLen, 6 + rLen + sLen)) };
}

/** One DER integer: minimal, with a leading zero byte when the high bit is set. */
function derInteger(value: Buffer): Buffer {
    let start = 0;
    while (start < value.length - 1 && value[start] === 0) start++;
    const trimmed = value.subarray(start);
    const body = trimmed[0] & 0x80 ? Buffer.concat([Buffer.from([0]), trimmed]) : trimmed;
    return Buffer.concat([Buffer.from([0x02, body.length]), body]);
}

/** The same ECDSA signature with s replaced by n - s: valid ECDSA in its high-S spelling, DER. */
function highS(signatureDerHex: string): string {
    const n = BigInt('0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141');
    const { r, s } = derParts(signatureDerHex);
    const flipped = Buffer.from((n - BigInt('0x' + s.toString('hex'))).toString(16).padStart(64, '0'), 'hex');
    const body = Buffer.concat([derInteger(r), derInteger(flipped)]);
    return Buffer.concat([Buffer.from([0x30, body.length]), body]).toString('hex');
}

/** tiny-secp256k1 verifies a DER signature over SHA-256 of the data. */
function tinyVerifies(dataHex: string, signatureDerHex: string, publicKeyHex: string): boolean {
    const { r, s } = derParts(signatureDerHex);
    return ecc.verify(createHash('sha256').update(Buffer.from(dataHex, 'hex')).digest(), Buffer.from(publicKeyHex, 'hex'), Buffer.concat([r, s]));
}

/** OpenSSL verifies the DER signature over SHA-256 of the data. */
function opensslVerifies(dataHex: string, signatureDerHex: string, publicKeyHex: string): boolean {
    const uncompressed = ECDH.convertKey(Buffer.from(publicKeyHex, 'hex'), 'secp256k1', 'hex', 'buffer', 'uncompressed') as Buffer;
    const key = createPublicKey({
        key: { kty: 'EC', crv: 'secp256k1', x: uncompressed.subarray(1, 33).toString('base64url'), y: uncompressed.subarray(33, 65).toString('base64url') },
        format: 'jwk'
    });
    return createVerify('SHA256').update(Buffer.from(dataHex, 'hex')).verify(key, Buffer.from(signatureDerHex, 'hex'));
}

/** @noble/post-quantum verifies the Base64 ML-DSA signature over the data; with the context string unless null is given. */
function nobleVerifies(dataHex: string, signatureBase64: string, publicKeyBase64: string, context: Uint8Array | null = MLDSA_CONTEXT): boolean {
    return ml_dsa65.verify(Buffer.from(signatureBase64, 'base64'), Buffer.from(dataHex, 'hex'), Buffer.from(publicKeyBase64, 'base64'), context ? { context } : undefined);
}

/** @noble/post-quantum signs the data with the key of the seed, Base64 output; without a context when null is given. */
function nobleSigns(dataHex: string, mldsaSeedHex: string, context: Uint8Array | null): string {
    const { secretKey } = ml_dsa65.keygen(Buffer.from(mldsaSeedHex, 'hex'));
    return Buffer.from(ml_dsa65.sign(Buffer.from(dataHex, 'hex'), secretKey, context ? { context } : undefined)).toString('base64');
}

/** The same bytes in another Base64 spelling: the unused bits of the last character before the padding changed. */
function otherBase64Spelling(base64: string): string {
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
    const at = base64.indexOf('=') - 1;
    return base64.slice(0, at) + alphabet[alphabet.indexOf(base64[at]) + 1] + base64.slice(at + 1);
}

describe(`Wallet core against the vectors (${vectors.generatedBy.repository} ${vectors.generatedBy.version})`, () => {

    describe('encoding', () => {
        it('deterministic JSON equals the vector (sorted keys, undefined dropped, BigInt as "<n>n")', () => {
            const input = { z: 1, a: { d: 'x', c: [3, { b: 2, a: 1 }] }, u: undefined, big: 10n };
            assert.equal(W.encodeDeterministicJSON(input, { asString: true }), vectors.encoding.json);
        });

        it('hex and base64 round trips match Buffer', () => {
            assert.equal(W.bytesToHex(W.hexToBytes('00ff10')), '00ff10');
            const bytes = new Uint8Array([0, 1, 2, 3, 250, 254, 255]);
            assert.equal(W.bytesToBase64(bytes), Buffer.from(bytes).toString('base64'));
            assert.equal(hex(W.base64ToBytes(W.bytesToBase64(bytes))), hex(bytes));
            assert.throws(() => W.hexToBytes('abc'));
        });

        it('hexToBytes and base64ToBytes accept one written form only', () => {
            assert.throws(() => W.hexToBytes('00FF10'), /Invalid hex/);
            assert.throws(() => W.hexToBytes('00Ff'), /Invalid hex/);
            const text = W.bytesToBase64(new Uint8Array([1, 2, 3, 4, 5]));
            assert.equal(text, 'AQIDBAU=');
            assert.equal(Buffer.from('AQIDBAV=', 'base64').toString('hex'), '0102030405', 'another spelling of the same bytes');
            assert.throws(() => W.base64ToBytes('AQIDBAV='), /Invalid Base64/);
            assert.throws(() => W.base64ToBytes('AQIDBAU'), /Invalid Base64/);
            assert.throws(() => W.base64ToBytes('AQID BAU='), /Invalid Base64/);
            assert.throws(() => W.base64ToBytes('AQIDBA-_'), /Invalid Base64/);
        });
    });

    describe('hashing', () => {
        const data = W.utf8ToBytes(vectors.hashes.input);

        it('blake2b256, sha256, ripemd160, hash160 and double sha256 equal the vectors', () => {
            assert.equal(hex(W.blake2b256(data)), vectors.hashes.blake2b256);
            assert.equal(hex(W.sha256(data)), vectors.hashes.sha256);
            assert.equal(hex(W.ripemd160(data)), vectors.hashes.ripemd160);
            assert.equal(hex(W.hash160(data)), vectors.hashes.hash160);
            assert.equal(hex(W.doubleHash256(data)), vectors.hashes.doubleSha256);
        });

        it('sha256 and ripemd160 of fresh data equal node:crypto', () => {
            const fresh = W.randomBytes(64);
            assert.equal(hex(W.sha256(fresh)), createHash('sha256').update(fresh).digest('hex'));
            assert.equal(hex(W.ripemd160(fresh)), createHash('ripemd160').update(fresh).digest('hex'));
        });

        it('createSalt equals the vector', () => {
            assert.equal(W.createSalt(vectors.salt.input), vectors.salt.salt);
        });
    });

    describe('keys and addresses', () => {
        it('derives the vector accounts from the vector mnemonic', () => {
            const seed = W.seedFromMnemonic(vectors.mnemonic);
            assert.equal(hex(seed), vectors.seed);
            for (const expected of vectors.accounts) {
                const m = /^m\/44'\/\d+'\/(\d+)'\/0\/(\d+)$/.exec(expected.path);
                assert.ok(m, `unexpected path ${expected.path}`);
                const account = W.deriveFromSeed(seed, Number(m[1]), Number(m[2]));
                assert.deepEqual(account, expected);
                const only = W.deriveAddressOnly(seed, Number(m[1]), Number(m[2]));
                assert.deepEqual(only, { path: expected.path, mldsaPath: expected.mldsaPath, publicKey: expected.publicKey, address: expected.address });
            }
        });

        it('the vectors and the SDK equal the specification (sections 9.2 to 9.4)', () => {
            assert.equal(vectors.mnemonic, SPEC.mnemonic);
            assert.equal(vectors.seed, SPEC.seed);
            assert.equal(vectors.chainId, SPEC.chainId);
            assert.equal(hex(W.seedFromMnemonic(SPEC.mnemonic)), SPEC.seed);
            assert.equal(vectors.accounts.length, SPEC.accounts.length);
            SPEC.accounts.forEach((spec, i) => {
                const v = vectors.accounts[i];
                assert.equal(v.path, spec.path);
                assert.equal(v.privateKey, spec.privateKey);
                assert.equal(v.publicKey[0], spec.publicKey);
                assert.equal(v.mldsaPath, spec.mldsaPath);
                assert.equal(v.mldsaSeed, spec.mldsaSeed);
                const mldsaKey = Buffer.from(v.publicKey[1], 'base64');
                assert.equal(mldsaKey.length, 1952);
                assert.equal(v.publicKey[1].length, 2604);
                assert.equal(blake2b256(mldsaKey).toString('hex'), spec.mldsaPublicKeyHash);
                assert.equal(mldsaKey.subarray(0, 8).toString('hex'), spec.mldsaPublicKeyEnds[0]);
                assert.equal(mldsaKey.subarray(-8).toString('hex'), spec.mldsaPublicKeyEnds[1]);
                assert.equal(v.address, spec.address);
                assert.equal(v.address.length, 52);
                assert.deepEqual(W.getPublicKey(spec.privateKey, spec.mldsaSeed), v.publicKey);
                assert.equal(W.createUserAddress(v.publicKey), spec.address);
            });
            assert.equal(hex(W.decodeAddress(SPEC.accounts[0].address).hash), SPEC.addressPayload);
            assert.equal(W.derivationPath(0, 1), SPEC.accounts[1].path);
            assert.equal(W.mldsaDerivationPath(1, 0), SPEC.accounts[2].mldsaPath);

            assert.equal(vectors.deployedContractAddress.address, SPEC.deployedContract.address);
            assert.equal(W.createContractAddress(SPEC.deployedContract.filePath, vectors.accounts[0].publicKey, SPEC.chainId), SPEC.deployedContract.address);
            assert.equal(vectors.idContractAddress.address, SPEC.idContract.address);
            assert.equal(W.encodeContractAddress(SPEC.chainId, W.hexToBytes(SPEC.idContract.cid32)), SPEC.idContract.address);
        });

        it('a 12-word mnemonic is refused', async () => {
            assert.equal(vectors.refusedMnemonic, SPEC.refusedMnemonic);
            assert.ok(!W.validateMnemonic(SPEC.refusedMnemonic));
            assert.throws(() => W.seedFromMnemonic(SPEC.refusedMnemonic), /Invalid mnemonic phrase/);
            assert.throws(() => W.deriveAccount(SPEC.refusedMnemonic), /Invalid mnemonic phrase/);
            await assert.rejects(W.createWalletFile(SPEC.refusedMnemonic, vectors.walletFile.password, { network: 'devnet' }), /Invalid mnemonic phrase/);
            const sealed: W.WalletData = { version: 1, ...vectors.walletFile.refusedPayload, network: 'devnet', createdAt: new Date().toISOString(), metadata: {} };
            await assert.rejects(W.openWalletFile(sealed, vectors.walletFile.password), /Invalid mnemonic phrase/);
        });

        it('a fresh mnemonic derives like bip39, bip32, tiny-secp256k1 and @noble/post-quantum', () => {
            const mnemonic = W.generateMnemonic();
            assert.equal(mnemonic.split(' ').length, 24);
            assert.ok(W.validateMnemonic(mnemonic));
            assert.ok(W.validateMnemonic('  ' + mnemonic.toUpperCase().replace(/ /g, '   ') + '\n'));
            const seed = W.seedFromMnemonic(mnemonic);
            const account = W.deriveFromSeed(seed, 0, 0);
            const seedRef = mnemonicToSeedSync(mnemonic, '');
            const ref = BIP32Factory(ecc).fromSeed(seedRef).derivePath(account.path);
            const mldsaRef = BIP32Factory(ecc).fromSeed(seedRef).derivePath(account.mldsaPath);
            assert.equal(hex(seed), seedRef.toString('hex'));
            assert.equal(Buffer.from(ref.privateKey!).toString('hex'), account.privateKey);
            assert.equal(Buffer.from(ref.publicKey).toString('hex'), account.publicKey[0]);
            assert.equal(Buffer.from(mldsaRef.privateKey!).toString('hex'), account.mldsaSeed);
            assert.equal(Buffer.from(ml_dsa65.keygen(Buffer.from(mldsaRef.privateKey!)).publicKey).toString('base64'), account.publicKey[1]);
            assert.ok(account.address.startsWith('SB'));
            assert.ok(W.validateAddress(account.address));
            assert.ok(W.isUserAddress(account.address));
            assert.ok(!W.isContractAddress(account.address));
            assert.equal(W.getAddressType(account.address), 'user');
            assert.ok(W.publicKeyOwnsAddress(account.address, account.publicKey));
            const other = W.deriveFromSeed(seed, 0, 1);
            assert.notEqual(other.address, account.address);
            assert.ok(!W.publicKeyOwnsAddress(account.address, [account.publicKey[0], other.publicKey[1]]), 'another ML-DSA key gives another address');
            assert.ok(!W.publicKeyOwnsAddress(account.address, [other.publicKey[0], account.publicKey[1]]), 'another secp256k1 key gives another address');
            assert.ok(!W.publicKeyOwnsAddress(account.address, [account.publicKey[0]]));
        });

        it('a user address is Base58Check(two version bytes || Blake2b-256("SB-ADDR" || len || scheme || keys)) computed with blakejs', () => {
            const account = vectors.accounts[0];
            const scheme = Buffer.from('secp256k1+ml-dsa-65', 'utf8');
            assert.equal(scheme.length, 19);
            const preimage = Buffer.concat([Buffer.from('SB-ADDR', 'utf8'), Buffer.from([scheme.length]), scheme, Buffer.from(account.publicKey[0], 'hex'), Buffer.from(account.publicKey[1], 'base64')]);
            const payload = blake2b256(preimage);
            assert.equal(W.base58checkEncode(0xaa2b, payload, 2), account.address);
            assert.equal(hex(W.decodeAddress(account.address).hash), payload.toString('hex'));
            const decoded = W.base58checkDecodeWithVersion(account.address, 2);
            assert.equal(decoded.version, 0xaa2b);
            assert.equal(hex(decoded.payload), payload.toString('hex'));
            assert.equal(W.getAddressType('not an address'), 'invalid');
            assert.throws(() => W.decodeAddress('not an address'));
            // a 20-byte payload under one version byte, the address form before the hybrid scheme, is no Streembit address
            const old = W.base58checkEncode(0x3f, new Uint8Array(20).fill(7));
            assert.ok(!W.validateAddress(old));
            assert.ok(!W.isUserAddress(old));
            assert.equal(W.getAddressType(old), 'invalid');
        });

        it('the contract address of a cid32 equals the vector and the contract address of a path is stable', () => {
            const v = vectors.contractAddress;
            const address = W.encodeContractAddress(vectors.chainId, W.hexToBytes(v.cid32));
            assert.equal(address, v.address);
            assert.ok(address.startsWith('CB'));
            assert.ok(W.isContractAddress(address));
            assert.equal(W.getAddressType(address), 'contract');
            assert.equal(address, vectors.contractCall.tx.to);

            const deployer = vectors.accounts[0].publicKey;
            const byPath = W.createContractAddress('dist/node/smart-contracts/treasury.js', deployer, vectors.chainId);
            const chainIdBE = Buffer.alloc(4);
            chainIdBE.writeUInt32BE(vectors.chainId, 0);
            const preimage = Buffer.concat([Buffer.from('dist/node/smart-contracts/treasury.js', 'utf8'), Buffer.from(deployer[0], 'hex'), Buffer.from(deployer[1], 'base64'), chainIdBE]);
            assert.equal(byPath, W.base58checkEncode(0x4b87, blake2b256(preimage), 2));
            assert.ok(W.isContractAddress(byPath));
            assert.throws(() => W.createContractAddress('node/smart-contracts/treasury.js', deployer, vectors.chainId));
            assert.throws(() => W.createContractAddress('dist/node/smart-contracts/treasury.js', [deployer[0]], vectors.chainId), /Deployer public key/);
        });

        it('matches a real CLI wallet when WALLET_TEST_MNEMONIC and WALLET_TEST_ADDRESS are set', (t) => {
            if (!process.env.WALLET_TEST_MNEMONIC || !process.env.WALLET_TEST_ADDRESS) {
                t.skip('set WALLET_TEST_MNEMONIC and WALLET_TEST_ADDRESS');
                return;
            }
            assert.equal(W.deriveAccount(process.env.WALLET_TEST_MNEMONIC, 0, 0).address, process.env.WALLET_TEST_ADDRESS);
        });
    });

    describe('signing', () => {
        it('the signature in the vectors, made by tiny-secp256k1 and @noble/post-quantum, verifies here', () => {
            const v = vectors.signature;
            assert.deepEqual(W.getPublicKey(v.privateKey, v.mldsaSeed), v.publicKey);
            assert.ok(W.verify(v.dataHex, v.signature, v.publicKey));
            assert.ok(W.verifyEnvelope(v.dataHex, { publickey: v.publicKey, scheme: SCHEME_SECP256K1_MLDSA65, signature: v.signature }));
        });

        it('a signature made here is low-S DER and verifies under OpenSSL, tiny-secp256k1 and @noble/post-quantum', () => {
            const v = vectors.signature;
            const signature = W.sign(v.dataHex, v.privateKey, v.mldsaSeed);
            assert.equal(signature.length, 2);
            assert.match(signature[0], /^30[0-9a-f]+$/);
            assert.equal(signature[1].length, 4412);
            assert.equal(Buffer.from(signature[1], 'base64').length, 3309);
            assert.ok(W.verify(v.dataHex, signature, v.publicKey));
            assert.ok(opensslVerifies(v.dataHex, signature[0], v.publicKey[0]));
            assert.ok(tinyVerifies(v.dataHex, signature[0], v.publicKey[0]));
            assert.ok(tinyVerifies(v.dataHex, v.signature[0], v.publicKey[0]), 'the vector signature verifies under tiny-secp256k1 too');
            assert.ok(nobleVerifies(v.dataHex, signature[1], v.publicKey[1]));
        });

        it('rejects tampered data and the wrong key; generateKeyPair yields a valid pair', () => {
            const v = vectors.signature;
            const other = W.deriveAccount(W.generateMnemonic(), 0, 0);
            assert.ok(!W.verify(v.dataHex + '00', v.signature, v.publicKey));
            assert.ok(!W.verify(v.dataHex, v.signature, other.publicKey));
            assert.ok(W.validateKeyPair(v.publicKey, v.privateKey, v.mldsaSeed));
            assert.ok(!W.validateKeyPair(v.publicKey, other.privateKey, v.mldsaSeed));
            assert.ok(!W.validateKeyPair(v.publicKey, v.privateKey, other.mldsaSeed));
            assert.ok(!W.validateKeyPair(v.publicKey, 'zz'.repeat(32), v.mldsaSeed));
            assert.ok(!W.validateKeyPair(v.publicKey, v.privateKey.toUpperCase(), v.mldsaSeed));
            assert.ok(!W.validateKeyPair([v.publicKey[0]], v.privateKey, v.mldsaSeed));
            assert.throws(() => W.validateKeyPair(v.publicKey, 'ff'.repeat(32), v.mldsaSeed), /failed to sign self-test payload/);
            const pair = W.generateKeyPair();
            assert.equal(pair.privateKey.length, 64);
            assert.equal(pair.mldsaSeed.length, 64);
            assert.equal(pair.publicKey.length, 2);
            assert.equal(pair.publicKey[0].length, 66);
            assert.equal(pair.publicKey[1].length, 2604);
            assert.ok(W.validateKeyPair(pair.publicKey, pair.privateKey, pair.mldsaSeed));
        });

        it('samePublicKey compares the scheme and the two entries; joinPublicKey is the hex key followed by the Base64 key', () => {
            const a = { publickey: vectors.accounts[0].publicKey, scheme: SCHEME_SECP256K1_MLDSA65 };
            const b = { publickey: vectors.accounts[1].publicKey, scheme: SCHEME_SECP256K1_MLDSA65 };
            assert.ok(W.samePublicKey(a, { publickey: [...a.publickey], scheme: a.scheme }));
            assert.ok(!W.samePublicKey(a, b));
            assert.ok(!W.samePublicKey(a, { publickey: [a.publickey[0], b.publickey[1]], scheme: a.scheme }));
            assert.ok(!W.samePublicKey(a, { publickey: a.publickey, scheme: 'secp256k1' }));
            assert.ok(!W.samePublicKey(a, { publickey: [a.publickey[0]], scheme: a.scheme }));
            const joined = W.joinPublicKey(a.publickey);
            assert.equal(joined, a.publickey[0] + a.publickey[1]);
            assert.equal(joined.length, 2670);
            assert.ok(!joined.includes('|'));
            assert.throws(() => W.joinPublicKey([a.publickey[0]]));
            assert.throws(() => W.joinPublicKey([a.publickey[0].toUpperCase(), a.publickey[1]]));
        });

        it('the private key as one string: 128 lower-case hex characters, written and read', () => {
            const account = vectors.accounts[0];
            const key = W.encodePrivateKey(account.privateKey, account.mldsaSeed);
            assert.equal(key, account.privateKey + account.mldsaSeed);
            assert.equal(key.length, 128);
            assert.deepEqual(W.decodePrivateKey(key), { privateKey: account.privateKey, mldsaSeed: account.mldsaSeed });
            const secrets = W.decodePrivateKey(key);
            assert.deepEqual(W.getPublicKey(secrets.privateKey, secrets.mldsaSeed), account.publicKey);
            const signer = new W.SoftwareSigner(secrets.privateKey, secrets.mldsaSeed);
            assert.equal(signer.address, account.address);
            signer.dispose();
            const pair = W.generateKeyPair();
            assert.deepEqual(W.decodePrivateKey(W.encodePrivateKey(pair.privateKey, pair.mldsaSeed)), { privateKey: pair.privateKey, mldsaSeed: pair.mldsaSeed });

            assert.throws(() => W.decodePrivateKey(account.privateKey), /128 lower-case hex/, 'the secp256k1 key alone');
            assert.throws(() => W.decodePrivateKey(key.toUpperCase()), /128 lower-case hex/);
            assert.throws(() => W.decodePrivateKey(key + '00'), /128 lower-case hex/);
            assert.throws(() => W.decodePrivateKey(key.slice(0, 127) + 'g'), /128 lower-case hex/);
            assert.throws(() => W.decodePrivateKey(` ${key}`), /128 lower-case hex/);
            assert.throws(() => W.decodePrivateKey(''), /128 lower-case hex/);
            assert.throws(() => W.encodePrivateKey(account.privateKey.toUpperCase(), account.mldsaSeed), /Private key must be 64/);
            assert.throws(() => W.encodePrivateKey(account.privateKey, account.mldsaSeed.slice(2)), /ML-DSA seed must be 64/);
            assert.throws(() => W.encodePrivateKey(key, account.mldsaSeed), /Private key must be 64/);
        });

        it('the public key as one string: the Base64 of the 1,985 key bytes, written and read', () => {
            const account = vectors.accounts[0];
            const key = W.encodePublicKey(account.publicKey);
            assert.equal(key.length, 2648);
            const bytes = Buffer.from(key, 'base64');
            assert.equal(bytes.length, 1985);
            assert.equal(bytes.subarray(0, 33).toString('hex'), account.publicKey[0]);
            assert.equal(bytes.subarray(33).toString('base64'), account.publicKey[1]);
            assert.equal(key, Buffer.concat([Buffer.from(account.publicKey[0], 'hex'), Buffer.from(account.publicKey[1], 'base64')]).toString('base64'));
            const decoded = W.decodePublicKey(key);
            assert.deepEqual(decoded, { publickey: account.publicKey, scheme: SCHEME_SECP256K1_MLDSA65 });
            assert.equal(W.createUserAddress(decoded.publickey), account.address);
            assert.ok(W.samePublicKey(decoded, { publickey: account.publicKey, scheme: SCHEME_SECP256K1_MLDSA65 }));
            assert.equal(W.encodePublicKey(decoded.publickey), key);
            // not the joined form of a contract statement, which is the hex key followed by the Base64 key
            assert.notEqual(key, W.joinPublicKey(account.publicKey));
            assert.throws(() => W.decodePublicKey(W.joinPublicKey(account.publicKey)));

            assert.throws(() => W.decodePublicKey(account.publicKey[1]), /1985 bytes/, 'the ML-DSA key alone');
            assert.throws(() => W.decodePublicKey(account.publicKey[0]), /Public key must be/, 'the secp256k1 key in hex');
            assert.throws(() => W.decodePublicKey(otherBase64Spelling(key)), /Public key must be the Base64/, 'another spelling of the same bytes');
            assert.throws(() => W.decodePublicKey(key.slice(0, 76) + '\n' + key.slice(76)), /Public key must be the Base64/);
            assert.throws(() => W.decodePublicKey(''), /1985 bytes/);
            assert.throws(() => W.encodePublicKey([account.publicKey[0]]));
            assert.throws(() => W.encodePublicKey([account.publicKey[0].toUpperCase(), account.publicKey[1]]));
        });

        it('SoftwareSigner exposes the address, signs, and refuses after dispose', async () => {
            const v = vectors.signature;
            const signer = new W.SoftwareSigner(v.privateKey, v.mldsaSeed);
            assert.deepEqual(signer.publicKey, v.publicKey);
            assert.equal(signer.address, vectors.accounts[0].address);
            assert.ok(W.verify(v.dataHex, await signer.sign(v.dataHex), v.publicKey));
            signer.dispose();
            await assert.rejects(signer.sign(v.dataHex));
            assert.throws(() => new W.SoftwareSigner(v.privateKey, ''), /ML-DSA seed/);
        });
    });

    describe('transactions', () => {
        it('signing preimage and txid of the vector transfer equal the vectors', () => {
            const v = vectors.transfer;
            assert.equal(W.serializeForSigning(v.tx), v.preimageHex);
            assert.equal(W.computeTxId(v.tx), v.txid);
            assert.ok(W.verifyEnvelope(v.preimageHex, v.tx.signature[0]));
        });

        it('signing preimage and txid of the vector contract call equal the vectors', () => {
            const v = vectors.contractCall;
            assert.equal(W.serializeForSigning(v.tx), v.preimageHex);
            assert.equal(W.computeTxId(v.tx), v.txid);
            assert.ok(W.verifyEnvelope(v.preimageHex, v.tx.signature[0]));
        });

        it('builds and signs a transfer that reproduces the vector transfer field by field', async () => {
            const v = vectors.transfer;
            const sender = vectors.accounts[0];
            const tx = W.buildTransferTx({ chainId: v.tx.chainId, version: v.tx.version, from: v.tx.from, to: v.tx.to, amount: v.tx.amount, asset: v.tx.asset, sequence: v.tx.sequence, timestamp: v.tx.timestamp, salt: v.tx.salt });
            const signer = new W.SoftwareSigner(sender.privateKey, sender.mldsaSeed);
            await W.signTransaction(tx, [signer]);
            signer.dispose();
            assert.equal(W.serializeForSigning(tx), v.preimageHex);
            assert.deepEqual({ ...tx, signature: undefined }, { ...v.tx, signature: undefined });
            assert.deepEqual(tx.signature[0].publickey, v.tx.signature[0].publickey);
            assert.deepEqual(Object.keys(tx.signature[0]), ['publickey', 'scheme', 'signature']);
            assert.equal(tx.signature[0].scheme, SCHEME_SECP256K1_MLDSA65);
            assert.ok(W.validateTransactionSignatures(tx).valid);
            assert.equal(W.txToString(tx), W.encodeDeterministicJSON(tx, { asString: true }));
            assert.deepEqual(JSON.parse(W.txToString(tx)), JSON.parse(JSON.stringify(tx)));
        });

        it('refuses an unknown asset', () => {
            const v = vectors.transfer.tx;
            assert.equal(vectors.transfer.tx.fee.amount, SBRIT_FEE_AMOUNT);
            assert.throws(() => W.buildTransferTx({ chainId: v.chainId, version: v.version, from: v.from, to: v.to, amount: '5', asset: 'GOLD' as AssetId, sequence: 1 }), /asset/);
            assert.throws(() => W.buildTransferTx({ chainId: v.chainId, version: v.version, from: '', to: v.to, amount: '5', asset: AssetId.SBRIT, sequence: 1 }), /from/);
        });

        it('builds a contract call that reproduces the vector call field by field', async () => {
            const v = vectors.contractCall;
            const sender = vectors.accounts[0];
            const call = W.buildContractCallTx({ chainId: v.tx.chainId, version: v.tx.version, from: v.tx.from, to: v.tx.to, method: v.tx.method, data: { validatorId: 'v1' }, codeHash: v.tx.codeHash, sandboxHash: v.tx.sandboxHash, sequence: v.tx.sequence, timestamp: v.tx.timestamp, salt: v.tx.salt });
            assert.deepEqual({ ...call, signature: undefined }, { ...v.tx, signature: undefined });
            const signer = new W.SoftwareSigner(sender.privateKey, sender.mldsaSeed);
            await W.signTransaction(call, [signer]);
            signer.dispose();
            assert.equal(W.serializeForSigning(call), v.preimageHex);
            assert.equal(W.computeTxId({ ...call, signature: v.tx.signature }), v.txid);
        });

        it('multisig: detached signatures, combineTxWithSigs, the node signature rules and pendingTxId', async () => {
            const v = vectors.contractCall;
            const unsigned: ContractCallTransaction = { ...v.tx, signature: [] };
            assert.equal(W.pendingTxId(unsigned), v.pendingTxId);
            assert.equal(W.pendingTxId(unsigned), blake2b256(Buffer.from(v.preimageHex, 'hex')).toString('hex'));

            // two signatures from the vectors, assembled here
            const assembled = W.combineTxWithSigs(unsigned, [v.tx.signature[0], v.cosignature]);
            assert.equal(assembled.signature.length, 2);
            assert.ok(W.validateTransactionSignatures(assembled).valid);
            // the envelopes are in ascending order of their public keys, whatever order they were given in: account 1 ('0331…') before account 0 ('039d…')
            assert.deepEqual(assembled.signature, [v.cosignature, v.tx.signature[0]]);
            assert.deepEqual(W.combineTxWithSigs(unsigned, [v.cosignature, v.tx.signature[0]]).signature, assembled.signature);
            assert.ok(W.publicKeyOwnsAddress(assembled.from, assembled.signature[1].publickey));
            assert.ok(!W.publicKeyOwnsAddress(assembled.from, assembled.signature[0].publickey));

            // two signers here, verified under the node rules
            const signer1 = new W.SoftwareSigner(vectors.accounts[0].privateKey, vectors.accounts[0].mldsaSeed);
            const signer2 = new W.SoftwareSigner(vectors.accounts[1].privateKey, vectors.accounts[1].mldsaSeed);
            const detached = await W.getTxSignatures(unsigned, [signer1, signer2]);
            assert.equal(detached.length, 2);
            // in the order of the envelopes, not of the signers given: a signer's envelope is found by its public key
            assert.deepEqual(detached.map(sig => sig.publickey), [vectors.accounts[1].publicKey, vectors.accounts[0].publicKey]);
            assert.deepEqual((await W.getTxSignatures(unsigned, [signer2, signer1])).map(sig => sig.publickey), detached.map(sig => sig.publickey));
            const own = detached.find(sig => W.publicKeyOwnsAddress(unsigned.from, sig.publickey))!;
            const signed = W.combineTxWithSigs(unsigned, detached);
            assert.ok(W.validateTransactionSignatures(signed).valid);
            assert.ok(W.validateTransactionSignatures(W.combineTxWithSigs(unsigned, [v.cosignature, own])).valid, 'mixed vector and SDK signatures');
            signer1.dispose();
            signer2.dispose();

            assert.ok(W.validateTransactionAddressOwnership(assembled));
            assert.ok(W.validateTransactionAddressOwnership({ ...assembled, signature: [v.cosignature, v.tx.signature[0]] }), 'owner signature in any position');
            assert.ok(!W.validateTransactionAddressOwnership({ ...assembled, signature: [v.cosignature] }), 'no signer owns from');
            assert.ok(!W.validateTransactionAddressOwnership(unsigned));
            assert.ok(W.validateTransactionAddressOwnership(vectors.transfer.tx));

            assert.match(W.validateTransactionSignatures(unsigned).error!, /cannot be empty/);
            assert.match(W.validateTransactionSignatures({ ...signed, signature: [detached[0], detached[0]] }).error!, /Duplicate/);
            // the same signer twice, with two different signatures of the same data, is still a repeated public key
            assert.match(W.validateTransactionSignatures({ ...signed, signature: [own, v.tx.signature[0]] }).error!, /Duplicate/);
            assert.match(W.validateTransactionSignatures({ ...signed, signature: [detached[0], detached[1], v.cosignature, v.tx.signature[0]] }).error!, /more than 3/);
            assert.match(W.validateTransactionSignatures({ ...signed, amount: '1' }).error!, /Invalid signature for publickey/);
            assert.throws(() => W.combineTxWithSigs(unsigned, []), /At least one signature/);
            assert.throws(() => W.combineTxWithSigs(unsigned, [{ publickey: '', signature: 'ab' } as unknown as TransactionSignature]), /publickey/);
            assert.throws(() => W.combineTxWithSigs(unsigned, [{ publickey: detached[0].publickey, signature: detached[0].signature } as unknown as TransactionSignature]), /scheme/);
            assert.throws(() => W.combineTxWithSigs(unsigned, [{ ...detached[0], signature: [detached[0].signature[0]] }]), /signature/);
            // an envelope whose fields come in another order is written in the order the txid needs
            const reordered: TransactionSignature = { signature: detached[0].signature, scheme: detached[0].scheme, publickey: detached[0].publickey };
            assert.deepEqual(Object.keys(W.combineTxWithSigs(unsigned, [reordered]).signature[0]), ['publickey', 'scheme', 'signature']);
        });

        it('signTransaction refuses signers that do not control from, as the node creators do', async () => {
            const v = vectors.transfer.tx;
            const owner = new W.SoftwareSigner(vectors.accounts[0].privateKey, vectors.accounts[0].mldsaSeed);
            const other = new W.SoftwareSigner(vectors.accounts[1].privateKey, vectors.accounts[1].mldsaSeed);
            const build = (): TransferTransaction => W.buildTransferTx({ chainId: v.chainId, version: v.version, from: v.from, to: v.to, amount: '1', asset: AssetId.SBRIT, sequence: 1 });
            await assert.rejects(W.signTransaction(build(), [other]), /^Error: Signer does not control the from address$/);
            await assert.rejects(W.signTransaction(build(), [other, other]), /None of the 2 signers control the from address/);
            await assert.rejects(W.signTransaction(build(), []), /At least one signer/);
            const signed = await W.signTransaction(build(), [other, owner]);
            assert.equal(signed.signature.length, 2);
            assert.ok(W.validateTransactionSignatures(signed).valid);
            assert.ok(W.validateTransactionAddressOwnership(signed));
            const detached = await W.getTxSignatures(build(), [other]);
            assert.equal(detached.length, 1, 'detached co-signing stays unchecked');
            owner.dispose();
            other.dispose();
        });

        it('validates amounts with the node decimal rule', () => {
            assert.ok(W.validateAmount('0.00000001'));
            assert.ok(W.validateAmount('100'));
            assert.ok(W.validateAmount('1.123456789'));
            assert.ok(W.validateAmount('1e3'));
            assert.ok(!W.validateAmount('0'));
            assert.ok(!W.validateAmount('-1'));
            assert.ok(!W.validateAmount('abc'));
            assert.ok(!W.validateAmount(''));
            assert.ok(!W.validateAmount('0.000000001', { minAmount: '0.00000001' }));
            assert.ok(W.validateAmount('5', { minAmount: '1', maxAmount: '10' }));
            assert.ok(!W.validateAmount('11', { maxAmount: '10' }));
            assert.throws(() => W.buildTransferTx({ chainId: 1337, version: 1, from: vectors.accounts[0].address, to: vectors.accounts[1].address, amount: '0', asset: AssetId.SBRIT, sequence: 1 }), /Amount must be a positive number/);
        });

        it('contract call: parameterless call has empty data, string data and negative amounts are refused', () => {
            const v = vectors.contractCall.tx;
            const base = { chainId: v.chainId, version: v.version, from: v.from, to: v.to, method: 'query', codeHash: v.codeHash, sandboxHash: v.sandboxHash, sequence: 3 };
            assert.equal(W.buildContractCallTx(base).data, '');
            assert.equal(W.buildContractCallTx({ ...base, data: null }).data, '6e756c6c', 'null encodes as JSON null, as the node does');
            assert.notEqual(W.serializeForSigning(W.buildContractCallTx({ ...base, data: null, salt: 's', timestamp: 1 })), W.serializeForSigning(W.buildContractCallTx({ ...base, salt: 's', timestamp: 1 })));
            assert.equal(W.buildContractCallTx(base).amount, '0');
            assert.equal(W.buildContractCallTx({ ...base, amount: '2.5' }).amount, '2.5');
            assert.throws(() => W.buildContractCallTx({ ...base, data: 'abcd' as unknown as Record<string, unknown> }), /plain object/);
            assert.throws(() => W.buildContractCallTx({ ...base, amount: '-1' }), /cannot be negative/);
            assert.throws(() => W.buildContractCallTx({ ...base, amount: 'abc' }), /Invalid amount format/);
            assert.throws(() => W.buildContractCallTx({ ...base, method: ' ' }), /method name is required/);
            assert.throws(() => W.buildContractCallTx({ ...base, codeHash: '' }), /codeHash/);
        });
    });

    describe('wallet file', () => {
        it('applies the password policy', () => {
            assert.ok(W.validatePassword(vectors.walletFile.password).isValid);
            assert.ok(!W.validatePassword('short').isValid);
            assert.ok(!W.validatePassword('nouppercase#2026').isValid);
            assert.ok(!W.validatePassword('').isValid);
        });

        it('the scrypt key equals OpenSSL scrypt for a fresh salt, and refuses bad parameters', async () => {
            const salt = W.randomBytes(32);
            const params = { N: 2 ** 14, r: 8, p: 1, dkLen: 32 };
            const expected = scryptSync('Wallet-File#2026', salt, 32, { N: params.N, r: params.r, p: params.p });
            assert.equal(hex(await W.deriveKey('Wallet-File#2026', salt, params)), expected.toString('hex'));
            assert.equal(hex(await W.deriveKey('Wallet-File#2026', salt, { ...params, p: 2 })), scryptSync('Wallet-File#2026', salt, 32, { N: params.N, r: 8, p: 2 }).toString('hex'));
            await assert.rejects(W.deriveKey('x', salt, { ...params, N: 1000 }));
            await assert.rejects(W.deriveKey('x', salt, { ...params, dkLen: 16 }));
            await assert.rejects(W.deriveKey('x', salt, { ...params, r: 0 }));
        });

        it('opens the payload encrypted by OpenSSL scrypt and AES-GCM with the default parameters', async () => {
            const v = vectors.walletFile;
            assert.equal(v.payload.kdf, W.WALLET_KDF);
            assert.deepEqual(v.payload.kdfParams, W.DEFAULT_SCRYPT_PARAMS);
            const file: W.WalletData = { version: 1, ...v.payload, network: 'devnet', createdAt: new Date().toISOString(), metadata: {} };
            assert.equal(await W.openWalletFile(file, v.password), v.mnemonic);
        });

        it('file round trip with the default parameters, wrong password and password change', async () => {
            const mnemonic = W.generateMnemonic();
            const password = 'Wallet-File#2026';
            const file = await W.createWalletFile(mnemonic, password, { network: 'devnet' });
            assert.equal(file.version, 1);
            assert.equal(file.kdf, 'scrypt');
            assert.equal(file.metadata.kind, 'mnemonic');
            assert.deepEqual(file.kdfParams, W.DEFAULT_SCRYPT_PARAMS);
            assert.equal(await W.openWalletFile(JSON.parse(JSON.stringify(file)) as W.WalletData, password), mnemonic);
            await assert.rejects(W.openWalletFile(file, 'Wrong-Password#2026'));
            await assert.rejects(W.openWalletFile(file, 'short'), /at least 12 characters/);
            await assert.rejects(W.openWalletFile({ ...file, version: 2 }, password));
            await assert.rejects(W.openWalletFile({ ...file, kdf: 'argon2id' as unknown as 'scrypt' }, password));
            const changed = await W.changeWalletPassword(file, password, 'Another-Pass#2027');
            assert.equal(await W.openWalletFile(changed, 'Another-Pass#2027'), mnemonic);
            assert.equal(changed.createdAt, file.createdAt);
            assert.equal(changed.metadata.kind, 'mnemonic');
            // a file whose sealed payload is not a mnemonic cannot be opened or given a new password
            const other = await W.aesEncryptScrypt(JSON.stringify({ privateKey: 'ab'.repeat(32) }), password, { N: 2 ** 14, r: 8, p: 1, dkLen: 32 });
            await assert.rejects(W.openWalletFile({ ...file, ...other }, password), /does not contain a mnemonic/);
            await assert.rejects(W.changeWalletPassword({ ...file, ...other }, password, 'Another-Pass#2027'), /does not contain a mnemonic/);
        });

        it('validates the recovery phrase on create and on open, and stores it in canonical form', async () => {
            const password = 'Wallet-File#2026';
            await assert.rejects(W.createWalletFile('not a valid phrase at all', password, { network: 'devnet' }), /Invalid mnemonic phrase/);
            await assert.rejects(W.createWalletFile('', password, { network: 'devnet' }), /Invalid mnemonic phrase/);
            const spaced = '  ' + vectors.mnemonic.toUpperCase().replace(/ /g, '   ') + '\n';
            const file = await W.createWalletFile(spaced, password, { network: 'devnet' });
            assert.equal(await W.openWalletFile(file, password), vectors.mnemonic);
            const bad = await W.aesEncryptScrypt(JSON.stringify({ mnemonic: 'abandon abandon abandon' }), password, { N: 2 ** 14, r: 8, p: 1, dkLen: 32 });
            await assert.rejects(W.openWalletFile({ ...file, ...bad }, password), /Invalid mnemonic phrase/);
            const none = await W.aesEncryptScrypt(JSON.stringify({ other: 1 }), password, { N: 2 ** 14, r: 8, p: 1, dkLen: 32 });
            await assert.rejects(W.openWalletFile({ ...file, ...none }, password), /does not contain a mnemonic/);
        });
    });

    describe('hybrid signature cases (specification section 9.5)', () => {
        const account = vectors.accounts[0];
        const other = vectors.accounts[1];
        const dataHex = vectors.transfer.preimageHex;
        const envelopeOf = (signature: string[], publickey: string[] = account.publicKey, scheme: string = SCHEME_SECP256K1_MLDSA65): TransactionSignature => ({ publickey, scheme, signature });
        const signed = (): string[] => W.sign(dataHex, account.privateKey, account.mldsaSeed);
        const transferWith = (envelope: TransactionSignature): TransferTransaction => ({ ...vectors.transfer.tx, signature: [envelope] });

        it('the data is the signing preimage of the vector transfer, the keys are account 0, index 0', () => {
            assert.equal(W.serializeForSigning(vectors.transfer.tx), dataHex);
            assert.equal(account.address, SPEC.accounts[0].address);
            assert.equal(vectors.transfer.tx.from, account.address);
        });

        it('case 1: a signature made by the SDK, its ML-DSA part verifies in @noble/post-quantum with the context', () => {
            const signature = signed();
            assert.ok(nobleVerifies(dataHex, signature[1], account.publicKey[1]));
            assert.ok(!nobleVerifies(dataHex, signature[1], account.publicKey[1], null), 'not without the context');
            assert.ok(tinyVerifies(dataHex, signature[0], account.publicKey[0]));
        });

        it('case 2: an ML-DSA signature made by @noble/post-quantum with the context verifies in the SDK', () => {
            const signature = [signed()[0], nobleSigns(dataHex, account.mldsaSeed, MLDSA_CONTEXT)];
            assert.ok(W.verify(dataHex, signature, account.publicKey));
            assert.ok(W.verifyEnvelope(dataHex, envelopeOf(signature)));
            assert.ok(W.validateTransactionSignatures(transferWith(envelopeOf(signature))).valid);
            assert.ok(W.verifyEnvelope(dataHex, vectors.transfer.tx.signature[0]), 'the vector envelope, both parts made outside the SDK');
        });

        it('case 3: an ML-DSA signature made without the context string is rejected', () => {
            const signature = [signed()[0], nobleSigns(dataHex, account.mldsaSeed, null)];
            assert.ok(nobleVerifies(dataHex, signature[1], account.publicKey[1], null), 'valid without the context');
            assert.ok(!W.verify(dataHex, signature, account.publicKey));
            assert.ok(!W.verifyEnvelope(dataHex, envelopeOf(signature)));
            const otherContext = [signature[0], nobleSigns(dataHex, account.mldsaSeed, Buffer.from('other', 'utf8'))];
            assert.ok(!W.verify(dataHex, otherContext, account.publicKey), 'another context');
        });

        it('case 4: the ECDSA signature changed by one bit is rejected', () => {
            const signature = signed();
            const bytes = Buffer.from(signature[0], 'hex');
            bytes[bytes.length - 1] ^= 0x01;
            assert.ok(!W.verifyEnvelope(dataHex, envelopeOf([bytes.toString('hex'), signature[1]])));
            assert.ok(!W.validateTransactionSignatures(transferWith(envelopeOf([bytes.toString('hex'), signature[1]]))).valid);
        });

        it('case 5: the ML-DSA signature changed by one bit is rejected', () => {
            const signature = signed();
            const bytes = Buffer.from(signature[1], 'base64');
            bytes[100] ^= 0x01;
            const changed = bytes.toString('base64');
            assert.equal(changed.length, 4412);
            assert.ok(!W.verifyEnvelope(dataHex, envelopeOf([signature[0], changed])));
            assert.ok(!W.validateTransactionSignatures(transferWith(envelopeOf([signature[0], changed]))).valid);
        });

        it('case 6: the ML-DSA signature removed, one entry in the list, is rejected', () => {
            const signature = signed();
            assert.ok(!W.verify(dataHex, [signature[0]], account.publicKey));
            assert.ok(!W.verifyEnvelope(dataHex, envelopeOf([signature[0]])));
            assert.ok(!W.verifyEnvelope(dataHex, envelopeOf([signature[1]])));
            assert.ok(!W.verifyEnvelope(dataHex, envelopeOf([signature[0], ''])));
            assert.ok(!W.verifyEnvelope(dataHex, envelopeOf([signature[0], signature[1], signature[1]])));
            assert.ok(!W.verifyEnvelope(dataHex, envelopeOf(signature, [account.publicKey[0]])), 'one key in the list');
            assert.ok(!W.validateTransactionSignatures(transferWith(envelopeOf([signature[0]]))).valid);
        });

        it('case 7: another scheme identifier is rejected', () => {
            const signature = signed();
            assert.ok(W.verifyEnvelope(dataHex, envelopeOf(signature)));
            for (const scheme of ['secp256k1', 'ml-dsa-65', 'SECP256K1+ML-DSA-65', '']) {
                assert.ok(!W.verifyEnvelope(dataHex, envelopeOf(signature, account.publicKey, scheme)), scheme);
                assert.ok(!W.validateTransactionSignatures(transferWith(envelopeOf(signature, account.publicKey, scheme))).valid, scheme);
                assert.ok(!W.validateTransactionAddressOwnership(transferWith(envelopeOf(signature, account.publicKey, scheme))), scheme);
            }
        });

        it('case 8: another valid ML-DSA key with its own valid signature verifies, and does not control the address', () => {
            const publickey = [account.publicKey[0], other.publicKey[1]];
            const signature = W.sign(dataHex, account.privateKey, other.mldsaSeed);
            const envelope = envelopeOf(signature, publickey);
            assert.ok(W.verifyEnvelope(dataHex, envelope));
            const tx = transferWith(envelope);
            assert.ok(W.validateTransactionSignatures(tx).valid);
            assert.ok(!W.publicKeyOwnsAddress(tx.from, publickey));
            assert.ok(!W.validateTransactionAddressOwnership(tx));
            assert.ok(W.validateTransactionAddressOwnership(transferWith(envelopeOf(signed()))));
        });

        it('case 9: the data changed by one byte is rejected', () => {
            const signature = signed();
            const bytes = Buffer.from(dataHex, 'hex');
            bytes[10] ^= 0xff;
            assert.ok(!W.verifyEnvelope(bytes.toString('hex'), envelopeOf(signature)));
            assert.ok(!W.validateTransactionSignatures({ ...transferWith(envelopeOf(signature)), amount: '12.6' }).valid);
        });

        it('case 10: two signatures of the same data by the same key differ, and both verify', () => {
            const first = signed();
            const second = signed();
            assert.notEqual(first[1], second[1]);
            assert.notEqual(first[0], second[0]);
            assert.ok(W.verifyEnvelope(dataHex, envelopeOf(first)));
            assert.ok(W.verifyEnvelope(dataHex, envelopeOf(second)));
        });

        it('case 11: the transaction id is the same before and after the transaction goes through the deterministic JSON', async () => {
            const v = vectors.transfer.tx;
            const signer = new W.SoftwareSigner(account.privateKey, account.mldsaSeed);
            const tx = await W.signTransaction(W.buildTransferTx({ chainId: v.chainId, version: v.version, from: v.from, to: v.to, amount: v.amount, asset: v.asset, sequence: v.sequence, timestamp: v.timestamp, salt: v.salt }), [signer]);
            signer.dispose();
            const received = JSON.parse(W.txToString(tx)) as TransferTransaction;
            assert.equal(W.computeTxId(received), W.computeTxId(tx));
            assert.ok(W.validateTransactionSignatures(received).valid);
            assert.equal(W.computeTxId(JSON.parse(W.txToString(vectors.transfer.tx)) as TransferTransaction), vectors.transfer.txid);
        });

        it('case 12: the ECDSA signature with s replaced by n - s (high-S) is rejected', () => {
            const signature = signed();
            const flipped = highS(signature[0]);
            assert.notEqual(flipped, signature[0]);
            assert.ok(tinyVerifies(dataHex, flipped, account.publicKey[0]), 'a valid ECDSA signature in its high-S spelling');
            assert.ok(opensslVerifies(dataHex, flipped, account.publicKey[0]));
            assert.ok(!W.verify(dataHex, [flipped, signature[1]], account.publicKey));
            assert.ok(!W.verifyEnvelope(dataHex, envelopeOf([flipped, signature[1]])));
            const tx = transferWith(envelopeOf([flipped, signature[1]]));
            assert.ok(!W.validateTransactionSignatures(tx).valid);
            assert.notEqual(W.computeTxId(tx), W.computeTxId(transferWith(envelopeOf(signature))), 'it would be a second transaction id');
        });

        it('case 13: the secp256k1 public key or the ECDSA signature in upper-case hex is rejected', () => {
            const signature = signed();
            const upperKey = [account.publicKey[0].toUpperCase(), account.publicKey[1]];
            assert.ok(!W.verifyEnvelope(dataHex, envelopeOf([signature[0].toUpperCase(), signature[1]])));
            assert.ok(!W.verifyEnvelope(dataHex, envelopeOf(signature, upperKey)));
            assert.ok(!W.validateTransactionSignatures(transferWith(envelopeOf(signature, upperKey))).valid);
            assert.ok(!W.publicKeyOwnsAddress(account.address, upperKey));
            assert.ok(!W.verify(dataHex.toUpperCase(), signature, account.publicKey), 'the data too is lower-case hex');
        });

        it('case 14: an ML-DSA entry in another Base64 spelling of the same bytes is rejected', () => {
            const signature = signed();
            const key = otherBase64Spelling(account.publicKey[1]);
            assert.notEqual(key, account.publicKey[1]);
            assert.equal(key.length, 2604);
            assert.ok(Buffer.from(key, 'base64').equals(Buffer.from(account.publicKey[1], 'base64')), 'the same key bytes');
            assert.ok(!W.verifyEnvelope(dataHex, envelopeOf(signature, [account.publicKey[0], key])));
            assert.ok(!W.validateTransactionSignatures(transferWith(envelopeOf(signature, [account.publicKey[0], key]))).valid);
            assert.ok(!W.publicKeyOwnsAddress(account.address, [account.publicKey[0], key]));
            assert.throws(() => W.createUserAddress([account.publicKey[0], key]));
            // the signature has no unused bits (3,309 bytes are 1,103 groups of three); its other spellings are another alphabet or a line break
            const urlSafe = signature[1].replace(/\+/g, '-').replace(/\//g, '_');
            assert.notEqual(urlSafe, signature[1]);
            assert.ok(Buffer.from(urlSafe, 'base64url').equals(Buffer.from(signature[1], 'base64')), 'the same signature bytes');
            assert.ok(!W.verifyEnvelope(dataHex, envelopeOf([signature[0], urlSafe])));
            assert.ok(!W.verifyEnvelope(dataHex, envelopeOf([signature[0], signature[1].slice(0, 76) + '\n' + signature[1].slice(76)])));
        });

        it('case 15: an envelope with a field beyond publickey, scheme and signature is rejected', () => {
            const envelope = envelopeOf(signed());
            const tx = transferWith(envelope);
            assert.ok(W.validateTransactionSignatures(tx).valid);
            const extra = transferWith({ ...envelope, zz: 1 } as unknown as TransactionSignature);
            assert.notEqual(W.computeTxId(extra), W.computeTxId(tx), 'it would be a second transaction id');
            assert.match(W.validateTransactionSignatures(extra).error!, /Signature 0: Unexpected field zz/);
            assert.match(W.validateTransactionSignatures(transferWith({ ...envelope, receivedAt: 1760000000000 } as unknown as TransactionSignature)).error!, /Unexpected field receivedAt/);
            // an extra field reaches a transaction neither through the signers nor through combineTxWithSigs
            const call = vectors.contractCall;
            const collected = [{ ...call.tx.signature[0], receivedAt: 1 }, { ...call.cosignature, receivedAt: 2 }] as unknown as TransactionSignature[];
            const assembled = W.combineTxWithSigs({ ...call.tx, signature: [] }, collected);
            assert.deepEqual(assembled.signature.map(sig => Object.keys(sig)), [['publickey', 'scheme', 'signature'], ['publickey', 'scheme', 'signature']]);
            assert.ok(W.validateTransactionSignatures(assembled).valid);
        });

        it('case 16: the envelopes of a transaction in another order are rejected', async () => {
            const call = vectors.contractCall;
            const unsigned: ContractCallTransaction = { ...call.tx, signature: [] };
            const third = vectors.accounts[2];
            const signer = new W.SoftwareSigner(third.privateKey, third.mldsaSeed);
            const [thirdEnvelope] = await W.getTxSignatures(unsigned, [signer]);
            signer.dispose();
            // ascending by publickey[0]: account 2 ('02ae…'), account 1 ('0331…'), account 0 ('039d…')
            const ordered = [thirdEnvelope, call.cosignature, call.tx.signature[0]];
            assert.deepEqual(ordered.map(sig => sig.publickey[0]), [...ordered.map(sig => sig.publickey[0])].sort());
            const tx = W.combineTxWithSigs(unsigned, [call.tx.signature[0], thirdEnvelope, call.cosignature]);
            assert.deepEqual(tx.signature, ordered);
            assert.ok(W.validateTransactionSignatures(tx).valid);
            for (const other of [[ordered[1], ordered[0], ordered[2]], [ordered[0], ordered[2], ordered[1]], [ordered[2], ordered[1], ordered[0]], [ordered[1], ordered[0]]]) {
                const reordered = { ...tx, signature: other };
                assert.match(W.validateTransactionSignatures(reordered).error!, /must be in ascending order of their public keys/);
                assert.notEqual(W.computeTxId(reordered), W.computeTxId({ ...tx, signature: [...other].sort((a, b) => (a.publickey[0] < b.publickey[0] ? -1 : 1)) }), 'it would be a second transaction id');
            }
            // the same secp256k1 key with two ML-DSA keys: the second entry decides the order
            const a = { ...ordered[0], publickey: [ordered[0].publickey[0], vectors.accounts[0].publicKey[1]] };
            const b = { ...ordered[0], publickey: [ordered[0].publickey[0], vectors.accounts[1].publicKey[1]] };
            const [first, second] = a.publickey[1] < b.publickey[1] ? [a, b] : [b, a];
            assert.deepEqual(W.combineTxWithSigs(unsigned, [second, first]).signature.map(sig => sig.publickey[1]), [first.publickey[1], second.publickey[1]]);
            assert.match(W.validateTransactionSignatures({ ...tx, signature: [second, first] }).error!, /ascending order/);
            // signTransaction writes the order too, whatever the order of the signers
            const owner = new W.SoftwareSigner(vectors.accounts[0].privateKey, vectors.accounts[0].mldsaSeed);
            const cosigner = new W.SoftwareSigner(vectors.accounts[1].privateKey, vectors.accounts[1].mldsaSeed);
            const signedCall = await W.signTransaction({ ...unsigned }, [owner, cosigner]);
            owner.dispose();
            cosigner.dispose();
            assert.deepEqual(signedCall.signature.map(sig => sig.publickey), [vectors.accounts[1].publicKey, vectors.accounts[0].publicKey]);
            assert.ok(W.validateTransactionSignatures(signedCall).valid);
        });
    });
});
