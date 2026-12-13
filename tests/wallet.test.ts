/**
 * The wallet core against the committed vectors and against independent implementations, for the signature
 * scheme secp256k1.
 *
 *   npm test
 *
 * tests/wallet-vectors.json is written by `npm run vectors` (scripts/vectors.ts) from implementations that
 * do not share code with src/ or with the crypto package: bip39, bip32 and tiny-secp256k1 for the keys and the
 * ECDSA signatures, node:crypto (OpenSSL) for SHA-256, RIPEMD-160, scrypt and AES-256-GCM, blakejs for Blake2b,
 * and a Base32 and a key string writer of its own. The tests here also call those libraries directly on fresh
 * values. The protocol constants and transaction types are not compared: the SDK imports them from
 * streembit-bc-types, as the node does.
 *
 * The secp256k1 keys of section 9 of the signature and address specification are written out below (SPEC) and
 * compared with the vectors and with src/. The signature cases are the last group of tests.
 *
 * The scheme ed25519, the scheme of a new wallet, has its own section of the vectors: the secret of an address by
 * SLIP-0010 written out on node:crypto, the public key and the signature by @noble/curves. Its signatures are
 * deterministic, so the signature and the transaction id are compared as they are.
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
import { SIGNATURE_SCHEMES as CRYPTO_SCHEMES, implementedSchemes } from 'streembit-bc-crypto';
import { ed25519 as nobleEd25519 } from '@noble/curves/ed25519.js';
import { AssetId, SBRIT_FEE_AMOUNT, SCHEME_ED25519, SCHEME_SECP256K1, SCHEME_SECP256K1_MLDSA65, SCHEME_MLDSA65, SCHEME_MLDSA87, SIGNATURE_SCHEMES, SIGNATURE_CONTEXT_TEXT } from 'streembit-bc-types';
import type { TransferTransaction, ContractCallTransaction, TransactionSignature, TxSignParam, SignerPublicKey, SignatureScheme } from 'streembit-bc-types';

import * as W from '../src';

interface VectorAccount {
    account: number;
    index: number;
    path: string;
    privateKeyHex: string;
    publicKeyHex: string;
    key: TxSignParam;
    address: string;
    publicKeyString: string;
    secretString: string;
}

interface Vectors {
    generatedBy: { repository: string; version: string; generatedAt: string };
    chainId: number;
    version: number;
    scheme: string;
    mnemonic: string;
    refusedMnemonic: string;
    seed: string;
    accounts: VectorAccount[];
    contractAddress: { cid32: string; address: string };
    deployedContractAddress: { filePath: string; address: string };
    idContractAddress: { cid32: string; address: string };
    encoding: { json: string };
    hashes: { input: string; blake2b256: string; sha256: string; ripemd160: string; hash160: string; doubleSha256: string };
    salt: { input: string; salt: string };
    signature: { dataHex: string; envelope: TransactionSignature };
    transfer: { tx: TransferTransaction; preimageHex: string; txid: string };
    contractCall: { tx: ContractCallTransaction; preimageHex: string; txid: string; cosignature: TransactionSignature; pendingTxId: string };
    ed25519: { scheme: string; accounts: VectorAccount[]; signature: { dataHex: string; envelope: TransactionSignature }; transfer: { tx: TransferTransaction; preimageHex: string; txid: string } };
    walletFile: { password: string; mnemonic: string; payload: W.EncryptedPayload; refusedPayload: W.EncryptedPayload };
}

const vectors = JSON.parse(readFileSync(path.join(__dirname, 'wallet-vectors.json'), 'utf8')) as Vectors;
const hex = (bytes: Uint8Array): string => Buffer.from(bytes).toString('hex');
const blake2b256 = (data: Uint8Array): Buffer => Buffer.from(blake.blake2b(data, undefined, 32));
const sha256 = (data: Uint8Array): Buffer => createHash('sha256').update(data).digest();
const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

/** Base32 of RFC 4648 in upper case, without padding */
function b32(bytes: Uint8Array): string {
    let bits = '';
    for (const byte of bytes) bits += byte.toString(2).padStart(8, '0');
    let out = '';
    for (let i = 0; i < bits.length; i += 5) out += BASE32[parseInt(bits.slice(i, i + 5).padEnd(5, '0'), 2)];
    return out;
}

/** The bytes of a Base32 text */
function unb32(text: string): Buffer {
    let bits = '';
    for (const char of text) bits += BASE32.indexOf(char).toString(2).padStart(5, '0');
    const bytes = Buffer.alloc(Math.floor(bits.length / 8));
    for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(bits.slice(i * 8, i * 8 + 8), 2);
    return bytes;
}

/** The same bytes in another Base32 spelling: the unused bits of the last character changed */
function otherBase32Spelling(text: string): string {
    return text.slice(0, -1) + BASE32[BASE32.indexOf(text.slice(-1)) ^ 1];
}

/** Section 9 of the specification: the mnemonic, the seed and the secp256k1 keys an implementation must reproduce. */
const SPEC = {
    mnemonic: `${'abandon '.repeat(23)}art`,
    refusedMnemonic: `${'abandon '.repeat(11)}about`,
    seed: '408b285c123836004f4b8842c89324c1f01382450c0d439af345ba7fc49acf705489c6fc77dbd4e3dc1dd8cc6bc9f043db8ada1e243c4a0eafb290d399480840',
    accounts: [
        { path: "m/44'/19640701'/0'/0/0", privateKey: '26cf91088c641af09588d845ff7c1c354c6b2c0d911010adfaf44a4447e15860', publicKey: '039d8e8e9816a8b76818b0efb635577785c026be5d3b46e18241930ab9dd2136cd' },
        { path: "m/44'/19640701'/0'/0/1", privateKey: '65548c4e30c1a15dab3fc3272fe6a59f3629296a485c6a375bc03d51972c05d9', publicKey: '03314ffa45cd5604a12f520aa60948038823cc2ef401fd3b12ae6eccc36ca63b35' },
        { path: "m/44'/19640701'/1'/0/0", privateKey: '6a2abefdddd3c49c482455fd13dae01dadf4f3f152ffcbed40d48df65ca1a99a', publicKey: '02ae61cd47996178bd44124a87ff43cc956a5bc2650d3d6316b6dc154c82b1bf70' }
    ],
    chainId: 1337,
    idContract: { cid32: '11'.repeat(32), address: 'CB3CFEe4VomJTFPaCmZt2uageVKGMmXR8nZypgfsqpEoMa5jHoCZ' }
};

/** The public key of a vector account, without its secret */
const publicKeyOf = (account: VectorAccount): SignerPublicKey => ({ keysource: 'key', publickey: account.key.publickey, scheme: account.key.scheme });

function pad32(part: Buffer): Buffer {
    const trimmed = part[0] === 0 && part.length > 32 ? part.subarray(1) : part;
    return Buffer.concat([Buffer.alloc(32 - trimmed.length), trimmed]);
}

/** The r and s of a DER ECDSA signature, each 32 bytes. DER: 30 len 02 rlen r 02 slen s */
function derParts(der: Buffer): { r: Buffer; s: Buffer } {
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

/** The same ECDSA signature (Base32 DER) with s replaced by n - s: valid ECDSA in its high-S spelling. */
function highS(signature: string): string {
    const n = BigInt('0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141');
    const { r, s } = derParts(unb32(signature));
    const flipped = Buffer.from((n - BigInt('0x' + s.toString('hex'))).toString(16).padStart(64, '0'), 'hex');
    const body = Buffer.concat([derInteger(r), derInteger(flipped)]);
    return b32(Buffer.concat([Buffer.from([0x30, body.length]), body]));
}

/** tiny-secp256k1 verifies a Base32 DER signature over SHA-256 of the data with a Base32 key. */
function tinyVerifies(dataHex: string, signature: string, publicKey: string): boolean {
    const { r, s } = derParts(unb32(signature));
    return ecc.verify(sha256(Buffer.from(dataHex, 'hex')), unb32(publicKey), Buffer.concat([r, s]));
}

/** OpenSSL verifies the Base32 DER signature over SHA-256 of the data with a Base32 key, the key given as its two coordinates. */
function opensslVerifies(dataHex: string, signature: string, publicKey: string): boolean {
    const uncompressed = ECDH.convertKey(unb32(publicKey), 'secp256k1', undefined, undefined, 'uncompressed') as Buffer;
    const key = createPublicKey({
        key: { kty: 'EC', crv: 'secp256k1', x: uncompressed.subarray(1, 33).toString('base64url'), y: uncompressed.subarray(33, 65).toString('base64url') },
        format: 'jwk'
    });
    return createVerify('SHA256').update(Buffer.from(dataHex, 'hex')).verify(key, unb32(signature));
}

describe(`Wallet core against the vectors (${vectors.generatedBy.repository} ${vectors.generatedBy.version})`, () => {

    describe('encoding', () => {
        it('deterministic JSON equals the vector (sorted keys, undefined dropped, BigInt as "<n>n")', () => {
            const input = { z: 1, a: { d: 'x', c: [3, { b: 2, a: 1 }] }, u: undefined, big: 10n };
            assert.equal(W.encodeDeterministicJSON(input, { asString: true }), vectors.encoding.json);
        });

        it('hex, Base32 and Base64 round trips match Buffer and the Base32 written out here', () => {
            assert.equal(W.bytesToHex(W.hexToBytes('00ff10')), '00ff10');
            const bytes = new Uint8Array([0, 1, 2, 3, 250, 254, 255]);
            assert.equal(W.bytesToBase64(bytes), Buffer.from(bytes).toString('base64'));
            assert.equal(hex(W.base64ToBytes(W.bytesToBase64(bytes))), hex(bytes));
            assert.equal(W.bytesToBase32(bytes), b32(bytes));
            assert.equal(hex(W.base32ToBytes(W.bytesToBase32(bytes))), hex(bytes));
            const fresh = W.randomBytes(100);
            assert.equal(W.bytesToBase32(fresh), b32(fresh));
            assert.equal(hex(W.base32ToBytes(b32(fresh))), hex(fresh));
            assert.throws(() => W.hexToBytes('abc'));
        });

        it('hexToBytes, base32ToBytes and base64ToBytes accept one written form only', () => {
            assert.throws(() => W.hexToBytes('00FF10'), /Invalid hex/);
            assert.throws(() => W.hexToBytes('00Ff'), /Invalid hex/);
            const text = W.bytesToBase64(new Uint8Array([1, 2, 3, 4, 5]));
            assert.equal(text, 'AQIDBAU=');
            assert.throws(() => W.base64ToBytes('AQIDBAV='), /Invalid Base64/);
            assert.throws(() => W.base64ToBytes('AQIDBAU'), /Invalid Base64/);
            const base32 = W.bytesToBase32(new Uint8Array([1, 2, 3, 4, 5, 6]));
            assert.equal(base32, 'AEBAGBAFAY');
            assert.equal(unb32(otherBase32Spelling(base32)).toString('hex'), '010203040506', 'another spelling of the same bytes');
            assert.throws(() => W.base32ToBytes(otherBase32Spelling(base32)), /Invalid Base32/);
            assert.throws(() => W.base32ToBytes(base32.toLowerCase()), /Invalid Base32/);
            assert.throws(() => W.base32ToBytes(`${base32}======`), /Invalid Base32/);
            assert.throws(() => W.base32ToBytes(`${base32}A`), /Invalid Base32/);
            assert.throws(() => W.base32ToBytes(`AEBA GBAFAY`), /Invalid Base32/);
            assert.throws(() => W.base32ToBytes('AEBAGBAF18'), /Invalid Base32/);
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

    describe('signature schemes', () => {
        it('the scheme names of streembit-bc-types and of the crypto package are the same list, both ways', () => {
            const types = [...SIGNATURE_SCHEMES] as string[];
            const crypto = [...CRYPTO_SCHEMES] as string[];
            assert.equal(new Set(types).size, types.length, 'no name twice in streembit-bc-types');
            assert.equal(new Set(crypto).size, crypto.length, 'no name twice in the crypto package');
            assert.deepEqual(types.filter(name => !crypto.includes(name)), [], 'names of streembit-bc-types the crypto package does not have');
            assert.deepEqual(crypto.filter(name => !types.includes(name)), [], 'names of the crypto package streembit-bc-types does not have');
            assert.equal(types.length, crypto.length);
        });

        it('the SDK passes on no scheme name and no shape of the crypto package: they come from streembit-bc-types', () => {
            const exported = W as unknown as Record<string, unknown>;
            assert.equal(exported.SIGNATURE_SCHEMES, undefined);
            assert.equal(exported.SCHEME_SECP256K1, undefined);
            assert.equal(exported.getCrypto, undefined);
            assert.equal(SIGNATURE_CONTEXT_TEXT, 'streembit');
        });

        it('a scheme whose provider is not implemented yet says so; an unknown scheme is refused', () => {
            assert.ok(implementedSchemes().includes(SCHEME_SECP256K1));
            assert.throws(() => W.createKeyPair(SCHEME_MLDSA87), /The signature scheme ml-dsa-87 is not implemented/);
            assert.throws(() => W.deriveFromSeed(W.hexToBytes(vectors.seed), SCHEME_MLDSA87, 0, 0), /not implemented/);
            assert.throws(() => W.createKeyPair('none' as SignatureScheme), /is not implemented/);
            const key = publicKeyOf(vectors.accounts[0]);
            assert.ok(!W.isPublicKey({ ...key, scheme: SCHEME_SECP256K1_MLDSA65 }));
            assert.ok(!W.isPublicKey({ ...key, scheme: 'none' as SignatureScheme }));
            assert.throws(() => W.createUserAddress({ ...key, scheme: SCHEME_SECP256K1_MLDSA65 }));
        });
    });

    describe('keys and addresses', () => {
        it('derives the vector accounts from the vector mnemonic', () => {
            const seed = W.seedFromMnemonic(vectors.mnemonic);
            assert.equal(hex(seed), vectors.seed);
            assert.equal(vectors.scheme, SCHEME_SECP256K1);
            for (const expected of vectors.accounts) {
                const account = W.deriveFromSeed(seed, SCHEME_SECP256K1, expected.account, expected.index);
                assert.deepEqual(account, { ...expected.key, address: expected.address });
                assert.deepEqual(Object.keys(account).sort(), ['address', 'keysecret', 'keysource', 'publickey', 'scheme']);
                const only = W.deriveAddressOnly(seed, SCHEME_SECP256K1, expected.account, expected.index);
                assert.deepEqual(only, { ...publicKeyOf(expected), address: expected.address });
                assert.equal((only as unknown as Record<string, unknown>).keysecret, undefined, 'no secret');
                assert.deepEqual(W.deriveAccount(vectors.mnemonic, SCHEME_SECP256K1, expected.account, expected.index), account);
            }
        });

        it('the vectors and the SDK equal the secp256k1 keys of the specification (section 9)', () => {
            assert.equal(vectors.mnemonic, SPEC.mnemonic);
            assert.equal(vectors.seed, SPEC.seed);
            assert.equal(vectors.chainId, SPEC.chainId);
            assert.equal(hex(W.seedFromMnemonic(SPEC.mnemonic)), SPEC.seed);
            assert.equal(vectors.accounts.length, SPEC.accounts.length);
            SPEC.accounts.forEach((spec, i) => {
                const v = vectors.accounts[i];
                assert.equal(v.path, spec.path);
                assert.equal(v.privateKeyHex, spec.privateKey);
                assert.equal(v.publicKeyHex, spec.publicKey);
                assert.equal(v.key.keysecret, b32(Buffer.from(spec.privateKey, 'hex')));
                assert.equal(v.key.keysecret.length, 52);
                assert.deepEqual(v.key.publickey, [b32(Buffer.from(spec.publicKey, 'hex'))]);
                assert.equal(v.key.publickey[0].length, 53);
                assert.equal(v.address.length, 52);
                assert.deepEqual(W.keyPairOf(v.key.keysecret, SCHEME_SECP256K1), v.key);
                assert.equal(hex(W.publicKeyBytes(publicKeyOf(v))), spec.publicKey);
                assert.equal(W.createUserAddress(publicKeyOf(v)), v.address);
            });
            assert.equal(vectors.idContractAddress.address, SPEC.idContract.address);
            assert.equal(W.encodeContractAddress(SPEC.chainId, W.hexToBytes(SPEC.idContract.cid32)), SPEC.idContract.address);
        });

        it('a 12-word mnemonic is refused', async () => {
            assert.equal(vectors.refusedMnemonic, SPEC.refusedMnemonic);
            assert.ok(!W.validateMnemonic(SPEC.refusedMnemonic));
            assert.throws(() => W.seedFromMnemonic(SPEC.refusedMnemonic), /Invalid mnemonic phrase/);
            assert.throws(() => W.deriveAccount(SPEC.refusedMnemonic, SCHEME_SECP256K1), /Invalid mnemonic phrase/);
            await assert.rejects(W.createWalletFile(SPEC.refusedMnemonic, vectors.walletFile.password, { network: 'devnet' }), /Invalid mnemonic phrase/);
            const sealed: W.WalletData = { version: 1, ...vectors.walletFile.refusedPayload, network: 'devnet', scheme: SCHEME_ED25519, createdAt: new Date().toISOString(), metadata: {} };
            await assert.rejects(W.openWalletFile(sealed, vectors.walletFile.password), /Invalid mnemonic phrase/);
        });

        it('a fresh mnemonic derives like bip39, bip32 and tiny-secp256k1', () => {
            const mnemonic = W.generateMnemonic();
            assert.equal(mnemonic.split(' ').length, 24);
            assert.ok(W.validateMnemonic(mnemonic));
            assert.ok(W.validateMnemonic('  ' + mnemonic.toUpperCase().replace(/ /g, '   ') + '\n'));
            const seed = W.seedFromMnemonic(mnemonic);
            const account = W.deriveFromSeed(seed, SCHEME_SECP256K1, 2, 5);
            const seedRef = mnemonicToSeedSync(mnemonic, '');
            const ref = BIP32Factory(ecc).fromSeed(seedRef).derivePath(`m/44'/${W.STREEMBIT_COIN_TYPE}'/2'/0/5`);
            assert.equal(hex(seed), seedRef.toString('hex'));
            assert.equal(account.keysecret, b32(ref.privateKey!));
            assert.deepEqual(account.publickey, [b32(ref.publicKey)]);
            assert.ok(account.address.startsWith('SB'));
            assert.ok(W.validateAddress(account.address));
            assert.ok(W.isUserAddress(account.address));
            assert.ok(!W.isContractAddress(account.address));
            assert.equal(W.getAddressType(account.address), 'user');
            assert.ok(W.publicKeyOwnsAddress(account.address, account));
            const other = W.deriveFromSeed(seed, SCHEME_SECP256K1, 2, 6);
            assert.notEqual(other.address, account.address);
            assert.ok(!W.publicKeyOwnsAddress(account.address, other), 'another key gives another address');
            assert.ok(!W.publicKeyOwnsAddress(account.address, { ...account, publickey: [] }));
            assert.ok(!W.publicKeyOwnsAddress(account.address, { ...account, publickey: [account.publickey[0], account.publickey[0]] }));
            assert.ok(!W.publicKeyOwnsAddress(account.address, { ...account, keysource: 'location' }), 'a key that is not carried owns nothing here');
            assert.throws(() => W.deriveFromSeed(seed, SCHEME_SECP256K1, -1, 0), /non-negative integers/);
            assert.throws(() => W.deriveFromSeed(seed, SCHEME_SECP256K1, 0, 1.5), /non-negative integers/);
        });

        it('a user address is Base58Check(two version bytes || Blake2b-256("SB-ADDR" || len || scheme || key bytes)) computed with blakejs', () => {
            const account = vectors.accounts[0];
            const scheme = Buffer.from('secp256k1', 'utf8');
            assert.equal(scheme.length, 9);
            const preimage = Buffer.concat([Buffer.from('SB-ADDR', 'utf8'), Buffer.from([scheme.length]), scheme, Buffer.from(account.publicKeyHex, 'hex')]);
            const payload = blake2b256(preimage);
            assert.equal(W.base58checkEncode(0xaa2b, payload, 2), account.address);
            assert.equal(W.createUserAddress(publicKeyOf(account)), account.address);
            assert.equal(hex(W.decodeAddress(account.address).hash), payload.toString('hex'));
            const decoded = W.base58checkDecodeWithVersion(account.address, 2);
            assert.equal(decoded.version, 0xaa2b);
            assert.equal(hex(decoded.payload), payload.toString('hex'));
            // the address commits to the scheme name: the same key bytes under another name hash to another address
            const otherScheme = Buffer.from('secp256k1-schnorr', 'utf8');
            assert.notEqual(W.base58checkEncode(0xaa2b, blake2b256(Buffer.concat([Buffer.from('SB-ADDR', 'utf8'), Buffer.from([otherScheme.length]), otherScheme, Buffer.from(account.publicKeyHex, 'hex')])), 2), account.address);
            assert.equal(W.getAddressType('not an address'), 'invalid');
            assert.throws(() => W.decodeAddress('not an address'));
            // a 20-byte payload under one version byte is no Streembit address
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

            const deployer = publicKeyOf(vectors.accounts[0]);
            assert.equal(W.createContractAddress(vectors.deployedContractAddress.filePath, deployer, vectors.chainId), vectors.deployedContractAddress.address);
            const byPath = W.createContractAddress('dist/node/smart-contracts/treasury.js', deployer, vectors.chainId);
            const chainIdBE = Buffer.alloc(4);
            chainIdBE.writeUInt32BE(vectors.chainId, 0);
            const preimage = Buffer.concat([Buffer.from('dist/node/smart-contracts/treasury.js', 'utf8'), Buffer.from(vectors.accounts[0].publicKeyHex, 'hex'), chainIdBE]);
            assert.equal(byPath, W.base58checkEncode(0x4b87, blake2b256(preimage), 2));
            assert.ok(W.isContractAddress(byPath));
            assert.throws(() => W.createContractAddress('node/smart-contracts/treasury.js', deployer, vectors.chainId));
            assert.throws(() => W.createContractAddress('dist/node/smart-contracts/treasury.js', { ...deployer, publickey: [] }, vectors.chainId), /Deployer public key/);
            assert.throws(() => W.createContractAddress('dist/node/smart-contracts/treasury.js', { ...deployer, publickey: [vectors.accounts[0].publicKeyHex] }, vectors.chainId), /Deployer public key/);
        });

        it('matches a real CLI wallet when WALLET_TEST_MNEMONIC and WALLET_TEST_ADDRESS are set', (t) => {
            if (!process.env.WALLET_TEST_MNEMONIC || !process.env.WALLET_TEST_ADDRESS) {
                t.skip('set WALLET_TEST_MNEMONIC and WALLET_TEST_ADDRESS');
                return;
            }
            assert.equal(W.deriveAccount(process.env.WALLET_TEST_MNEMONIC, SCHEME_SECP256K1, 0, 0).address, process.env.WALLET_TEST_ADDRESS);
        });
    });

    describe('signing', () => {
        const account = vectors.accounts[0];

        it('the signature in the vectors, made by tiny-secp256k1, verifies here', () => {
            const v = vectors.signature;
            assert.deepEqual(v.envelope.publickey, account.key.publickey);
            assert.ok(W.verify(v.dataHex, v.envelope));
        });

        it('a signature made here is an envelope of five fields, low-S DER, and verifies under OpenSSL and tiny-secp256k1', async () => {
            const v = vectors.signature;
            const envelope = await W.sign(v.dataHex, account.key);
            assert.deepEqual(Object.keys(envelope), ['keysource', 'publickey', 'scheme', 'signature', 'signaturesource']);
            assert.equal(envelope.keysource, 'key');
            assert.equal(envelope.signaturesource, 'signature');
            assert.equal(envelope.scheme, SCHEME_SECP256K1);
            assert.deepEqual(envelope.publickey, account.key.publickey);
            assert.equal((envelope as unknown as Record<string, unknown>).keysecret, undefined, 'the secret is not in the envelope');
            assert.equal(envelope.signature.length, 1);
            assert.match(envelope.signature[0], /^[A-Z2-7]+$/);
            assert.equal(unb32(envelope.signature[0])[0], 0x30, 'DER');
            assert.ok(W.verify(v.dataHex, envelope));
            assert.ok(opensslVerifies(v.dataHex, envelope.signature[0], envelope.publickey[0]));
            assert.ok(tinyVerifies(v.dataHex, envelope.signature[0], envelope.publickey[0]));
            assert.ok(tinyVerifies(v.dataHex, v.envelope.signature[0], v.envelope.publickey[0]), 'the vector signature verifies under tiny-secp256k1 too');
            const halfOrder = BigInt('0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0');
            assert.ok(BigInt('0x' + derParts(unb32(envelope.signature[0])).s.toString('hex')) <= halfOrder);
        });

        it('rejects tampered data and the wrong key; createKeyPair yields a valid pair; isKeyPair tells a pair', async () => {
            const v = vectors.signature;
            const other = W.deriveAccount(W.generateMnemonic(), SCHEME_SECP256K1, 0, 0);
            assert.ok(!W.verify(v.dataHex + '00', v.envelope));
            assert.ok(!W.verify(v.dataHex, { ...v.envelope, publickey: other.publickey }));
            assert.ok(W.isKeyPair(account.key));
            assert.ok(!W.isKeyPair({ ...account.key, keysecret: other.keysecret }));
            assert.ok(!W.isKeyPair({ ...account.key, publickey: other.publickey }));
            assert.ok(!W.isKeyPair({ ...account.key, keysecret: account.key.keysecret.toLowerCase() }));
            assert.ok(!W.isKeyPair({ ...account.key, keysecret: account.privateKeyHex }), 'the secret in hex');
            assert.ok(!W.isKeyPair({ ...account.key, keysecret: b32(Buffer.alloc(32, 0xff)) }), 'not a private key of the curve');
            assert.ok(!W.isKeyPair({ ...account.key, publickey: [] }));
            assert.ok(!W.isKeyPair({ ...account.key, scheme: SCHEME_SECP256K1_MLDSA65 }));
            assert.ok(!W.isKeyPair({ ...account.key, keysource: 'location' }));
            const pair = W.createKeyPair(SCHEME_SECP256K1);
            assert.deepEqual(Object.keys(pair).sort(), ['keysecret', 'keysource', 'publickey', 'scheme']);
            assert.equal(pair.keysource, 'key');
            assert.equal(pair.keysecret.length, 52);
            assert.equal(pair.publickey.length, 1);
            assert.equal(pair.publickey[0].length, 53);
            assert.ok(W.isKeyPair(pair));
            assert.ok(W.isPublicKey(pair));
            assert.ok(ecc.isPoint(unb32(pair.publickey[0])));
            assert.equal(b32(ecc.pointFromScalar(unb32(pair.keysecret), true)!), pair.publickey[0]);
            assert.deepEqual(W.keyPairOf(pair.keysecret, SCHEME_SECP256K1), pair);
            assert.ok(W.verify(v.dataHex, await W.sign(v.dataHex, pair)));
        });

        it('sign refuses a key that is not carried, a secret of another form and data that is not lower-case hex', async () => {
            const v = vectors.signature;
            await assert.rejects(W.sign(v.dataHex, { ...account.key, keysource: 'location' }), /not resolved/);
            await assert.rejects(W.sign(v.dataHex, { ...account.key, keysecret: account.privateKeyHex }), /Base32 of its 32 bytes/);
            await assert.rejects(W.sign(v.dataHex, { ...account.key, keysecret: '' }), /Base32 of its 32 bytes/);
            await assert.rejects(W.sign(v.dataHex, { ...account.key, scheme: SCHEME_MLDSA87 }), /not implemented/);
            await assert.rejects(W.sign(v.dataHex.toUpperCase(), account.key), /Invalid hex/);
            assert.throws(() => W.keyPairOf(account.privateKeyHex, SCHEME_SECP256K1), /Base32 of its 32 bytes/);
        });

        it('verify throws for an envelope that is not resolved, and is false for any other form', () => {
            const v = vectors.signature;
            assert.throws(() => W.verify(v.dataHex, { ...v.envelope, keysource: 'location' }), /not resolved: its public key is a location/);
            assert.throws(() => W.verify(v.dataHex, { ...v.envelope, signaturesource: 'hash' }), /not resolved: its signature is a hash/);
            assert.ok(!W.verify(v.dataHex, { ...v.envelope, keysource: 'file' } as unknown as TransactionSignature));
            assert.ok(!W.verify(v.dataHex, { ...v.envelope, signaturesource: undefined } as unknown as TransactionSignature));
            assert.ok(!W.verify(v.dataHex, undefined as unknown as TransactionSignature));
            assert.ok(!W.verify('zz', v.envelope));
        });

        it('samePublicKey compares the keysource, the scheme and the entries', () => {
            const a = publicKeyOf(vectors.accounts[0]);
            const b = publicKeyOf(vectors.accounts[1]);
            assert.ok(W.samePublicKey(a, { keysource: 'key', publickey: [...a.publickey], scheme: a.scheme }));
            assert.ok(W.samePublicKey(a, vectors.accounts[0].key), 'a key pair is a public key too');
            assert.ok(!W.samePublicKey(a, b));
            assert.ok(!W.samePublicKey(a, { ...a, scheme: SCHEME_SECP256K1_MLDSA65 }));
            assert.ok(!W.samePublicKey(a, { ...a, keysource: 'location' }));
            assert.ok(!W.samePublicKey(a, { ...a, publickey: [a.publickey[0], a.publickey[0]] }));
            assert.ok(!W.samePublicKey(a, { ...a, publickey: [] }));
            assert.ok(!W.samePublicKey(a, undefined as unknown as SignerPublicKey));
        });
    });

    describe('the key strings a person handles', () => {
        const account = vectors.accounts[0];

        it('the public key string equals the vector, begins with P, and reads back to the key', () => {
            const text = W.encodePublicKey(publicKeyOf(account));
            assert.equal(text, account.publicKeyString);
            assert.equal(text.length, 82);
            assert.equal(text[0], 'P');
            assert.ok(!/[^A-Z2-7]/.test(text));
            assert.equal(W.encodePublicKey(account.key), text, 'a key pair is a public key too');
            const decoded = W.decodePublicKey(text);
            assert.deepEqual(decoded, publicKeyOf(account));
            assert.equal(W.createUserAddress(decoded), account.address);
            assert.ok(W.samePublicKey(decoded, publicKeyOf(account)));
            assert.throws(() => W.encodePublicKey({ ...publicKeyOf(account), keysource: 'location' }), /not resolved/);
            assert.throws(() => W.encodePublicKey({ ...publicKeyOf(account), publickey: [account.publicKeyHex] }));
        });

        it('the secret string equals the vector, begins with S, and reads back to the keysecret and the scheme', () => {
            const text = W.encodeSecret(account.key);
            assert.equal(text, account.secretString);
            assert.equal(text.length, 80);
            assert.equal(text[0], 'S');
            const decoded = W.decodeSecret(text);
            assert.deepEqual(decoded, { keysecret: account.key.keysecret, scheme: SCHEME_SECP256K1 });
            // the string a person keeps is not the keysecret: it is decoded once, then keyPairOf gives the key pair
            assert.notEqual(text, account.key.keysecret);
            assert.deepEqual(W.keyPairOf(decoded.keysecret, decoded.scheme), account.key);
            assert.throws(() => W.keyPairOf(text, SCHEME_SECP256K1), /Base32 of its 32 bytes/, 'the secret string is not a keysecret');
            assert.throws(() => W.decodeSecret(account.key.keysecret), /Not a secret string/, 'the keysecret is not a secret string');
        });

        it('a string of the other kind, a cut-off or changed string and another spelling are refused', () => {
            const publicKey = account.publicKeyString;
            const secret = account.secretString;
            assert.throws(() => W.decodePublicKey(secret), /it is a secret string/);
            assert.throws(() => W.decodeSecret(publicKey), /it is a public key string/);
            assert.throws(() => W.decodePublicKey(publicKey.slice(0, -1)), /Not a public key string/);
            assert.throws(() => W.decodePublicKey(publicKey.slice(0, 40) + (publicKey[40] === 'A' ? 'B' : 'A') + publicKey.slice(41)), /checksum does not match/);
            assert.throws(() => W.decodePublicKey(publicKey.toLowerCase()), /Base32 in upper case/);
            assert.throws(() => W.decodePublicKey(` ${publicKey}`), /Base32 in upper case/);
            assert.throws(() => W.decodePublicKey(account.key.publickey[0]), /Not a public key string/, 'the entry of the key');
            assert.throws(() => W.decodePublicKey(account.publicKeyHex), /Not a public key string/);
            assert.throws(() => W.decodePublicKey(''), /Not a public key string/);
            const pair = W.createKeyPair(SCHEME_SECP256K1);
            assert.deepEqual(W.decodePublicKey(W.encodePublicKey(pair)), { keysource: 'key', publickey: pair.publickey, scheme: pair.scheme });
            assert.deepEqual(W.decodeSecret(W.encodeSecret(pair)), { keysecret: pair.keysecret, scheme: pair.scheme });
        });
    });

    describe('transactions', () => {
        it('signing preimage and txid of the vector transfer equal the vectors', () => {
            const v = vectors.transfer;
            assert.equal(W.serializeForSigning(v.tx), v.preimageHex);
            assert.equal(W.computeTxId(v.tx), v.txid);
            assert.ok(W.verify(v.preimageHex, v.tx.signature[0]));
        });

        it('signing preimage and txid of the vector contract call equal the vectors', () => {
            const v = vectors.contractCall;
            assert.equal(W.serializeForSigning(v.tx), v.preimageHex);
            assert.equal(W.computeTxId(v.tx), v.txid);
            assert.ok(W.verify(v.preimageHex, v.tx.signature[0]));
        });

        it('builds and signs a transfer that reproduces the vector transfer field by field', async () => {
            const v = vectors.transfer;
            const sender = vectors.accounts[0];
            const tx = W.buildTransferTx({ chainId: v.tx.chainId, version: v.tx.version, from: v.tx.from, to: v.tx.to, amount: v.tx.amount, asset: v.tx.asset, sequence: v.tx.sequence, timestamp: v.tx.timestamp, salt: v.tx.salt });
            await W.signTransaction(tx, [sender.key]);
            assert.equal(W.serializeForSigning(tx), v.preimageHex);
            assert.deepEqual({ ...tx, signature: undefined }, { ...v.tx, signature: undefined });
            assert.deepEqual(tx.signature[0].publickey, v.tx.signature[0].publickey);
            assert.deepEqual(Object.keys(tx.signature[0]), ['keysource', 'publickey', 'scheme', 'signature', 'signaturesource']);
            assert.deepEqual(Object.keys(v.tx.signature[0]), ['keysource', 'publickey', 'scheme', 'signature', 'signaturesource']);
            assert.equal(tx.signature[0].scheme, SCHEME_SECP256K1);
            assert.ok(!W.txToString(tx).includes(sender.key.keysecret), 'the secret is not in the signed transaction');
            assert.ok(W.validateTransactionSignatures(tx).valid);
            assert.equal(W.txToString(tx), W.encodeDeterministicJSON(tx, { asString: true }));
            assert.deepEqual(JSON.parse(W.txToString(tx)), JSON.parse(JSON.stringify(tx)));
        });

        it('refuses an unknown asset', () => {
            const v = vectors.transfer.tx;
            assert.equal(vectors.transfer.tx.fee?.amount, SBRIT_FEE_AMOUNT);
            assert.throws(() => W.buildTransferTx({ chainId: v.chainId, version: v.version, from: v.from, to: v.to, amount: '5', asset: 'GOLD' as AssetId, sequence: 1 }), /asset/);
            assert.throws(() => W.buildTransferTx({ chainId: v.chainId, version: v.version, from: '', to: v.to, amount: '5', asset: AssetId.SBRIT, sequence: 1 }), /from/);
        });

        it('builds a contract call that reproduces the vector call field by field', async () => {
            const v = vectors.contractCall;
            const sender = vectors.accounts[0];
            const call = W.buildContractCallTx({ chainId: v.tx.chainId, version: v.tx.version, from: v.tx.from, to: v.tx.to, method: v.tx.method, data: { validatorId: 'v1' }, codeHash: v.tx.codeHash, sandboxHash: v.tx.sandboxHash, sequence: v.tx.sequence, timestamp: v.tx.timestamp, salt: v.tx.salt });
            assert.deepEqual({ ...call, signature: undefined }, { ...v.tx, signature: undefined });
            await W.signTransaction(call, [sender.key]);
            assert.equal(W.serializeForSigning(call), v.preimageHex);
            assert.equal(W.computeTxId({ ...call, signature: v.tx.signature }), v.txid);
        });

        it('multisig: detached signatures, combineTxWithSigs, the node signature rules and pendingTxId', async () => {
            const v = vectors.contractCall;
            const unsigned: ContractCallTransaction = { ...v.tx, signature: [] };
            assert.equal(W.pendingTxId(unsigned), v.pendingTxId);
            assert.equal(W.pendingTxId(unsigned), blake2b256(Buffer.from(v.preimageHex, 'hex')).toString('hex'));
            const owner = v.tx.signature[0];
            const cosigner = v.cosignature;
            // the order of the envelopes: by the written text of their keys
            const inOrder = owner.publickey[0] < cosigner.publickey[0] ? [owner, cosigner] : [cosigner, owner];

            // two signatures from the vectors, assembled here
            const assembled = W.combineTxWithSigs(unsigned, [owner, cosigner]);
            assert.equal(assembled.signature.length, 2);
            assert.ok(W.validateTransactionSignatures(assembled).valid);
            // the envelopes are in ascending order of their public keys, whatever order they were given in
            assert.deepEqual(assembled.signature, inOrder);
            assert.deepEqual(W.combineTxWithSigs(unsigned, [cosigner, owner]).signature, inOrder);
            assert.ok(W.publicKeyOwnsAddress(assembled.from, owner));
            assert.ok(!W.publicKeyOwnsAddress(assembled.from, cosigner));

            // two signers here, verified under the node rules
            const key1 = vectors.accounts[0].key;
            const key2 = vectors.accounts[1].key;
            const detached = await W.getTxSignatures(unsigned, [key1, key2]);
            assert.equal(detached.length, 2);
            // in the order of the envelopes, not of the signers given: a signer's envelope is found by its public key
            assert.deepEqual(detached.map(sig => sig.publickey), inOrder.map(sig => sig.publickey));
            assert.deepEqual((await W.getTxSignatures(unsigned, [key2, key1])).map(sig => sig.publickey), detached.map(sig => sig.publickey));
            const own = detached.find(sig => W.publicKeyOwnsAddress(unsigned.from, sig))!;
            const signed = W.combineTxWithSigs(unsigned, detached);
            assert.ok(W.validateTransactionSignatures(signed).valid);
            assert.ok(W.validateTransactionSignatures(W.combineTxWithSigs(unsigned, [cosigner, own])).valid, 'mixed vector and SDK signatures');

            assert.ok(W.validateTransactionAddressOwnership(assembled));
            assert.ok(W.validateTransactionAddressOwnership({ ...assembled, signature: [cosigner, owner] }), 'owner signature in any position');
            assert.ok(!W.validateTransactionAddressOwnership({ ...assembled, signature: [cosigner] }), 'no signer owns from');
            assert.ok(!W.validateTransactionAddressOwnership(unsigned));
            assert.ok(W.validateTransactionAddressOwnership(vectors.transfer.tx));

            assert.match(W.validateTransactionSignatures(unsigned).error!, /cannot be empty/);
            assert.match(W.validateTransactionSignatures({ ...signed, signature: [detached[0], detached[0]] }).error!, /Duplicate/);
            // the same signer twice, with two different signatures of the same data, is still a repeated public key
            assert.match(W.validateTransactionSignatures({ ...signed, signature: [own, owner] }).error!, /Duplicate/);
            assert.match(W.validateTransactionSignatures({ ...signed, signature: [detached[0], detached[1], cosigner, owner] }).error!, /more than 3/);
            assert.match(W.validateTransactionSignatures({ ...signed, amount: '1' }).error!, /Invalid signature for publickey/);
            assert.throws(() => W.combineTxWithSigs(unsigned, []), /At least one signature/);
            assert.throws(() => W.combineTxWithSigs(unsigned, [{ publickey: '', signature: 'ab' } as unknown as TransactionSignature]), /publickey/);
            assert.throws(() => W.combineTxWithSigs(unsigned, [{ ...detached[0], scheme: undefined } as unknown as TransactionSignature]), /scheme/);
            assert.throws(() => W.combineTxWithSigs(unsigned, [{ ...detached[0], signature: [] }]), /signature/);
            assert.throws(() => W.combineTxWithSigs(unsigned, [{ ...detached[0], keysource: undefined } as unknown as TransactionSignature]), /keysource/);
            assert.throws(() => W.combineTxWithSigs(unsigned, [{ ...detached[0], signaturesource: undefined } as unknown as TransactionSignature]), /signaturesource/);
            // an envelope whose fields come in another order is written in the order the txid needs
            const reordered: TransactionSignature = { signaturesource: detached[0].signaturesource, signature: detached[0].signature, scheme: detached[0].scheme, publickey: detached[0].publickey, keysource: detached[0].keysource };
            assert.deepEqual(Object.keys(W.combineTxWithSigs(unsigned, [reordered]).signature[0]), ['keysource', 'publickey', 'scheme', 'signature', 'signaturesource']);
        });

        it('signTransaction refuses signers that do not control from, as the node creators do', async () => {
            const v = vectors.transfer.tx;
            const owner = vectors.accounts[0].key;
            const other = vectors.accounts[1].key;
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

        it('derives from the NFC form of the password: precomposed and decomposed accents give the same key and open the same file', async () => {
            const composed = 'Jelszó-Fájl#2026';
            const decomposed = composed.normalize('NFD');
            assert.notEqual(composed, decomposed, 'the two forms are different text');
            assert.ok(W.validatePassword(decomposed).isValid);
            const salt = W.randomBytes(32);
            const params = { N: 2 ** 14, r: 8, p: 1, dkLen: 32 };
            // OpenSSL scrypt of the UTF-8 bytes of the precomposed (NFC) form
            const expected = scryptSync(Buffer.from(composed, 'utf8'), salt, 32, { N: params.N, r: params.r, p: params.p }).toString('hex');
            assert.equal(hex(await W.deriveKey(decomposed, salt, params)), expected);
            assert.equal(hex(await W.deriveKey(composed, salt, params)), expected);
            const mnemonic = W.generateMnemonic();
            const file = await W.createWalletFile(mnemonic, decomposed, { network: 'devnet', kdfParams: params });
            assert.equal(await W.openWalletFile(file, composed), mnemonic);
        });

        it('opens the payload encrypted by OpenSSL scrypt and AES-GCM with the default parameters', async () => {
            const v = vectors.walletFile;
            assert.equal(v.payload.kdf, W.WALLET_KDF);
            assert.deepEqual(v.payload.kdfParams, W.DEFAULT_SCRYPT_PARAMS);
            const file: W.WalletData = { version: 1, ...v.payload, network: 'devnet', scheme: SCHEME_ED25519, createdAt: new Date().toISOString(), metadata: {} };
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

        it('records the scheme of the wallet beside the network: ed25519 for a new or restored wallet, or the scheme given', async () => {
            const password = 'Wallet-File#2026';
            const kdfParams = { N: 2 ** 14, r: 8, p: 1, dkLen: 32 };
            assert.equal(W.DEFAULT_WALLET_SCHEME, SCHEME_ED25519);
            assert.equal(W.DEFAULT_WALLET_SCHEME, 'ed25519');
            assert.ok(W.isSchemeImplemented(W.DEFAULT_WALLET_SCHEME));
            const file = await W.createWalletFile(vectors.mnemonic, password, { network: 'devnet', kdfParams });
            assert.equal(file.scheme, 'ed25519');
            assert.equal((file.metadata as Record<string, unknown>).scheme, undefined, 'not in the metadata');
            const stored = JSON.parse(JSON.stringify(file)) as W.WalletData;
            assert.equal(stored.scheme, 'ed25519');
            assert.equal(await W.openWalletFile(stored, password), vectors.mnemonic);
            // the wallet's first address is the address of the file's scheme
            const seed = W.seedFromMnemonic(await W.openWalletFile(stored, password));
            assert.equal(W.deriveFromSeed(seed, stored.scheme, 0, 0).address, vectors.ed25519.accounts[0].address);
            // a wallet of another scheme says so when its file is made
            const other = await W.createWalletFile(vectors.mnemonic, password, { network: 'devnet', scheme: SCHEME_SECP256K1, kdfParams });
            assert.equal(other.scheme, 'secp256k1');
            assert.equal(W.deriveFromSeed(seed, other.scheme, 0, 0).address, vectors.accounts[0].address);
            // a new password keeps the scheme
            assert.equal((await W.changeWalletPassword(other, password, 'Another-Pass#2027', kdfParams)).scheme, 'secp256k1');
            assert.equal((await W.changeWalletPassword(file, password, 'Another-Pass#2027', kdfParams)).scheme, 'ed25519');
        });

        it('refuses a file without a scheme and a scheme that is not implemented', async () => {
            const password = 'Wallet-File#2026';
            const kdfParams = { N: 2 ** 14, r: 8, p: 1, dkLen: 32 };
            const file = await W.createWalletFile(vectors.mnemonic, password, { network: 'devnet', kdfParams });
            const { scheme: _scheme, ...without } = file;
            await assert.rejects(W.openWalletFile(without as unknown as W.WalletData, password), /does not contain a signature scheme/);
            await assert.rejects(W.changeWalletPassword(without as unknown as W.WalletData, password, 'Another-Pass#2027', kdfParams), /does not contain a signature scheme/);
            await assert.rejects(W.openWalletFile({ ...file, scheme: '' as SignatureScheme }, password), /does not contain a signature scheme/);
            await assert.rejects(W.openWalletFile({ ...file, scheme: SCHEME_MLDSA87 }, password), /The signature scheme "ml-dsa-87" of the wallet is not implemented/);
            await assert.rejects(W.openWalletFile({ ...file, scheme: 'none' as SignatureScheme }, password), /is not implemented/);
            await assert.rejects(W.createWalletFile(vectors.mnemonic, password, { network: 'devnet', scheme: SCHEME_MLDSA87, kdfParams }), /is not implemented/);
        });
    });

    describe('ed25519, the scheme of a new wallet', () => {
        const e = vectors.ed25519;
        const seed = W.hexToBytes(vectors.seed);

        it('derives the vector accounts at the path hardened at every level', () => {
            assert.equal(e.scheme, SCHEME_ED25519);
            assert.deepEqual(e.accounts.map(a => a.path), ["m/44'/19640701'/0'/0'/0'", "m/44'/19640701'/0'/0'/1'", "m/44'/19640701'/1'/0'/0'"]);
            for (const expected of e.accounts) {
                const account = W.deriveFromSeed(seed, SCHEME_ED25519, expected.account, expected.index);
                assert.deepEqual(account, { ...expected.key, address: expected.address });
                assert.deepEqual(W.deriveAccount(vectors.mnemonic, SCHEME_ED25519, expected.account, expected.index), account);
                const only = W.deriveAddressOnly(seed, SCHEME_ED25519, expected.account, expected.index);
                assert.deepEqual(only, { ...publicKeyOf(expected), address: expected.address });
                assert.equal(expected.key.keysecret, b32(Buffer.from(expected.privateKeyHex, 'hex')));
                assert.equal(expected.key.keysecret.length, 52);
                assert.deepEqual(expected.key.publickey, [b32(Buffer.from(expected.publicKeyHex, 'hex'))]);
                assert.equal(expected.key.publickey[0].length, 52);
                assert.equal(expected.publicKeyHex.length, 64, '32 bytes');
                assert.deepEqual(W.keyPairOf(expected.key.keysecret, SCHEME_ED25519), expected.key);
                assert.ok(W.isKeyPair(expected.key));
                assert.equal(hex(W.publicKeyBytes(publicKeyOf(expected))), expected.publicKeyHex);
                assert.equal(hex(nobleEd25519.getPublicKey(Buffer.from(expected.privateKeyHex, 'hex'))), expected.publicKeyHex);
                assert.equal(expected.address.length, 52);
                assert.ok(expected.address.startsWith('SB'));
                assert.ok(W.isUserAddress(expected.address));
                assert.ok(W.publicKeyOwnsAddress(expected.address, publicKeyOf(expected)));
            }
            assert.equal(new Set([...e.accounts, ...vectors.accounts].map(a => a.address)).size, 6, 'the two schemes give different addresses from the same phrase');
        });

        it('a user address commits to the scheme name ed25519, computed with blakejs', () => {
            const account = e.accounts[0];
            const scheme = Buffer.from('ed25519', 'utf8');
            const preimage = Buffer.concat([Buffer.from('SB-ADDR', 'utf8'), Buffer.from([scheme.length]), scheme, Buffer.from(account.publicKeyHex, 'hex')]);
            assert.equal(W.base58checkEncode(0xaa2b, blake2b256(preimage), 2), account.address);
            assert.equal(W.createUserAddress(publicKeyOf(account)), account.address);
        });

        it('the key strings equal the vectors and read back to the key and its scheme', () => {
            for (const account of e.accounts) {
                assert.equal(W.encodePublicKey(publicKeyOf(account)), account.publicKeyString);
                assert.equal(account.publicKeyString[0], 'P');
                assert.deepEqual(W.decodePublicKey(account.publicKeyString), publicKeyOf(account));
                assert.equal(W.encodeSecret(account.key), account.secretString);
                assert.equal(account.secretString[0], 'S');
                assert.deepEqual(W.decodeSecret(account.secretString), { keysecret: account.key.keysecret, scheme: SCHEME_ED25519 });
            }
        });

        it('a signature made here equals the vector signature, made by @noble/curves, every time', async () => {
            const v = e.signature;
            const key = e.accounts[0].key;
            assert.deepEqual(v.envelope.publickey, key.publickey);
            assert.equal(v.envelope.signature.length, 1);
            assert.equal(unb32(v.envelope.signature[0]).length, 64);
            const envelope = await W.sign(v.dataHex, key);
            assert.deepEqual(Object.keys(envelope), ['keysource', 'publickey', 'scheme', 'signature', 'signaturesource']);
            assert.deepEqual(envelope, v.envelope);
            assert.deepEqual(await W.sign(v.dataHex, key), envelope, 'deterministic');
            assert.ok(W.verify(v.dataHex, v.envelope));
            assert.ok(nobleEd25519.verify(unb32(envelope.signature[0]), Buffer.from(v.dataHex, 'hex'), Buffer.from(e.accounts[0].publicKeyHex, 'hex'), { zip215: false }));
            assert.ok(!W.verify(v.dataHex + '00', v.envelope));
            assert.ok(!W.verify(v.dataHex, { ...v.envelope, publickey: e.accounts[1].key.publickey }));
            assert.ok(!W.verify(v.dataHex, { ...v.envelope, scheme: SCHEME_SECP256K1 }));
            const changed = unb32(v.envelope.signature[0]);
            changed[0] ^= 0x01;
            assert.ok(!W.verify(v.dataHex, { ...v.envelope, signature: [b32(changed)] }));
        });

        it('builds and signs the vector transfer to the same signature and the same transaction id', async () => {
            const v = e.transfer;
            const sender = e.accounts[0];
            assert.equal(v.tx.from, sender.address);
            assert.equal(v.tx.to, e.accounts[1].address);
            const tx = W.buildTransferTx({ chainId: v.tx.chainId, version: v.tx.version, from: v.tx.from, to: v.tx.to, amount: v.tx.amount, asset: v.tx.asset, sequence: v.tx.sequence, timestamp: v.tx.timestamp, salt: v.tx.salt });
            assert.equal(W.serializeForSigning(tx), v.preimageHex);
            await W.signTransaction(tx, [sender.key]);
            assert.deepEqual(tx, v.tx);
            assert.equal(W.computeTxId(tx), v.txid);
            assert.equal(W.computeTxId(v.tx), v.txid);
            assert.equal(W.computeTxId(JSON.parse(W.txToString(tx)) as TransferTransaction), v.txid);
            assert.ok(W.validateTransactionSignatures(v.tx).valid);
            assert.ok(W.validateTransactionAddressOwnership(v.tx));
            assert.ok(!W.txToString(tx).includes(sender.key.keysecret), 'the secret is not in the signed transaction');
            await assert.rejects(W.signTransaction(W.buildTransferTx({ chainId: v.tx.chainId, version: v.tx.version, from: v.tx.from, to: v.tx.to, amount: '1', asset: AssetId.SBRIT, sequence: 1 }), [vectors.accounts[0].key]), /Signer does not control the from address/);
        });
    });

    describe('the key pair of an address of the wallet', () => {
        const seed = W.hexToBytes(vectors.seed);
        const at = (scheme: SignatureScheme, accountIndex: number, addressIndex: number): W.DerivedAccount => W.deriveFromSeed(seed, scheme, accountIndex, addressIndex);

        it('finds an address of a tracked account up to its last tracked index plus the gap limit', () => {
            const first = at(SCHEME_ED25519, 0, 0);
            assert.deepEqual(W.findWalletAccount(seed, SCHEME_ED25519, undefined, first.address), { ...first, accountIndex: 0, addressIndex: 0 });
            assert.deepEqual(W.findWalletAccount(seed, SCHEME_ED25519, {}, first.address), { ...vectors.ed25519.accounts[0].key, address: vectors.ed25519.accounts[0].address, accountIndex: 0, addressIndex: 0 });
            const atGap = at(SCHEME_ED25519, 0, W.ADDRESS_GAP_LIMIT);
            assert.deepEqual(W.findWalletAccount(seed, SCHEME_ED25519, {}, atGap.address), { ...atGap, accountIndex: 0, addressIndex: W.ADDRESS_GAP_LIMIT });
            const beyond = at(SCHEME_ED25519, 0, W.ADDRESS_GAP_LIMIT + 1);
            assert.equal(W.findWalletAccount(seed, SCHEME_ED25519, {}, beyond.address), null);
            assert.deepEqual(W.findWalletAccount(seed, SCHEME_ED25519, { lastUsedAddress: { 0: 1 } }, beyond.address), { ...beyond, accountIndex: 0, addressIndex: W.ADDRESS_GAP_LIMIT + 1 });
            // an account the metadata does not track is not searched
            const second = at(SCHEME_ED25519, 1, 0);
            assert.equal(W.findWalletAccount(seed, SCHEME_ED25519, {}, second.address), null);
            assert.deepEqual(W.findWalletAccount(seed, SCHEME_ED25519, { lastUsedAddress: { 1: 0 } }, second.address), { ...second, accountIndex: 1, addressIndex: 0 });
            assert.equal(W.findWalletAccount(seed, SCHEME_ED25519, {}, 'not an address'), null);
        });

        it('searches with the scheme of the wallet: an address of another scheme is not the wallet\'s', () => {
            const ed = at(SCHEME_ED25519, 0, 0);
            const k1 = at(SCHEME_SECP256K1, 0, 0);
            assert.equal(W.findWalletAccount(seed, SCHEME_SECP256K1, {}, ed.address), null);
            assert.equal(W.findWalletAccount(seed, SCHEME_ED25519, {}, k1.address), null);
            assert.deepEqual(W.findWalletAccount(seed, SCHEME_SECP256K1, {}, k1.address), { ...vectors.accounts[0].key, address: vectors.accounts[0].address, accountIndex: 0, addressIndex: 0 });
        });

        it('findWalletAddress gives the same address and indexes without the secret', () => {
            const third = at(SCHEME_ED25519, 0, 3);
            const found = W.findWalletAddress(seed, SCHEME_ED25519, {}, third.address);
            assert.deepEqual(found, { ...W.deriveAddressOnly(seed, SCHEME_ED25519, 0, 3), accountIndex: 0, addressIndex: 3 });
            assert.deepEqual(Object.keys(found!).sort(), ['accountIndex', 'address', 'addressIndex', 'keysource', 'publickey', 'scheme']);
            assert.equal(W.findWalletAddress(seed, SCHEME_ED25519, {}, at(SCHEME_ED25519, 1, 0).address), null);
        });
    });

    describe('signature cases', () => {
        const account = vectors.accounts[0];
        const other = vectors.accounts[1];
        const dataHex = vectors.transfer.preimageHex;
        const envelopeOf = (signature: string[], publickey: string[] = account.key.publickey, scheme: string = SCHEME_SECP256K1): TransactionSignature => ({ keysource: 'key', publickey, scheme: scheme as SignatureScheme, signature, signaturesource: 'signature' });
        const signed = async (): Promise<string[]> => (await W.sign(dataHex, account.key)).signature;
        const transferWith = (envelope: TransactionSignature): TransferTransaction => ({ ...vectors.transfer.tx, signature: [envelope] });

        it('the data is the signing preimage of the vector transfer, the key is account 0, index 0', () => {
            assert.equal(W.serializeForSigning(vectors.transfer.tx), dataHex);
            assert.equal(vectors.transfer.tx.from, account.address);
        });

        it('a signature made by the SDK verifies in tiny-secp256k1 and OpenSSL; one made by tiny-secp256k1 verifies in the SDK', async () => {
            const signature = await signed();
            assert.ok(tinyVerifies(dataHex, signature[0], account.key.publickey[0]));
            assert.ok(opensslVerifies(dataHex, signature[0], account.key.publickey[0]));
            assert.ok(W.verify(dataHex, envelopeOf(signature)));
            assert.ok(W.validateTransactionSignatures(transferWith(envelopeOf(signature))).valid);
            assert.ok(W.verify(dataHex, vectors.transfer.tx.signature[0]), 'the vector envelope, made outside the SDK');
        });

        it('the signature changed by one bit is rejected', async () => {
            const signature = await signed();
            const bytes = unb32(signature[0]);
            bytes[bytes.length - 1] ^= 0x01;
            assert.ok(!W.verify(dataHex, envelopeOf([b32(bytes)])));
            assert.ok(!W.validateTransactionSignatures(transferWith(envelopeOf([b32(bytes)]))).valid);
        });

        it('another number of entries in the signature or the key is rejected', async () => {
            const signature = await signed();
            assert.ok(!W.verify(dataHex, envelopeOf([])));
            assert.ok(!W.verify(dataHex, envelopeOf([''])));
            assert.ok(!W.verify(dataHex, envelopeOf([signature[0], signature[0]])));
            assert.ok(!W.verify(dataHex, envelopeOf(signature, [])), 'no key in the list');
            assert.ok(!W.verify(dataHex, envelopeOf(signature, [account.key.publickey[0], account.key.publickey[0]])), 'two keys in the list');
            assert.ok(!W.validateTransactionSignatures(transferWith(envelopeOf([]))).valid);
            assert.ok(!W.validateTransactionSignatures(transferWith(envelopeOf([signature[0], signature[0]]))).valid);
        });

        it('another scheme identifier is rejected', async () => {
            const signature = await signed();
            assert.ok(W.verify(dataHex, envelopeOf(signature)));
            for (const scheme of ['ml-dsa-87', 'secp256k1-schnorr', 'SECP256K1', 'none', '']) {
                assert.ok(!W.verify(dataHex, envelopeOf(signature, account.key.publickey, scheme)), scheme);
                const result = W.validateTransactionSignatures(transferWith(envelopeOf(signature, account.key.publickey, scheme)));
                assert.ok(!result.valid, scheme);
                // the text names the cause: not a bad signature, a scheme that cannot be used here
                assert.equal(result.error, scheme === '' ? 'Signature 0: Missing scheme' : `Signature 0: The signature scheme "${scheme}" is not implemented`);
                assert.ok(!W.validateTransactionAddressOwnership(transferWith(envelopeOf(signature, account.key.publickey, scheme))), scheme);
            }
            // under another scheme that is implemented the key and the signature are not of that scheme: the signature is not valid
            for (const scheme of ['secp256k1+ml-dsa-65', 'ml-dsa-65', 'secp256r1', 'ed25519']) {
                assert.ok(!W.verify(dataHex, envelopeOf(signature, account.key.publickey, scheme)), scheme);
                const result = W.validateTransactionSignatures(transferWith(envelopeOf(signature, account.key.publickey, scheme)));
                assert.ok(!result.valid, scheme);
                assert.match(result.error!, /^Signature 0: Invalid signature for publickey /, scheme);
                assert.ok(!W.validateTransactionAddressOwnership(transferWith(envelopeOf(signature, account.key.publickey, scheme))), scheme);
            }
            assert.ok(W.isSchemeImplemented(SCHEME_SECP256K1));
            assert.ok(W.isSchemeImplemented(SCHEME_SECP256K1_MLDSA65));
            assert.ok(W.isSchemeImplemented(SCHEME_MLDSA65));
            assert.ok(!W.isSchemeImplemented(SCHEME_MLDSA87), 'a listed scheme that has no provider');
            assert.ok(!W.isSchemeImplemented('none' as SignatureScheme));
            // a bad signature of an implemented scheme keeps its own text
            assert.match(W.validateTransactionSignatures({ ...transferWith(envelopeOf(signature)), amount: '1' }).error!, /Invalid signature for publickey/);
        });

        it('another valid key with its own valid signature verifies, and does not control the address', async () => {
            const envelope = await W.sign(dataHex, other.key);
            assert.ok(W.verify(dataHex, envelope));
            const tx = transferWith(envelope);
            assert.ok(W.validateTransactionSignatures(tx).valid);
            assert.ok(!W.publicKeyOwnsAddress(tx.from, envelope));
            assert.ok(!W.validateTransactionAddressOwnership(tx));
            assert.ok(W.validateTransactionAddressOwnership(transferWith(envelopeOf(await signed()))));
        });

        it('the data changed by one byte is rejected', async () => {
            const signature = await signed();
            const bytes = Buffer.from(dataHex, 'hex');
            bytes[10] ^= 0xff;
            assert.ok(!W.verify(bytes.toString('hex'), envelopeOf(signature)));
            assert.ok(!W.validateTransactionSignatures({ ...transferWith(envelopeOf(signature)), amount: '12.6' }).valid);
        });

        it('two signatures of the same data by the same key differ, and both verify', async () => {
            const first = await signed();
            const second = await signed();
            assert.notEqual(first[0], second[0]);
            assert.ok(W.verify(dataHex, envelopeOf(first)));
            assert.ok(W.verify(dataHex, envelopeOf(second)));
        });

        it('the transaction id is the same before and after the transaction goes through the deterministic JSON', async () => {
            const v = vectors.transfer.tx;
            const tx = await W.signTransaction(W.buildTransferTx({ chainId: v.chainId, version: v.version, from: v.from, to: v.to, amount: v.amount, asset: v.asset, sequence: v.sequence, timestamp: v.timestamp, salt: v.salt }), [account.key]);
            const received = JSON.parse(W.txToString(tx)) as TransferTransaction;
            assert.equal(W.computeTxId(received), W.computeTxId(tx));
            assert.ok(W.validateTransactionSignatures(received).valid);
            assert.equal(W.computeTxId(JSON.parse(W.txToString(vectors.transfer.tx)) as TransferTransaction), vectors.transfer.txid);
        });

        it('the signature with s replaced by n - s (high-S) is rejected', async () => {
            const signature = await signed();
            const flipped = highS(signature[0]);
            assert.notEqual(flipped, signature[0]);
            assert.ok(tinyVerifies(dataHex, flipped, account.key.publickey[0]), 'a valid ECDSA signature in its high-S spelling');
            assert.ok(opensslVerifies(dataHex, flipped, account.key.publickey[0]));
            assert.ok(!W.verify(dataHex, envelopeOf([flipped])));
            const tx = transferWith(envelopeOf([flipped]));
            assert.ok(!W.validateTransactionSignatures(tx).valid);
            assert.notEqual(W.computeTxId(tx), W.computeTxId(transferWith(envelopeOf(signature))), 'it would be a second transaction id');
        });

        it('a key or a signature in hex, in Base64 or in lower case is rejected; the data too is lower-case hex', async () => {
            const signature = await signed();
            const der = unb32(signature[0]);
            for (const other of [der.toString('hex'), der.toString('base64'), signature[0].toLowerCase(), `${signature[0]}=`, ` ${signature[0]}`]) {
                assert.ok(!W.verify(dataHex, envelopeOf([other])), other.slice(0, 12));
            }
            for (const key of [account.publicKeyHex, Buffer.from(account.publicKeyHex, 'hex').toString('base64'), account.key.publickey[0].toLowerCase(), account.publicKeyString]) {
                assert.ok(!W.verify(dataHex, envelopeOf(signature, [key])), key.slice(0, 12));
                assert.ok(!W.validateTransactionSignatures(transferWith(envelopeOf(signature, [key]))).valid);
                assert.ok(!W.publicKeyOwnsAddress(account.address, { keysource: 'key', publickey: [key], scheme: SCHEME_SECP256K1 }));
            }
            assert.ok(!W.verify(dataHex.toUpperCase(), envelopeOf(signature)));
        });

        it('an entry in another Base32 spelling of the same bytes is rejected', async () => {
            const signature = await signed();
            const key = otherBase32Spelling(account.key.publickey[0]);
            assert.notEqual(key, account.key.publickey[0]);
            assert.ok(unb32(key).equals(unb32(account.key.publickey[0])), 'the same key bytes');
            assert.ok(!W.verify(dataHex, envelopeOf(signature, [key])));
            assert.ok(!W.validateTransactionSignatures(transferWith(envelopeOf(signature, [key]))).valid);
            assert.ok(!W.publicKeyOwnsAddress(account.address, { keysource: 'key', publickey: [key], scheme: SCHEME_SECP256K1 }));
            assert.throws(() => W.createUserAddress({ keysource: 'key', publickey: [key], scheme: SCHEME_SECP256K1 }));
            // a signature whose length leaves unused bits in its last character
            let withUnused = await signed();
            while ((unb32(withUnused[0]).length * 8) % 5 === 0) withUnused = await signed();
            const otherSpelling = otherBase32Spelling(withUnused[0]);
            assert.ok(unb32(otherSpelling).equals(unb32(withUnused[0])), 'the same signature bytes');
            assert.ok(W.verify(dataHex, envelopeOf(withUnused)));
            assert.ok(!W.verify(dataHex, envelopeOf([otherSpelling])));
        });

        it('an envelope with a field beyond its five is rejected', async () => {
            const envelope = envelopeOf(await signed());
            const tx = transferWith(envelope);
            assert.ok(W.validateTransactionSignatures(tx).valid);
            const extra = transferWith({ ...envelope, zz: 1 } as unknown as TransactionSignature);
            assert.notEqual(W.computeTxId(extra), W.computeTxId(tx), 'it would be a second transaction id');
            assert.match(W.validateTransactionSignatures(extra).error!, /Signature 0: Unexpected field zz; a signature has the fields keysource, publickey, scheme, signature, signaturesource only/);
            assert.match(W.validateTransactionSignatures(transferWith({ ...envelope, receivedAt: 1760000000000 } as unknown as TransactionSignature)).error!, /Unexpected field receivedAt/);
            assert.match(W.validateTransactionSignatures(transferWith({ ...envelope, keysecret: 'x' } as unknown as TransactionSignature)).error!, /Unexpected field keysecret/);
            // an extra field reaches a transaction neither through the signers nor through combineTxWithSigs
            const call = vectors.contractCall;
            const collected = [{ ...call.tx.signature[0], receivedAt: 1 }, { ...call.cosignature, receivedAt: 2 }] as unknown as TransactionSignature[];
            const assembled = W.combineTxWithSigs({ ...call.tx, signature: [] }, collected);
            const fields = ['keysource', 'publickey', 'scheme', 'signature', 'signaturesource'];
            assert.deepEqual(assembled.signature.map(sig => Object.keys(sig)), [fields, fields]);
            assert.ok(W.validateTransactionSignatures(assembled).valid);
            // a key pair given as a signature never leaves its secret in the transaction
            const withSecret = W.combineTxWithSigs({ ...call.tx, signature: [] }, [{ ...call.tx.signature[0], keysecret: account.key.keysecret } as unknown as TransactionSignature]);
            assert.ok(!JSON.stringify(withSecret).includes(account.key.keysecret));
        });

        it('an envelope that is not resolved is not valid, with a text that says so', async () => {
            const envelope = envelopeOf(await signed());
            assert.match(W.validateTransactionSignatures(transferWith({ ...envelope, keysource: 'location' })).error!, /Signature 0: Not resolved; its public key is a location/);
            assert.match(W.validateTransactionSignatures(transferWith({ ...envelope, signaturesource: 'hash' })).error!, /Signature 0: Not resolved; its signature is a hash/);
            assert.match(W.validateTransactionSignatures(transferWith({ ...envelope, keysource: 'file' } as unknown as TransactionSignature)).error!, /Invalid keysource or signaturesource/);
            const { keysource: _keysource, ...withoutSource } = envelope;
            assert.match(W.validateTransactionSignatures(transferWith(withoutSource as unknown as TransactionSignature)).error!, /Invalid keysource or signaturesource/);
            assert.ok(!W.validateTransactionAddressOwnership(transferWith({ ...envelope, keysource: 'location' })));
        });

        it('the envelopes of a transaction in another order are rejected', async () => {
            const call = vectors.contractCall;
            const unsigned: ContractCallTransaction = { ...call.tx, signature: [] };
            const [thirdEnvelope] = await W.getTxSignatures(unsigned, [vectors.accounts[2].key]);
            // ascending by the written text of the key
            const ordered = [thirdEnvelope, call.cosignature, call.tx.signature[0]].sort((a, b) => (a.publickey[0] < b.publickey[0] ? -1 : 1));
            const tx = W.combineTxWithSigs(unsigned, [call.tx.signature[0], thirdEnvelope, call.cosignature]);
            assert.deepEqual(tx.signature, ordered);
            assert.ok(W.validateTransactionSignatures(tx).valid);
            for (const other of [[ordered[1], ordered[0], ordered[2]], [ordered[0], ordered[2], ordered[1]], [ordered[2], ordered[1], ordered[0]], [ordered[1], ordered[0]]]) {
                const reordered = { ...tx, signature: other };
                assert.match(W.validateTransactionSignatures(reordered).error!, /must be in ascending order of their scheme and public keys/);
                assert.notEqual(W.computeTxId(reordered), W.computeTxId({ ...tx, signature: [...other].sort((a, b) => (a.publickey[0] < b.publickey[0] ? -1 : 1)) }), 'it would be a second transaction id');
            }
            // signTransaction writes the order too, whatever the order of the signers
            const two = [vectors.accounts[0].key, vectors.accounts[1].key].sort((a, b) => (a.publickey[0] < b.publickey[0] ? -1 : 1)).map(key => key.publickey);
            const signedCall = await W.signTransaction({ ...unsigned }, [vectors.accounts[0].key, vectors.accounts[1].key]);
            assert.deepEqual(signedCall.signature.map(sig => sig.publickey), two);
            assert.deepEqual((await W.signTransaction({ ...unsigned }, [vectors.accounts[1].key, vectors.accounts[0].key])).signature.map(sig => sig.publickey), two);
            assert.ok(W.validateTransactionSignatures(signedCall).valid);
        });

        it('the order of envelopes of several schemes and of keys with several entries: scheme name first, then the entries one by one', () => {
            const call = vectors.contractCall;
            const unsigned: ContractCallTransaction = { ...call.tx, signature: [] };
            const base = call.tx.signature[0];
            const make = (scheme: string, publickey: string[]): TransactionSignature => ({ ...base, scheme: scheme as SignatureScheme, publickey });
            const k = base.publickey[0];
            const expected = [
                make('ed25519', ['ZZZZ']),
                make('secp256k1', ['AAAA']),
                make('secp256k1', [k]),
                make('secp256k1+ml-dsa-65', [k]),
                make('secp256k1+ml-dsa-65', [k, 'AAAA']),
                make('secp256k1+ml-dsa-65', [k, 'BBBB'])
            ];
            const shuffled = [expected[4], expected[1], expected[5], expected[0], expected[3], expected[2]];
            assert.deepEqual(W.combineTxWithSigs(unsigned, shuffled).signature, expected);
            assert.deepEqual(W.combineTxWithSigs(unsigned, [...expected].reverse()).signature, expected);
            // the same entries under two schemes are two signers, not one signer twice
            const twoSchemes = W.validateTransactionSignatures({ ...unsigned, signature: [expected[2], expected[3]] });
            assert.ok(!/Duplicate/.test(twoSchemes.error ?? ''));
            assert.match(twoSchemes.error!, /^Signature 1: Invalid signature for publickey /);
            // the order is checked among envelopes of implemented schemes
            const secondKey = [vectors.accounts[1].key.publickey[0], k].sort();
            assert.match(W.validateTransactionSignatures({ ...unsigned, signature: [make('secp256k1', [secondKey[1]]), make('secp256k1', [secondKey[0]])] }).error!, /ascending order/);
            assert.match(W.validateTransactionSignatures({ ...unsigned, signature: [expected[2], make('secp256k1', [k])] }).error!, /Duplicate/);
        });
    });
});
