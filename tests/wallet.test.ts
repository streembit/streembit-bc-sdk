/**
 * The wallet core against the committed vectors and against independent implementations.
 *
 * The scheme protocol version 1 accepts is ed25519+ml-dsa-65 (CHAIN_SCHEMES of streembit-bc-types): every case that
 * signs or verifies is of that scheme. The schemes secp256k1 and ed25519 keep their keys, addresses, key strings,
 * signing preimages and transaction ids, and their signatures, valid as they are, are the cases the rule refuses.
 *
 *   npm test
 *
 * tests/wallet-vectors.json is written by `npm run vectors` (scripts/vectors.ts) from implementations that
 * do not share code with src/ or with the crypto package: bip39, bip32 and tiny-secp256k1 for the keys and the
 * ECDSA signatures, node:crypto (OpenSSL) for SHA-256 and RIPEMD-160, blakejs for Blake2b, and a Base32 and a key
 * string writer of its own. The wallet file is not compared with another implementation: its key derivation and
 * its cipher are libraries with their own tests, and the tests here check the SDK's code around them, with a light
 * key derivation setting. The tests here also call those libraries directly on fresh
 * values. The protocol constants and transaction types are not compared: the SDK imports them from
 * streembit-bc-types, as the node does.
 *
 * The secp256k1 keys of section 9 of the signature and address specification are written out below (SPEC) and
 * compared with the vectors and with src/. The signature cases are the last group of tests.
 *
 * The scheme ed25519 has its own section of the vectors: the secret of an address by SLIP-0010 written out on
 * node:crypto, the public key and the signature by @noble/curves.
 *
 * The scheme ed25519+ml-dsa-65, the scheme of a new wallet, has its section too: the Ed25519 part as above, the
 * ML-DSA-65 seed by bip32 and its public key and signature by @noble/post-quantum. An ML-DSA signature is hedged,
 * so the vector signature is verified here and a signature made here is verified with those implementations.
 *
 * sign and verify need no network; transactions are built for the network stated with configureNetwork, and this
 * file states devnet. What happens while
 * no network is stated is in tests/network.test.ts, which runs in its own process.
 *
 * Optional: WALLET_TEST_MNEMONIC and WALLET_TEST_ADDRESS (account 0, index 0, as printed by the CLI
 * wallet) compare this implementation with a real wallet.
 */
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import path from 'node:path';

import { mnemonicToSeedSync } from 'bip39';
import { BIP32Factory } from 'bip32';
import * as ecc from 'tiny-secp256k1';
import * as blake from 'blakejs';
import { SIGNATURE_SCHEMES as CRYPTO_SCHEMES, implementedSchemes } from 'streembit-bc-crypto';
import { ed25519 as nobleEd25519 } from '@noble/curves/ed25519.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { TxType, ContractLocation, SYSTEM_MINT_ADDRESS, MintReward, AssetId, SBRIT_FEE_AMOUNT, SCHEME_ED25519, SCHEME_ED25519_MLDSA65, SCHEME_SECP256K1, SCHEME_SECP256K1_MLDSA65, SCHEME_MLDSA65, SCHEME_MLDSA87, SIGNATURE_SCHEMES, SIGNATURE_CONTEXT_TEXT, CHAIN_ID, CHAIN_SCHEMES, CHAIN_VERSION, NETWORKS, NETWORK_CHAIN_IDS } from 'streembit-bc-types';
import type { Transaction, MintTx, TransferTransaction, ContractCallTransaction, TransactionSignature, TxSignParam, SignerPublicKey, SignatureScheme, NetworkName, DetachedSignatures } from 'streembit-bc-types';

import * as W from '../src';
import { isSchemeAccepted } from '../src/versioned';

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

/** An account of the scheme ed25519+ml-dsa-65: the two parts of its key and the key as the SDK holds it */
interface HybridVectorAccount {
    account: number;
    index: number;
    paths: [string, string];
    ed25519SeedHex: string;
    ed25519PublicKeyHex: string;
    mldsaSeedHex: string;
    mldsaPublicKeyHash: string;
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
    hybrid: {
        scheme: string;
        accounts: HybridVectorAccount[];
        signature: { dataHex: string; envelope: TransactionSignature };
        transfer: { tx: TransferTransaction; preimageHex: string; txid: string };
        contractCall: { tx: ContractCallTransaction; preimageHex: string; txid: string; cosignature: TransactionSignature; pendingTxId: string };
    };
    walletFile: { password: string; mnemonic: string; refusedPayload: W.EncryptedPayload };
}

const vectors = JSON.parse(readFileSync(path.join(__dirname, 'wallet-vectors.json'), 'utf8')) as Vectors;
/** The vectors of the scheme protocol version 1 accepts */
const hybrid = vectors.hybrid;

/**
 * The key derivation setting of every wallet file a test makes. What the tests check is the SDK's own code around
 * the key derivation: the password it hands over, the fields of the file, and every refusal. None of that depends
 * on the strength of the setting, so no test runs a full-strength derivation; that scrypt computes correctly is its
 * library's concern, and the strength of a real wallet file is DEFAULT_SCRYPT_PARAMS, asserted as a value.
 */
const LIGHT_KDF = { N: 16, r: 1, p: 1, dkLen: 32 };

// The network of this program, stated once: sign and verify work for its protocol version
W.configureNetwork('devnet');

/** The text of a refusal of a scheme by protocol version 1 */
const notAccepted = (scheme: string): string => `The signature scheme "${scheme}" is not accepted by protocol version 1`;
/** A check of an error by its whole text; a scheme name has characters a pattern would read as its own */
/** The resolved copy of a signed transaction, as a receiver makes it before it validates the signatures */
const resolved = <T extends Transaction>(submission: { transaction: T; detached: DetachedSignatures }): T => W.resolveTransaction(submission.transaction, submission.detached);
const says = (text: string) => (err: unknown): boolean => err instanceof Error && err.message === text;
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
    chainId: CHAIN_ID.DEVNET_1,
    idContract: { cid32: '11'.repeat(32), address: 'CB32h1bBLHmtxeM1m6ta4uDA4fz6v2r3odGJ3nN4NVMeinKQdGDG' }
};

/** The public key of a vector account, without its secret */
const publicKeyOf = (account: { key: TxSignParam }): SignerPublicKey => ({ keysource: 'key', publickey: account.key.publickey, scheme: account.key.scheme });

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

/** tiny-secp256k1 verifies a Base32 DER signature over SHA-256 of the data with a Base32 key. */
function tinyVerifies(dataHex: string, signature: string, publicKey: string): boolean {
    const { r, s } = derParts(unb32(signature));
    return ecc.verify(sha256(Buffer.from(dataHex, 'hex')), unb32(publicKey), Buffer.concat([r, s]));
}

/**
 * The two entries of an ed25519+ml-dsa-65 signature verify over the data with the two entries of the key, outside the
 * SDK and the crypto package: the Ed25519 entry under @noble/curves by the rules of RFC 8032, the ML-DSA-65 entry
 * under @noble/post-quantum with the context every signature is made with.
 */
function nobleVerifies(dataHex: string, envelope: TransactionSignature): boolean {
    const data = Buffer.from(dataHex, 'hex');
    try {
        return envelope.signature.length === 2 && envelope.publickey.length === 2
            && nobleEd25519.verify(unb32(envelope.signature[0]), data, unb32(envelope.publickey[0]), { zip215: false })
            && ml_dsa65.verify(unb32(envelope.signature[1]), data, unb32(envelope.publickey[1]), { context: Buffer.from(SIGNATURE_CONTEXT_TEXT, 'utf8') });
    } catch {
        return false;
    }
}

describe(`Wallet core against the vectors (${vectors.generatedBy.repository} ${vectors.generatedBy.version})`, () => {

    describe('encoding', () => {
        it('deterministic JSON equals the vector (sorted keys, undefined dropped), and refuses a BigInt', () => {
            const input = { z: 1, a: { d: 'x', c: [3, { b: 2, a: 1 }] }, u: undefined };
            assert.equal(W.encodeDeterministicJSON(input, { asString: true }), vectors.encoding.json);
            assert.equal(vectors.encoding.json, '{"a":{"c":[3,{"a":1,"b":2}],"d":"x"},"z":1}');
            // JSON has no form for a BigInt: it is refused wherever it stands, never written as a text
            assert.throws(() => W.encodeDeterministicJSON({ big: 10n }), /BigInt is not allowed in deterministic JSON/);
            assert.throws(() => W.encodeDeterministicJSON({ a: [1, { b: -5n }] }, { asHex: true }), /BigInt is not allowed in deterministic JSON/);
            assert.throws(() => W.encodeDeterministicJSON(10n, { asString: true }), /BigInt is not allowed in deterministic JSON/);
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

        it('decodeDeterministic reads the canonical bytes back: well-formed UTF-8 without NUL, in the NFC form', () => {
            const text = 'Árvíztűrő tükörfúrógép\nsecond line';
            assert.equal(W.decodeDeterministic(W.encodeDeterministic(text)), text);
            assert.equal(W.decodeDeterministic(new Uint8Array(0)), '');
            // bytes of a decomposed accent are read as the precomposed letter
            assert.equal(W.decodeDeterministic(new TextEncoder().encode('e\u0301')), '\u00e9');
            assert.throws(() => W.decodeDeterministic(new Uint8Array([0x61, 0x00, 0x62])), /Binary NULL not allowed/);
            // bytes that are not UTF-8 are refused, never replaced by a substitute character
            assert.throws(() => W.decodeDeterministic(new Uint8Array([0x61, 0xff, 0xfe])), TypeError);
            assert.throws(() => W.decodeDeterministic(new Uint8Array([0xc3])), TypeError, 'a cut-off character');
        });

        it('decodeDeterministicJSON reads deterministic JSON back; a text stays a text whatever it holds', () => {
            const input = { z: 1, a: { d: 'x', c: [3, { b: 2, a: 1 }] }, text: 'ő', list: [1, '2'], none: null, flag: false };
            const back = W.decodeDeterministicJSON<typeof input>(W.encodeDeterministicJSON(input));
            assert.deepEqual(back, input);
            assert.deepEqual(W.decodeDeterministicJSON(Buffer.from(vectors.encoding.json, 'utf8')), { z: 1, a: { d: 'x', c: [3, { b: 2, a: 1 }] } });
            // digits followed by n are a text like any other, and are written back as the same bytes
            const texts = '{"a":"10n","b":"-5n","c":"n","d":"10"}';
            const read = W.decodeDeterministicJSON<Record<string, unknown>>(Buffer.from(texts, 'utf8'));
            assert.deepEqual(read, { a: '10n', b: '-5n', c: 'n', d: '10' });
            assert.equal(W.encodeDeterministicJSON(read, { asString: true }), texts);
            assert.throws(() => W.decodeDeterministicJSON(Buffer.from('{"a":', 'utf8')), SyntaxError);
            assert.throws(() => W.decodeDeterministicJSON(new Uint8Array(0)), SyntaxError);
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

        it('the schemes a protocol version accepts come from streembit-bc-types', () => {
            assert.deepEqual([...NETWORKS], ['mainnet', 'testnet', 'devnet']);
            assert.deepEqual(CHAIN_SCHEMES[CHAIN_VERSION.V1], [SCHEME_ED25519_MLDSA65]);
            assert.ok(isSchemeAccepted(SCHEME_ED25519_MLDSA65, CHAIN_VERSION.V1));
            for (const scheme of implementedSchemes().filter(name => name !== SCHEME_ED25519_MLDSA65)) {
                assert.ok(W.isSchemeImplemented(scheme), scheme);
                assert.ok(!isSchemeAccepted(scheme, CHAIN_VERSION.V1), scheme);
            }
            assert.ok(!isSchemeAccepted(SCHEME_MLDSA87, CHAIN_VERSION.V1));
            assert.ok(!isSchemeAccepted('none' as SignatureScheme, CHAIN_VERSION.V1));
            // a version without a list accepts no scheme
            for (const version of [0, 2, 99, -1, 1.5, NaN]) {
                assert.ok(!isSchemeAccepted(SCHEME_ED25519_MLDSA65, version), String(version));
            }
            assert.ok(!isSchemeAccepted(SCHEME_ED25519_MLDSA65, undefined as unknown as number));
            assert.ok(!isSchemeAccepted(SCHEME_ED25519_MLDSA65, '1' as unknown as number));
            assert.ok(!isSchemeAccepted(SCHEME_ED25519_MLDSA65, 'toString' as unknown as number));
        });

        it('the network is stated once with configureNetwork; no function of the SDK takes a protocol version from its caller', () => {
            assert.equal(W.configuredNetwork(), 'devnet');
            assert.throws(() => W.configureNetwork('regtest' as NetworkName), /Unknown network "regtest": the networks are mainnet, testnet, devnet/);
            assert.throws(() => W.configureNetwork('' as NetworkName), /Unknown network ""/);
            assert.equal(W.configuredNetwork(), 'devnet', 'a refused name changes nothing');
            for (const network of NETWORKS) {
                W.configureNetwork(network);
                assert.equal(W.configuredNetwork(), network);
                assert.ok(W.verify(hybrid.signature.dataHex, hybrid.signature.envelope), network);
            }
            W.configureNetwork('devnet');
            // the chain ids of a network are those of streembit-bc-types; the first is the one of a program that names none
            assert.deepEqual(NETWORK_CHAIN_IDS, { mainnet: [CHAIN_ID.MAINNET], testnet: [CHAIN_ID.TESTNET_1, CHAIN_ID.TESTNET_2], devnet: [CHAIN_ID.DEVNET_1, CHAIN_ID.DEVNET_2] });
            assert.equal(W.configuredChainId(), CHAIN_ID.DEVNET_1);
            for (const network of NETWORKS) {
                for (const id of NETWORK_CHAIN_IDS[network]) {
                    W.configureNetwork(network, id);
                    assert.equal(W.configuredNetwork(), network);
                    assert.equal(W.configuredChainId(), id);
                    assert.equal(W.buildTransferTx({ from: hybrid.transfer.tx.from, to: hybrid.transfer.tx.to, amount: '1', asset: AssetId.SBRIT, sequence: 1 }).chainId, id, `${network} ${id}`);
                }
                W.configureNetwork(network);
                assert.equal(W.configuredChainId(), NETWORK_CHAIN_IDS[network][0], network);
            }
            // a chain id that is not one of the network's is refused, and the registration stays as it was
            W.configureNetwork('devnet', CHAIN_ID.DEVNET_2);
            for (const [network, id] of [['devnet', CHAIN_ID.MAINNET], ['devnet', CHAIN_ID.TESTNET_1], ['mainnet', CHAIN_ID.DEVNET_1], ['testnet', 99], ['devnet', 0], ['devnet', -1], ['devnet', 4.5], ['devnet', NaN]] as [NetworkName, number][]) {
                assert.throws(() => W.configureNetwork(network, id), says(`Unknown chain id "${id}" of ${network}: the chain ids of ${network} are ${NETWORK_CHAIN_IDS[network].join(', ')}`), `${network} ${id}`);
            }
            assert.throws(() => W.configureNetwork('devnet', '4' as unknown as number), /Unknown chain id "4" of devnet/);
            assert.throws(() => W.configureNetwork('devnet', null as unknown as number), /Unknown chain id "null" of devnet/);
            assert.equal(W.configuredNetwork(), 'devnet');
            assert.equal(W.configuredChainId(), CHAIN_ID.DEVNET_2);
            W.configureNetwork('devnet');
            assert.equal(W.configuredChainId(), CHAIN_ID.DEVNET_1);
            // a transaction is built with the protocol version and the chain id of the registered network: the builder takes neither
            const t = hybrid.transfer.tx;
            const params = { from: t.from, to: t.to, amount: t.amount, asset: t.asset, sequence: t.sequence };
            assert.equal(W.buildTransferTx(params).version, CHAIN_VERSION.V1);
            assert.equal(W.buildTransferTx({ ...params, version: 99 } as W.TransferParams).version, CHAIN_VERSION.V1, 'a version given is not read');
            assert.equal(W.buildTransferTx({ ...params, chainId: 99 } as W.TransferParams).chainId, CHAIN_ID.DEVNET_1, 'a chain id given is not read');
            const c = hybrid.contractCall.tx;
            const call = W.buildContractCallTx({ chainId: 99, from: c.from, to: c.to, method: c.method, codeHash: c.codeHash, sandboxHash: c.sandboxHash, sequence: c.sequence, version: 99 } as W.ContractCallParams);
            assert.equal(call.version, CHAIN_VERSION.V1);
            assert.equal(call.chainId, CHAIN_ID.DEVNET_1);
            const exported = W as unknown as Record<string, unknown>;
            for (const internal of ['signForVersion', 'verifyForVersion', 'isSchemeAccepted', 'statedVersion', 'PROTOCOL_VERSION', 'statedChainId', 'requireStatedNetwork', 'stateNetwork', 'statedNetwork', 'DEFAULT_WALLET_SCHEME']) {
                assert.equal(exported[internal], undefined, internal);
            }
            assert.equal(W.sign.length, 2);
            assert.equal(W.verify.length, 2);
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
            assert.equal(W.encodeContractAddress(W.hexToBytes(SPEC.idContract.cid32)), SPEC.idContract.address);
        });

        it('a 12-word mnemonic is refused', async () => {
            assert.equal(vectors.refusedMnemonic, SPEC.refusedMnemonic);
            assert.deepEqual(vectors.walletFile.refusedPayload.kdfParams, LIGHT_KDF);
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
            const address = W.encodeContractAddress(W.hexToBytes(v.cid32));
            assert.equal(address, v.address);
            assert.ok(address.startsWith('CB'));
            assert.ok(W.isContractAddress(address));
            assert.equal(W.getAddressType(address), 'contract');
            assert.equal(address, vectors.contractCall.tx.to);

            // the chain id of the address is the registered one: another chain of the same network gives another address
            assert.equal(W.configuredChainId(), vectors.chainId);
            W.configureNetwork('devnet', CHAIN_ID.DEVNET_2);
            assert.notEqual(W.encodeContractAddress(W.hexToBytes(v.cid32)), v.address);
            assert.notEqual(W.createContractAddress(vectors.deployedContractAddress.filePath, publicKeyOf(vectors.accounts[0])), vectors.deployedContractAddress.address);
            W.configureNetwork('devnet');
            assert.equal(W.encodeContractAddress(W.hexToBytes(v.cid32)), v.address);

            const deployer = publicKeyOf(vectors.accounts[0]);
            assert.equal(W.createContractAddress(vectors.deployedContractAddress.filePath, deployer), vectors.deployedContractAddress.address);
            const byPath = W.createContractAddress('dist/node/smart-contracts/treasury.js', deployer);
            const chainIdBE = Buffer.alloc(4);
            chainIdBE.writeUInt32BE(vectors.chainId, 0);
            const preimage = Buffer.concat([Buffer.from('dist/node/smart-contracts/treasury.js', 'utf8'), Buffer.from(vectors.accounts[0].publicKeyHex, 'hex'), chainIdBE]);
            assert.equal(byPath, W.base58checkEncode(0x4b87, blake2b256(preimage), 2));
            assert.ok(W.isContractAddress(byPath));
            assert.throws(() => W.createContractAddress('node/smart-contracts/treasury.js', deployer));
            assert.throws(() => W.createContractAddress('dist/node/smart-contracts/treasury.js', { ...deployer, publickey: [] }), /Deployer public key/);
            assert.throws(() => W.createContractAddress('dist/node/smart-contracts/treasury.js', { ...deployer, publickey: [vectors.accounts[0].publicKeyHex] }), /Deployer public key/);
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
        const account = hybrid.accounts[0];
        const other = hybrid.accounts[1];

        it('the signature in the vectors, made by @noble/curves and @noble/post-quantum, verifies here', () => {
            const v = hybrid.signature;
            assert.deepEqual(v.envelope.publickey, account.key.publickey);
            assert.equal(v.envelope.scheme, SCHEME_ED25519_MLDSA65);
            assert.ok(nobleVerifies(v.dataHex, v.envelope));
            assert.ok(W.verify(v.dataHex, v.envelope));
        });

        it('a signature made here is an envelope of five fields with two entries, and verifies under @noble/curves and @noble/post-quantum', async () => {
            const v = hybrid.signature;
            const envelope = await W.sign(v.dataHex, account.key);
            assert.deepEqual(Object.keys(envelope), ['keysource', 'publickey', 'scheme', 'signature', 'signaturesource']);
            assert.equal(envelope.keysource, 'key');
            assert.equal(envelope.signaturesource, 'signature');
            assert.equal(envelope.scheme, SCHEME_ED25519_MLDSA65);
            assert.deepEqual(envelope.publickey, account.key.publickey);
            assert.equal((envelope as unknown as Record<string, unknown>).keysecret, undefined, 'the secret is not in the envelope');
            assert.equal(envelope.signature.length, 2);
            assert.deepEqual(envelope.signature.map(entry => entry.length), [103, 5295]);
            assert.deepEqual(envelope.signature.map(entry => unb32(entry).length), [64, 3309]);
            for (const entry of envelope.signature) assert.match(entry, /^[A-Z2-7]+$/);
            assert.equal(envelope.signature[0], v.envelope.signature[0], 'the Ed25519 entry is deterministic');
            assert.notEqual(envelope.signature[1], v.envelope.signature[1], 'the ML-DSA entry is hedged');
            assert.ok(W.verify(v.dataHex, envelope));
            assert.ok(nobleVerifies(v.dataHex, envelope));
        });

        it('rejects tampered data and the wrong key; createKeyPair yields a valid pair; isKeyPair tells a pair', async () => {
            const v = hybrid.signature;
            assert.ok(!W.verify(v.dataHex + '00', v.envelope));
            assert.ok(!W.verify(v.dataHex, { ...v.envelope, publickey: other.key.publickey }));
            assert.ok(!W.verify(v.dataHex, { ...v.envelope, publickey: [other.key.publickey[0], account.key.publickey[1]] }), 'the Ed25519 part of another key');
            assert.ok(!W.verify(v.dataHex, { ...v.envelope, publickey: [account.key.publickey[0], other.key.publickey[1]] }), 'the ML-DSA part of another key');
            assert.ok(W.isKeyPair(account.key));
            assert.ok(!W.isKeyPair({ ...account.key, keysecret: other.key.keysecret }));
            assert.ok(!W.isKeyPair({ ...account.key, publickey: other.key.publickey }));
            assert.ok(!W.isKeyPair({ ...account.key, keysecret: account.key.keysecret.toLowerCase() }));
            assert.ok(!W.isKeyPair({ ...account.key, keysecret: account.ed25519SeedHex }), 'a secret in hex');
            assert.ok(!W.isKeyPair({ ...account.key, publickey: [] }));
            assert.ok(!W.isKeyPair({ ...account.key, publickey: [account.key.publickey[0]] }), 'one part of the key');
            assert.ok(!W.isKeyPair({ ...account.key, scheme: SCHEME_SECP256K1_MLDSA65 }));
            assert.ok(!W.isKeyPair({ ...account.key, keysource: 'location' }));
            const pair = W.createKeyPair(SCHEME_ED25519_MLDSA65);
            assert.deepEqual(Object.keys(pair).sort(), ['keysecret', 'keysource', 'publickey', 'scheme']);
            assert.equal(pair.keysource, 'key');
            assert.equal(pair.keysecret.length, 111);
            assert.deepEqual(pair.publickey.map(entry => entry.length), [52, 3124]);
            assert.ok(W.isKeyPair(pair));
            assert.ok(W.isPublicKey(pair));
            assert.deepEqual(W.keyPairOf(pair.keysecret, SCHEME_ED25519_MLDSA65), pair);
            assert.ok(W.verify(v.dataHex, await W.sign(v.dataHex, pair)));
            // a key pair of a scheme the version does not accept is still made: it makes no signature
            const k1 = W.createKeyPair(SCHEME_SECP256K1);
            assert.equal(k1.keysecret.length, 52);
            assert.equal(k1.publickey.length, 1);
            assert.equal(k1.publickey[0].length, 53);
            assert.ok(W.isKeyPair(k1));
            assert.ok(W.isPublicKey(k1));
            assert.ok(ecc.isPoint(unb32(k1.publickey[0])));
            assert.equal(b32(ecc.pointFromScalar(unb32(k1.keysecret), true)!), k1.publickey[0]);
            assert.deepEqual(W.keyPairOf(k1.keysecret, SCHEME_SECP256K1), k1);
            assert.ok(W.isKeyPair(vectors.accounts[0].key));
            assert.ok(!W.isKeyPair({ ...vectors.accounts[0].key, keysecret: vectors.accounts[0].privateKeyHex }), 'the secret in hex');
            assert.ok(!W.isKeyPair({ ...vectors.accounts[0].key, keysecret: b32(Buffer.alloc(32, 0xff)) }), 'not a private key of the curve');
        });

        it('sign refuses a key that is not carried, a secret of another form, a scheme that is not implemented and data that is not lower-case hex', async () => {
            const v = hybrid.signature;
            await assert.rejects(W.sign(v.dataHex, { ...account.key, keysource: 'location' }), /not resolved/);
            await assert.rejects(W.sign(v.dataHex, { ...account.key, keysecret: account.ed25519SeedHex }), /Base32 of its 69 bytes/);
            await assert.rejects(W.sign(v.dataHex, { ...account.key, keysecret: '' }), /Base32 of its 69 bytes/);
            await assert.rejects(W.sign(v.dataHex, { ...account.key, scheme: SCHEME_MLDSA87 }), /not implemented/);
            await assert.rejects(W.sign(v.dataHex.toUpperCase(), account.key), /Invalid hex/);
            assert.throws(() => W.keyPairOf(account.ed25519SeedHex, SCHEME_ED25519_MLDSA65), /Base32 of its 69 bytes/);
            assert.throws(() => W.keyPairOf(vectors.accounts[0].privateKeyHex, SCHEME_SECP256K1), /Base32 of its 32 bytes/);
        });

        it('sign and verify refuse a scheme the protocol version does not accept, whatever the key and the signature are', async () => {
            // a valid secp256k1 signature, made by tiny-secp256k1
            const k = vectors.signature;
            assert.ok(tinyVerifies(k.dataHex, k.envelope.signature[0], k.envelope.publickey[0]));
            assert.ok(!W.verify(k.dataHex, k.envelope));
            await assert.rejects(W.sign(k.dataHex, vectors.accounts[0].key), says(notAccepted(SCHEME_SECP256K1)));
            // a valid Ed25519 signature, made by @noble/curves
            const e = vectors.ed25519.signature;
            assert.ok(nobleEd25519.verify(unb32(e.envelope.signature[0]), Buffer.from(e.dataHex, 'hex'), Buffer.from(vectors.ed25519.accounts[0].publicKeyHex, 'hex'), { zip215: false }));
            assert.ok(!W.verify(e.dataHex, e.envelope));
            await assert.rejects(W.sign(e.dataHex, vectors.ed25519.accounts[0].key), says(notAccepted(SCHEME_ED25519)));
            // every other implemented scheme
            for (const scheme of implementedSchemes().filter(name => name !== SCHEME_ED25519_MLDSA65)) {
                await assert.rejects(W.sign(k.dataHex, W.createKeyPair(scheme)), says(notAccepted(scheme)), scheme);
            }
        });

        it('verify throws for an envelope that is not resolved, and is false for any other form', () => {
            const v = hybrid.signature;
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
            const h = publicKeyOf(account);
            assert.ok(W.samePublicKey(h, { keysource: 'key', publickey: [...h.publickey], scheme: h.scheme }));
            assert.ok(!W.samePublicKey(h, { ...h, publickey: [h.publickey[0], other.key.publickey[1]] }));
            assert.ok(!W.samePublicKey(h, publicKeyOf(other)));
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
        it('signing preimage and txid of the vector transfers equal the vectors', () => {
            for (const v of [hybrid.transfer, vectors.transfer, vectors.ed25519.transfer]) {
                assert.equal(W.serializeForSigning(v.tx), v.preimageHex);
                assert.equal(W.computeTxId(v.tx), v.txid);
            }
            assert.ok(W.verify(hybrid.transfer.preimageHex, hybrid.transfer.tx.signature[0]));
            assert.ok(nobleVerifies(hybrid.transfer.preimageHex, hybrid.transfer.tx.signature[0]));
        });

        it('signing preimage and txid of the vector contract calls equal the vectors', () => {
            for (const v of [hybrid.contractCall, vectors.contractCall]) {
                assert.equal(W.serializeForSigning(v.tx), v.preimageHex);
                assert.equal(W.computeTxId(v.tx), v.txid);
            }
            assert.ok(W.verify(hybrid.contractCall.preimageHex, hybrid.contractCall.tx.signature[0]));
        });

        it('builds and signs a transfer that reproduces the vector transfer field by field', async () => {
            const v = hybrid.transfer;
            const sender = hybrid.accounts[0];
            assert.equal(v.tx.from, sender.address);
            assert.equal(v.tx.to, hybrid.accounts[1].address);
            const tx = W.buildTransferTx({ from: v.tx.from, to: v.tx.to, amount: v.tx.amount, asset: v.tx.asset, sequence: v.tx.sequence, timestamp: v.tx.timestamp, salt: v.tx.salt });
            const submission = await W.signTransaction(tx, [sender.key]);
            assert.equal(submission.transaction, tx, 'the submission holds the signed transaction');
            const full = W.resolveTransaction(tx, submission.detached);
            assert.equal(W.serializeForSigning(tx), v.preimageHex);
            assert.deepEqual({ ...tx, signature: undefined }, { ...v.tx, signature: undefined });
            assert.equal(tx.signature.length, 1);
            // the transaction carries the compact envelope: the signer's address and the signature hash
            assert.deepEqual(tx.signature[0], { keysource: 'location', publickey: [sender.address], scheme: SCHEME_ED25519_MLDSA65, signature: [W.signatureHash(full.signature[0].signature)], signaturesource: 'hash' });
            assert.deepEqual(submission.detached.publicKeys, { [sender.address]: { keysource: 'key', publickey: sender.key.publickey, scheme: SCHEME_ED25519_MLDSA65 } });
            assert.deepEqual(submission.detached.signatures, { [tx.signature[0].signature[0]]: full.signature[0].signature });
            assert.deepEqual(full.signature[0].publickey, v.tx.signature[0].publickey);
            assert.deepEqual(Object.keys(full.signature[0]), ['keysource', 'publickey', 'scheme', 'signature', 'signaturesource']);
            assert.deepEqual(Object.keys(tx.signature[0]), ['keysource', 'publickey', 'scheme', 'signature', 'signaturesource']);
            assert.deepEqual(Object.keys(v.tx.signature[0]), ['keysource', 'publickey', 'scheme', 'signature', 'signaturesource']);
            assert.equal(tx.signature[0].scheme, SCHEME_ED25519_MLDSA65);
            assert.equal(full.signature[0].signature[0], v.tx.signature[0].signature[0], 'the Ed25519 entry is the same every time');
            assert.ok(nobleVerifies(v.preimageHex, full.signature[0]));
            assert.ok(!W.encodeDeterministicJSON(submission, { asString: true }).includes(sender.key.keysecret), 'the secret is not in the submission');
            assert.ok(W.validateCompactSignatures(tx).valid);
            assert.ok(W.validateTransactionSignatures(full).valid);
            assert.ok(W.validateTransactionAddressOwnership(full));
            assert.ok(W.validateTransactionSignatures(v.tx).valid);
            assert.ok(W.validateTransactionAddressOwnership(v.tx));
            assert.equal(W.txToString(tx), W.encodeDeterministicJSON(tx, { asString: true }));
            assert.deepEqual(JSON.parse(W.txToString(tx)), JSON.parse(JSON.stringify(tx)));
            assert.equal(W.computeTxId(JSON.parse(W.txToString(v.tx)) as TransferTransaction), v.txid);
        });

        it('refuses an unknown asset', () => {
            const v = vectors.transfer.tx;
            assert.equal(vectors.transfer.tx.fee?.amount, SBRIT_FEE_AMOUNT);
            assert.equal(hybrid.transfer.tx.fee?.amount, SBRIT_FEE_AMOUNT);
            assert.throws(() => W.buildTransferTx({ from: v.from, to: v.to, amount: '5', asset: 'GOLD' as AssetId, sequence: 1 }), /asset/);
            assert.throws(() => W.buildTransferTx({ from: '', to: v.to, amount: '5', asset: AssetId.SBRIT, sequence: 1 }), /from/);
        });

        it('builds a contract call that reproduces the vector call field by field', async () => {
            const v = hybrid.contractCall;
            const sender = hybrid.accounts[0];
            const call = W.buildContractCallTx({ from: v.tx.from, to: v.tx.to, method: v.tx.method, data: { validatorId: 'v1' }, codeHash: v.tx.codeHash, sandboxHash: v.tx.sandboxHash, sequence: v.tx.sequence, timestamp: v.tx.timestamp, salt: v.tx.salt });
            assert.deepEqual({ ...call, signature: undefined }, { ...v.tx, signature: undefined });
            await W.signTransaction(call, [sender.key]);
            assert.equal(W.serializeForSigning(call), v.preimageHex);
            assert.equal(W.computeTxId({ ...call, signature: v.tx.signature }), v.txid);
            // the fields of a call do not depend on the scheme of its sender
            const k = vectors.contractCall;
            const built = W.buildContractCallTx({ from: k.tx.from, to: k.tx.to, method: k.tx.method, data: { validatorId: 'v1' }, codeHash: k.tx.codeHash, sandboxHash: k.tx.sandboxHash, sequence: k.tx.sequence, timestamp: k.tx.timestamp, salt: k.tx.salt });
            assert.deepEqual({ ...built, signature: undefined }, { ...k.tx, signature: undefined });
        });

        it('multisig: detached signatures, combineTxWithSigs, the node signature rules and pendingTxId', async () => {
            const v = hybrid.contractCall;
            const unsigned: ContractCallTransaction = { ...v.tx, signature: [] };
            assert.equal(W.pendingTxId(unsigned), v.pendingTxId);
            assert.equal(W.pendingTxId(unsigned), blake2b256(Buffer.from(v.preimageHex, 'hex')).toString('hex'));
            const owner = v.tx.signature[0];
            const cosigner = v.cosignature;
            // the order of the envelopes: by the written text of their keys
            const inOrder = owner.publickey[0] < cosigner.publickey[0] ? [owner, cosigner] : [cosigner, owner];

            // two signatures from the vectors, assembled here
            const combined = W.combineTxWithSigs(unsigned, [owner, cosigner]);
            assert.equal(combined.transaction.signature.length, 2);
            // the transaction carries the compact envelopes, in ascending order of the signers' addresses, whatever order they were given in
            const signerAddresses = [owner, cosigner].map(sig => W.createUserAddress(sig)).sort();
            assert.deepEqual(combined.transaction.signature.map(sig => sig.publickey), signerAddresses.map(address => [address]));
            assert.deepEqual(Object.keys(combined.detached.publicKeys).sort(), signerAddresses);
            assert.equal(Object.keys(combined.detached.signatures).length, 2);
            assert.deepEqual(W.combineTxWithSigs(unsigned, [cosigner, owner]), combined);
            assert.ok(W.validateCompactSignatures(combined.transaction).valid);
            // resolved, it carries the collected envelopes, in ascending order of their public keys
            const assembled = resolved(combined);
            assert.ok(W.validateTransactionSignatures(assembled).valid);
            assert.deepEqual(assembled.signature, inOrder);
            assert.ok(W.publicKeyOwnsAddress(assembled.from, owner));
            assert.ok(!W.publicKeyOwnsAddress(assembled.from, cosigner));

            // two signers here, verified under the node rules
            const key1 = hybrid.accounts[0].key;
            const key2 = hybrid.accounts[1].key;
            const detached = await W.getTxSignatures(unsigned, [key1, key2]);
            assert.equal(detached.length, 2);
            // in the order of the envelopes, not of the signers given: a signer's envelope is found by its public key
            assert.deepEqual(detached.map(sig => sig.publickey), inOrder.map(sig => sig.publickey));
            assert.deepEqual((await W.getTxSignatures(unsigned, [key2, key1])).map(sig => sig.publickey), detached.map(sig => sig.publickey));
            const own = detached.find(sig => W.publicKeyOwnsAddress(unsigned.from, sig))!;
            const signed = resolved(W.combineTxWithSigs(unsigned, detached));
            assert.ok(W.validateTransactionSignatures(signed).valid);
            assert.ok(W.validateTransactionSignatures(resolved(W.combineTxWithSigs(unsigned, [cosigner, own]))).valid, 'mixed vector and SDK signatures');

            assert.ok(W.validateTransactionAddressOwnership(assembled));
            assert.ok(W.validateTransactionAddressOwnership({ ...assembled, signature: [cosigner, owner] }), 'owner signature in any position');
            assert.ok(!W.validateTransactionAddressOwnership({ ...assembled, signature: [cosigner] }), 'no signer owns from');
            assert.ok(!W.validateTransactionAddressOwnership(unsigned));
            assert.ok(W.validateTransactionAddressOwnership(hybrid.transfer.tx));
            assert.ok(W.validateTransactionAddressOwnership(vectors.transfer.tx), 'the ownership of an address is not a signature rule');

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
            assert.deepEqual(Object.keys(W.combineTxWithSigs(unsigned, [reordered]).transaction.signature[0]), ['keysource', 'publickey', 'scheme', 'signature', 'signaturesource']);
        });

        it('signTransaction refuses signers that do not control from, as the node creators do', async () => {
            const v = hybrid.transfer.tx;
            const owner = hybrid.accounts[0].key;
            const other = hybrid.accounts[1].key;
            const build = (): TransferTransaction => W.buildTransferTx({ from: v.from, to: v.to, amount: '1', asset: AssetId.SBRIT, sequence: 1 });
            await assert.rejects(W.signTransaction(build(), [other]), /^Error: Signer does not control the from address$/);
            await assert.rejects(W.signTransaction(build(), [other, other]), /None of the 2 signers control the from address/);
            await assert.rejects(W.signTransaction(build(), []), /At least one signer/);
            const signed = resolved(await W.signTransaction(build(), [other, owner]));
            assert.equal(signed.signature.length, 2);
            assert.ok(W.validateTransactionSignatures(signed).valid);
            assert.ok(W.validateTransactionAddressOwnership(signed));
            const detached = await W.getTxSignatures(build(), [other]);
            assert.equal(detached.length, 1, 'detached co-signing stays unchecked');
        });

        it('signTransaction signs a mint, whose from no key controls, the same way as every other transaction', async () => {
            const node = hybrid.accounts[1];
            const mint: MintTx = {
                version: CHAIN_VERSION.V1, chainId: W.configuredChainId(), type: TxType.SBRIT_MINT, from: SYSTEM_MINT_ADDRESS, to: SYSTEM_MINT_ADDRESS,
                amount: '0', asset: AssetId.SBRIT, sequence: 0, timestamp: 1760000000000, salt: 'ab'.repeat(16), fee: null,
                policyVersion: 1, epochId: 1, issuedTotal: '10', allocations: [{ address: hybrid.accounts[0].address, amount: '10', reason: MintReward.CREATOR }], signature: []
            };
            assert.ok(!W.publicKeyOwnsAddress(mint.from, node.key));
            const submission = await W.signTransaction(mint, [node.key]);
            assert.equal(submission.transaction, mint);
            assert.equal(mint.signature.length, 1);
            assert.deepEqual(mint.signature[0].publickey, [node.address], 'the compact envelope names the signer, not from');
            assert.equal(mint.signature[0].keysource, 'location');
            assert.equal(mint.signature[0].signaturesource, 'hash');
            assert.deepEqual(Object.keys(submission.detached.publicKeys), [node.address]);
            assert.ok(W.validateCompactSignatures(mint).valid);
            assert.ok(W.validateTransactionSignatures(resolved(submission)).valid);
            assert.ok(!W.validateTransactionAddressOwnership(resolved(submission)), 'no key controls the system mint address');
            assert.match(W.computeTxId(mint), /^[0-9a-f]{64}$/);
            await assert.rejects(W.signTransaction({ ...mint, signature: [] }, []), /At least one signer/);
            // every other type is still refused when no signer controls from
            const v = hybrid.transfer.tx;
            await assert.rejects(W.signTransaction(W.buildTransferTx({ from: v.from, to: v.to, amount: '1', asset: AssetId.SBRIT, sequence: 1 }), [node.key]), /^Error: Signer does not control the from address$/);
        });

        it('isHashId: 64 lower-case hex characters, the form of a transaction id, a signature hash and a multisig request id', () => {
            assert.equal(W.isHashId('ab'.repeat(32)), true);
            assert.equal(W.isHashId('0123456789abcdef'.repeat(4)), true);
            assert.equal(W.isHashId(W.computeTxId(W.buildTransferTx({ from: vectors.accounts[0].address, to: vectors.accounts[1].address, amount: '1', asset: AssetId.SBRIT, sequence: 1 }))), true);
            for (const text of ['', 'ab'.repeat(31), 'ab'.repeat(33), 'AB'.repeat(32), 'ab'.repeat(31) + 'aG', ' ' + 'ab'.repeat(32), 'ab'.repeat(32) + '\n', '0x' + 'ab'.repeat(31)]) {
                assert.equal(W.isHashId(text), false, JSON.stringify(text));
            }
            for (const value of [null, undefined, 1, {}, ['ab'.repeat(32)]]) {
                assert.equal(W.isHashId(value as unknown as string), false);
            }
        });

        it('a contract call is built only with an amount that is a plain decimal with at most eight decimals and not negative', () => {
            const call = (amount: string | undefined) => W.buildContractCallTx({ from: vectors.accounts[0].address, to: vectors.accounts[1].address, method: 'ping', data: {}, codeHash: 'ab', sandboxHash: 'cd', location: ContractLocation.FS, amount, sequence: 1 });
            assert.equal(call('0').amount, '0');
            assert.equal(call('1.5').amount, '1.5');
            assert.equal(call('0.00000001').amount, '0.00000001');
            for (const amount of ['.5', '1.', '+1', '1e2', '0x10', 'Infinity', 'NaN', '1.123456789', ' 1']) {
                assert.throws(() => call(amount), /^Error: Invalid amount format$/, JSON.stringify(amount));
            }
            assert.throws(() => call('-1'), /^Error: Amount cannot be negative$/);
            assert.throws(() => call('-0.00000001'), /^Error: Amount cannot be negative$/);
        });

        it('validates amounts with the node decimal rule', () => {
            assert.ok(W.validateAmount('0.00000001'));
            assert.ok(W.validateAmount('100'));
            assert.ok(W.validateAmount('1.12345678'));
            assert.ok(W.validateAmount('10000000', { maxAmount: '10000000' }));
            assert.ok(W.validateAmount('9999999.99999999', { minAmount: '0.00000001', maxAmount: '10000000' }));
            assert.ok(!W.validateAmount('0'));
            assert.ok(!W.validateAmount('-1'));
            assert.ok(!W.validateAmount('abc'));
            assert.ok(!W.validateAmount(''));
            assert.ok(!W.validateAmount('0.000000001', { minAmount: '0.00000001' }));
            assert.ok(W.validateAmount('5', { minAmount: '1', maxAmount: '10' }));
            assert.ok(!W.validateAmount('11', { maxAmount: '10' }));
            assert.ok(!W.validateAmount('5', { minAmount: 'x' }));
            assert.ok(!W.validateAmount('5', { maxAmount: '1e3' }));
        });

        it('refuses as an amount what is not a plain decimal with at most eight decimals, also as the node asks', () => {
            // each of these was accepted while the check read the text with the decimal library
            const refused = ['.5', '1.', '+1', '1e2', '1e3', '1E2', '1e-3', '0x10', '0b11', 'Infinity', 'NaN', '1.123456789', '1.000000000', ' 1', '1 ', '1,5', '1.2.3'];
            for (const text of refused) {
                assert.equal(W.validateAmount(text), false, JSON.stringify(text));
                // the node's transfer and fee validators call it with the smallest unit as the minimum
                assert.equal(W.validateAmount(text, { minAmount: '0.00000001' }), false, JSON.stringify(text));
                assert.equal(W.validateAmount(text, { maxAmount: '10000000' }), false, JSON.stringify(text));
            }
            for (const value of [1, null, undefined, {}, ['1']]) {
                assert.equal(W.validateAmount(value as unknown as string), false);
            }
        });

        it('a transfer is not built with an amount that is not a plain decimal', () => {
            for (const amount of ['.5', '1e2', 'NaN', 'Infinity', '0x10', '1.123456789']) {
                assert.throws(() => W.buildTransferTx({ from: vectors.accounts[0].address, to: vectors.accounts[1].address, amount, asset: AssetId.SBRIT, sequence: 1 }), /Amount must be a positive number/, amount);
            }
            assert.throws(() => W.buildTransferTx({ from: vectors.accounts[0].address, to: vectors.accounts[1].address, amount: '0', asset: AssetId.SBRIT, sequence: 1 }), /Amount must be a positive number/);
        });

        it('contract call: parameterless call has empty data, string data and negative amounts are refused', () => {
            const v = vectors.contractCall.tx;
            const base = { from: v.from, to: v.to, method: 'query', codeHash: v.codeHash, sandboxHash: v.sandboxHash, sequence: 3 };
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

        it('a transfer and a contract call built without a timestamp and a salt, as a client builds them, sign and validate; two such builds differ', async () => {
            const sender = hybrid.accounts[0];
            const isTxid = /^[0-9a-f]{64}$/;
            const checkPair = async <T extends TransferTransaction | ContractCallTransaction>(build: () => T): Promise<void> => {
                const started = Date.now();
                const first = build();
                const second = build();
                const ended = Date.now();
                for (const tx of [first, second]) {
                    assert.ok(tx.timestamp >= started && tx.timestamp <= ended, 'the timestamp is the time of the build');
                    assert.match(tx.salt, /^[0-9a-f]{32}$/);
                    assert.equal(tx.chainId, W.configuredChainId());
                    assert.equal(tx.version, CHAIN_VERSION.V1);
                    assert.deepEqual(tx.signature, []);
                }
                assert.notEqual(first.salt, second.salt, 'a fresh salt for every build');
                assert.notEqual(W.serializeForSigning(first), W.serializeForSigning(second));
                const submissions = [await W.signTransaction(first, [sender.key]), await W.signTransaction(second, [sender.key])];
                for (const submission of submissions) {
                    const tx = submission.transaction;
                    assert.equal(tx.signature.length, 1);
                    assert.equal(tx.signature[0].scheme, SCHEME_ED25519_MLDSA65);
                    assert.ok(W.validateTransactionSignatures(resolved(submission)).valid);
                    assert.ok(W.validateTransactionAddressOwnership(resolved(submission)));
                    assert.match(W.computeTxId(tx), isTxid);
                    // as the node receives it: the written form of the submission read back
                    const received = JSON.parse(W.encodeDeterministicJSON(submission, { asString: true })) as { transaction: T; detached: DetachedSignatures };
                    assert.ok(W.validateTransactionSignatures(resolved(received)).valid);
                    assert.equal(W.computeTxId(received.transaction), W.computeTxId(tx));
                }
                assert.notEqual(W.computeTxId(first), W.computeTxId(second), 'two builds of the same payment are two transactions');
            };
            const t = hybrid.transfer.tx;
            await checkPair(() => W.buildTransferTx({ from: sender.address, to: t.to, amount: t.amount, asset: t.asset, sequence: 9 }));
            const c = hybrid.contractCall.tx;
            await checkPair(() => W.buildContractCallTx({ from: sender.address, to: c.to, method: c.method, data: { validatorId: 'v1' }, codeHash: c.codeHash, sandboxHash: c.sandboxHash, sequence: 9 }));
        });

        it('a bootstrap call is the contract call with its own type and no fee', async () => {
            const v = hybrid.contractCall.tx;
            const sender = hybrid.accounts[0];
            const params = { from: v.from, to: v.to, method: v.method, data: { validatorId: 'v1' }, codeHash: v.codeHash, sandboxHash: v.sandboxHash, sequence: v.sequence, timestamp: v.timestamp, salt: v.salt };
            const call = W.buildContractCallTx(params);
            const bootstrap = W.buildBootstrapCallTx(params);
            assert.equal(bootstrap.type, 'bootstrap_call');
            assert.equal(bootstrap.fee, null, 'genesis creates no SBRIT, so there is nothing to pay a fee with');
            assert.deepEqual(call.fee, { amount: SBRIT_FEE_AMOUNT, asset: AssetId.SBRIT });
            // every other field is the contract call's
            assert.deepEqual({ ...bootstrap, type: undefined, fee: undefined }, { ...call, type: undefined, fee: undefined });
            assert.equal(bootstrap.chainId, W.configuredChainId());
            // the type is signed: the signature of one is not a signature of the other
            assert.notEqual(W.serializeForSigning(bootstrap), W.serializeForSigning(call));
            assert.notEqual(W.pendingTxId(bootstrap), W.pendingTxId(call));
            const detached = await W.getTxSignatures(bootstrap, [sender.key]);
            const signed = resolved(W.combineTxWithSigs(bootstrap, detached));
            assert.ok(W.validateTransactionSignatures(signed).valid);
            assert.ok(!W.validateTransactionSignatures({ ...call, signature: detached }).valid);
            // the rules of the contract call hold for it
            assert.throws(() => W.buildBootstrapCallTx({ ...params, method: ' ' }), /method name is required/);
            assert.throws(() => W.buildBootstrapCallTx({ ...params, amount: '-1' }), /cannot be negative/);
            assert.throws(() => W.buildBootstrapCallTx({ ...params, sandboxHash: '' }), /sandboxHash/);
            assert.equal(W.buildBootstrapCallTx({ ...params, data: undefined }).data, '');
        });
    });

    describe('wallet file', () => {
        it('the requirement lines say what the password policy asks', () => {
            assert.deepEqual(W.PASSWORD_REQUIREMENTS, [
                'Minimum 12 characters',
                'At least one lowercase letter (a-z)',
                'At least one uppercase letter (A-Z)',
                'At least one number (0-9)',
                'At least one special character (!@#$%^&*() etc.)'
            ]);
            assert.equal(W.PASSWORD_REQUIREMENTS[0], `Minimum ${W.PASSWORD_MIN_LENGTH} characters`);
            // one password that breaks each line alone, and one that keeps all five
            assert.ok(!W.validatePassword('Aa1#Aa1#Aa1').isValid);
            assert.ok(!W.validatePassword('AAAAAAAAAA1#').isValid);
            assert.ok(!W.validatePassword('aaaaaaaaaa1#').isValid);
            assert.ok(!W.validatePassword('Aaaaaaaaaaa#').isValid);
            assert.ok(!W.validatePassword('Aaaaaaaaaaa1').isValid);
            assert.ok(W.validatePassword('Aaaaaaaaaa1#').isValid);
        });

        it('applies the password policy', () => {
            assert.ok(W.validatePassword(vectors.walletFile.password).isValid);
            assert.ok(!W.validatePassword('short').isValid);
            assert.ok(!W.validatePassword('nouppercase#2026').isValid);
            assert.ok(!W.validatePassword('').isValid);
        });

        it('the strength of a wallet file is DEFAULT_SCRYPT_PARAMS; key derivation parameters outside the rules are refused', async () => {
            assert.deepEqual(W.DEFAULT_SCRYPT_PARAMS, { N: 2 ** 17, r: 8, p: 1, dkLen: 32 });
            assert.equal(W.WALLET_KDF, 'scrypt');
            const salt = W.randomBytes(32);
            assert.equal((await W.deriveKey('x', salt, LIGHT_KDF)).length, 32);
            await assert.rejects(W.deriveKey('x', salt, { ...LIGHT_KDF, N: 1000 }), /power of two/);
            await assert.rejects(W.deriveKey('x', salt, { ...LIGHT_KDF, N: 1 }), /power of two/);
            await assert.rejects(W.deriveKey('x', salt, { ...LIGHT_KDF, dkLen: 16 }), /dkLen/);
            await assert.rejects(W.deriveKey('x', salt, { ...LIGHT_KDF, r: 0 }), /r and p/);
            await assert.rejects(W.deriveKey('x', salt, { ...LIGHT_KDF, p: 0 }), /r and p/);
            await assert.rejects(W.createWalletFile(vectors.mnemonic, 'Wallet-File#2026', { network: 'devnet', kdfParams: { ...LIGHT_KDF, N: 1000 } }), /power of two/);
        });

        it('derives from the NFC form of the password: precomposed and decomposed accents give the same key and open the same file', async () => {
            const composed = 'Jelszó-Fájl#2026';
            const decomposed = composed.normalize('NFD');
            assert.notEqual(composed, decomposed, 'the two forms are different text');
            assert.ok(W.validatePassword(decomposed).isValid);
            const salt = W.randomBytes(32);
            assert.equal(hex(await W.deriveKey(decomposed, salt, LIGHT_KDF)), hex(await W.deriveKey(composed, salt, LIGHT_KDF)));
            assert.notEqual(hex(await W.deriveKey('Jelszo-Fajl#2026', salt, LIGHT_KDF)), hex(await W.deriveKey(composed, salt, LIGHT_KDF)), 'another password, another key');
            const mnemonic = W.generateMnemonic();
            const file = await W.createWalletFile(mnemonic, decomposed, { network: 'devnet', kdfParams: LIGHT_KDF });
            assert.equal(await W.openWalletFile(file, composed), mnemonic);
            assert.equal(await W.openWalletFile(file, decomposed), mnemonic);
        });

        it('file round trip, wrong password and password change', async () => {
            const mnemonic = W.generateMnemonic();
            const password = 'Wallet-File#2026';
            const file = await W.createWalletFile(mnemonic, password, { network: 'devnet', kdfParams: LIGHT_KDF });
            assert.equal(file.version, 1);
            assert.equal(file.kdf, 'scrypt');
            assert.equal(file.metadata.kind, 'mnemonic');
            // the file carries the setting it was made with, and opens with it
            assert.deepEqual(file.kdfParams, LIGHT_KDF);
            assert.ok(!JSON.stringify(file).includes(mnemonic.split(' ')[0] + ' ' + mnemonic.split(' ')[1]), 'the phrase is not in the file as text');
            assert.equal(await W.openWalletFile(JSON.parse(JSON.stringify(file)) as W.WalletData, password), mnemonic);
            await assert.rejects(W.openWalletFile(file, 'Wrong-Password#2026'), /wrong password or corrupted wallet file/);
            await assert.rejects(W.openWalletFile(file, 'short'), /at least 12 characters/);
            await assert.rejects(W.openWalletFile({ ...file, version: 2 }, password), /Unsupported wallet version/);
            await assert.rejects(W.openWalletFile({ ...file, kdf: 'argon2id' as unknown as 'scrypt' }, password), /Unsupported key derivation/);
            await assert.rejects(W.openWalletFile({ ...file, kdfParams: { ...LIGHT_KDF, N: 32 } }, password), /wrong password or corrupted wallet file/, 'another setting than the file was made with');
            const changed = await W.changeWalletPassword(file, password, 'Another-Pass#2027', LIGHT_KDF);
            assert.equal(await W.openWalletFile(changed, 'Another-Pass#2027'), mnemonic);
            await assert.rejects(W.openWalletFile(changed, password), /wrong password or corrupted wallet file/);
            await assert.rejects(W.changeWalletPassword(file, 'Wrong-Password#2026', 'Another-Pass#2027', LIGHT_KDF), /wrong password or corrupted wallet file/);
            assert.equal(changed.createdAt, file.createdAt);
            assert.equal(changed.metadata.kind, 'mnemonic');
            // a file whose sealed payload is not a mnemonic cannot be opened or given a new password
            const other = await W.aesEncryptScrypt(JSON.stringify({ privateKey: 'ab'.repeat(32) }), password, LIGHT_KDF);
            await assert.rejects(W.openWalletFile({ ...file, ...other }, password), /does not contain a mnemonic/);
            await assert.rejects(W.changeWalletPassword({ ...file, ...other }, password, 'Another-Pass#2027', LIGHT_KDF), /does not contain a mnemonic/);
        });

        // The one test at full strength: the path a real wallet takes, with no setting given by the caller.
        it('with no setting given a wallet file is created, opened and given a new password with DEFAULT_SCRYPT_PARAMS', async () => {
            const mnemonic = W.generateMnemonic();
            const password = 'Wallet-File#2026';
            const file = await W.createWalletFile(mnemonic, password, { network: 'devnet' });
            assert.deepEqual(file.kdfParams, W.DEFAULT_SCRYPT_PARAMS);
            assert.equal(await W.openWalletFile(file, password), mnemonic);
            // a file made with another setting gets the default one with its new password
            const light = await W.createWalletFile(mnemonic, password, { network: 'devnet', kdfParams: LIGHT_KDF });
            const changed = await W.changeWalletPassword(light, password, 'Another-Pass#2027');
            assert.deepEqual(changed.kdfParams, W.DEFAULT_SCRYPT_PARAMS);
            assert.equal(await W.openWalletFile(changed, 'Another-Pass#2027'), mnemonic);
        });

        it('validates the recovery phrase on create and on open, and stores it in canonical form', async () => {
            const password = 'Wallet-File#2026';
            await assert.rejects(W.createWalletFile('not a valid phrase at all', password, { network: 'devnet' }), /Invalid mnemonic phrase/);
            await assert.rejects(W.createWalletFile('', password, { network: 'devnet' }), /Invalid mnemonic phrase/);
            const spaced = '  ' + vectors.mnemonic.toUpperCase().replace(/ /g, '   ') + '\n';
            const file = await W.createWalletFile(spaced, password, { network: 'devnet', kdfParams: LIGHT_KDF });
            assert.equal(await W.openWalletFile(file, password), vectors.mnemonic);
            const bad = await W.aesEncryptScrypt(JSON.stringify({ mnemonic: 'abandon abandon abandon' }), password, LIGHT_KDF);
            await assert.rejects(W.openWalletFile({ ...file, ...bad }, password), /Invalid mnemonic phrase/);
            const none = await W.aesEncryptScrypt(JSON.stringify({ other: 1 }), password, LIGHT_KDF);
            await assert.rejects(W.openWalletFile({ ...file, ...none }, password), /does not contain a mnemonic/);
        });

        it('records the scheme of the wallet beside the network: ed25519+ml-dsa-65 for a new or restored wallet', async () => {
            const password = 'Wallet-File#2026';
            const kdfParams = LIGHT_KDF;
            // the scheme of a new wallet is the rule of the protocol version: it takes no network
            assert.equal(W.walletSchemeOf.length, 0);
            assert.equal(W.walletSchemeOf(), CHAIN_SCHEMES[CHAIN_VERSION.V1][0]);
            assert.equal(W.walletSchemeOf(), 'ed25519+ml-dsa-65');
            assert.ok(W.isSchemeImplemented(W.walletSchemeOf()));
            assert.ok(isSchemeAccepted(W.walletSchemeOf(), CHAIN_VERSION.V1));
            const file = await W.createWalletFile(vectors.mnemonic, password, { network: 'devnet', kdfParams });
            assert.equal(file.scheme, 'ed25519+ml-dsa-65');
            assert.equal(file.network, 'devnet');
            assert.equal((file.metadata as Record<string, unknown>).scheme, undefined, 'not in the metadata');
            const stored = JSON.parse(JSON.stringify(file)) as W.WalletData;
            assert.equal(stored.scheme, 'ed25519+ml-dsa-65');
            assert.equal(await W.openWalletFile(stored, password), vectors.mnemonic);
            // the wallet's first address is the address of the file's scheme
            const seed = W.seedFromMnemonic(await W.openWalletFile(stored, password));
            assert.equal(W.deriveFromSeed(seed, stored.scheme, 0, 0).address, hybrid.accounts[0].address);
            // the scheme given, on every network: the one its protocol version accepts
            for (const network of NETWORKS) {
                const given = await W.createWalletFile(vectors.mnemonic, password, { network, scheme: SCHEME_ED25519_MLDSA65, kdfParams });
                assert.equal(given.scheme, 'ed25519+ml-dsa-65');
                assert.equal(given.network, network);
            }
            // a new password keeps the scheme
            assert.equal((await W.changeWalletPassword(file, password, 'Another-Pass#2027', kdfParams)).scheme, 'ed25519+ml-dsa-65');
        });

        it('a wallet file is not created with a scheme the protocol version does not accept, nor for an unknown network', async () => {
            const password = 'Wallet-File#2026';
            const kdfParams = LIGHT_KDF;
            for (const scheme of implementedSchemes().filter(name => name !== SCHEME_ED25519_MLDSA65)) {
                for (const network of NETWORKS) {
                    await assert.rejects(W.createWalletFile(vectors.mnemonic, password, { network, scheme, kdfParams }), says(`The signature scheme "${scheme}" of the wallet is not accepted by protocol version ${CHAIN_VERSION.V1}`), `${scheme} on ${network}`);
                }
            }
            await assert.rejects(W.createWalletFile(vectors.mnemonic, password, { network: 'regtest' as NetworkName, kdfParams }), says('Unknown network "regtest": the networks are mainnet, testnet, devnet'));
            await assert.rejects(W.createWalletFile(vectors.mnemonic, password, { network: '' as NetworkName, kdfParams }), /Unknown network ""/);
            await assert.rejects(W.createWalletFile(vectors.mnemonic, password, { kdfParams } as unknown as W.WalletFileOptions), /Unknown network "undefined"/);
            // the network of the file decides, not the network stated with configureNetwork
            assert.equal(W.configuredNetwork(), 'devnet');
            assert.equal((await W.createWalletFile(vectors.mnemonic, password, { network: 'mainnet', kdfParams })).network, 'mainnet');
            // the rule is applied where a file is made and where a signature is made: a file of another implemented scheme still opens
            const file = await W.createWalletFile(vectors.mnemonic, password, { network: 'devnet', kdfParams });
            const other: W.WalletData = { ...file, scheme: SCHEME_ED25519 };
            assert.equal(await W.openWalletFile(other, password), vectors.mnemonic);
            assert.equal((await W.changeWalletPassword(other, password, 'Another-Pass#2027', kdfParams)).scheme, 'ed25519');
        });

        it('refuses a file without a scheme and a scheme that is not implemented', async () => {
            const password = 'Wallet-File#2026';
            const kdfParams = LIGHT_KDF;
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

    describe('ed25519: its keys, addresses and key strings; its signatures are not accepted', () => {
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

        it('a signature of the scheme, made by @noble/curves, is a valid Ed25519 signature and is not accepted', async () => {
            const v = e.signature;
            const key = e.accounts[0].key;
            assert.deepEqual(v.envelope.publickey, key.publickey);
            assert.equal(v.envelope.signature.length, 1);
            assert.equal(unb32(v.envelope.signature[0]).length, 64);
            assert.ok(nobleEd25519.verify(unb32(v.envelope.signature[0]), Buffer.from(v.dataHex, 'hex'), Buffer.from(e.accounts[0].publicKeyHex, 'hex'), { zip215: false }));
            assert.ok(!W.verify(v.dataHex, v.envelope));
            await assert.rejects(W.sign(v.dataHex, key), says(notAccepted(SCHEME_ED25519)));
        });

        it('the vector transfer keeps its preimage and its transaction id, and is not accepted', async () => {
            const v = e.transfer;
            const sender = e.accounts[0];
            assert.equal(v.tx.from, sender.address);
            assert.equal(v.tx.to, e.accounts[1].address);
            const tx = W.buildTransferTx({ from: v.tx.from, to: v.tx.to, amount: v.tx.amount, asset: v.tx.asset, sequence: v.tx.sequence, timestamp: v.tx.timestamp, salt: v.tx.salt });
            assert.equal(W.serializeForSigning(tx), v.preimageHex);
            assert.equal(W.computeTxId(v.tx), v.txid);
            assert.equal(W.computeTxId(JSON.parse(W.txToString(v.tx)) as TransferTransaction), v.txid);
            assert.ok(nobleEd25519.verify(unb32(v.tx.signature[0].signature[0]), Buffer.from(v.preimageHex, 'hex'), Buffer.from(sender.publicKeyHex, 'hex'), { zip215: false }));
            assert.equal(W.validateTransactionSignatures(v.tx).error, `Signature 0: ${notAccepted(SCHEME_ED25519)}`);
            assert.ok(W.validateTransactionAddressOwnership(v.tx));
            await assert.rejects(W.signTransaction(tx, [sender.key]), says(notAccepted(SCHEME_ED25519)));
            assert.deepEqual(tx.signature, [], 'nothing was signed');
        });
    });

    describe('ed25519+ml-dsa-65, the scheme protocol version 1 accepts and the scheme of a new wallet', () => {
        const seed = W.hexToBytes(vectors.seed);

        it('derives the vector accounts: the Ed25519 part and the ML-DSA-65 part, each on its own path', () => {
            assert.equal(hybrid.scheme, SCHEME_ED25519_MLDSA65);
            assert.deepEqual(hybrid.accounts.map(a => a.paths), [
                ["m/44'/19640701'/0'/0'/0'", "m/44'/19640701'/0'/1'/0'"],
                ["m/44'/19640701'/0'/0'/1'", "m/44'/19640701'/0'/1'/1'"],
                ["m/44'/19640701'/1'/0'/0'", "m/44'/19640701'/1'/1'/0'"]
            ]);
            hybrid.accounts.forEach((expected, i) => {
                const account = W.deriveFromSeed(seed, SCHEME_ED25519_MLDSA65, expected.account, expected.index);
                assert.deepEqual(account, { ...expected.key, address: expected.address });
                assert.deepEqual(Object.keys(account).sort(), ['address', 'keysecret', 'keysource', 'publickey', 'scheme']);
                assert.deepEqual(W.deriveAccount(vectors.mnemonic, SCHEME_ED25519_MLDSA65, expected.account, expected.index), account);
                const only = W.deriveAddressOnly(seed, SCHEME_ED25519_MLDSA65, expected.account, expected.index);
                assert.deepEqual(only, { ...publicKeyOf(expected), address: expected.address });
                assert.equal((only as unknown as Record<string, unknown>).keysecret, undefined, 'no secret');
                // the Ed25519 part is the key of the scheme ed25519 at the same account and index
                assert.equal(expected.ed25519SeedHex, vectors.ed25519.accounts[i].privateKeyHex);
                assert.equal(expected.ed25519PublicKeyHex, vectors.ed25519.accounts[i].publicKeyHex);
                assert.equal(expected.key.publickey[0], vectors.ed25519.accounts[i].key.publickey[0]);
                assert.equal(hex(nobleEd25519.getPublicKey(Buffer.from(expected.ed25519SeedHex, 'hex'))), expected.ed25519PublicKeyHex);
                // the ML-DSA-65 part: its seed is the BIP32 private key at its path, its public key by @noble/post-quantum
                const node = BIP32Factory(ecc).fromSeed(Buffer.from(vectors.seed, 'hex')).derivePath(expected.paths[1]);
                assert.equal(hex(node.privateKey!), expected.mldsaSeedHex);
                const mldsaPublicKey = ml_dsa65.keygen(Buffer.from(expected.mldsaSeedHex, 'hex')).publicKey;
                assert.equal(mldsaPublicKey.length, 1952);
                assert.equal(expected.key.publickey[1], b32(mldsaPublicKey));
                assert.equal(blake2b256(mldsaPublicKey).toString('hex'), expected.mldsaPublicKeyHash);
                assert.deepEqual(expected.key.publickey.map(entry => entry.length), [52, 3124]);
                // the secret is one text: the two seeds as fields, count 2, length 32, the Ed25519 seed, length 32, the ML-DSA seed
                assert.equal(expected.key.keysecret.length, 111);
                const secret = unb32(expected.key.keysecret);
                assert.equal(secret.length, 69);
                assert.deepEqual([secret[0], secret.readUInt16BE(1), secret.readUInt16BE(35)], [2, 32, 32]);
                assert.equal(secret.subarray(3, 35).toString('hex'), expected.ed25519SeedHex);
                assert.equal(secret.subarray(37, 69).toString('hex'), expected.mldsaSeedHex);
                assert.deepEqual(W.keyPairOf(expected.key.keysecret, SCHEME_ED25519_MLDSA65), expected.key);
                assert.ok(W.isKeyPair(expected.key));
                assert.ok(W.isPublicKey(publicKeyOf(expected)));
                // the public key bytes are the two keys joined, Ed25519 first
                const joined = W.publicKeyBytes(publicKeyOf(expected));
                assert.equal(joined.length, 1984);
                assert.equal(hex(joined), expected.ed25519PublicKeyHex + hex(mldsaPublicKey));
                assert.equal(expected.address.length, 52);
                assert.ok(expected.address.startsWith('SB'));
                assert.ok(W.isUserAddress(expected.address));
                assert.ok(W.publicKeyOwnsAddress(expected.address, publicKeyOf(expected)));
            });
            assert.equal(new Set([...hybrid.accounts, ...vectors.ed25519.accounts, ...vectors.accounts].map(a => a.address)).size, 9, 'the three schemes give different addresses from the same phrase');
        });

        it('a user address commits to the scheme name and to both keys, computed with blakejs', () => {
            const account = hybrid.accounts[0];
            const scheme = Buffer.from('ed25519+ml-dsa-65', 'utf8');
            assert.equal(scheme.length, 17);
            const keyBytes = Buffer.concat([Buffer.from(account.ed25519PublicKeyHex, 'hex'), unb32(account.key.publickey[1])]);
            const preimage = Buffer.concat([Buffer.from('SB-ADDR', 'utf8'), Buffer.from([scheme.length]), scheme, keyBytes]);
            assert.equal(W.base58checkEncode(0xaa2b, blake2b256(preimage), 2), account.address);
            assert.equal(W.createUserAddress(publicKeyOf(account)), account.address);
            // the same Ed25519 key with another ML-DSA key is another address, and so is the Ed25519 key alone under its own scheme
            const mixed: SignerPublicKey = { keysource: 'key', publickey: [account.key.publickey[0], hybrid.accounts[1].key.publickey[1]], scheme: SCHEME_ED25519_MLDSA65 };
            assert.notEqual(W.createUserAddress(mixed), account.address);
            assert.ok(!W.publicKeyOwnsAddress(account.address, mixed));
            assert.notEqual(vectors.ed25519.accounts[0].address, account.address);
        });

        it('the key strings equal the vectors, begin with P and S, and read back to the key and its scheme', () => {
            for (const account of hybrid.accounts) {
                const text = W.encodePublicKey(publicKeyOf(account));
                assert.equal(text, account.publicKeyString);
                assert.equal(text.length, 3221);
                assert.equal(text[0], 'P');
                assert.ok(!/[^A-Z2-7]/.test(text));
                assert.equal(W.encodePublicKey(account.key), text, 'a key pair is a public key too');
                assert.deepEqual(W.decodePublicKey(text), publicKeyOf(account));
                assert.equal(W.createUserAddress(W.decodePublicKey(text)), account.address);
                const secret = W.encodeSecret(account.key);
                assert.equal(secret, account.secretString);
                assert.equal(secret.length, 149);
                assert.equal(secret[0], 'S');
                assert.deepEqual(W.decodeSecret(secret), { keysecret: account.key.keysecret, scheme: SCHEME_ED25519_MLDSA65 });
                assert.notEqual(secret, account.key.keysecret);
                assert.throws(() => W.decodePublicKey(secret), /it is a secret string/);
                assert.throws(() => W.decodeSecret(text), /it is a public key string/);
                assert.throws(() => W.decodePublicKey(text.slice(0, -1)), /Not a public key string/);
                assert.throws(() => W.decodeSecret(account.key.keysecret), /Not a secret string/, 'the keysecret is not a secret string');
            }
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
        const account = hybrid.accounts[0];
        const other = hybrid.accounts[1];
        const dataHex = hybrid.transfer.preimageHex;
        const envelopeOf = (signature: string[], publickey: string[] = account.key.publickey, scheme: string = SCHEME_ED25519_MLDSA65): TransactionSignature => ({ keysource: 'key', publickey, scheme: scheme as SignatureScheme, signature, signaturesource: 'signature' });
        const signed = async (): Promise<string[]> => (await W.sign(dataHex, account.key)).signature;
        const transferWith = (envelope: TransactionSignature): TransferTransaction => ({ ...hybrid.transfer.tx, signature: [envelope] });
        /** The list with one entry replaced */
        const withEntry = (entries: string[], part: number, entry: string): string[] => entries.map((value, index) => (index === part ? entry : value));

        it('the data is the signing preimage of the vector transfer, the key is account 0, index 0', () => {
            assert.equal(W.serializeForSigning(hybrid.transfer.tx), dataHex);
            assert.equal(hybrid.transfer.tx.from, account.address);
        });

        it('a signature made by the SDK verifies in @noble/curves and @noble/post-quantum; one made by them verifies in the SDK', async () => {
            const signature = await signed();
            assert.ok(nobleVerifies(dataHex, envelopeOf(signature)));
            assert.ok(W.verify(dataHex, envelopeOf(signature)));
            assert.ok(W.validateTransactionSignatures(transferWith(envelopeOf(signature))).valid);
            assert.ok(nobleVerifies(dataHex, hybrid.transfer.tx.signature[0]));
            assert.ok(W.verify(dataHex, hybrid.transfer.tx.signature[0]), 'the vector envelope, made outside the SDK');
            // the ML-DSA part is made with the context: without it the same signature does not verify
            assert.ok(!ml_dsa65.verify(unb32(signature[1]), Buffer.from(dataHex, 'hex'), unb32(account.key.publickey[1])));
        });

        it('the signature changed by one bit in either entry is rejected: one valid part is not enough', async () => {
            const signature = await signed();
            for (const part of [0, 1]) {
                const bytes = unb32(signature[part]);
                bytes[10] ^= 0x01;
                const changed = withEntry(signature, part, b32(bytes));
                assert.ok(!W.verify(dataHex, envelopeOf(changed)), `entry ${part}`);
                assert.ok(!W.validateTransactionSignatures(transferWith(envelopeOf(changed))).valid, `entry ${part}`);
            }
            // each part valid, but one of them over other data
            const elsewhere = (await W.sign(dataHex + '00', account.key)).signature;
            assert.ok(!W.verify(dataHex, envelopeOf([signature[0], elsewhere[1]])));
            assert.ok(!W.verify(dataHex, envelopeOf([elsewhere[0], signature[1]])));
        });

        it('another number or order of entries in the signature or the key is rejected', async () => {
            const signature = await signed();
            const key = account.key.publickey;
            for (const entries of [[], [''], [signature[0]], [signature[1]], [signature[0], signature[1], signature[1]], [signature[1], signature[0]]]) {
                assert.ok(!W.verify(dataHex, envelopeOf(entries)), `${entries.length} signature entries`);
                assert.ok(!W.validateTransactionSignatures(transferWith(envelopeOf(entries))).valid);
            }
            for (const entries of [[], [key[0]], [key[1]], [key[0], key[1], key[1]], [key[1], key[0]]]) {
                assert.ok(!W.verify(dataHex, envelopeOf(signature, entries)), `${entries.length} key entries`);
                assert.ok(!W.validateTransactionSignatures(transferWith(envelopeOf(signature, entries))).valid);
                assert.ok(!W.publicKeyOwnsAddress(account.address, { keysource: 'key', publickey: entries, scheme: SCHEME_ED25519_MLDSA65 }));
            }
        });

        it('another scheme identifier is rejected: a scheme that is not implemented, and a scheme the protocol version does not accept', async () => {
            const signature = await signed();
            assert.ok(W.verify(dataHex, envelopeOf(signature)));
            for (const scheme of ['ml-dsa-87', 'secp256k1-schnorr', 'ED25519+ML-DSA-65', 'none', '']) {
                assert.ok(!W.verify(dataHex, envelopeOf(signature, account.key.publickey, scheme)), scheme);
                const result = W.validateTransactionSignatures(transferWith(envelopeOf(signature, account.key.publickey, scheme)));
                assert.ok(!result.valid, scheme);
                // the text names the cause: not a bad signature, a scheme that cannot be used here
                assert.equal(result.error, scheme === '' ? 'Signature 0: Missing scheme' : `Signature 0: The signature scheme "${scheme}" is not implemented`);
                assert.ok(!W.validateTransactionAddressOwnership(transferWith(envelopeOf(signature, account.key.publickey, scheme))), scheme);
            }
            // a scheme that is implemented and that protocol version 1 does not accept: the text says that
            for (const scheme of implementedSchemes().filter(name => name !== SCHEME_ED25519_MLDSA65)) {
                assert.ok(!W.verify(dataHex, envelopeOf(signature, account.key.publickey, scheme)), scheme);
                const result = W.validateTransactionSignatures(transferWith(envelopeOf(signature, account.key.publickey, scheme)));
                assert.ok(!result.valid, scheme);
                assert.equal(result.error, `Signature 0: ${notAccepted(scheme)}`);
                assert.ok(!W.validateTransactionAddressOwnership(transferWith(envelopeOf(signature, account.key.publickey, scheme))), scheme);
            }
            // a valid signature of such a scheme, over its own transaction, is not accepted either
            assert.ok(tinyVerifies(vectors.transfer.preimageHex, vectors.transfer.tx.signature[0].signature[0], vectors.transfer.tx.signature[0].publickey[0]));
            assert.equal(W.validateTransactionSignatures(vectors.transfer.tx).error, `Signature 0: ${notAccepted(SCHEME_SECP256K1)}`);
            assert.equal(W.validateTransactionSignatures(vectors.ed25519.transfer.tx).error, `Signature 0: ${notAccepted(SCHEME_ED25519)}`);
            const mixed = { ...hybrid.contractCall.tx, signature: [vectors.contractCall.cosignature, hybrid.contractCall.tx.signature[0]] };
            assert.equal(W.validateTransactionSignatures(mixed).error, `Signature 0: ${notAccepted(SCHEME_SECP256K1)}`, 'one envelope of another scheme beside an accepted one');
            assert.ok(W.isSchemeImplemented(SCHEME_ED25519_MLDSA65));
            assert.ok(W.isSchemeImplemented(SCHEME_SECP256K1));
            assert.ok(W.isSchemeImplemented(SCHEME_SECP256K1_MLDSA65));
            assert.ok(W.isSchemeImplemented(SCHEME_MLDSA65));
            assert.ok(!W.isSchemeImplemented(SCHEME_MLDSA87), 'a listed scheme that has no provider');
            assert.ok(!W.isSchemeImplemented('none' as SignatureScheme));
            // a bad signature of the accepted scheme keeps its own text
            assert.match(W.validateTransactionSignatures({ ...transferWith(envelopeOf(signature)), amount: '1' }).error!, /Invalid signature for publickey/);
        });

        it('the rule is the rule of the protocol version the transaction carries', async () => {
            const v = hybrid.transfer.tx;
            assert.equal(v.version, CHAIN_VERSION.V1);
            assert.ok(W.validateTransactionSignatures(v).valid);
            for (const version of [2, 0, 99]) {
                const text = `The signature scheme "ed25519+ml-dsa-65" is not accepted by protocol version ${version}`;
                // a transaction that carries another version: no builder writes one, a received transaction can
                const tx: TransferTransaction = { ...v, version, signature: [] };
                await assert.rejects(W.signTransaction(tx, [account.key]), says(text));
                await assert.rejects(W.getTxSignatures(tx, [account.key]), says(text));
                assert.deepEqual(tx.signature, [], 'nothing was signed');
                assert.equal(W.validateTransactionSignatures({ ...v, version }).error, `Signature 0: ${text}`);
            }
            const { version: _version, ...withoutVersion } = v;
            assert.equal(W.validateTransactionSignatures(withoutVersion as unknown as TransferTransaction).error, 'Signature 0: The signature scheme "ed25519+ml-dsa-65" is not accepted by protocol version undefined');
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

        it('two signatures of the same data by the same key differ in the ML-DSA entry, and both verify', async () => {
            const first = await signed();
            const second = await signed();
            assert.equal(first[0], second[0], 'Ed25519 is deterministic');
            assert.notEqual(first[1], second[1], 'ML-DSA signs hedged');
            assert.ok(W.verify(dataHex, envelopeOf(first)));
            assert.ok(W.verify(dataHex, envelopeOf(second)));
            assert.notEqual(W.computeTxId(transferWith(envelopeOf(first))), W.computeTxId(transferWith(envelopeOf(second))), 'the transaction id is of the signed transaction');
        });

        it('the transaction id does not depend on the order in which the fields of an envelope are held', () => {
            const reorder = (sig: TransactionSignature): TransactionSignature => ({ signaturesource: sig.signaturesource, signature: sig.signature, scheme: sig.scheme, publickey: sig.publickey, keysource: sig.keysource });
            // a full envelope, as the vectors carry it: the vector's id, whatever the order of the fields
            const v = hybrid.transfer;
            const fullReordered: TransferTransaction = { ...v.tx, signature: v.tx.signature.map(reorder) };
            assert.notDeepEqual(Object.keys(fullReordered.signature[0]), Object.keys(v.tx.signature[0]));
            assert.equal(W.computeTxId(v.tx), v.txid);
            assert.equal(W.computeTxId(fullReordered), v.txid);
            assert.ok(W.validateTransactionSignatures(fullReordered).valid);
            // a compact envelope, as a transaction carries it
            const { envelope: compact } = W.detachEnvelope(v.tx.signature[0]);
            const carried: TransferTransaction = { ...v.tx, signature: [compact] };
            const carriedReordered: TransferTransaction = { ...v.tx, signature: [reorder(compact)] };
            assert.equal(W.computeTxId(carriedReordered), W.computeTxId(carried));
            assert.ok(W.validateCompactSignatures(carriedReordered).valid);
            // several envelopes: the order of the fields does not count, the order of the envelopes does
            const call = hybrid.contractCall;
            const two = [call.tx.signature[0], call.cosignature];
            const withTwo = { ...call.tx, signature: two };
            assert.equal(W.computeTxId({ ...call.tx, signature: two.map(reorder) }), W.computeTxId(withTwo));
            assert.notEqual(W.computeTxId({ ...call.tx, signature: [two[1], two[0]] }), W.computeTxId(withTwo));
            // the id is taken over the deterministic JSON of the list, which for the vectors is the text they were hashed as
            for (const tx of [vectors.transfer.tx, vectors.contractCall.tx, hybrid.transfer.tx, hybrid.contractCall.tx]) {
                assert.equal(W.encodeDeterministicJSON(tx.signature, { asString: true }), JSON.stringify(tx.signature));
            }
        });

        it('the transaction id is the same before and after the transaction goes through the deterministic JSON', async () => {
            const v = hybrid.transfer.tx;
            const { transaction: tx, detached } = await W.signTransaction(W.buildTransferTx({ from: v.from, to: v.to, amount: v.amount, asset: v.asset, sequence: v.sequence, timestamp: v.timestamp, salt: v.salt }), [account.key]);
            const received = JSON.parse(W.txToString(tx)) as TransferTransaction;
            assert.equal(W.computeTxId(received), W.computeTxId(tx));
            assert.ok(W.validateTransactionSignatures(W.resolveTransaction(received, detached)).valid);
            assert.equal(W.computeTxId(JSON.parse(W.txToString(hybrid.transfer.tx)) as TransferTransaction), hybrid.transfer.txid);
        });

        it('a key or a signature in hex, in Base64 or in lower case is rejected; the data too is lower-case hex', async () => {
            const signature = await signed();
            const key = account.key.publickey;
            for (const part of [0, 1]) {
                const raw = unb32(signature[part]);
                for (const otherForm of [raw.toString('hex'), raw.toString('base64'), signature[part].toLowerCase(), `${signature[part]}=`, ` ${signature[part]}`]) {
                    assert.ok(!W.verify(dataHex, envelopeOf(withEntry(signature, part, otherForm))), `signature entry ${part}: ${otherForm.slice(0, 12)}`);
                }
                const rawKey = unb32(key[part]);
                for (const otherForm of [rawKey.toString('hex'), rawKey.toString('base64'), key[part].toLowerCase(), account.publicKeyString]) {
                    const entries = withEntry(key, part, otherForm);
                    assert.ok(!W.verify(dataHex, envelopeOf(signature, entries)), `key entry ${part}: ${otherForm.slice(0, 12)}`);
                    assert.ok(!W.validateTransactionSignatures(transferWith(envelopeOf(signature, entries))).valid);
                    assert.ok(!W.publicKeyOwnsAddress(account.address, { keysource: 'key', publickey: entries, scheme: SCHEME_ED25519_MLDSA65 }));
                }
            }
            assert.ok(!W.verify(dataHex.toUpperCase(), envelopeOf(signature)));
        });

        it('an entry in another Base32 spelling of the same bytes is rejected', async () => {
            const signature = await signed();
            const key = account.key.publickey;
            // every entry leaves unused bits in its last character: 32, 1,952, 64 and 3,309 bytes
            for (const part of [0, 1]) {
                const spelling = otherBase32Spelling(key[part]);
                assert.notEqual(spelling, key[part]);
                assert.ok(unb32(spelling).equals(unb32(key[part])), 'the same key bytes');
                const entries = withEntry(key, part, spelling);
                assert.ok(!W.verify(dataHex, envelopeOf(signature, entries)), `key entry ${part}`);
                assert.ok(!W.validateTransactionSignatures(transferWith(envelopeOf(signature, entries))).valid);
                assert.ok(!W.publicKeyOwnsAddress(account.address, { keysource: 'key', publickey: entries, scheme: SCHEME_ED25519_MLDSA65 }));
                assert.throws(() => W.createUserAddress({ keysource: 'key', publickey: entries, scheme: SCHEME_ED25519_MLDSA65 }));
                const otherSpelling = otherBase32Spelling(signature[part]);
                assert.notEqual(otherSpelling, signature[part]);
                assert.ok(unb32(otherSpelling).equals(unb32(signature[part])), 'the same signature bytes');
                assert.ok(!W.verify(dataHex, envelopeOf(withEntry(signature, part, otherSpelling))), `signature entry ${part}`);
            }
            assert.ok(W.verify(dataHex, envelopeOf(signature)));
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
            const call = hybrid.contractCall;
            const collected = [{ ...call.tx.signature[0], receivedAt: 1 }, { ...call.cosignature, receivedAt: 2 }] as unknown as TransactionSignature[];
            const assembled = W.combineTxWithSigs({ ...call.tx, signature: [] }, collected);
            const fields = ['keysource', 'publickey', 'scheme', 'signature', 'signaturesource'];
            assert.deepEqual(assembled.transaction.signature.map(sig => Object.keys(sig)), [fields, fields]);
            assert.deepEqual(resolved(assembled).signature.map(sig => Object.keys(sig)), [fields, fields]);
            assert.ok(W.validateTransactionSignatures(resolved(assembled)).valid);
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

        it('the compact form of an envelope: signatureHash, detachEnvelope, resolveEnvelope and mergeDetached', async () => {
            const envelope = envelopeOf(await signed());
            const fields = ['keysource', 'publickey', 'scheme', 'signature', 'signaturesource'];
            const hash = W.signatureHash(envelope.signature);
            assert.match(hash, /^[0-9a-f]{64}$/);
            // Blake2b-256 over the deterministic JSON of the entries: the bytes a node keeps under the hash
            assert.equal(hash, blake2b256(W.encodeDeterministicJSON(envelope.signature)).toString('hex'));
            // the signature bytes: what a node stores under the hash, written and read back here and hashed as they are
            const stored = W.createSignatureBytes(envelope.signature);
            assert.deepEqual(Buffer.from(stored), Buffer.from(W.encodeDeterministicJSON(envelope.signature)));
            assert.equal(blake2b256(stored).toString('hex'), hash);
            assert.deepEqual(W.readSignatureBytes(stored), envelope.signature);
            assert.equal(W.signatureHash(W.readSignatureBytes(stored)), hash);
            for (const text of ['', 'x', '{}', '[]', '[""]', '[1]', '["AA",2]', '"AA"', 'null']) {
                assert.throws(() => W.readSignatureBytes(Buffer.from(text, 'utf8')), says('The signature bytes are not a list of signature entries'), text);
            }
            assert.equal(W.encodeDeterministicJSON(envelope.signature, { asString: true }), JSON.stringify(envelope.signature));
            const { envelope: compact, detached } = W.detachEnvelope(envelope);
            assert.deepEqual(compact, { keysource: 'location', publickey: [account.address], scheme: SCHEME_ED25519_MLDSA65, signature: [hash], signaturesource: 'hash' });
            assert.deepEqual(Object.keys(compact), fields);
            assert.deepEqual(detached, { publicKeys: { [account.address]: { keysource: 'key', publickey: account.key.publickey, scheme: SCHEME_ED25519_MLDSA65 } }, signatures: { [hash]: envelope.signature } });
            const full = W.resolveEnvelope(compact, detached);
            assert.deepEqual(full, envelope);
            assert.deepEqual(Object.keys(full), fields);
            assert.ok(W.verify(dataHex, full));
            // every other field of an envelope is kept, as a block header's envelopes need it
            const approval = { creatorId: 'c1', ...envelope };
            const detachedApproval = W.detachEnvelope(approval);
            assert.deepEqual(Object.keys(detachedApproval.envelope), ['creatorId', ...fields]);
            assert.deepEqual(W.resolveEnvelope(detachedApproval.envelope, detachedApproval.detached), approval);
            // what does not belong together is refused, with the reason
            assert.throws(() => W.detachEnvelope(compact), /does not carry its public key and its signatures themselves/);
            assert.throws(() => W.resolveEnvelope(envelope, detached), /is not compact/);
            assert.throws(() => W.resolveEnvelope({ ...compact, publickey: [account.address, other.address] }, detached), /not one address and one signature hash/);
            assert.throws(() => W.resolveEnvelope(compact, { publicKeys: {}, signatures: detached.signatures }), says(`The public key of ${account.address} is not supplied`));
            assert.throws(() => W.resolveEnvelope(compact, { publicKeys: detached.publicKeys, signatures: {} }), says(`The signatures of the signature hash ${hash} are not supplied`));
            const otherKey: SignerPublicKey = { keysource: 'key', publickey: other.key.publickey, scheme: SCHEME_ED25519_MLDSA65 };
            assert.throws(() => W.resolveEnvelope(compact, { ...detached, publicKeys: { [account.address]: otherKey } }), /does not give that address/);
            assert.throws(() => W.resolveEnvelope(compact, { ...detached, publicKeys: { [account.address]: { ...detached.publicKeys[account.address], scheme: SCHEME_SECP256K1 } } }), /is not a key of the scheme/);
            assert.throws(() => W.resolveEnvelope(compact, { ...detached, publicKeys: { [account.address]: { ...detached.publicKeys[account.address], keysource: 'location' } } }), /is not a key of the scheme/);
            assert.throws(() => W.resolveEnvelope(compact, { ...detached, publicKeys: { [account.address]: { ...detached.publicKeys[account.address], publickey: ['AAAA', 'BBBB'] } } }), /not well formed|does not give that address/);
            assert.throws(() => W.resolveEnvelope(compact, { ...detached, signatures: { [hash]: [...envelope.signature].reverse() } }), /do not give that hash/);
            assert.throws(() => W.resolveEnvelope({ ...compact, publickey: ['constructor'] }, detached), /is not supplied/);
            // one collection of several: a signer's key once, every signature under its hash
            const second = W.detachEnvelope(envelopeOf(await signed()));
            const third = W.detachEnvelope(await W.sign(dataHex, other.key));
            const merged = W.mergeDetached(detached, second.detached, third.detached);
            assert.deepEqual(Object.keys(merged.publicKeys).sort(), [account.address, other.address].sort());
            assert.equal(Object.keys(merged.signatures).length, 3);
            for (const part of [{ envelope: compact, detached }, second, third]) {
                assert.deepEqual(W.resolveEnvelope(part.envelope, merged), W.resolveEnvelope(part.envelope, part.detached));
            }
            assert.deepEqual(W.mergeDetached(), { publicKeys: {}, signatures: {} });
            // the same content under an address or a hash is kept once, also when it is another copy of it
            const copy = JSON.parse(JSON.stringify(detached)) as DetachedSignatures;
            assert.deepEqual(W.mergeDetached(detached, copy, detached), detached);
            assert.deepEqual(W.mergeDetached(merged, detached, third.detached), merged);
            // different content under one address or one hash is refused: none replaces the other
            const falseKey: DetachedSignatures = { publicKeys: { [account.address]: otherKey }, signatures: {} };
            assert.throws(() => W.mergeDetached(detached, falseKey), says(`Two different public keys are supplied for ${account.address}`));
            assert.throws(() => W.mergeDetached(falseKey, detached), says(`Two different public keys are supplied for ${account.address}`));
            assert.throws(() => W.mergeDetached(detached, { publicKeys: { [account.address]: { ...detached.publicKeys[account.address], scheme: SCHEME_SECP256K1 } }, signatures: {} }), /Two different public keys/);
            assert.throws(() => W.mergeDetached(detached, { publicKeys: {}, signatures: { [hash]: [...envelope.signature].reverse() } }), says(`Two different lists of signatures are supplied for the signature hash ${hash}`));
            assert.throws(() => W.mergeDetached(detached, { publicKeys: {}, signatures: { [hash]: [envelope.signature[0]] } }), /Two different lists of signatures/);

            // a collection holds exactly what its envelopes name
            W.requireExactDetached(detached, [compact]);
            W.requireExactDetached(merged, [compact, second.envelope, third.envelope]);
            W.requireExactDetached(merged, [third.envelope, compact, second.envelope, compact]);
            W.requireExactDetached({ publicKeys: {}, signatures: {} }, []);
            // an entry no envelope names is refused, although the envelopes would resolve
            assert.deepEqual(W.resolveEnvelope(compact, merged), envelope);
            assert.throws(() => W.requireExactDetached(merged, [compact, second.envelope]), says(`A public key is supplied for ${other.address}, which no signature envelope names`));
            assert.throws(() => W.requireExactDetached(merged, [compact, third.envelope]), says(`Signatures are supplied for the signature hash ${second.envelope.signature[0]}, which no signature envelope names`));
            const surplusKey: DetachedSignatures = { publicKeys: { ...detached.publicKeys, [other.address]: otherKey }, signatures: detached.signatures };
            assert.throws(() => W.requireExactDetached(surplusKey, [compact]), /A public key is supplied for .*, which no signature envelope names/);
            // an entry an envelope names and the collection does not hold
            assert.throws(() => W.requireExactDetached({ publicKeys: {}, signatures: detached.signatures }, [compact]), says(`The public key of ${account.address} is not supplied`));
            assert.throws(() => W.requireExactDetached({ publicKeys: detached.publicKeys, signatures: {} }, [compact]), says(`The signatures of the signature hash ${hash} are not supplied`));
            assert.throws(() => W.requireExactDetached(detached, [envelope]), /is not compact/);
            assert.throws(() => W.requireExactDetached({ publicKeys: detached.publicKeys } as unknown as DetachedSignatures, [compact]), /has no public keys or no signatures/);
            // what signTransaction and combineTxWithSigs give is exact
            const signedTx = await W.signTransaction(W.buildTransferTx({ from: account.address, to: other.address, amount: '1', asset: AssetId.SBRIT, sequence: 1 }), [account.key]);
            W.requireExactDetached(signedTx.detached, signedTx.transaction.signature);
            const call = hybrid.contractCall;
            const combined = W.combineTxWithSigs({ ...call.tx, signature: [] }, [call.tx.signature[0], call.cosignature]);
            W.requireExactDetached(combined.detached, combined.transaction.signature);
            // signDetached: sign and the compact form in one call
            const oneCall = await W.signDetached(dataHex, account.key);
            assert.deepEqual(Object.keys(oneCall.envelope), fields);
            assert.deepEqual({ ...oneCall.envelope, signature: undefined }, { ...compact, signature: undefined });
            assert.deepEqual(oneCall.detached.publicKeys, detached.publicKeys);
            assert.ok(W.verify(dataHex, W.resolveEnvelope(oneCall.envelope, oneCall.detached)));
            assert.throws(() => W.verify(dataHex, oneCall.envelope), /not resolved/);
            await assert.rejects(W.signDetached(dataHex, W.createKeyPair(SCHEME_SECP256K1)), says(notAccepted(SCHEME_SECP256K1)));
        });

        it('a transaction with compact envelopes: validateCompactSignatures and resolveTransaction', async () => {
            const envelope = envelopeOf(await signed());
            const { envelope: compact, detached } = W.detachEnvelope(envelope);
            const tx = transferWith(compact);
            assert.ok(W.validateCompactSignatures(tx).valid);
            const full = W.resolveTransaction(tx, detached);
            assert.deepEqual(full, transferWith(envelope));
            assert.deepEqual(tx.signature, [compact], 'the given transaction is not changed');
            assert.ok(W.validateTransactionSignatures(full).valid);
            assert.ok(W.validateTransactionAddressOwnership(full));
            // the compact transaction itself is not what the signature rules and the ownership rule take
            assert.match(W.validateTransactionSignatures(tx).error!, /Not resolved/);
            assert.ok(!W.validateTransactionAddressOwnership(tx));
            // the txid is that of the compact transaction, and the signing preimage is the same for both
            assert.notEqual(W.computeTxId(tx), W.computeTxId(full));
            assert.equal(W.serializeForSigning(tx), W.serializeForSigning(full));
            const rejected = (sig: unknown, text: RegExp): void => {
                assert.match(W.validateCompactSignatures(transferWith(sig as TransactionSignature)).error!, text);
                assert.throws(() => W.resolveTransaction(transferWith(sig as TransactionSignature), detached), text);
            };
            rejected(envelope, /Signature 0: Not compact/);
            rejected({ ...compact, keysource: 'key' }, /Signature 0: Not compact/);
            rejected({ ...compact, signaturesource: 'signature' }, /Signature 0: Not compact/);
            rejected({ ...compact, publickey: [account.address, other.address] }, /Signature 0: Its publickey is not one user address/);
            rejected({ ...compact, publickey: ['x'] }, /Signature 0: Its publickey is not one user address/);
            rejected({ ...compact, publickey: [hybrid.contractCall.tx.to] }, /Signature 0: Its publickey is not one user address/);
            rejected({ ...compact, signature: [compact.signature[0].toUpperCase()] }, /Signature 0: Its signature is not one signature hash/);
            rejected({ ...compact, signature: [compact.signature[0], compact.signature[0]] }, /Signature 0: Its signature is not one signature hash/);
            rejected({ ...compact, zz: 1 }, /Signature 0: Unexpected field zz/);
            rejected({ ...compact, scheme: SCHEME_SECP256K1 }, /is not accepted by protocol version 1/);
            rejected({ ...compact, scheme: SCHEME_MLDSA87 }, /is not implemented/);
            assert.match(W.validateCompactSignatures({ ...tx, signature: [] }).error!, /cannot be empty/);
            assert.match(W.validateCompactSignatures({ ...tx, signature: [compact, { ...compact }] }).error!, /Duplicate signature: the signer/);
            assert.match(W.validateCompactSignatures({ ...tx, signature: [compact, compact, compact, compact] }).error!, /more than 3/);
            // a key or signatures that are not supplied, or that belong to something else, resolve nothing
            assert.throws(() => W.resolveTransaction(tx, { publicKeys: {}, signatures: {} }), /is not supplied/);
            const otherSigned = W.detachEnvelope(envelopeOf(await signed()));
            assert.throws(() => W.resolveTransaction(tx, otherSigned.detached), /The signatures of the signature hash .* are not supplied/);
            // a signature that resolves but was made over other data is found by the signature rules
            assert.match(W.validateTransactionSignatures(W.resolveTransaction({ ...tx, amount: '1' }, detached)).error!, /Invalid signature for publickey/);
        });

        it('the envelopes of a transaction in another order are rejected', async () => {
            const call = hybrid.contractCall;
            const unsigned: ContractCallTransaction = { ...call.tx, signature: [] };
            const [thirdEnvelope] = await W.getTxSignatures(unsigned, [hybrid.accounts[2].key]);
            // ascending by the written text of the key
            const ordered = [thirdEnvelope, call.cosignature, call.tx.signature[0]].sort((a, b) => (a.publickey[0] < b.publickey[0] ? -1 : 1));
            const combined = W.combineTxWithSigs(unsigned, [call.tx.signature[0], thirdEnvelope, call.cosignature]);
            // the compact envelopes are in ascending order of the signers' addresses, and another order is rejected
            const compact = combined.transaction.signature;
            assert.deepEqual(compact.map(sig => sig.publickey[0]), compact.map(sig => sig.publickey[0]).sort());
            for (const otherOrder of [[compact[1], compact[0], compact[2]], [compact[0], compact[2], compact[1]], [compact[2], compact[1], compact[0]], [compact[1], compact[0]]]) {
                assert.match(W.validateCompactSignatures({ ...combined.transaction, signature: otherOrder }).error!, /must be in ascending order of their scheme and signer address/);
                assert.throws(() => W.resolveTransaction({ ...combined.transaction, signature: otherOrder }, combined.detached), /ascending order/);
            }
            // resolved, they are in ascending order of the keys
            const tx = resolved(combined);
            assert.deepEqual(tx.signature, ordered);
            assert.ok(W.validateTransactionSignatures(tx).valid);
            for (const otherOrder of [[ordered[1], ordered[0], ordered[2]], [ordered[0], ordered[2], ordered[1]], [ordered[2], ordered[1], ordered[0]], [ordered[1], ordered[0]]]) {
                const reordered = { ...tx, signature: otherOrder };
                assert.match(W.validateTransactionSignatures(reordered).error!, /must be in ascending order of their scheme and public keys/);
                assert.notEqual(W.computeTxId(reordered), W.computeTxId({ ...tx, signature: [...otherOrder].sort((a, b) => (a.publickey[0] < b.publickey[0] ? -1 : 1)) }), 'it would be a second transaction id');
            }
            // signTransaction writes the order too, whatever the order of the signers
            const two = [hybrid.accounts[0].key, hybrid.accounts[1].key].sort((a, b) => (a.publickey[0] < b.publickey[0] ? -1 : 1)).map(key => key.publickey);
            const twoAddresses = [hybrid.accounts[0].address, hybrid.accounts[1].address].sort();
            const signedSubmission = await W.signTransaction({ ...unsigned }, [hybrid.accounts[0].key, hybrid.accounts[1].key]);
            assert.deepEqual(signedSubmission.transaction.signature.map(sig => sig.publickey[0]), twoAddresses);
            const signedCall = resolved(signedSubmission);
            assert.deepEqual(signedCall.signature.map(sig => sig.publickey), two);
            const otherWay = await W.signTransaction({ ...unsigned }, [hybrid.accounts[1].key, hybrid.accounts[0].key]);
            assert.deepEqual(otherWay.transaction.signature.map(sig => sig.publickey[0]), twoAddresses);
            assert.deepEqual(resolved(otherWay).signature.map(sig => sig.publickey), two);
            assert.ok(W.validateTransactionSignatures(signedCall).valid);
        });

        it('the same entries under two schemes are two signers, and the order is checked among the envelopes of the accepted scheme', () => {
            const call = hybrid.contractCall;
            const unsigned: ContractCallTransaction = { ...call.tx, signature: [] };
            const base = call.tx.signature[0];
            const make = (scheme: string, publickey: string[]): TransactionSignature => ({ ...base, scheme: scheme as SignatureScheme, publickey });
            // the same entries under two schemes are two signers, not one signer twice; the scheme that is not accepted is named
            const twoSchemes = W.validateTransactionSignatures({ ...unsigned, signature: [make('ed25519+ml-dsa-65', base.publickey), make('secp256k1', base.publickey)] });
            assert.ok(!/Duplicate/.test(twoSchemes.error ?? ''));
            assert.equal(twoSchemes.error, `Signature 1: ${notAccepted(SCHEME_SECP256K1)}`);
            // the order is checked among envelopes of the accepted scheme
            const inOrder = [call.tx.signature[0], call.cosignature].sort((a, b) => (a.publickey[0] < b.publickey[0] ? -1 : 1));
            assert.ok(W.validateTransactionSignatures({ ...unsigned, signature: inOrder }).valid);
            assert.match(W.validateTransactionSignatures({ ...unsigned, signature: [inOrder[1], inOrder[0]] }).error!, /ascending order/);
            assert.match(W.validateTransactionSignatures({ ...unsigned, signature: [base, { ...base }] }).error!, /Duplicate/);
        });
    });
});
